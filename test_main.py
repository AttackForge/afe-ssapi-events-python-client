#!/usr/bin/env python3
import asyncio
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import unittest

from datetime import datetime, timedelta, timezone
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed
from websockets.frames import Frame, Opcode

# Runs main.py as a child process against a local mock of the Events API.
# The made-up events reach notification(), so any integration code there runs on them.

MAIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'main.py')
API_KEY = 'test-key'
FROM = '2026-01-01T00:00:00.000Z'
TIMEOUT = 15

# An event, and where the replay starts once it is the latest one handled
TIMESTAMP = '2026-01-02T03:04:05.678Z'
REPLAY_FROM = '2026-01-02T02:54:05.678Z'

# Shorter waits before the client tries again
FAST = {'\nRETRY_DELAY = 1\n': '\nRETRY_DELAY = 0.25\n', 'MAX_RETRY_DELAY = 60': 'MAX_RETRY_DELAY = 0.5'}

# Integration code that fails for the events that fail_for() lists
FAILS_WHILE_LISTED = """
    with open('failing') as f:
        if params['id'] in f.read().split():
            raise Exception('failed')

    print('handled', params['id'])""".strip()

# The format of the server
def timestamp_of(time):
    return time.isoformat(timespec='milliseconds').replace('+00:00', 'Z')

class ClientTest(unittest.IsolatedAsyncioTestCase):

    # The client always connects using TLS, so create a throwaway certificate for it to trust
    @classmethod
    def setUpClass(cls):
        certificates = tempfile.TemporaryDirectory(prefix='ssapi-events-cert-')
        cls.addClassCleanup(certificates.cleanup)
        cls.certificate = os.path.join(certificates.name, 'cert.pem')
        key = os.path.join(certificates.name, 'key.pem')

        subprocess.run([
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
            '-keyout', key, '-out', cls.certificate
        ], check=True, capture_output=True)

        cls.ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        cls.ssl_context.load_cert_chain(cls.certificate, key)

    async def asyncSetUp(self):
        # The client stores .replay_timestamp in its working directory
        self.directory = tempfile.mkdtemp(prefix='ssapi-events-')
        self.path = os.path.join(self.directory, '.replay_timestamp')
        self.addCleanup(shutil.rmtree, self.directory)

        self.connections = asyncio.Queue()
        self.reject_with = None
        self.client = None
        self.output = ''

        await self.start_server()
        port = self.server.sockets[0].getsockname()[1]

        # Not the environment of the shell, which can hold credentials for an integration
        self.env = {
            'PYTHONUNBUFFERED': '1',
            'SSL_CERT_FILE': self.certificate,
            'HOSTNAME': 'localhost',
            'PORT': str(port),
            'EVENTS': 'vulnerability-created, vulnerability-updated',
            'X_SSAPI_KEY': API_KEY,
            'FROM': FROM,
            # Lets the client find websockets wherever the tests found it
            'PYTHONPATH': os.pathsep.join(os.path.abspath(path) for path in sys.path),
            # Without it, websockets uses the system proxy on macOS and Windows
            'NO_PROXY': 'localhost'
        }

        # Python itself can need these to start or to use sockets.
        # Absolute, as the client runs in another directory.
        for name in ['SYSTEMROOT', 'LD_LIBRARY_PATH']:
            if name in os.environ:
                paths = os.environ[name].split(os.pathsep)
                self.env[name] = os.pathsep.join(os.path.abspath(path) for path in paths)

    # The client goes first: it writes to the directory and reconnects while it runs
    async def asyncTearDown(self):
        await self.stop_client()
        await self.stop_server()

    async def test_exits_when_a_required_variable_is_missing(self):
        for name in ['HOSTNAME', 'EVENTS', 'X_SSAPI_KEY']:
            with self.subTest(name):
                env = {key: value for key, value in self.env.items() if key != name}
                result = await asyncio.to_thread(
                    subprocess.run, [sys.executable, MAIN], cwd=self.directory, env=env,
                    capture_output=True, text=True, timeout=TIMEOUT
                )

                self.assertEqual(result.returncode, 1)
                self.assertIn('Environment variable {} is undefined'.format(name), result.stderr)

    async def test_exits_when_a_variable_is_not_valid(self):
        for name, value in [
            ('EVENTS', ' , '), ('FROM', 'yesterday'), ('FROM', '2026-01-01T00:00:00'),
            ('PORT', 'https'), ('PORT', '65536'), ('HOSTNAME', ''), ('HOSTNAME', 'https://localhost')
        ]:
            with self.subTest(name, value=value):
                result = await asyncio.to_thread(
                    subprocess.run, [sys.executable, MAIN], cwd=self.directory, env={**self.env, name: value},
                    capture_output=True, text=True, timeout=TIMEOUT
                )

                self.assertEqual(result.returncode, 1)
                self.assertIn('Environment variable ', result.stderr)
                self.assertIn(name, result.stderr)

    async def test_sends_the_api_key_and_subscribes_to_the_events(self):
        await self.start_client()
        websocket, subscription = await self.accept_subscription()

        self.assertEqual(websocket.request.path, '/api/ss/events')
        self.assertEqual(websocket.request.headers['X-SSAPI-KEY'], API_KEY)

        self.assertEqual(subscription['jsonrpc'], '2.0')
        self.assertEqual(subscription['method'], 'subscribe')
        self.assertEqual(subscription['params'], {
            'events': ['vulnerability-created', 'vulnerability-updated'],
            'from': FROM
        })

        await self.wait_for_output('Subscribed to the following events:')

    async def test_subscribes_once_to_an_event_type_that_is_repeated(self):
        self.env['EVENTS'] = 'created, updated,, created'
        await self.start_client()
        _, subscription = await self.accept_subscription()
        self.assertEqual(subscription['params']['events'], ['created', 'updated'])

    async def test_exits_when_the_subscription_request_is_wrong(self):
        await self.start_client()
        websocket = await self.wait_for(self.connections.get())
        subscription = await self.receive(websocket)

        await self.refuse(websocket, subscription, -32602)
        await self.wait_for_exit(1)
        self.assertIn('Subscription request {} failed'.format(subscription['id']), self.output)

    async def test_subscribes_again_on_the_same_connection_when_it_is_refused(self):
        await self.start_client()
        websocket = await self.wait_for(self.connections.get())
        first = await self.receive(websocket)

        for code, delay in [(-32001, 1), (-32603, 2)]:
            refused = time.monotonic()
            await self.refuse(websocket, first, code)
            subscription = await self.receive(websocket)
            self.assertGreaterEqual(time.monotonic() - refused, delay - 0.05)
            self.assertLess(time.monotonic() - refused, delay + 0.9)
            self.assertEqual(subscription['params'], first['params'])
            first = subscription

        await self.answer(websocket, first)
        await self.send(websocket, method='vulnerability-created', params={'timestamp': TIMESTAMP})
        await self.wait_for_output('method: vulnerability-created')
        self.assertTrue(self.connections.empty())

    async def test_handles_the_events_of_one_subscription_while_another_is_refused(self):
        self.store((FROM, 'vulnerability-created'), (REPLAY_FROM, 'vulnerability-updated'))
        await self.start_client(replace=FAST)
        websocket, requests = await self.receive_subscriptions(2)

        await self.answer(websocket, requests[0])
        await self.refuse(websocket, requests[1], -32000)
        await self.send(websocket, method='vulnerability-created', params={'timestamp': TIMESTAMP})
        await self.wait_for_output('method: vulnerability-created')

        for _ in range(3):
            request = await self.receive(websocket)
            self.assertEqual(request['params'], requests[1]['params'])
            await self.refuse(websocket, request, -32000)

    async def test_handles_no_event_before_every_subscription_is_answered(self):
        self.store((FROM, 'vulnerability-created'), (REPLAY_FROM, 'vulnerability-updated'))
        await self.start_client()
        websocket, requests = await self.receive_subscriptions(2)

        await self.answer(websocket, requests[0])
        await self.send(websocket, method='vulnerability-created', params={'timestamp': TIMESTAMP})

        # The client has received the event once it answers
        await self.answer_heartbeat(websocket)
        self.assertNotIn('method:', self.output)

        await self.answer(websocket, requests[1])
        await self.wait_for_output('method: vulnerability-created')
        self.assertEqual(self.output.count('Subscribed to'), 2)
        self.assertLess(self.output.rindex('Subscribed to'), self.output.index('method:'))

    async def test_continues_after_an_error_that_is_not_about_the_subscription(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()

        await self.send(websocket, id=None, error={'code': -32603, 'message': 'internal error'})
        await self.wait_for_output('internal error')

        await self.send(websocket, method='heartbeat', id='heartbeat-1')
        self.assertEqual((await self.receive(websocket))['id'], 'heartbeat-1')

    async def test_reconnects_when_the_subscription_gets_no_response(self):
        await self.start_client(replace={'SUBSCRIBE_TIMEOUT = 30': 'SUBSCRIBE_TIMEOUT = 0.5'})

        for delay in [1, 2]:
            websocket = await self.wait_for(self.connections.get())
            subscription = await self.receive(websocket)
            await self.wait_for_output('Subscription request {} timed out'.format(subscription['id']))
            await self.wait_for_output('reconnecting in {} s\n'.format(delay))

        await self.accept_subscription()

    async def test_does_not_count_the_time_that_events_take_towards_a_response(self):
        self.store((FROM, 'vulnerability-created'), (REPLAY_FROM, 'vulnerability-updated'))
        await self.start_client("import time; print('started'); time.sleep(1); print('handled')", replace={
            **FAST, 'SUBSCRIBE_TIMEOUT = 30': 'SUBSCRIBE_TIMEOUT = 0.7'
        })
        websocket, requests = await self.receive_subscriptions(2)
        await self.answer(websocket, requests[0])
        await self.refuse(websocket, requests[1], -32000)
        request = await self.receive(websocket)

        # The answer comes while the client is blocked
        await self.send(websocket, method='vulnerability-created', params={'timestamp': TIMESTAMP})
        await self.wait_for_output('started')
        await self.answer(websocket, request)
        await self.wait_for_output('Subscribed to the following events:', count=2)
        self.assertIn('handled', self.output)
        self.assertNotIn('timed out', self.output)

    async def test_waits_for_a_response_behind_events_that_arrive_slowly(self):
        self.store((FROM, 'vulnerability-created'), (REPLAY_FROM, 'vulnerability-updated'))
        await self.start_client("import time; print('handled'); time.sleep(0.5)", replace={
            **FAST, 'SUBSCRIBE_TIMEOUT = 30': 'SUBSCRIBE_TIMEOUT = 0.6'
        })
        websocket, requests = await self.receive_subscriptions(2)
        await self.answer(websocket, requests[0])
        await self.refuse(websocket, requests[1], -32000)
        request = await self.receive(websocket)

        # The server can start to send an event between the request and its answer
        await asyncio.sleep(0.2)
        await self.send_slowly(websocket, 2, method='vulnerability-created', params={'timestamp': TIMESTAMP, 'id': 0})

        # These arrive while the client is blocked
        for id in range(1, 4):
            await self.send(websocket, method='vulnerability-created', params={'timestamp': TIMESTAMP, 'id': id})

        await self.answer(websocket, request)
        await self.wait_for_output('Subscribed to the following events:', count=2)
        self.assertEqual(self.output.count('handled'), 4)
        self.assertNotIn('timed out', self.output)
        self.assertTrue(self.connections.empty())

    async def test_reconnects_when_only_other_messages_arrive_instead_of_a_response(self):
        await self.start_client(replace={'SUBSCRIBE_TIMEOUT = 30': 'SUBSCRIBE_TIMEOUT = 0.6'})
        websocket, _ = await self.receive_subscriptions(1)

        async def send_messages():
            while True:
                await self.send(websocket, method='heartbeat', id='heartbeat-1')
                await self.send(websocket, method='vulnerability-created', params={
                    'timestamp': TIMESTAMP, 'text': os.urandom(2000).hex()
                })
                await asyncio.sleep(0.1)

        messages = asyncio.create_task(send_messages())
        await self.wait_for_output('timed out')

        # They went on until the client dropped the connection
        with self.assertRaises(ConnectionClosed):
            await self.wait_for(messages)

    async def test_continues_after_a_response_to_an_unknown_request(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()

        await self.send(websocket, result=[], id='unknown')
        await self.send(websocket, method='heartbeat', id='heartbeat-1')
        self.assertEqual((await self.receive(websocket))['id'], 'heartbeat-1')

    async def test_answers_a_heartbeat(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()

        await self.send(websocket, method='heartbeat', id='heartbeat-1')
        reply = await self.receive(websocket)

        self.assertEqual(reply['jsonrpc'], '2.0')
        self.assertEqual(reply['id'], 'heartbeat-1')
        self.assertIsNotNone(datetime.fromisoformat(reply['result']).tzinfo)

    # Relies on notification() printing the event
    async def test_delivers_an_event_to_notification(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()

        params = {'timestamp': '2026-01-02T03:04:05.678Z', 'vulnerability': {'id': 'example'}}
        await self.send(websocket, method='vulnerability-created', params=params)

        await self.wait_for_output('method: vulnerability-created\n')
        await self.wait_for_output(json.dumps(params, indent=2))

    async def test_handles_an_event_larger_than_1_mib(self):
        await self.start_client("print('handled', len(params['text']))")
        websocket, _ = await self.accept_subscription()

        size = 2 * 1024 * 1024
        await self.send(websocket, method='vulnerability-created', params={'timestamp': TIMESTAMP, 'text': 'a' * size})
        await self.wait_for_output('handled {}\n'.format(size))
        self.assertTrue(self.connections.empty())

    async def test_continues_after_a_message_that_is_not_json(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()

        await websocket.send('not json')
        await self.wait_for_output('error parsing message')

        await self.send(websocket, method='heartbeat', id='heartbeat-1')
        self.assertEqual((await self.receive(websocket))['id'], 'heartbeat-1')

    async def test_replays_from_the_stored_timestamp(self):
        timestamp = '2026-01-02T03:04:05.678Z'
        with open(os.path.join(self.directory, '.replay_timestamp'), 'w') as f:
            f.write(timestamp)

        await self.start_client()
        _, subscription = await self.accept_subscription()

        # A file with only a timestamp, as earlier versions stored, is for every event type
        self.assertEqual(subscription['params'], {
            'events': ['vulnerability-created', 'vulnerability-updated'],
            'from': timestamp
        })

    async def test_ignores_a_stored_line_that_was_cut_short(self):
        with open(os.path.join(self.directory, '.replay_timestamp'), 'w') as f:
            f.write('{0} vulnerability-created\n{0} vulnerability-updated\n{1}'.format(REPLAY_FROM, TIMESTAMP))

        await self.start_client()
        _, subscription = await self.accept_subscription()
        self.assertEqual(subscription['params']['from'], REPLAY_FROM)

    async def test_ignores_a_stored_handled_event_that_was_cut_short(self):
        self.store((REPLAY_FROM, 'vulnerability-created'), (REPLAY_FROM, 'vulnerability-updated'),
            (TIMESTAMP, 'first-hash', 'vulnerability-created'))
        with open(self.path, 'a') as f:
            f.write('{} second-ha'.format(TIMESTAMP))

        await self.start_client()
        _, subscription = await self.accept_subscription()
        self.assertEqual(subscription['params']['from'], REPLAY_FROM)

        # Without its event type, the line looks like a position
        await self.wait_for_output('Subscribed to')
        self.assertIn('{} vulnerability-updated\n'.format(REPLAY_FROM), self.output)
        self.assertNotIn('second-ha', self.output)

    async def test_replays_each_event_type_from_its_own_position(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()

        timestamp = '2026-01-02T03:04:05.678Z'
        await self.send(websocket, method='vulnerability-created', params={'timestamp': timestamp})
        await self.wait_for_output('method: vulnerability-created')
        await websocket.close(code=1011)

        expected = {'vulnerability-created': REPLAY_FROM, 'vulnerability-updated': FROM}
        _, positions = await self.accept_subscriptions(2)
        self.assertEqual(positions, expected)

        # Also after a restart, where FROM is only for a type without a stored position
        await self.stop_client()
        self.env['EVENTS'] += ', project-created'
        self.env['FROM'] = '2026-01-01T12:00:00.000Z'
        await self.start_client()
        _, positions = await self.accept_subscriptions(3)
        self.assertEqual(positions, {**expected, 'project-created': self.env['FROM']})

    async def test_receives_an_event_published_late_and_skips_the_handled_ones(self):
        event = "print('handled', params.pop('id'))"
        await self.start_client(event)
        websocket, _ = await self.accept_subscription()

        # The late event can share the timestamp of the last one, or have an earlier one
        handled = [{'timestamp': TIMESTAMP, 'id': 'first'}, {'timestamp': '2026-01-02T03:00:00.000Z', 'id': 'second'}]
        late = [{'timestamp': TIMESTAMP, 'id': 'equal'}, {'timestamp': '2026-01-02T02:54:05.679Z', 'id': 'earlier'}]

        for params in handled:
            await self.send(websocket, method='vulnerability-created', params=params)
        await self.wait_for_output('handled second')

        for restart, params in zip([False, True], late):
            if restart:
                await self.stop_client()
                await self.start_client(event)
            else:
                await websocket.close(code=1011)

            websocket, positions = await self.accept_subscriptions(2)
            self.assertEqual(positions['vulnerability-created'], REPLAY_FROM)

            for replayed in [handled[0], params]:
                await self.send(websocket, method='vulnerability-created', params=replayed)

            await self.wait_for_output('handled ' + params['id'])

        self.assertEqual(self.output.count('handled first'), 1)

    async def test_handles_a_replayed_event_again_when_its_fields_changed(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()
        event = {'timestamp': TIMESTAMP, 'id': 'example'}
        await self.send(websocket, method='vulnerability-created', params=event)
        await self.wait_for_output('method: vulnerability-created')
        await websocket.close(code=1011)

        # As after a change of access. The one without a change is skipped.
        websocket, _ = await self.accept_subscriptions(2)
        for params in [event, {**event, 'other': 'field'}]:
            await self.send(websocket, method='vulnerability-created', params=params)

        await self.answer_heartbeat(websocket)
        self.assertEqual(self.output.count('method: vulnerability-created'), 2)
        self.assertIn('"other": "field"', self.output)

    async def test_keeps_the_position_after_an_event_that_is_earlier_than_it(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()

        for timestamp in [TIMESTAMP, '2026-01-01T12:00:00.000Z']:
            await self.send(websocket, method='vulnerability-created', params={'timestamp': timestamp})

        await self.wait_for_output('method: vulnerability-created', count=2)
        await websocket.close(code=1011)

        _, positions = await self.accept_subscriptions(2)
        self.assertEqual(positions['vulnerability-created'], REPLAY_FROM)

    async def test_remembers_the_last_handled_events_that_are_before_the_position(self):
        await self.start_client(
            "print('handled', params['id'], 'end')", replace={'REMEMBERED_EVENTS = 1000': 'REMEMBERED_EVENTS = 2'}
        )
        websocket, _ = await self.accept_subscription()

        first, second, third = [
            {'timestamp': '2026-01-02T0{}:00:00.000Z'.format(hour), 'id': hour} for hour in [1, 2, 3]
        ]

        # The first is forgotten only once there are two later ones
        for params in [first, second, first, third, first]:
            await self.send(websocket, method='vulnerability-created', params=params)

        await self.send(websocket, method='heartbeat', id='heartbeat-1')
        await self.receive(websocket)
        await self.wait_for_output('end', count=4)
        handled = [line.split()[1] for line in self.output.splitlines() if line.startswith('handled')]
        self.assertEqual(handled, ['1', '2', '3', '1'])

    async def test_does_not_store_the_handled_events_that_are_not_replayed(self):
        # The file is written again for each event when no lines can be added to it
        await self.start_client(replace={'max(MIN_ADDED_LINES, len(lines))': '0'})
        websocket, _ = await self.accept_subscription()

        # The last makes the file shorter, as it leaves only itself to replay
        for timestamp in ['2026-01-02T03:00:00.000Z', TIMESTAMP, '2026-01-02T03:14:05.678Z']:
            await self.send(websocket, method='vulnerability-created', params={'timestamp': timestamp})

        # An answer to a heartbeat follows the storing of the events
        await self.send(websocket, method='heartbeat', id='heartbeat-1')
        await self.receive(websocket)

        with open(os.path.join(self.directory, '.replay_timestamp')) as f:
            lines = [line.split() for line in f]

        self.assertEqual([line[0] for line in lines if len(line) == 2], [TIMESTAMP, FROM])
        self.assertEqual([line[0] for line in lines if len(line) == 3], ['2026-01-02T03:14:05.678Z'])

    async def test_adds_to_the_stored_file_and_resumes_from_it(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()
        events = [{'timestamp': '2026-01-02T03:0{}:00.000Z'.format(i), 'id': 'event-{}'.format(i)} for i in range(5)]
        stored = ''

        for params in events:
            await self.send(websocket, method='vulnerability-created', params=params)
            await self.answer_heartbeat(websocket)

            with open(self.path) as f:
                previous, stored = stored, f.read()

            self.assertTrue(stored.startswith(previous))
            self.assertGreater(len(stored), len(previous))

        await self.stop_client()
        await self.start_client()
        websocket, positions = await self.accept_subscriptions(2)
        self.assertEqual(positions, {
            'vulnerability-created': '2026-01-02T02:54:00.000Z', 'vulnerability-updated': FROM
        })

        for params in [*events, {'timestamp': TIMESTAMP, 'id': 'last'}]:
            await self.send(websocket, method='vulnerability-created', params=params)

        await self.wait_for_output('"last"')
        self.assertEqual(self.output.count('method:'), 6)

    async def test_writes_the_stored_file_again_once_it_has_grown(self):
        await self.start_client(replace={'MIN_ADDED_LINES = 1000': 'MIN_ADDED_LINES = 10'})
        websocket, _ = await self.accept_subscription()

        # So far apart that a replay includes only the last
        for i in range(60):
            timestamp = '2026-01-02T{:02}:{:02}:00.000Z'.format(i // 3, i % 3 * 20)
            await self.send(websocket, method='vulnerability-created', params={'timestamp': timestamp})

        await self.answer_heartbeat(websocket)
        with open(self.path) as f:
            lines = f.read().splitlines()

        # Two positions and a handled event, and the lines added since
        self.assertLessEqual(len(lines), 3 + 10)
        positions = [line.split()[-2:] for line in lines if len(line.split()) == 2 or line.startswith('position ')]
        self.assertEqual({event: position for position, event in positions}, {
            'vulnerability-created': '2026-01-02T19:30:00.000Z', 'vulnerability-updated': FROM
        })

    async def test_ignores_what_an_interrupted_write_left_of_the_older_file(self):
        # Longer than what replaces it, with a position at the end
        old = [(TIMESTAMP, 'hash-{}'.format(i), 'vulnerability-created') for i in range(20)]
        self.store((FROM, 'vulnerability-created'), (FROM, 'vulnerability-updated'), *old,
            ('position', TIMESTAMP, 'vulnerability-created'))

        # Stops before it removes the rest of the older file
        await self.start_client(replace={'            f.truncate(': '            sys.exit()\n            f.truncate('})
        websocket, _ = await self.accept_subscriptions(2)
        await self.send(websocket, method='vulnerability-created', params={'timestamp': '2026-01-02T03:00:00.000Z'})
        await self.wait_for_exit(0)

        await self.start_client()
        _, positions = await self.accept_subscriptions(2)
        self.assertEqual(positions['vulnerability-created'], '2026-01-02T02:59:59.999Z')

    async def test_does_not_take_a_damaged_handled_event_for_a_position(self):
        # The start of a line, joined to the end of an older one
        self.store((REPLAY_FROM, 'vulnerability-created'), (REPLAY_FROM, 'vulnerability-updated'),
            (TIMESTAMP, 'first-hash', 'vulnerability-created'), (TIMESTAMP, 'vulnerability-created'),
            (TIMESTAMP, 'second-hash', 'vulnerability-created'))

        await self.start_client()
        _, subscription = await self.accept_subscription()
        self.assertEqual(subscription['params']['from'], REPLAY_FROM)

    async def test_writes_the_whole_file_when_it_was_removed(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()

        for timestamp in ['2026-01-02T03:00:00.000Z', TIMESTAMP]:
            await self.send(websocket, method='vulnerability-created', params={'timestamp': timestamp})
            await self.answer_heartbeat(websocket)

            with open(self.path) as f:
                self.assertIn('{} vulnerability-updated\n'.format(FROM), f.read())

            os.remove(self.path)

    async def test_does_not_store_again_after_an_event_that_it_skips(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()
        path = os.path.join(self.directory, '.replay_timestamp')

        for stored in [True, False]:
            await self.send(websocket, method='vulnerability-created', params={'timestamp': TIMESTAMP})

            # The answer follows the handling of the event
            await self.send(websocket, method='heartbeat', id='heartbeat-1')
            await self.receive(websocket)
            self.assertEqual(os.path.exists(path), stored)

            if stored:
                os.remove(path)

    async def test_handles_equal_events_without_a_timestamp(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()

        for _ in range(2):
            await self.send(websocket, method='vulnerability-created', params={'id': 'example'})

        await self.wait_for_output('method: vulnerability-created', count=2)

    async def test_reconnects_at_an_interval(self):
        await self.start_client(replace={'RECONNECT_INTERVAL = 60 * 60': 'RECONNECT_INTERVAL = 0.7'})
        websocket, _ = await self.accept_subscription()
        event = {'timestamp': TIMESTAMP, 'id': 'first'}
        await self.send(websocket, method='vulnerability-created', params=event)

        websocket, positions = await self.accept_subscriptions(2)
        self.assertEqual(positions['vulnerability-created'], REPLAY_FROM)

        for params in [event, {**event, 'id': 'second'}]:
            await self.send(websocket, method='vulnerability-created', params=params)

        await self.wait_for_output('"id": "second"')
        self.assertEqual(self.output.count('"id": "first"'), 1)

    async def test_replays_from_the_environment_when_the_stored_timestamp_is_invalid(self):
        for content in ['', '2026-01-02T03:04']:
            with self.subTest(content):
                with open(os.path.join(self.directory, '.replay_timestamp'), 'w') as f:
                    f.write(content)

                await self.start_client()
                _, subscription = await self.accept_subscription()

                self.assertEqual(subscription['params']['from'], FROM)
                await self.stop_client()

    async def test_reconnects_and_replays_from_the_last_event(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()

        timestamp = '2026-01-02T03:04:05.678Z'
        await self.send(websocket, method='vulnerability-created', params={'timestamp': timestamp})

        await websocket.close(code=1011)
        _, subscription = await self.accept_subscription()

        self.assertEqual(subscription['params']['from'], REPLAY_FROM)

    async def test_reconnects_after_a_normal_close(self):
        await self.start_client()

        for code in [1000, 1001]:
            websocket, _ = await self.accept_subscription()
            await websocket.close(code=code)

        await self.accept_subscription()

    async def test_keeps_trying_while_the_server_is_unavailable(self):
        port = self.server.sockets[0].getsockname()[1]
        await self.stop_server()
        await self.start_client()

        # Before the first connection, then after one is lost
        for _ in range(2):
            self.output = ''
            await self.wait_for_output('Connection failed', count=2)

            await self.start_server(port)
            await self.accept_subscription()
            await self.stop_server()

    async def test_waits_longer_after_each_failure_until_a_connection_works(self):
        self.reject_with = 503
        await self.start_client(replace=FAST)

        # The last is the longest wait
        for delay, count in [(0.25, 1), (0.5, 1), (0.5, 2)]:
            await self.wait_for_output('reconnecting in {} s\n'.format(delay), count=count)

        self.reject_with = None
        websocket, _ = await self.accept_subscription()
        await self.wait_for_output('Subscribed to')

        # The first is after the connection that worked, the second after one that failed
        self.reject_with = 503
        await websocket.close(code=1011)
        await self.wait_for_output('reconnecting in 0.25 s\n', count=3)

    async def test_waits_longer_when_the_connection_closes_before_the_answer(self):
        await self.start_client(replace=FAST)

        for delay in [0.25, 0.5]:
            websocket = await self.wait_for(self.connections.get())
            await self.receive(websocket)
            await websocket.close(code=1011)
            await self.wait_for_output('reconnecting in {} s\n'.format(delay))

    async def test_connects_again_when_the_handshake_does_not_complete(self):
        port = self.server.sockets[0].getsockname()[1]
        await self.stop_server()
        attempts = asyncio.Queue()

        async def ignore(reader, writer):
            attempts.put_nowait(writer)
            await reader.read()
            writer.close()

        server = await asyncio.start_server(ignore, '127.0.0.1', port)
        try:
            await self.start_client(replace={**FAST, 'CONNECT_TIMEOUT = 30': 'CONNECT_TIMEOUT = 0.5'})
            await self.wait_for(attempts.get())
            await self.wait_for(attempts.get())
            self.assertIn('Connection failed: TimeoutError', self.output)
        finally:
            await self.stop_client()
            server.close()

    async def test_reconnects_without_a_heartbeat(self):
        await self.start_client(replace={**FAST, 'HEARTBEAT_TIMEOUT = 30 + 1': 'HEARTBEAT_TIMEOUT = 0.6'})
        websocket, _ = await self.accept_subscription()

        for _ in range(3):
            await asyncio.sleep(0.4)
            await self.answer_heartbeat(websocket)

        self.assertNotIn('No heartbeat', self.output)
        await self.accept_subscription()
        self.assertIn('No heartbeat', self.output)

    async def test_does_not_count_the_time_that_events_take_towards_a_heartbeat(self):
        await self.start_client("import time; print('started'); time.sleep(0.8)", replace={
            'HEARTBEAT_TIMEOUT = 30 + 1': 'HEARTBEAT_TIMEOUT = 1'
        })
        websocket, requests = await self.receive_subscriptions(1)

        # The client handles these together, once the subscription is answered
        for id in range(3):
            params = {'timestamp': TIMESTAMP, 'id': id}
            await self.send(websocket, method='vulnerability-created', params=params)

        await self.answer(websocket, requests[0])

        # The heartbeat comes while the client is blocked
        await self.wait_for_output('started')
        await self.answer_heartbeat(websocket)
        self.assertEqual(self.output.count('started'), 3)
        self.assertNotIn('No heartbeat', self.output)

    async def test_handles_an_event_that_takes_longer_than_the_heartbeat_timeout_to_arrive(self):
        await self.start_client(replace={'HEARTBEAT_TIMEOUT = 30 + 1': 'HEARTBEAT_TIMEOUT = 0.6'})
        websocket, _ = await self.accept_subscription()

        await self.send_slowly(websocket, 1.5, method='vulnerability-created', params={'timestamp': TIMESTAMP})
        await self.wait_for_output('method: vulnerability-created')
        self.assertNotIn('No heartbeat', self.output)
        self.assertTrue(self.connections.empty())

        # Nothing more arrives
        await self.wait_for_output('No heartbeat')

    # The server closes a connection without a reply for too long, and its heartbeat waits behind the event
    async def test_replies_to_the_server_while_an_event_arrives(self):
        await self.start_client(replace={'EARLY_REPLY_INTERVAL = 10': 'EARLY_REPLY_INTERVAL = 0.4'})
        websocket, _ = await self.accept_subscription()

        await self.send_slowly(websocket, 1.5, method='vulnerability-created', params={'timestamp': TIMESTAMP})
        await self.wait_for_output('method: vulnerability-created')
        await self.send(websocket, method='heartbeat', id='heartbeat-1')
        replies = []

        while 'heartbeat-1' not in replies:
            reply = await self.receive(websocket)
            self.assertIsNotNone(datetime.fromisoformat(reply['result']).tzinfo)
            replies.append(reply['id'])

        self.assertGreaterEqual(replies.count(None), 2)
        self.assertLessEqual(replies.count(None), 4)

    # Otherwise the replies can be twice as far apart as the parts, and too late for the server
    async def test_replies_to_each_part_of_an_event_that_arrives_after_the_interval(self):
        await self.start_client(replace={'EARLY_REPLY_INTERVAL = 10': 'EARLY_REPLY_INTERVAL = 0.4'})
        websocket, _ = await self.accept_subscription()

        await self.send_slowly(websocket, 3, parts=6, method='vulnerability-created', params={'timestamp': TIMESTAMP})
        await self.wait_for_output('method: vulnerability-created')

        # One for each part after the first
        for _ in range(5):
            self.assertIsNone((await self.receive(websocket))['id'])

    async def test_replies_to_the_server_while_an_event_stalls(self):
        await self.start_client(replace={'EARLY_REPLY_INTERVAL = 10': 'EARLY_REPLY_INTERVAL = 0.4'})
        websocket, _ = await self.accept_subscription()

        # The second part comes after 2 seconds
        sending = asyncio.create_task(self.send_slowly(
            websocket, 4, parts=2, method='vulnerability-created', params={'timestamp': TIMESTAMP}
        ))

        for _ in range(3):
            self.assertIsNone((await self.receive(websocket))['id'])

        self.assertNotIn('method:', self.output)
        await sending
        await self.wait_for_output('method: vulnerability-created')

    async def test_replies_to_the_server_between_slow_events(self):
        await self.start_client("import time; print('started'); time.sleep(0.5)", replace={
            'EARLY_REPLY_INTERVAL = 10': 'EARLY_REPLY_INTERVAL = 0.4'
        })
        websocket, _ = await self.accept_subscription()

        # These have all arrived before the client has handled the first one
        for id in range(5):
            await self.send(websocket, method='vulnerability-created', params={'timestamp': TIMESTAMP, 'id': id})

        self.assertIsNone((await self.receive(websocket))['id'])
        self.assertLess(self.output.count('started'), 4)
        await self.wait_for_output('started', count=5)

    async def test_replies_to_the_server_between_slow_events_after_a_heartbeat(self):
        await self.start_client("import time; print('started'); time.sleep(0.5)", replace={
            'EARLY_REPLY_INTERVAL = 10': 'EARLY_REPLY_INTERVAL = 0.4'
        })
        websocket, _ = await self.accept_subscription()

        # The rest have all arrived before the client has handled the first event
        await self.send(websocket, method='vulnerability-created', params={'timestamp': TIMESTAMP, 'id': 0})
        await self.send(websocket, method='heartbeat', id='heartbeat-1')

        for id in range(1, 6):
            await self.send(websocket, method='vulnerability-created', params={'timestamp': TIMESTAMP, 'id': id})

        while (await self.receive(websocket))['id'] != 'heartbeat-1':
            pass

        self.assertIsNone((await self.receive(websocket))['id'])
        self.assertLess(self.output.count('started'), 5)
        await self.wait_for_output('started', count=6)

    # The client cannot tell this from a large event that stalls right after a heartbeat
    async def test_replies_to_the_server_when_nothing_arrives_after_a_heartbeat(self):
        await self.start_client(replace={'EARLY_REPLY_INTERVAL = 10': 'EARLY_REPLY_INTERVAL = 0.4'})
        websocket, _ = await self.accept_subscription()
        await self.answer_heartbeat(websocket)
        self.assertIsNone((await self.receive(websocket))['id'])

    async def test_replies_to_the_server_while_many_events_arrive(self):
        await self.start_client(replace={'EARLY_REPLY_INTERVAL = 10': 'EARLY_REPLY_INTERVAL = 0.4'})
        websocket, _ = await self.accept_subscription()

        for id in range(10):
            await self.send(websocket, method='vulnerability-created', params={'timestamp': TIMESTAMP, 'id': id})
            await asyncio.sleep(0.1)

        self.assertIsNone((await self.receive(websocket))['id'])

    async def test_waits_long_after_the_api_key_is_rejected(self):
        self.reject_with = 401
        await self.start_client()

        await self.wait_for_output('check the API key - reconnecting in 300 s')
        self.assertIsNone(self.client.returncode)

    async def test_exits_when_the_server_refuses_the_connection_with_403(self):
        self.reject_with = 403
        await self.start_client()
        await self.wait_for_exit(1)
        self.assertIn('HTTP 403', self.output)

    async def test_exits_after_the_events_received_before_a_close_with_1008(self):
        await self.start_client("import time; print('started'); time.sleep(0.5); print('handled')")
        websocket, _ = await self.accept_subscription()

        await self.send(websocket, method='vulnerability-created', params={'timestamp': TIMESTAMP, 'id': 1})
        await self.wait_for_output('started')

        # The client cannot answer the heartbeat, as the connection is closed once it gets to it
        await self.send(websocket, method='heartbeat', id='heartbeat-1')
        await self.send(websocket, method='vulnerability-created', params={'timestamp': TIMESTAMP, 'id': 2})
        await websocket.close(code=1008, reason='key revoked')

        await self.wait_for_exit(1)
        self.assertIn('started\nhandled\nstarted\nhandled\n', self.output)
        self.assertIn('key revoked', self.output)

    @unittest.skipIf(sys.platform == 'win32', 'Windows ends the process without a signal')
    async def test_exits_on_a_signal(self):
        await self.start_client()
        await self.accept_subscription()
        await self.wait_for_output('Subscribed to the following events:')
        await self.assert_exits_on_a_signal()

        # While it waits to connect again
        await self.stop_server()
        await self.start_client()
        await self.wait_for_output('Connection failed')
        await self.assert_exits_on_a_signal()

    async def assert_exits_on_a_signal(self):
        self.client.terminate()
        await asyncio.wait_for(self.client.wait(), TIMEOUT)
        await self.reader
        self.assertEqual(self.client.returncode, 0, self.output)

    async def test_exits_when_the_integration_code_calls_exit(self):
        await self.start_client('sys.exit(3)')
        websocket, _ = await self.accept_subscription()

        await self.send(websocket, method='vulnerability-created', params={})
        await asyncio.wait_for(self.client.wait(), TIMEOUT)
        self.assertEqual(self.client.returncode, 3)

    async def test_stays_connected_after_an_event_without_params(self):
        await self.start_client('print(method, params)')
        websocket, _ = await self.accept_subscription()

        await self.send(websocket, method='vulnerability-created')
        await self.wait_for_output('vulnerability-created None')

        await self.send(websocket, method='heartbeat', id='heartbeat-1')
        self.assertEqual((await self.receive(websocket))['id'], 'heartbeat-1')

    async def test_keeps_the_last_timestamp_after_one_that_is_not_valid(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()

        timestamp = '2026-01-02T03:04:05.678Z'
        for value in [timestamp, None, 1, '', '2026-01-02']:
            await self.send(websocket, method='vulnerability-created', params={'timestamp': value})

        # Still the same connection
        await self.send(websocket, method='heartbeat', id='heartbeat-1')
        self.assertEqual((await self.receive(websocket))['id'], 'heartbeat-1')

        await websocket.close(code=1011)
        _, subscription = await self.accept_subscription()
        self.assertEqual(subscription['params']['from'], REPLAY_FROM)

    async def test_replays_an_event_that_the_integration_code_failed_on(self):
        # The second is also what the client itself handles for a message that is not JSON
        for code in ["raise Exception('failed')", "json.loads('not json')"]:
            with self.subTest(code):
                await self.start_client(code)
                websocket, _ = await self.accept_subscription()

                params = {'timestamp': '2026-01-02T03:04:05.678Z'}
                await self.send(websocket, method='vulnerability-created', params=params)
                _, subscription = await self.accept_subscription()

                self.assertEqual(subscription['params']['from'], FROM)
                await self.stop_client()

    async def test_replays_a_failed_event_that_is_not_later_than_a_handled_one(self):
        works = "print('handling', params['id'])"
        fails = works + "\n    if params['id'] == 'fails': raise Exception('failed')"

        # The second is before the position, where the replay otherwise starts
        for timestamp, position in [(TIMESTAMP, REPLAY_FROM), (REPLAY_FROM, '2026-01-02T02:54:05.677Z')]:
            with self.subTest(timestamp):
                await self.start_client(fails)
                websocket, _ = await self.accept_subscription()

                handled = {'timestamp': TIMESTAMP, 'id': 'handled'}
                failed = {'timestamp': timestamp, 'id': 'fails'}

                for params in [handled, failed]:
                    await self.send(websocket, method='vulnerability-created', params=params)

                websocket, positions = await self.accept_subscriptions(2)
                self.assertEqual(positions['vulnerability-created'], position)

                # Also after a restart, which skips the event that was handled
                await self.stop_client()
                self.output = ''
                await self.start_client(works)
                websocket, positions = await self.accept_subscriptions(2)
                self.assertEqual(positions['vulnerability-created'], position)

                for params in [handled, failed]:
                    await self.send(websocket, method='vulnerability-created', params=params)

                await self.wait_for_output('handling fails')
                self.assertNotIn('handling handled', self.output)

                await self.stop_client()
                self.output = ''
                os.remove(os.path.join(self.directory, '.replay_timestamp'))

    async def test_does_not_replay_a_handled_event_when_the_timestamp_cannot_be_stored(self):
        # A directory in the place of the file cannot be written to
        os.mkdir(os.path.join(self.directory, '.replay_timestamp'))
        await self.start_client()
        websocket, _ = await self.accept_subscription()

        timestamp = '2026-01-02T03:04:05.678Z'
        await self.send(websocket, method='vulnerability-created', params={'timestamp': timestamp})
        await self.wait_for_output('Could not store the replay timestamp')

        await websocket.close(code=1011)
        _, subscription = await self.accept_subscription()

        self.assertEqual(subscription['params']['from'], REPLAY_FROM)

    @unittest.skipIf(sys.platform == 'win32', 'Windows has no limit on the size of a file')
    async def test_keeps_the_stored_timestamps_when_a_write_fails(self):
        path = os.path.join(self.directory, '.replay_timestamp')
        stored = '{0} vulnerability-created\n{0} vulnerability-updated\n'.format(FROM)
        with open(path, 'w') as f:
            f.write(stored)

        # Fails each write to a file from then on, as a full disk does
        await self.start_client('import resource; resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))')
        websocket, _ = await self.accept_subscription()

        await self.send(websocket, method='vulnerability-created', params={'timestamp': TIMESTAMP})
        await self.wait_for_output('Could not store the replay timestamp')

        with open(path) as f:
            self.assertEqual(f.read(), stored)

    async def test_starts_ten_minutes_earlier_when_there_is_no_from(self):
        del self.env['FROM']
        await self.start_client()
        _, subscription = await self.accept_subscription()

        start = datetime.fromisoformat(subscription['params']['from'].replace('Z', '+00:00'))
        age = datetime.now(timezone.utc) - start
        self.assertGreaterEqual(age, timedelta(minutes=10))
        self.assertLess(age, timedelta(minutes=11))

    async def test_starts_at_the_same_time_after_a_restart_without_from(self):
        del self.env['FROM']
        await self.start_client()
        _, first = await self.accept_subscription()
        await self.wait_for_output('Subscribed to')
        await self.stop_client()

        await self.start_client()
        _, second = await self.accept_subscription()
        self.assertEqual(second['params']['from'], first['params']['from'])

    async def test_starts_ten_minutes_before_a_first_event_that_is_earlier(self):
        now = datetime.now(timezone.utc)
        early = now - timedelta(minutes=30)
        from_ = now - timedelta(minutes=25)

        # Not before FROM, unless the event itself is
        for name, start, event, position in [
            ('without FROM', None, early, early - timedelta(minutes=10)),
            ('before FROM', from_, from_ - timedelta(milliseconds=100), from_ - timedelta(milliseconds=101))
        ]:
            with self.subTest(name):
                self.env.pop('FROM', None)
                if start is not None:
                    self.env['FROM'] = timestamp_of(start)

                await self.start_client()
                websocket, _ = await self.accept_subscription()
                params = {'timestamp': timestamp_of(event)}
                await self.send(websocket, method='vulnerability-created', params=params)
                await self.wait_for_output('method: vulnerability-created')
                await websocket.close(code=1011)

                _, positions = await self.accept_subscriptions(2)
                self.assertEqual(positions['vulnerability-created'], timestamp_of(position))
                await self.stop_client()
                self.output = ''
                os.remove(self.path)

    async def test_does_not_move_the_position_past_the_present_time(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()
        now = datetime.now(timezone.utc)

        for time_ in [now + timedelta(days=1), now]:
            params = {'timestamp': timestamp_of(time_)}
            await self.send(websocket, method='vulnerability-created', params=params)

        await self.wait_for_output('method: vulnerability-created', count=2)
        await websocket.close(code=1011)
        _, positions = await self.accept_subscriptions(2)
        latest = timestamp_of(datetime.now(timezone.utc) - timedelta(minutes=10))
        self.assertLessEqual(positions['vulnerability-created'], latest)
        self.assertGreater(positions['vulnerability-created'], timestamp_of(now - timedelta(minutes=11)))

    async def test_limits_a_stored_position_to_the_present_time_without_a_handled_event(self):
        ahead = timestamp_of(datetime.now(timezone.utc) + timedelta(hours=1))
        later = timestamp_of(datetime.now(timezone.utc) + timedelta(hours=1, minutes=10))
        self.store((ahead, 'vulnerability-created'), (ahead, 'vulnerability-updated'),
            (later, 'hash', 'vulnerability-created'))

        await self.start_client()
        _, positions = await self.accept_subscriptions(2)
        self.assertEqual(positions['vulnerability-created'], ahead)
        self.assertLessEqual(positions['vulnerability-updated'], timestamp_of(datetime.now(timezone.utc)))
        await self.stop_client()

        # Nor in a file from an earlier version
        self.store((ahead,))
        await self.start_client()
        _, subscription = await self.accept_subscription()
        self.assertLessEqual(subscription['params']['from'], timestamp_of(datetime.now(timezone.utc)))

    async def test_replays_an_event_that_the_client_stopped_during(self):
        # Earlier than the first start, so only a stored position can replay it
        early = datetime.now(timezone.utc) - timedelta(minutes=30)
        del self.env['FROM']
        await self.start_client("print('started'); import time; time.sleep(60)")
        websocket, _ = await self.accept_subscription()
        await self.send(websocket, method='vulnerability-created', params={'timestamp': timestamp_of(early)})
        await self.wait_for_output('started')
        await self.stop_client()

        await self.start_client()
        _, positions = await self.accept_subscriptions(2)
        self.assertEqual(positions['vulnerability-created'], timestamp_of(early - timedelta(minutes=10)))

    async def test_skips_every_handled_event_of_a_replay_longer_than_it_remembers(self):
        await self.start_client(replace={'REMEMBERED_EVENTS = 1000': 'REMEMBERED_EVENTS = 2'})
        websocket, _ = await self.accept_subscription()
        events = [{'timestamp': TIMESTAMP, 'id': 'event-{}'.format(i)} for i in range(5)]

        for params in events:
            await self.send(websocket, method='vulnerability-created', params=params)

        await self.wait_for_output('"event-4"')
        await websocket.close(code=1011)
        websocket, _ = await self.accept_subscriptions(2)

        for params in [*events, {'timestamp': TIMESTAMP, 'id': 'last'}]:
            await self.send(websocket, method='vulnerability-created', params=params)

        await self.wait_for_output('"last"')
        self.assertEqual(self.output.count('method:'), 6)

    async def test_subscribes_only_after_the_event_in_progress(self):
        await self.start_client("import time; print('started'); time.sleep(1.5); print('finished')")
        websocket, _ = await self.accept_subscription()
        await self.send(websocket, method='vulnerability-created', params={'timestamp': TIMESTAMP})
        await self.wait_for_output('started')
        websocket.transport.abort()

        _, positions = await self.accept_subscriptions(2)
        self.assertIn('finished', self.output)
        self.assertEqual(positions['vulnerability-created'], REPLAY_FROM)

    async def test_waits_longer_after_each_failure_of_the_same_event(self):
        # Fails for the events in the file, so that the test decides when each succeeds
        await self.start_client(FAILS_WHILE_LISTED, replace=FAST)
        self.fail_for('a', 'b')
        a = {'timestamp': TIMESTAMP, 'id': 'a'}
        b = {'timestamp': TIMESTAMP, 'id': 'b'}

        for params, delay, count in [(a, 0.25, 1), (b, 0.25, 2), (a, 0.5, 1), (b, 0.5, 2)]:
            websocket, _ = await self.accept_all()
            method = 'vulnerability-created' if params is a else 'vulnerability-updated'
            await self.send(websocket, method=method, params=params)

            # The failures of the other event do not count
            await self.wait_for_output('reconnecting in {} s\n'.format(delay), count=count)

    async def test_handles_no_event_after_one_that_failed(self):
        await self.start_client(FAILS_WHILE_LISTED, replace=FAST)
        self.fail_for('a')
        websocket, requests = await self.receive_subscriptions(1)

        # Together, once the subscription is answered. The last is before the position, so without moving that
        # the server would not send it again.
        for id, timestamp in [('a', TIMESTAMP), ('b', TIMESTAMP), ('c', '2025-12-31T00:00:00.000Z')]:
            await self.send(websocket, method='vulnerability-created', params={'timestamp': timestamp, 'id': id})

        await self.answer(websocket, requests[0])
        _, positions = await self.accept_all()
        self.assertNotIn('handled', self.output)
        self.assertEqual(positions['vulnerability-created'], '2025-12-30T23:59:59.999Z')

    async def test_asks_last_for_a_type_that_keeps_failing(self):
        self.env['EVENTS'] = 'created, updated, closed'
        self.store((FROM, 'created'), (FROM, 'updated'), (REPLAY_FROM, 'closed'))
        await self.start_client(FAILS_WHILE_LISTED, replace=FAST)
        self.fail_for('update')
        normal = [['created', 'updated'], ['closed']]

        # One failure does not change the order. After that the others take turns to go first.
        for expected in [normal, normal, [['created'], ['closed'], ['updated']],
                [['closed'], ['created'], ['updated']], [['created'], ['closed'], ['updated']]]:
            websocket, requests = await self.receive_subscriptions(len(expected))
            self.assertEqual([request['params']['events'] for request in requests], expected)

            for request in requests:
                await self.answer(websocket, request)

            await self.send(websocket, method='updated', params={'timestamp': TIMESTAMP, 'id': 'update'})

    async def test_restores_the_order_once_the_event_succeeds(self):
        self.env['EVENTS'] = 'created, updated'

        # Also when it was replayed with other fields
        for fields in [{}, {'other': 'field'}]:
            with self.subTest(fields):
                self.store((REPLAY_FROM, 'created'), (FROM, 'updated'))
                self.fail_for('update')
                await self.start_client(FAILS_WHILE_LISTED, replace=FAST)
                update = {'timestamp': TIMESTAMP, 'id': 'update'}

                # Types with the same position would share a request
                for _ in range(2):
                    websocket, _ = await self.accept_all()
                    await self.send(websocket, method='updated', params=update)

                websocket, requests = await self.receive_subscriptions(2)
                self.assertEqual([request['params']['events'] for request in requests], [['created'], ['updated']])
                for request in requests:
                    await self.answer(websocket, request)

                self.fail_for()
                await self.send(websocket, method='updated', params={**update, **fields})
                await self.wait_for_output('handled update')
                await websocket.close(code=1011)

                # Both have the same position again, so there is one request
                _, requests = await self.receive_subscriptions(1)
                self.assertEqual(requests[0]['params'], {'events': ['created', 'updated'], 'from': REPLAY_FROM})
                await self.stop_client()
                self.output = ''

    async def test_stores_again_once_a_write_succeeds(self):
        # A directory in the place of the file cannot be written to
        os.mkdir(self.path)
        await self.start_client()
        websocket, _ = await self.accept_subscription()
        params = {'timestamp': TIMESTAMP}
        await self.send(websocket, method='vulnerability-created', params=params)
        await self.answer_heartbeat(websocket)
        self.assertIn('Could not store', self.output)
        os.rmdir(self.path)

        # Also after an event that it skips
        await self.send(websocket, method='vulnerability-created', params=params)
        await self.answer_heartbeat(websocket)
        with open(self.path) as f:
            self.assertIn('{} vulnerability-created\n'.format(REPLAY_FROM), f.read())

    async def test_uses_from_after_a_run_that_was_refused(self):
        del self.env['FROM']
        await self.start_client()
        websocket = await self.wait_for(self.connections.get())
        subscription = await self.receive(websocket)
        await self.refuse(websocket, subscription, -32602)
        await self.wait_for_exit(1)

        self.env['FROM'] = FROM
        await self.start_client()
        _, subscription = await self.accept_subscription()
        self.assertEqual(subscription['params']['from'], FROM)

    async def start_server(self, port=0):
        async def accept(websocket):
            self.connections.put_nowait(websocket)
            await websocket.wait_closed()

        # With an HTTP status, before the connection is made
        def reject(connection, request):
            if self.reject_with is not None:
                return connection.respond(self.reject_with, 'rejected')

        self.server = await serve(accept, '127.0.0.1', port, ssl=self.ssl_context, process_request=reject)

    async def stop_server(self):
        self.server.close()
        await self.server.wait_closed()

    # Integration code, when given, replaces notification() in a copy of the client.
    # So does each value of replace, for the text that is its key.
    async def start_client(self, integration=None, replace={}):
        main = MAIN

        if integration is not None:
            start = 'asyncio.run(main())'
            replacement = 'def notification(method, params):\n    {}\n\n'.format(integration)
            replace = {**replace, start: replacement + start}

        if replace:
            with open(MAIN, encoding='utf-8') as f:
                source = f.read()

            for old, new in replace.items():
                self.assertEqual(source.count(old), 1, old)
                source = source.replace(old, new)

            main = os.path.join(self.directory, 'main.py')
            with open(main, 'w', encoding='utf-8') as f:
                f.write(source)

        self.client = await asyncio.create_subprocess_exec(
            sys.executable, main, cwd=self.directory, env=self.env,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
        )
        self.reader = asyncio.create_task(self.read_output())

    async def stop_client(self):
        if self.client is not None:
            if self.client.returncode is None:
                self.client.kill()
            await self.client.wait()
            await self.reader

    async def read_output(self):
        while line := await self.client.stdout.readline():
            # Python ends lines with \r\n on Windows
            self.output += line.decode().replace('\r\n', '\n')

    # Fails, with the output of the client, if it exits or the time runs out first
    async def wait_for(self, awaitable):
        task = asyncio.ensure_future(awaitable)
        exited = asyncio.create_task(self.client.wait())

        try:
            await asyncio.wait([task, exited], timeout=TIMEOUT, return_when=asyncio.FIRST_COMPLETED)

            if task.done():
                return task.result()

            if exited.done():
                await self.reader
                reason = 'The client exited with code {}'.format(exited.result())
            else:
                reason = 'Timed out'

            self.fail('{}. Output of the client:\n{}'.format(reason, self.output))
        finally:
            task.cancel()
            exited.cancel()

    async def wait_for_output(self, text, count=1):
        async def poll():
            while self.output.count(text) < count:
                await asyncio.sleep(0.01)

        await self.wait_for(poll())

    # Waits for the client to connect and subscribe, and confirms the subscription
    async def accept_subscription(self):
        websocket = await self.wait_for(self.connections.get())
        subscription = await self.receive(websocket)
        await self.send(websocket, result=subscription['params']['events'], id=subscription['id'])

        return websocket, subscription

    # The same for a number of requests, one for each replay position. Returns the position of each event type.
    async def accept_subscriptions(self, count):
        websocket = await self.wait_for(self.connections.get())
        positions = {}

        for _ in range(count):
            subscription = await self.receive(websocket)
            events = subscription['params']['events']
            positions.update(dict.fromkeys(events, subscription['params']['from']))
            await self.send(websocket, result=events, id=subscription['id'])

        return websocket, positions

    # Waits for the client to connect and send a number of requests, without an answer to them
    async def receive_subscriptions(self, count):
        websocket = await self.wait_for(self.connections.get())
        return websocket, [await self.receive(websocket) for _ in range(count)]

    # The same as accept_subscriptions(), for however many requests it takes to subscribe to every event type
    async def accept_all(self):
        websocket = await self.wait_for(self.connections.get())
        positions = {}

        while len(positions) < len(self.env['EVENTS'].split(',')):
            subscription = await self.receive(websocket)
            events = subscription['params']['events']
            positions.update(dict.fromkeys(events, subscription['params']['from']))
            await self.answer(websocket, subscription)

        return websocket, positions

    async def answer(self, websocket, subscription):
        await self.send(websocket, result=subscription['params']['events'], id=subscription['id'])

    async def refuse(self, websocket, subscription, code):
        await self.send(websocket, id=subscription['id'], error={'code': code, 'message': 'refused'})

    # The client answers once it has handled every message before it
    async def answer_heartbeat(self, websocket):
        await self.send(websocket, method='heartbeat', id='heartbeat-1')
        self.assertEqual((await self.receive(websocket))['id'], 'heartbeat-1')

    # Not wait_for(), which fails when the client exits
    async def wait_for_exit(self, code):
        await asyncio.wait_for(self.client.wait(), TIMEOUT)
        await self.reader
        self.assertEqual(self.client.returncode, code, self.output)

    # Each line of the stored file, as its fields
    def store(self, *lines):
        with open(self.path, 'w') as f:
            f.write(''.join(' '.join(line) + '\n' for line in lines))

    def fail_for(self, *ids):
        with open(os.path.join(self.directory, 'failing'), 'w') as f:
            f.write(' '.join(ids))

    async def receive(self, websocket):
        return json.loads(await self.wait_for(websocket.recv()))

    async def send(self, websocket, **message):
        await websocket.send(json.dumps({'jsonrpc': '2.0', **message}))

    # In parts, over a number of seconds, as on a slow link. What the server sends in the meantime, such as the answer
    # to a ping, goes after it.
    async def send_slowly(self, websocket, seconds, parts=15, **message):
        data = json.dumps({'jsonrpc': '2.0', **message}).encode()
        frame = Frame(Opcode.TEXT, data).serialize(mask=False)
        size = -(-len(frame) // parts)
        write = websocket.transport.write
        waiting = []
        websocket.transport.write = waiting.append

        try:
            for start in range(0, len(frame), size):
                write(frame[start:start + size])
                await asyncio.sleep(seconds / parts)
        finally:
            websocket.transport.write = write

            for data in waiting:
                write(data)

if __name__ == '__main__':
    unittest.main()
