#!/usr/bin/env python3
import asyncio
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest

from datetime import datetime, timedelta, timezone
from websockets.asyncio.server import serve

# Runs main.py as a child process against a local mock of the Events API.
# The made-up events reach notification(), so any integration code there runs on them.

MAIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'main.py')
API_KEY = 'test-key'
FROM = '2026-01-01T00:00:00.000Z'
TIMEOUT = 15

# An event, and where the replay starts once it is the latest one handled
TIMESTAMP = '2026-01-02T03:04:05.678Z'
REPLAY_FROM = '2026-01-02T02:54:05.678Z'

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

    async def test_exits_when_the_subscription_is_refused(self):
        await self.start_client()
        websocket = await self.wait_for(self.connections.get())
        subscription = await self.receive(websocket)

        await self.send(websocket, id=subscription['id'], error={'code': -32000, 'message': 'refused'})

        # Not wait_for() of this class, which fails when the client exits
        await asyncio.wait_for(self.client.wait(), TIMEOUT)
        await self.reader
        self.assertEqual(self.client.returncode, 0)
        self.assertIn('Subscription request {} failed'.format(subscription['id']), self.output)

    async def test_continues_after_an_error_that_is_not_about_the_subscription(self):
        await self.start_client()
        websocket, _ = await self.accept_subscription()

        await self.send(websocket, id=None, error={'code': -32603, 'message': 'internal error'})
        await self.wait_for_output('internal error')

        await self.send(websocket, method='heartbeat', id='heartbeat-1')
        self.assertEqual((await self.receive(websocket))['id'], 'heartbeat-1')

    # Takes the 5 seconds that the client waits for a response
    async def test_reconnects_when_the_subscription_gets_no_response(self):
        await self.start_client()
        websocket = await self.wait_for(self.connections.get())
        subscription = await self.receive(websocket)

        await self.accept_subscription()
        self.assertIn('Subscription request {} timed out'.format(subscription['id']), self.output)

    async def test_waits_for_a_response_that_is_behind_events(self):
        await self.start_client(replace={'asyncio.sleep(5)': 'asyncio.sleep(1)'})
        websocket = await self.wait_for(self.connections.get())
        subscription = await self.receive(websocket)

        for _ in range(5):
            await self.send(websocket, method='vulnerability-created', params={})
            await asyncio.sleep(0.3)

        await self.send(websocket, result=subscription['params']['events'], id=subscription['id'])
        await self.wait_for_output('Subscribed to the following events:')
        self.assertNotIn('timed out', self.output)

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
        await self.start_client()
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

    async def test_subscribes_again_at_an_interval(self):
        await self.start_client(replace={'RESUBSCRIBE_INTERVAL = 60 * 60': 'RESUBSCRIBE_INTERVAL = 0.5'})
        websocket, _ = await self.accept_subscription()

        # The client stays connected when it is refused
        subscription = await self.receive(websocket)
        self.assertEqual(subscription['params']['from'], FROM)
        await self.send(websocket, id=subscription['id'], error={'code': -32001, 'message': 'refused'})
        await self.wait_for_output('Subscription request {} failed - trying again later'.format(subscription['id']))

        subscription = await self.receive(websocket)
        self.assertEqual(subscription['method'], 'subscribe')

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
            websocket, _ = await self.accept_subscription()

            # So that the wait before the next connection is short again
            await self.send(websocket, method='heartbeat', id='heartbeat-1')
            await self.receive(websocket)
            await self.stop_server()

    async def test_waits_longer_after_each_connection_until_a_heartbeat(self):
        await self.start_client(replace={
            '\nRECONNECT_DELAY = 1\n': '\nRECONNECT_DELAY = 0.25\n',
            'MAX_RECONNECT_DELAY = 60': 'MAX_RECONNECT_DELAY = 0.5'
        })

        # The last is the longest wait
        for delay, count in [(0.25, 1), (0.5, 1), (0.5, 2)]:
            websocket, _ = await self.accept_subscription()
            await websocket.close(code=1011)
            await self.wait_for_output('reconnecting in {} s\n'.format(delay), count=count)

        websocket, _ = await self.accept_subscription()
        await self.send(websocket, method='heartbeat', id='heartbeat-1')
        await self.receive(websocket)
        await websocket.close(code=1011)
        await self.wait_for_output('reconnecting in 0.25 s\n', count=2)

    async def test_waits_long_after_the_api_key_is_rejected(self):
        self.reject_with = 401
        await self.start_client()

        await self.wait_for_output('check the API key - reconnecting in 300 s')
        self.assertIsNone(self.client.returncode)

    async def test_exits_when_the_server_refuses_the_client_for_good(self):
        with self.subTest('403'):
            self.reject_with = 403
            await self.start_client()
            await asyncio.wait_for(self.client.wait(), TIMEOUT)
            self.assertEqual(self.client.returncode, 1)

        with self.subTest('1008'):
            self.reject_with = None
            await self.start_client()
            websocket, _ = await self.accept_subscription()
            await websocket.close(code=1008)
            await asyncio.wait_for(self.client.wait(), TIMEOUT)
            self.assertEqual(self.client.returncode, 1)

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

    async def test_replays_a_first_event_that_failed_when_there_is_no_from(self):
        del self.env['FROM']
        await self.start_client("raise Exception('failed')")
        websocket, first = await self.accept_subscription()

        # Later than the time the client starts at
        params = {'timestamp': '2999-01-02T03:04:05.678Z'}
        await self.send(websocket, method='vulnerability-created', params=params)
        _, second = await self.accept_subscription()

        self.assertEqual(second['params']['from'], first['params']['from'])

        # Also after a restart
        await self.stop_client()
        await self.start_client()
        _, third = await self.accept_subscription()
        self.assertEqual(third['params']['from'], first['params']['from'])

    async def test_uses_from_after_a_run_that_was_refused(self):
        del self.env['FROM']
        await self.start_client()
        websocket = await self.wait_for(self.connections.get())
        subscription = await self.receive(websocket)
        await self.send(websocket, id=subscription['id'], error={'code': -32000, 'message': 'refused'})
        await asyncio.wait_for(self.client.wait(), TIMEOUT)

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

    async def receive(self, websocket):
        return json.loads(await self.wait_for(websocket.recv()))

    async def send(self, websocket, **message):
        await websocket.send(json.dumps({'jsonrpc': '2.0', **message}))

if __name__ == '__main__':
    unittest.main()
