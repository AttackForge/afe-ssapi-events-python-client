#!/usr/bin/env python3
import asyncio
import hashlib
import json
import os
import signal
import ssl
import sys
import traceback
import uuid
import websockets
import websockets.uri

from datetime import datetime, timedelta, timezone
from json.decoder import JSONDecodeError

def notification(method, params):
    print('method:', method)
    print('params:')
    print(json.dumps(params, indent=2))

    # ENTER YOUR INTEGRATION CODE HERE
    # method contains the event type e.g. vulnerability-created
    # params contains the event body e.g. JSON object with timestamp & vulnerability details

# Where the replay of each event type starts on the next subscribe. One position for all types would
# lose events of a type that the server stops sending for a time, as the other types move it on.
replay_positions = {}

# Whether .replay_timestamp holds the replay of every event type
replay_stored = False

# Writing the whole file after each event would take longer and longer in a burst of events. So lines are added to
# it, and it is written again after this many, or after as many as it then held if that is more.
MIN_ADDED_LINES = 1000

# How many more lines can be added. None before this run has written the file, as what it holds can be cut short
# or in the format of an earlier version.
lines_to_add = 0

# How long before the latest event the replay starts, because the server can publish an event after
# another with a later timestamp
REPLAY_OVERLAP = timedelta(minutes=10)

# For each event type, the hash and timestamp of every handled event that a replay would include, and of the
# last ones before that. An event can move the position on while a replay from the earlier one is on its way.
handled_events = {}
REMEMBERED_EVENTS = 1000

# How long connecting, and then an answer to a subscribe request, can take before the client connects again.
# These and the times below are in seconds.
CONNECT_TIMEOUT = 30
SUBSCRIBE_TIMEOUT = 30

# How long the client goes without any data before it connects again. The server sends a heartbeat every 25 seconds
# by default.
HEARTBEAT_TIMEOUT = 30 + 1

# How long after the last heartbeat reply to send another one, without a heartbeat to answer. The server closes a
# connection that has not replied by the time its next heartbeat is due, but its heartbeats wait behind the events
# that it sent before them. The client cannot see that they do, so it always sends these.
EARLY_REPLY_INTERVAL = 10

# Errors that can pass: an internal error, a server error, and no access to any event. Others mean that the
# request itself is wrong.
TEMPORARY_ERRORS = [-32603, -32000, -32001]

# Reconnecting restores event types that the server stopped sending while the user had no access to them.
# Subscribing again on the same connection would not end a replay under way, whose events would arrive twice.
RECONNECT_INTERVAL = 60 * 60

# The largest message to accept, in bytes. The default of the library is 1 MiB. A larger event would close the
# connection each time it is replayed, and so block every event after it.
MAX_MESSAGE_SIZE = 100 * 1024 * 1024

# The wait before trying again. It doubles with each failure in a row, up to the maximum.
RETRY_DELAY = 1
MAX_RETRY_DELAY = 60

# The wait after a 401. The server refused the API key, but can accept it again, for example once the account of
# its owner is active again. Older versions of AttackForge also send this when they could not read the key.
UNAUTHORIZED_DELAY = 5 * 60

# Connections in a row that failed, or ended before every subscribe request had an answer
failed_connections = 0

# Failures of each event since it last succeeded, by its hash, with the last to fail at the end. Counted for
# each, because events of two types that both fail take turns.
failures = {}

class WebSocket(websockets.ClientConnection):
    # Called each time data arrives, also when that is only a part of a message
    on_data = None

    def data_received(self, data):
        super().data_received(data)

        if self.on_data is not None:
            self.on_data()

class Connection:
    def __init__(self, websocket):
        self.websocket = websocket

        # The subscribe requests without an answer, by their id
        self.requests = {}

        # Set once every subscribe request has an answer. Events wait for that, because integration code that
        # blocks the client would use up the time for the answers still to come.
        self.answered = False
        self.waiting_events = []

        # Set when an event failed, so that those after it wait for its replay
        self.event_failed = False
        self.retry_delay = 0

        self.heartbeat_timeout = None

        # The timer for the next reply without a heartbeat, and the task that sends the last one
        self.early_reply_timer = None
        self.early_reply = None

        # Those that send a refused request again, or wait for the reply to a ping
        self.tasks = []

    # Ends the connection without waiting for the server, which can be gone. Messages that have already
    # arrived are still received.
    def drop(self, reason):
        print(reason, file=sys.stderr)
        self.websocket.transport.abort()

    async def reply_to_heartbeat(self, id):
        await self.send({
            'jsonrpc': '2.0',
            'result': datetime.now(timezone.utc).isoformat(timespec='milliseconds'),
            'id': id
        })

    async def send(self, message):
        try:
            await self.websocket.send(json.dumps(message))
        except websockets.ConnectionClosed:
            # receive() gets the same error, after the messages that arrived before it
            pass

def signal_handler(signum, frame):
    sys.exit()

async def main():
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    await connect()

def retry_delay(count):
    return min(RETRY_DELAY * 2 ** (count - 1), MAX_RETRY_DELAY)

async def connect():
    global failed_connections

    if 'HOSTNAME' not in os.environ:
        print('Environment variable HOSTNAME is undefined', file=sys.stderr)
        sys.exit(1)

    if 'EVENTS' not in os.environ:
        print('Environment variable EVENTS is undefined', file=sys.stderr)
        sys.exit(1)

    if 'X_SSAPI_KEY' not in os.environ:
        print('Environment variable X_SSAPI_KEY is undefined', file=sys.stderr)
        sys.exit(1)

    if not event_types():
        print('Environment variable EVENTS has no event types', file=sys.stderr)
        sys.exit(1)

    port = 443

    if 'PORT' in os.environ:
        port = os.environ['PORT']

    uri = 'wss://{}:{}/api/ss/events'.format(os.environ['HOSTNAME'], port)

    try:
        if '/' in os.environ['HOSTNAME']:
            raise ValueError('HOSTNAME has to be without a scheme or path')

        websockets.uri.parse_uri(uri)
    except (ValueError, websockets.InvalidURI) as err:
        print('Environment variable HOSTNAME or PORT is not valid: {}'.format(err), file=sys.stderr)
        sys.exit(1)

    load_replay()

    headers = { 'X-SSAPI-KEY': os.environ['X_SSAPI_KEY'] }

    # Comment out the following if using self-signed certificates
    ssl_context = ssl.create_default_context()

    # Uncomment the following if using self-signed certificates, with the path to your certificate
    #ssl_context = ssl.create_default_context(cafile='/path/to/certificate.pem')

    # Ends only with sys.exit(): when the server refuses the client for good, or the client is told to stop
    while True:
        connection = None
        status = None
        close_code = None

        try:
            async with websockets.connect(
                uri, open_timeout=CONNECT_TIMEOUT, ping_interval=None, ping_timeout=None, ssl=ssl_context,
                additional_headers=headers, max_size=MAX_MESSAGE_SIZE, create_connection=WebSocket
            ) as websocket:
                connection = Connection(websocket)
                await receive(connection)
        except websockets.ConnectionClosed as err:
            reason = 'Connection closed: {}'.format(err)
            close_code = err.rcvd.code if err.rcvd is not None else None
        except Exception as err:
            reason = 'Connection failed: {!r}'.format(err)

            if isinstance(err, websockets.InvalidStatus):
                reason = 'Connection refused: {}'.format(err)
                status = err.response.status_code

        # The licence does not include the API, or, for 1008, the API key can also have stopped being valid
        if status == 403 or close_code == 1008:
            print('{} - exiting, as this has to be fixed first'.format(reason), file=sys.stderr)
            sys.exit(1)

        delay = RETRY_DELAY

        if connection is None or not connection.answered:
            failed_connections += 1
            delay = retry_delay(failed_connections)

        if connection is not None:
            delay = max(delay, connection.retry_delay)

        if status == 401:
            delay = UNAUTHORIZED_DELAY
            reason += ' - check the API key'

        print('{} - reconnecting in {} s'.format(reason, delay), file=sys.stderr)
        await asyncio.sleep(delay)

# Ends with the exception that says why the connection closed
async def receive(connection):
    reconnect_timer = asyncio.get_running_loop().call_later(
        RECONNECT_INTERVAL, connection.drop, 'Reconnecting to restore events that access was lost to'
    )

    try:
        restart_heartbeat_timeout(connection)
        restart_early_reply_timer(connection)

        # Any data shows that the server is there. A heartbeat cannot arrive during a large event, or before the events
        # that the server sent ahead of it, which can take longer than the timeout on a slow link.
        connection.websocket.on_data = lambda: restart_heartbeat_timeout(connection)
        await subscribe(connection)

        while True:
            await process(connection, await connection.websocket.recv())

            # The timer cannot run between messages that have already arrived, and integration code can be slow
            if connection.early_reply_timer.when() <= asyncio.get_running_loop().time():
                send_early_reply(connection)
                await connection.early_reply
    except websockets.ConnectionClosed:
        # No answer can come any more
        handle_waiting_events(connection)
        raise
    finally:
        # These belong to this connection, not to the next one
        connection.websocket.on_data = None
        reconnect_timer.cancel()
        connection.heartbeat_timeout.cancel()
        connection.early_reply_timer.cancel()

        for request in connection.requests.values():
            if request['timeout'] is not None:
                request['timeout'].cancel()

        for task in connection.tasks:
            task.cancel()

async def process(connection, message):
    # Only the parsing, as integration code can raise the same error
    try:
        payload = json.loads(message)
    except JSONDecodeError as err:
        print('error parsing message', file=sys.stderr)
        print(err, file=sys.stderr)
        return

    if 'jsonrpc' in payload and payload['jsonrpc'] == '2.0':
        if 'method' in payload:
            if 'id' in payload:
                if payload['method'] == 'heartbeat':
                    restart_early_reply_timer(connection)
                    await connection.reply_to_heartbeat(payload['id'])
            else:
                params = None

                if 'params' in payload:
                    params = payload['params']

                if connection.answered:
                    handle_event(connection, payload['method'], params)
                else:
                    connection.waiting_events.append((payload['method'], params))

        elif 'result' in payload and 'id' in payload:
            success(connection, payload['result'], payload['id'])
        elif 'error' in payload and 'id' in payload:
            failure(connection, payload['error'], payload['id'])
        else:
            print('unsupported message format', file=sys.stderr)

def handle_waiting_events(connection):
    for method, params in connection.waiting_events:
        handle_event(connection, method, params)

    connection.waiting_events.clear()

def handle_event(connection, method, params):
    global replay_stored

    # Read first, because the integration code can change params
    timestamp = parse_timestamp(params.get('timestamp') if isinstance(params, dict) else None)

    # A replayed event has the same hash, unless the user's access to its fields changed. It is then handled
    # again. Comparing only the timestamp and record could drop one of two changes in the same millisecond.
    event_hash = hashlib.sha256(json.dumps([method, params], sort_keys=True).encode()).hexdigest()
    handled = handled_events.setdefault(method, {})
    position = replay_positions.setdefault(method, datetime.now(timezone.utc))

    # The server sends only what is later than the position, so move it to before this event until it is handled
    if timestamp is not None and timestamp <= position and event_hash not in handled:
        start = timestamp - timedelta(milliseconds=1)

        # The first event shows that the replay started too late, so others before it can still arrive, and the
        # position stays there. Those from before FROM are not wanted. After an upgrade, this can repeat events
        # that the earlier version handled, but it stored nothing to tell them from missed ones.
        if not handled:
            earliest = timestamp - REPLAY_OVERLAP
            start = min(start, max(earliest, replay_from() or earliest))
            position = start

        replay_positions[method] = start
        replay_stored = False

    # Also before the first event, so that a client that stops while it is handled replays it
    if not replay_stored:
        store_replay()

    # An earlier event failed, so this one is replayed after it
    if connection.event_failed:
        return

    if event_hash not in handled and not notify(connection, method, params, event_hash, timestamp):
        return

    # The server finds the events to replay by their timestamp, so it does not send one without it again
    if timestamp is None:
        return

    # This does not pass events still to be replayed, because the server holds back new events until a replay
    # ends. Not past the present time, or one event with a wrong timestamp would lose the later ones. Never
    # before where it was, because the events before that can be forgotten.
    start = max(position, min(timestamp, datetime.now(timezone.utc)) - REPLAY_OVERLAP)

    changes = []

    if event_hash not in handled:
        handled[event_hash] = timestamp
        changes.append(handled_line(method, event_hash, timestamp))

        for key in list(handled)[:-REMEMBERED_EVENTS]:
            if handled[key] <= start:
                del handled[key]

    # Added after the handled event, as a write that is cut short loses the end: the event is then repeated at
    # worst, and none is lost
    if start != replay_positions[method]:
        replay_positions[method] = start
        changes.append('position ' + position_line(method, start))

    # Skipping an event of a replay usually changes nothing
    if not replay_stored or (changes and not add_to_replay(changes)):
        store_replay()

# Returns whether the integration code handled the event. If not, the connection is dropped to replay it.
def notify(connection, method, params, event_hash, timestamp):
    loop = asyncio.get_running_loop()
    started = loop.time()

    try:
        notification(method, params)
    except Exception:
        # Added again, so that it is at the end
        count = failures.pop(event_hash, {'count': 0})['count'] + 1
        failures[event_hash] = {'method': method, 'timestamp': timestamp, 'count': count}

        traceback.print_exc()
        connection.event_failed = True
        connection.retry_delay = retry_delay(count)
        connection.drop('Error handling event - reconnecting to replay it')
        return False

    # Also those of earlier events of the type. They came before this one in the replay, so they no longer
    # fail, but can have another hash than when they did.
    for key, failed in list(failures.items()):
        if failed['method'] == method and (
            timestamp is None or failed['timestamp'] is None or failed['timestamp'] <= timestamp
        ):
            del failures[key]

    # Nothing can be received while the integration code blocks the client, so that time does not count
    blocked = loop.time() - started

    for request_id, request in connection.requests.items():
        if request['timeout'] is not None:
            request['timeout'].cancel()
            request['timeout'] = loop.call_at(
                request['timeout'].when() + blocked, subscribe_timed_out, connection, request_id
            )

    # Not once it has passed, as the connection is then dropped already
    if connection.heartbeat_timeout.when() > started:
        restart_heartbeat_timeout(connection, connection.heartbeat_timeout.when() + blocked)

    return True

def restart_early_reply_timer(connection):
    if connection.early_reply_timer is not None:
        connection.early_reply_timer.cancel()

    connection.early_reply_timer = asyncio.get_running_loop().call_later(
        EARLY_REPLY_INTERVAL, send_early_reply, connection
    )

def send_early_reply(connection):
    restart_early_reply_timer(connection)

    # The server takes a reply with any id. This one answers no heartbeat in particular.
    connection.early_reply = asyncio.create_task(connection.reply_to_heartbeat(None))

def restart_heartbeat_timeout(connection, when=None):
    loop = asyncio.get_running_loop()

    if connection.heartbeat_timeout is not None:
        connection.heartbeat_timeout.cancel()

    if when is None:
        when = loop.time() + HEARTBEAT_TIMEOUT

    connection.heartbeat_timeout = loop.call_at(when, connection.drop, 'No heartbeat from the server')

def event_types():
    events = [event.strip() for event in os.environ['EVENTS'].split(',')]

    # Without repeats, in the same order
    return list(dict.fromkeys(event for event in events if event))

# Returns None for anything but an ISO 8601 timestamp with a time zone
def parse_timestamp(value):
    try:
        timestamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except (AttributeError, ValueError):
        return None

    return timestamp if timestamp.tzinfo is not None else None

# The format of the server: 2026-01-01T00:00:00.000Z
def format_timestamp(timestamp):
    timestamp = timestamp.astimezone(timezone.utc).isoformat(timespec='milliseconds')
    return timestamp.replace('+00:00', 'Z')

# Returns None when FROM is not set
def replay_from():
    if not os.environ.get('FROM'):
        return None

    timestamp = parse_timestamp(os.environ['FROM'])

    if timestamp is None:
        print('Environment variable FROM is not a timestamp such as 2026-01-01T00:00:00.000Z', file=sys.stderr)
        sys.exit(1)

    return timestamp

def load_replay():
    global replay_stored
    now = datetime.now(timezone.utc)

    # Also when it is not needed, so that a wrong value does not go unnoticed until it is
    start = replay_from()

    try:
        with open('.replay_timestamp', 'r', encoding='utf-8') as f:
            stored = f.read()
    except (OSError, ValueError):
        # Nothing is stored before the first subscription
        stored = ''

    lines = stored.splitlines()

    # After an empty line is what an interrupted write left of the older file. Without one, a last line that has no
    # end was cut short, except the only line of a file from an earlier version.
    if '' in lines:
        lines = lines[:lines.index('')]
    elif len(lines) > 1 and not stored.endswith('\n'):
        lines.pop()

    for line in lines:
        fields = line.split()
        added_position = fields[:1] == ['position']

        if added_position:
            fields.pop(0)

        timestamp = parse_timestamp(fields[0]) if fields else None

        if timestamp is None:
            continue

        if len(lines) == 1 and len(fields) == 1:
            # Earlier versions stored only a timestamp, for all event types
            replay_positions.update(dict.fromkeys(event_types(), timestamp))
        elif len(fields) == 2 and (added_position or not handled_events):
            # The last one of an event type applies. Without the word, positions come first: after a handled event,
            # it is what a failed write left of a longer line.
            replay_positions[fields[1]] = timestamp
        elif len(fields) == 3:
            handled_events.setdefault(fields[2], {})[fields[1]] = timestamp

    # A position that comes from a handled event is right, even when it is later than now: the clock of the client
    # is then behind. Any other would miss the events until then.
    for event, position in replay_positions.items():
        if event not in handled_events:
            replay_positions[event] = min(position, now)

    if replay_positions:
        print('Loaded replay timestamps from storage:')

        for event, position in replay_positions.items():
            print('  {} {}'.format(format_timestamp(position), event))
    elif lines:
        print('Invalid timestamp stored in ".replay_timestamp"')

    missing = [event for event in event_types() if event not in replay_positions]

    if not missing:
        replay_stored = True
        return

    if start is None:
        # Earlier than now, because the clock of the server can be behind
        start = now - REPLAY_OVERLAP
    else:
        start = min(start, now)
        print('Loaded replay timestamp from environment: {}'.format(os.environ['FROM']))

    for event in missing:
        replay_positions[event] = start

def position_line(event, position):
    return '{} {}\n'.format(format_timestamp(position), event)

def handled_line(event, event_hash, timestamp):
    return '{} {} {}\n'.format(format_timestamp(timestamp), event_hash, event)

def open_without_emptying(path, flags):
    return os.open(path, flags & ~os.O_TRUNC, 0o666)

def open_without_creating(path, flags):
    return os.open(path, flags & ~os.O_CREAT)

# Returns whether the lines were added. If not, the whole file has to be written.
def add_to_replay(lines):
    global lines_to_add

    if lines_to_add < len(lines):
        return False

    try:
        # Not created, as a file with only these lines would lack the other event types
        with open('.replay_timestamp', 'a', encoding='utf-8', opener=open_without_creating) as f:
            f.write(''.join(lines))
    except OSError:
        return False

    lines_to_add -= len(lines)
    return True

def store_replay():
    global replay_stored, lines_to_add

    # The positions go first, because a write that is cut short loses the end
    lines = [position_line(event, position) for event, position in replay_positions.items()]

    # So that a restarted client skips the ones that a replay would include
    for event, position in replay_positions.items():
        for key, time in handled_events.get(event, {}).items():
            if time > position:
                lines.append(handled_line(event, key, time))

    # Not raised, as that would reconnect and replay an event that has been handled
    try:
        # Not emptied first, so that a write that fails leaves the stored positions as they were. Then the empty line
        # and the rest of the older file are removed. A client that stops before that ignores them when it starts.
        # One that stops during the write can start from the older positions, the same as if it had stopped just before.
        # Replacing the file with a new one would not change that, and fails when the file itself is a mount.
        content = ''.join(lines)

        with open('.replay_timestamp', 'w', encoding='utf-8', newline='\n', opener=open_without_emptying) as f:
            f.write(content + '\n')
            f.truncate(len(content.encode()))

        replay_stored = True
        lines_to_add = max(MIN_ADDED_LINES, len(lines))
    except OSError as err:
        replay_stored = False
        print('Could not store the replay timestamps: {}'.format(err), file=sys.stderr)

async def subscribe(connection):
    # An event that keeps failing can depend on one of another type, so its type gets a request of its own, sent
    # last. Not after one failure, which can be temporary: events that depend on it would then go first.
    failing = None

    for failed in failures.values():
        if failed['count'] > 1 and failed['method'] in event_types():
            failing = failed

    # One request for each replay position, with every event type that has it. The server leaves an event type
    # without access out of its answer. It refuses a request for that only when the user has access to none.
    events_by_position = {}

    for event in event_types():
        if failing is None or event != failing['method']:
            events_by_position.setdefault(format_timestamp(replay_positions[event]), []).append(event)

    requests = list(events_by_position.items())

    if failing is not None:
        # The server sends the replay of the first request by itself, and merges those of the others in the
        # order of their timestamps. So another of the other requests goes first after each failure.
        first = (failing['count'] - 2) % max(len(requests), 1)
        requests = requests[first:] + requests[:first]
        requests.append((format_timestamp(replay_positions[failing['method']]), [failing['method']]))

    for position, events in requests:
        await send_subscription(connection, events, position)

async def send_subscription(connection, events, position, attempt=1):
    request_id = str(uuid.uuid4())

    connection.requests[request_id] = { 'events': events, 'from': position, 'attempt': attempt, 'pinged': False }

    # The server answers without waiting for a replay to end, so a long one does not use up this time
    start_subscribe_timeout(connection, request_id)

    await connection.send({
        'jsonrpc': '2.0',
        'method': 'subscribe',
        'params': {
            'events': events,
            'from': position
        },
        'id': request_id
    })

def subscribe_timed_out(connection, request_id):
    request = connection.requests[request_id]

    if request['pinged']:
        connection.drop('Subscription request {} timed out'.format(request_id))
        return

    request['pinged'] = True
    request['timeout'] = None
    connection.tasks.append(asyncio.create_task(wait_for_ping(connection, request_id)))

# The answer waits behind the events that the server sent before it, which can take longer than the timeout on a
# slow link. The reply to a ping sent now waits behind the answer, if there is one. It has no time limit, as every
# WebSocket server has to reply to a ping. For one that does not, the hourly reconnect ends the wait.
async def wait_for_ping(connection, request_id):
    try:
        await (await connection.websocket.ping())
    except websockets.ConnectionClosed:
        return

    # The answer has arrived, but can be behind events that the client has yet to handle
    if request_id in connection.requests:
        start_subscribe_timeout(connection, request_id)

def start_subscribe_timeout(connection, request_id):
    connection.requests[request_id]['timeout'] = asyncio.get_running_loop().call_later(
        SUBSCRIBE_TIMEOUT, subscribe_timed_out, connection, request_id
    )

def success(connection, result, id):
    # Not a request of this connection
    if id not in connection.requests:
        return

    print('Subscribed to the following events:', result)

    # So that a restart without FROM starts at the same time. Not before a request has succeeded, as a file left
    # by a refused subscription would override FROM on the next run.
    if not replay_stored and not os.environ.get('FROM'):
        store_replay()

    end_request(connection, id)

def failure(connection, error, id):
    if id not in connection.requests:
        print('Error from the server:', error, file=sys.stderr)
        return

    print('Subscription request {} failed'.format(id), file=sys.stderr)
    print(error, file=sys.stderr)

    if not isinstance(error, dict) or error.get('code') not in TEMPORARY_ERRORS:
        print('The request is wrong - exiting', file=sys.stderr)

        # Closes the connection on the way out
        sys.exit(1)

    # The connection stays open, and heartbeats keep arriving, so nothing else shows that there is no subscription
    request = connection.requests[id]
    delay = retry_delay(request['attempt'])
    print('Trying again in {} s'.format(delay), file=sys.stderr)
    connection.tasks.append(asyncio.create_task(retry_subscription(connection, request, delay)))

    # Counts as answered, so that events of the types already subscribed to do not wait for this one
    end_request(connection, id)

async def retry_subscription(connection, request, delay):
    await asyncio.sleep(delay)
    await send_subscription(connection, request['events'], request['from'], request['attempt'] + 1)

def end_request(connection, id):
    global failed_connections

    timeout = connection.requests.pop(id)['timeout']

    if timeout is not None:
        timeout.cancel()

    if not connection.requests and not connection.answered:
        connection.answered = True
        failed_connections = 0
        handle_waiting_events(connection)

asyncio.run(main())
