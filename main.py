#!/usr/bin/env python3
import asyncio
import hashlib
import json
import os
import signal
import ssl
import sys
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

subscription_requests = {}

# Where the replay of each event type starts on the next subscribe. One position for all types would
# lose events of a type that the server stops sending for a time, as the other types move it on.
replay_positions = {}

# How long before the latest event the replay starts, because the server can publish an event after
# another with a later timestamp
REPLAY_OVERLAP = timedelta(minutes=10)

# For each event type, the hash and timestamp of every handled event that a replay would include, and of the
# last ones before that. An event can move the position on while a replay from the earlier one is on its way.
handled_events = {}
REMEMBERED_EVENTS = 1000

# Subscribing again, in seconds, restores event types that the server stopped sending while the user
# had no access to them
RESUBSCRIBE_INTERVAL = 60 * 60

# The wait before the next connection, in seconds. It doubles each time, up to the maximum, until a
# connection lasts long enough to get a heartbeat.
RECONNECT_DELAY = 1
MAX_RECONNECT_DELAY = 60
reconnect_delay = RECONNECT_DELAY

# The wait after a 401. The API key is probably not valid, but the server also sends this when it could not
# read the key.
UNAUTHORIZED_DELAY = 5 * 60

def signal_handler(signum, frame):
    sys.exit()

async def main():
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    await connect()

async def connect():
    global reconnect_delay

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
        reason = 'Connection closed'
        status = None
        close_code = None

        try:
            async with websockets.connect(
                uri, ping_interval=None, ping_timeout=None, ssl=ssl_context, additional_headers=headers
            ) as websocket:
                await receive(websocket)
        except Exception as err:
            reason = 'Connection failed: {!r}'.format(err)

            if isinstance(err, websockets.InvalidStatus):
                status = err.response.status_code
            elif isinstance(err, websockets.ConnectionClosed) and err.rcvd is not None:
                close_code = err.rcvd.code

        # The licence does not include the API, or, for 1008, the API key can also have stopped being valid
        if status == 403 or close_code == 1008:
            print('{} - exiting, as this has to be fixed first'.format(reason), file=sys.stderr)
            sys.exit(1)

        if status == 401:
            delay = UNAUTHORIZED_DELAY
            reason += ' - check the API key'
        else:
            delay = reconnect_delay
            reconnect_delay = min(reconnect_delay * 2, MAX_RECONNECT_DELAY)

        print('{} - reconnecting in {} s'.format(reason, delay), file=sys.stderr)
        await asyncio.sleep(delay)

async def receive(websocket):
    global heartbeat_task
    heartbeat_task = asyncio.create_task(heartbeat(websocket))
    resubscribe_task = asyncio.create_task(resubscribe(websocket))

    try:
        await subscribe(websocket)

        async for message in websocket:
            await process(websocket, message)

            # A response can be behind events that take long to handle, so the wait for it starts again
            for request_id, request in subscription_requests.items():
                request['timeout_task'].cancel()
                request['timeout_task'] = asyncio.create_task(subscription_request_timeout(websocket, request_id))
    finally:
        # These belong to this connection, not to the next one
        heartbeat_task.cancel()
        resubscribe_task.cancel()

        for request in subscription_requests.values():
            request['timeout_task'].cancel()

        subscription_requests.clear()

async def process(websocket, message):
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
                    await websocket.send(json.dumps({
                        'jsonrpc': '2.0',
                        'result': datetime.now(timezone.utc).isoformat(timespec='milliseconds'),
                        'id': payload['id']
                    }))

                    global heartbeat_task, reconnect_delay
                    reconnect_delay = RECONNECT_DELAY
                    heartbeat_task.cancel()
                    heartbeat_task = asyncio.create_task(heartbeat(websocket))
            else:
                params = None

                if 'params' in payload:
                    params = payload['params']

                handle_event(payload['method'], params)

        elif 'result' in payload and 'id' in payload:
            await success(websocket, payload['result'], payload['id'])
        elif 'error' in payload and 'id' in payload:
            await failure(websocket, payload['error'], payload['id'])
        else:
            print('unsupported message format', file=sys.stderr)

def handle_event(method, params):
    # Read first, because the integration code can change params
    timestamp = parse_timestamp(params.get('timestamp') if isinstance(params, dict) else None)

    # A replayed event has the same hash, unless the user's access to its fields changed. It is then handled
    # again. Comparing only the timestamp and record could drop one of two changes in the same millisecond.
    event_hash = hashlib.sha256(json.dumps([method, params], sort_keys=True).encode()).hexdigest()
    handled = handled_events.setdefault(method, {})
    position = replay_positions.get(method)

    if event_hash not in handled:
        # The server sends only what is later than the position, so without this it would not send this event
        # again if it fails
        if timestamp is not None and position is not None and timestamp <= position:
            replay_positions[method] = timestamp - timedelta(milliseconds=1)
            store_replay()

        notification(method, params)

    # Only once the event is handled, so that one that fails is replayed. This does not pass events still to be
    # replayed, because the server sends a replay oldest first and holds back new events until it ends.
    if timestamp is not None:
        # Never before where it was, because the events before that can be forgotten
        start = timestamp - REPLAY_OVERLAP
        start = start if position is None else max(start, position)

        # Nothing to store, which is so for most events of a replay
        if event_hash in handled and start == position:
            return

        handled[event_hash] = timestamp
        replay_positions[method] = start

        for key in list(handled)[:-REMEMBERED_EVENTS]:
            if handled[key] <= start:
                del handled[key]

        store_replay()

async def heartbeat(websocket):
    await asyncio.sleep(30 + 1)
    await websocket.close()

async def resubscribe(websocket):
    while True:
        await asyncio.sleep(RESUBSCRIBE_INTERVAL)
        await subscribe(websocket, exit_on_failure=False)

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

def load_replay():
    try:
        with open('.replay_timestamp', 'r', encoding='utf-8') as f:
            lines = f.read().splitlines()
    except (OSError, ValueError):
        # Nothing is stored before the first subscription
        lines = []

    for line in lines:
        fields = line.split()
        timestamp = parse_timestamp(fields[0]) if fields else None

        if timestamp is None:
            continue

        if len(lines) == 1 and len(fields) == 1:
            # Earlier versions stored only a timestamp, for all event types. After other lines, it is one that a
            # failed write cut short.
            replay_positions.update(dict.fromkeys(event_types(), timestamp))
        elif len(fields) == 2:
            replay_positions[fields[1]] = timestamp
        elif len(fields) == 3:
            handled_events.setdefault(fields[2], {})[fields[1]] = timestamp

    if replay_positions:
        print('Loaded replay timestamps from storage:')

        for event, position in replay_positions.items():
            print('  {} {}'.format(format_timestamp(position), event))
    elif lines:
        print('Invalid timestamp stored in ".replay_timestamp"')

    missing = [event for event in event_types() if event not in replay_positions]

    if not missing:
        return

    # Earlier than now, because the clock of the server can be behind
    start = datetime.now(timezone.utc) - REPLAY_OVERLAP

    if os.environ.get('FROM'):
        start = parse_timestamp(os.environ['FROM'])

        if start is None:
            print('Environment variable FROM is not a timestamp such as 2026-01-01T00:00:00.000Z', file=sys.stderr)
            sys.exit(1)

        print('Loaded replay timestamp from environment: {}'.format(os.environ['FROM']))

    for event in missing:
        replay_positions[event] = start

def open_without_emptying(path, flags):
    return os.open(path, flags & ~os.O_TRUNC, 0o666)

def store_replay():
    # The positions go first, because a write that is cut short loses the end
    lines = ['{} {}\n'.format(format_timestamp(position), event) for event, position in replay_positions.items()]

    # So that a restarted client skips the ones that a replay would include
    for event, position in replay_positions.items():
        for key, time in handled_events.get(event, {}).items():
            if time > position:
                lines.append('{} {} {}\n'.format(format_timestamp(time), key, event))

    # Not raised, as that would reconnect and replay an event that has been handled
    try:
        # Not emptied first, so that a write that fails leaves the stored positions as they were
        with open('.replay_timestamp', 'w', encoding='utf-8', opener=open_without_emptying) as f:
            f.write(''.join(lines))
            f.truncate()
    except OSError as err:
        print('Could not store the replay timestamps: {}'.format(err), file=sys.stderr)

async def subscribe(websocket, exit_on_failure=True):
    # One request for each replay position, with every event type that has it. The server leaves an event type
    # without access out of its answer. It refuses a request for that only when the user has access to none.
    events_by_position = {}

    for event in event_types():
        events_by_position.setdefault(format_timestamp(replay_positions[event]), []).append(event)

    for position, events in events_by_position.items():
        await send_subscription(websocket, events, position, exit_on_failure)

async def send_subscription(websocket, events, position, exit_on_failure):
    request_id = str(uuid.uuid4())

    request = {
        'jsonrpc': '2.0',
        'method': 'subscribe',
        'params': {
            'events': events,
            'from': position
        },
        'id': request_id
    }

    subscription_requests[request_id] = {
        'request': request,
        'exit_on_failure': exit_on_failure,
        'timeout_task': asyncio.create_task(subscription_request_timeout(websocket, request_id))
    }

    await websocket.send(json.dumps(request))

async def success(websocket, result, id):
    # After the request has timed out, while the connection closes
    if id not in subscription_requests:
        return

    print('Subscribed to the following events:', result)
    subscription_requests[id]['timeout_task'].cancel()
    del subscription_requests[id]

    # So that a restart without FROM starts at the same time. Not before every request has succeeded, as
    # a file left by a refused subscription would override FROM on the next run.
    if not subscription_requests and not os.environ.get('FROM'):
        store_replay()

async def failure(websocket, error, id):
    if id not in subscription_requests:
        print('Error from the server:', error, file=sys.stderr)
        return

    # Subscribing again leaves the subscriptions as they were when it fails
    exit_on_failure = subscription_requests[id]['exit_on_failure']

    print('Subscription request {} failed - {}'.format(id, 'exiting' if exit_on_failure else 'trying again later'))
    print(error)

    if exit_on_failure:
        # Closes the connection on the way out
        sys.exit()

    subscription_requests[id]['timeout_task'].cancel()
    del subscription_requests[id]

async def subscription_request_timeout(websocket, request_id):
    await asyncio.sleep(5)
    print('Subscription request {} timed out - reconnecting'.format(request_id))
    del subscription_requests[request_id]
    await websocket.close()

asyncio.run(main())
