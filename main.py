#!/usr/bin/env python3
import asyncio
import json
import os
import signal
import ssl
import sys
import uuid
import websockets

from datetime import datetime, timezone
from json.decoder import JSONDecodeError

def notification(method, params):
    print('method:', method)
    print('params:')
    print(json.dumps(params, indent=2))

    # ENTER YOUR INTEGRATION CODE HERE
    # method contains the event type e.g. vulnerability-created
    # params contains the event body e.g. JSON object with timestamp & vulnerability details

subscription_requests = {}
replay_timestamp = None

def signal_handler(signum, frame):
    sys.exit()

async def main():
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    await connect()

async def connect():
    if 'HOSTNAME' not in os.environ:
        print('Environment variable HOSTNAME is undefined', file=sys.stderr)
        sys.exit(1)

    if 'EVENTS' not in os.environ:
        print('Environment variable EVENTS is undefined', file=sys.stderr)
        sys.exit(1)

    if 'X_SSAPI_KEY' not in os.environ:
        print('Environment variable X_SSAPI_KEY is undefined', file=sys.stderr)
        sys.exit(1)

    port = 443

    if 'PORT' in os.environ:
        port = os.environ['PORT']

    uri = 'wss://{}:{}/api/ss/events'.format(os.environ['HOSTNAME'], port)

    headers = { 'X-SSAPI-KEY': os.environ['X_SSAPI_KEY'] }

    # Comment out the following if using self-signed certificates
    ssl_context = ssl.create_default_context()

    # Uncomment the following if using self-signed certificates, with the path to your certificate
    #ssl_context = ssl.create_default_context(cafile='/path/to/certificate.pem')

    # Ends only when the subscription is refused or the client is told to stop, both with sys.exit()
    while True:
        try:
            async with websockets.connect(
                uri, ping_interval=None, ping_timeout=None, ssl=ssl_context, additional_headers=headers
            ) as websocket:
                await receive(websocket)

            print('Connection closed - reconnecting', file=sys.stderr)
        except Exception as err:
            print('Connection failed - reconnecting: {!r}'.format(err), file=sys.stderr)

        await asyncio.sleep(1)

async def receive(websocket):
    global heartbeat_task
    heartbeat_task = asyncio.create_task(heartbeat(websocket))

    try:
        await subscribe(websocket)

        async for message in websocket:
            await process(websocket, message)
    finally:
        # These belong to this connection, not to the next one
        heartbeat_task.cancel()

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

                    global heartbeat_task
                    heartbeat_task.cancel()
                    heartbeat_task = asyncio.create_task(heartbeat(websocket))
            else:
                params = None

                if 'params' in payload:
                    params = payload['params']

                notification(payload['method'], params)

                # Only once the event is handled, so that one that fails is replayed
                timestamp = params.get('timestamp') if isinstance(params, dict) else None

                # The server always sends this format: 2026-01-01T00:00:00.000Z
                if isinstance(timestamp, str) and len(timestamp) == 24:
                    store_replay_timestamp(timestamp)

        elif 'result' in payload and 'id' in payload:
            await success(websocket, payload['result'], payload['id'])
        elif 'error' in payload and 'id' in payload:
            await failure(websocket, payload['error'], payload['id'])
        else:
            print('unsupported message format', file=sys.stderr)

async def heartbeat(websocket):
    await asyncio.sleep(30 + 1)
    await websocket.close()

def load_replay_timestamp():
    global replay_timestamp

    # Set once this run has handled an event, or has started from the current time
    if replay_timestamp is not None:
        return replay_timestamp

    timestamp = None

    try:
        with open('.replay_timestamp', 'r') as f:
            result = f.read(24)

            if len(result) == 24:
                timestamp = result
                print('Loaded replay timestamp from storage: {}'.format(timestamp))
            else:
                print('Invalid timestamp stored in ".replay_timestamp"')
    except Exception:
        # Nothing is stored before the first subscription
        pass

    if timestamp is None and 'FROM' in os.environ:
        print('Loaded replay timestamp from environment: {}'.format(os.environ['FROM']))
        timestamp = os.environ['FROM']

    if timestamp is None:
        now = datetime.now(timezone.utc).isoformat(timespec='milliseconds')
        timestamp = now.replace('+00:00', 'Z')

        # So that a reconnect does not start later. success() stores it, for a restart.
        replay_timestamp = timestamp

    return timestamp

def store_replay_timestamp(timestamp):
    global replay_timestamp
    replay_timestamp = timestamp

    # Not raised, as that would reconnect and replay an event that has been handled
    try:
        with open('.replay_timestamp', 'w') as f:
            f.write(timestamp)
    except OSError as err:
        print('Could not store the replay timestamp: {}'.format(err), file=sys.stderr)

async def subscribe(websocket):
    events = list(map(lambda x: x.strip(), os.environ['EVENTS'].split(',')))
    request_id = str(uuid.uuid4())

    request = {
        'jsonrpc': '2.0',
        'method': 'subscribe',
        'params': {
            'events': events,
            'from': load_replay_timestamp()
        },
        'id': request_id
    }

    subscription_requests[request_id] = {
        'request': request,
        'timeout_task': asyncio.create_task(subscription_request_timeout(websocket, request_id))
    }

    await websocket.send(json.dumps(request))

async def success(websocket, result, id):
    print('Subscribed to the following events:', result)
    subscription_requests[id]['timeout_task'].cancel()
    del subscription_requests[id]

    # Not before, as a file left by a refused subscription would override FROM on the next run
    if replay_timestamp is not None:
        store_replay_timestamp(replay_timestamp)

async def failure(websocket, error, id):
    if id not in subscription_requests:
        print('Error from the server:', error, file=sys.stderr)
        return

    print('Subscription request {} failed - exiting'.format(id))
    print(error)

    # Closes the connection on the way out
    sys.exit()

async def subscription_request_timeout(websocket, request_id):
    await asyncio.sleep(5)
    print('Subscription request {} timed out - reconnecting'.format(request_id))
    del subscription_requests[request_id]
    await websocket.close()

asyncio.run(main())
