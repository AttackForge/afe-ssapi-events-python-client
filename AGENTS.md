# AGENTS.md

Reference Python client for the AttackForge Enterprise Self-Service Events API. Customers clone it
and put their own integration code in `notification()`, so keep it small, readable and easy to
modify. This repository is public: never commit API keys, tenant hostnames or event data.

## Commands

```sh
python3 -m venv .venv && source .venv/bin/activate
pip3 install -r requirements.txt
HOSTNAME="<tenant host>" EVENTS="vulnerability-created,vulnerability-updated" X_SSAPI_KEY="<key>" python3 main.py
python3 test_main.py
```

There is no linter or build step.

`test_main.py` uses only `unittest` and the pinned `websockets`. It runs `main.py` as a child process
in a temporary directory, against a mock of the Events API on localhost. The client always connects
with `wss://`, so the tests create a throwaway certificate with `openssl`, which must be installed,
and point `SSL_CERT_FILE` at it.

Most tests send made-up events to the real `notification()`, so in a copy with integration code they
run that code too. Those of failing integration code replace `notification()` in a temporary copy. The client gets the environment variables the tests set, not those of the shell,
except the two that Python itself can need: `SYSTEMROOT` and `LD_LIBRARY_PATH`. The event test relies
on `notification()` printing the event.

The 31 second heartbeat timeout is not tested.

## Configuration

All configuration is through environment variables:

| Variable | Required | Purpose |
| --- | --- | --- |
| `HOSTNAME` | yes | Tenant host, without a scheme. Some environments, such as containers, already set this to the machine name. |
| `EVENTS` | yes | Comma-separated event types to subscribe to |
| `X_SSAPI_KEY` | yes | API key, sent as the `X-SSAPI-KEY` header |
| `PORT` | no | Defaults to 443 |
| `FROM` | no | ISO 8601 timestamp to replay events from. Used as the client starts, for each event type without a valid position in `.replay_timestamp`. |

## How it works

Everything is in `main.py` (`asyncio`, with `websockets` as the only dependency). It speaks JSON-RPC
2.0 over a WebSocket to `/api/ss/events`:

- **Subscribe:** once connected, the client sends a `subscribe` request with `events` and `from` for each
  different replay position, with the event types that have it. If the server refuses a request, the
  client closes the connection and exits, with code 0. If there is no response within 5 seconds of
  the request or of the last message handled since, it closes the connection and reconnects. While
  connected, it subscribes again every hour, because the server stops sending an event type when access to
  it is lost, and does not start again by itself. A refusal then is only printed.
- **Events:** messages with a `method` and no `id` are events, and go to `notification(method, params)`.
- **Heartbeat:** the server sends `heartbeat` requests, which the client must answer. After 31
  seconds without one, the client closes the connection. The library's own pings are turned off.
- **Reconnect:** `connect()` loops, and prints to stderr why a connection ended or could not be made. The
  wait before the next one starts at 1 second and doubles each time, up to 1 minute, until a connection
  lasts long enough to get a heartbeat. So it also grows while the handler keeps failing on an event.
  After a 401 the wait is 5 minutes, as the server also sends that when it could not read the API key.
- **Exit:** a setting that is not valid, a 403 and a close with code 1008 end the client with code 1, as
  trying again cannot help. A refused subscription, `SIGINT` and `SIGTERM` end it with code 0. Each is
  through `sys.exit()`, so do not catch `SystemExit` or use a bare `except:`.
- **Replay:** each event type has a replay position of its own. With one for all, the other types would
  move it on while the server is not sending a type, and what was missed of that type would be lost. The
  position is sent as `from` on the next subscribe, and the server sends only what is later. It can
  publish an event after another with a later timestamp, so the position is ten minutes before the
  latest `params.timestamp` handled. It moves on after `notification()` returns, so an event whose
  handler fails, or is interrupted, is replayed. An event that is not later than the position moves
  it to 1 ms before that event until it is handled, for the same reason. If the handler fails on it, the
  replay includes events that the client no longer remembers, which are handled again.
- **Repeats:** a replay includes events already handled. The client skips those it remembers, which are the
  last 1000 it handled of the type and any later than the position. It remembers more than the next replay
  includes, because an event can move the position on while a replay from the earlier position is on its
  way. It recognises them by a hash of the method and the whole of `params`. A replayed event holds the fields the user has access to at that time, so after a
  change of access it does not match and is handled again. That is deliberate: matching on the timestamp
  and record ID instead could drop one of two changes to a record in the same millisecond.
- **Stored positions:** `.replay_timestamp` in the working directory has a line with the position and name
  of each event type, then one with the timestamp, hash and event type of each handled event that a
  replay would include. A file with only a timestamp, as earlier versions wrote, applies to every type. It
  is read only as the client starts, so a file that cannot be written matters only once the client is
  restarted. It is overwritten without being emptied first, so a failed write keeps what it holds. An
  event type with no stored position starts from `FROM`, or else from ten minutes before the current
  time, as the server's clock can be behind. That is stored once the subscription succeeds.

## Conventions

- Keep the `ENTER YOUR INTEGRATION CODE HERE` comments in `notification()`. The README tells
  customers to look for them.
- `notification()` is a plain function called on the event loop. Slow work in it blocks heartbeat
  replies. An exception it raises drops the connection and reconnects, which replays the same event:
  one that always fails is retried until the handler catches the exception.
- `connect()` prints only the exception behind a reconnect. Print the traceback there when debugging
  one.
- Avoid adding dependencies. `websockets` is pinned in `requirements.txt`, and its API changes between
  major versions (`additional_headers` was once `extra_headers`), so check `main.py` when bumping it.
- `.replay_timestamp` is runtime state. Do not commit it. Deleting it changes where replay starts.
- When changing configuration or setup steps, update `README.md` too.
