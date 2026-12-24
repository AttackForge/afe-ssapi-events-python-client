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
run that code too. Those that need other integration code or shorter waits run a temporary copy of
`main.py` with that text replaced, so they fail when a constant they replace is renamed. The client gets
the environment variables the tests set, not those of the shell, except the two that Python itself can
need: `SYSTEMROOT` and `LD_LIBRARY_PATH`. The event test relies on `notification()` printing the event.

The mock server does not replay events itself. Behaviour of the real server needs a tenant to check.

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
  different replay position, with the event types that have it. It handles no event before every request
  is answered. A request refused with `-32603`, `-32000` or `-32001` counts as answered, and is sent again
  on the same connection, after 1 second and then twice as long after each further refusal, up to 1
  minute. Any other error means that the request itself is wrong, so the client exits with code 1.
  Without an answer in 30 seconds, not counting the time `notification()` takes, it sends a ping. The answer can
  be waiting behind the events that the server sent before it, and the reply to the ping then waits behind the
  answer. Without an answer in another 30 seconds after that reply, the client drops the connection.
- **Order:** the server sends the replay of the first request by itself, then those of the others merged in
  the order of their timestamps. So events keep their order within a type, but not always between types
  with different positions. The type of an event that failed twice gets a request of its own at the end
  until the event succeeds, because it can depend on one of another type. After each further failure,
  another of the other requests goes first. One failure can be temporary, and does not change the order.
- **Events:** messages with a `method` and no `id` are events, and go to `notification(method, params)`,
  one at a time and in the order they arrive. The client accepts messages of up to 100 MiB, as the 1 MiB
  that `websockets` allows by default would make a larger event close every connection that replays it.
- **Failed events:** when `notification()` raises an exception, the client drops the connection, handles none
  of the events after it, and reconnects to replay it. The wait doubles with each further failure of the
  same event, from 1 second up to 1 minute.
- **Heartbeat:** the server sends `heartbeat` requests, which the client must answer. After 31 seconds in
  which nothing arrives, not counting the time `notification()` takes, the client drops the connection. Any
  data counts, also a part of a message, because a heartbeat waits behind the events that the server sent
  before it, and a large one can take longer than that on a slow link. The server closes a connection that has
  not replied by the time its next heartbeat is due. The client cannot see that a
  heartbeat is waiting, so 10 seconds after each reply it sends another one that no heartbeat asked for, with a
  null `id`. The server takes a reply with any `id`. The pings that the library sends by itself are turned off.
- **Reconnect:** `connect()` loops, and prints to stderr why a connection ended or could not be made. Connecting
  can take 30 seconds. The wait before the next connection is 1 second, and doubles, up to 1 minute, with
  each connection in a row that fails or ends before every subscribe request is answered. After a `401`
  it is 5 minutes: the API key is missing or wrong, or the account of its owner has expired or is inactive, and
  the server can accept the key again, for example once the account is active again. Older versions of AttackForge
  also send a `401` when they could not read the key, where current ones send a `500`. The client also
  reconnects every hour, because the server stops sending an event type when access to it is lost, and
  does not start again by itself. Subscribing again on the open connection would not end a replay under
  way, whose events would then arrive twice.
- **Exit:** a setting that is not valid, a subscribe request that is wrong, a `403` and a close with code
  `1008` end the client with code 1, as trying again cannot help. After a `1008` it first handles the
  events it has received. `SIGINT` and `SIGTERM` end it with code 0. Each is through `sys.exit()`, so do
  not catch `SystemExit` or use a bare `except:`.
- **Replay:** each event type has a replay position of its own. With one for all, the other types would
  move it on while the server is not sending a type, and what was missed of that type would be lost. The
  position is sent as `from` on the next subscribe, and the server sends only what is later. It can
  publish an event after another with a later timestamp, so once `notification()` returns, the position
  becomes ten minutes before the event's `params.timestamp`, or before the present time if that is
  earlier, unless that would move it back. An event that is not later than the position moves it to 1 ms
  before that event until it is handled. When it is the first of its type, the position moves to ten
  minutes before it and stays there, but not to before `FROM` unless the event itself is earlier.
- **Repeats:** a replay includes events already handled. The client skips those it remembers, which are the
  last 1000 it handled of the type and any later than the position, or after a restart only the latter. So
  when an event from long before the position fails, its replay can include handled events that the client
  no longer remembers, and they are handled again. The client recognises an event by a hash of the
  method and the whole of `params`. A replayed event holds the fields the user has access to at that time,
  so after a change of access it does not match and is handled again. That is deliberate: matching on the
  timestamp and record ID instead could drop one of two changes to a record in the same millisecond.
- **Stored positions:** `.replay_timestamp` in the working directory has a line with the position and name
  of each event type, then one with the timestamp, hash and event type of each handled event that a
  replay would include. Each event handled after that adds its own line, and one with the word `position`
  and the position and name of its type if that moved, so the last position of a type is the one that
  applies. Without that word, a position after a handled event is what a failed write left, and is ignored. Once as many lines were added
  as the file held, and at least 1000, the whole file is written again, without the events that a replay no
  longer includes. It is also written whole the first time in each run, when a position moves back, and
  when lines cannot be added. The file is overwritten without being emptied first, so a failed write keeps
  what it holds. An empty line goes after the new content until the rest of the older file is removed, and
  what follows an empty line is ignored. So is a last line without an end, which was cut short. A file with
  only a timestamp, as earlier versions wrote, applies to every type. The file is read only as the client starts. A position
  later than the present time is then limited to it, unless the file has a handled event of the type: the
  clock of the client is then behind. An event type with no stored position starts from `FROM`, or else
  from ten minutes before the current time, as the server's clock can be behind. That is stored before the
  first event is handled and, without `FROM`, once a subscription succeeds.

## Conventions

- Keep the `ENTER YOUR INTEGRATION CODE HERE` comments in `notification()`. The README tells
  customers to look for them.
- `notification()` is a plain function called on the event loop. Slow work in it blocks heartbeat
  replies. An event that always fails is retried until the handler catches the exception.
- State of one connection belongs in `Connection`, so that nothing of it is left for the next one.
- `connect()` prints only the exception behind a reconnect, and a traceback only when `notification()`
  fails. Print the traceback there when debugging a reconnect.
- Avoid adding dependencies. `websockets` is pinned in `requirements.txt`, and its API changes between
  major versions (`additional_headers` was once `extra_headers`), so check `main.py` when bumping it. That includes
  `WebSocket`, which extends the connection class of the library to see data as it arrives.
- `.replay_timestamp` is runtime state. Do not commit it. Deleting it changes where replay starts.
- When changing configuration or setup steps, update `README.md` too.
