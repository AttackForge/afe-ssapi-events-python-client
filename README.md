# AttackForge Enterprise Self-Service Events API
## Python Client v1.0.1

  * [Git](https://github.com/AttackForge/afe-ssapi-events-python-client.git)
  * [Support](https://support.attackforge.com/app/automations-and-integrations/self-service-events-api)

## Overview

This document will help you to get started with using the Self-Service Events API and a Python client.

You can use the Self-Service Events API to:

  * Receive real-time notifications on vulnerabilities for your projects,
  and export them into your vulnerability management and/or ticketing systems.
  * Receive real-time notifications on vulnerabilities for your projects,
  and update your existing dashboard applications with live notifications.
  * Receive real-time notifications on new projects and changes to existing projects.
  * Receive real-time notifications when testing starts & stops daily on your projects.
  * Receive real-time notifications when vulnerabilities are ready for retesting,
  closed or re-opened.
  * Receive real-time notifications on audit logs and user activities.

## Prerequisites

In order to receive events, you must first get access to events by your administrators.

Authentication to the Self-Service Events API is controlled using an API key.

If you do not already have an existing API key, you can generate one within the AttackForge application.

You can also check which events you have access to within the AttackForge application.

In order to access the Self-Service Events API, you must meet the following conditions:

  * You must have a valid Self-Service API key;
  * You must be provided with access to Events by the Administrators;
  * You must have Python 3.11 or later installed
  * You must have PIP installed
  * You must have Network access to your AttackForge Enterprise tenant

Your key is static and does not expire. You can request a new key at any time within the application.

All requests to the Events API must be made over HTTPS. Calls made over plain HTTP will fail.
You must authenticate all requests.

## Accessing the Events API

Access to the Events API, including scope of data available, is restricted to the users' data within
the application. This means that an Administrators' API key cannot access all events or data in the system.

By default, every user in the system does not have access to any of the Events.
Access to the Events API must be provided explicitly by an Administrator, and is controlled on an
individual event basis.

A user can see their access to the Events API by viewing the My Events section within the SSAPI module
in the application. An Administrator can provide access to the Events API for a user by accessing
the Users module.

## Setting up your client

### Step 1: Download the Python client
You can download or clone the Python client from AttackForge public Git repository:

#### Website
* [Web](https://github.com/AttackForge/afe-ssapi-events-python-client.git)

#### Clone
	git clone https://github.com/AttackForge/afe-ssapi-events-python-client.git

#### Direct download
* [Zip](https://github.com/AttackForge/afe-ssapi-events-python-client/archive/refs/heads/main.zip)

### Step 2: Install dependancies
Using a terminal, navigate to the directory when you downloaded the client in Step 1.

	$ cd ~/Documents/afe-ssapi-events-python-client

#### Optional: Set up a Python virtual environment
It is recommended to use a virtual environment to isolate the project's dependencies from your system Python packages.

	$ python3 -m venv .venv
	$ source .venv/bin/activate

On Windows, activate the virtual environment with:

	$ .venv\Scripts\activate

#### Install dependencies
Using PIP, install dependancies.

	$ pip3 install -r requirements.txt

Alternatively, you can install the dependency directly:

	$ pip3 install websockets==17.4

### Step 3: Run client
Run following command, substituting variables below with your configuration details:

	$ HOSTNAME="YOUR-AFE-HOSTNAME" EVENTS="YOUR-EVENTS" X_SSAPI_KEY="YOUR-API-KEY" python3 main.py

An example is included below for reference:

	$ HOSTNAME="demo.attackforge.com" EVENTS="vulnerability-created,vulnerability-updated" X_SSAPI_KEY="q9ef672kqZIQymCZRuiKMeWbeaXEzBzqRCfGcpWEpoBNU2Bk4UmtktsZVDDgRzlC0BOHH9x0y4EzbBGeSKO9PRskEmHATXHs2sVe7tS98U0DuDFjH0RdPFWUpgZDWgIESy9yNDesm6Xi8C9HsikddyBKsATXat2604dPrr4Ca86J8Y5IkEnqUwYzw3MoSbzHeXZ0DKHqKz6Icv9dtrsnAFzpXg1P423uRllq4LqFjP4J8hAtrWZ9296h3uh9B5Vp" python3 main.py

If your client is successfully subscribed to the events, you should see similar output in your terminal:

	Subscribed to the following events: [ 'vulnerability-created', 'vulnerability-updated' ]

After a restart there can be several of these lines, because event types with different replay positions
are subscribed to separately. The client also reconnects every hour, so that events resume after your
access to them was removed and then restored.

If the connection is lost or cannot be made, the client prints the reason and tries again. It waits 1 second
at first, and longer each time, up to 1 minute. If your API key is rejected (status 401), it waits 5 minutes.
The key is then missing or wrong, or the account of its owner has expired or is inactive. Older versions of
AttackForge also answer 401 when they could not read the key.

If your subscription is refused because of a temporary error, or because you have no access to any event
(code `-32001`), the client tries again in the same way. It receives events once your access is given or
restored, without a restart.

The client exits by itself only when trying again cannot help: a setting is not valid, the subscription
request is wrong, your AttackForge licence does not include the Self-Service API, or your API key stops being
valid while the client is connected. It does not restart itself, so use a process manager for long-running
use.

Your client is now working and you will see new events output to the terminal as they are
pushed from AttackForge.

You can now work on your integration code to start actioning these events.
Open main.py with a text editor - the file is located in your client directory.
Your code will replace the following section within this file:

    # ENTER YOUR INTEGRATION CODE HERE
    # method contains the event type e.g. vulnerability-created
    # params contains the event body e.g. JSON object with timestamp & vulnerability details

The client saves a replay position for each event type in `.replay_timestamp` after your code has handled
an event. It is ten minutes before the latest event handled, because events do not always arrive in the
order of their timestamps. On the next connection the client receives the later events again, and skips
those that your code has handled.

If your code raises an exception, the client reconnects and receives that event again. Later events wait
until it succeeds. The client waits 1 second before it reconnects, and twice as long after each further
failure of that event, up to 1 minute. To skip an event that cannot be handled, catch the exception.

After a reconnect or restart, the missed events of one type can arrive before those of another, so an update
can arrive before the event that created the record. Raise an exception for such an update: from its second
failure on, the client asks for the events of another type first each time it reconnects, until the update
succeeds.

Do not raise it without a limit. The event that created the record never arrives if it is from before the
replay started, such as for a record that is older than your first use of the client. The update would then
be retried forever, and no later event of its type handled. After a number of failures, create the record
from the update, or skip the update by returning without an exception.

Make sure that your code can handle an event twice. That happens:

- when the client stops while your code is running
- when your access to some of the fields of an event changes before it is sent again
- when your code fails on an event that arrives more than ten minutes late. The client then receives every
  later event of that type again, and may not remember all of those that your code has handled. It remembers
  at least the last 1000 of each type, but after a restart only those of about the last ten minutes.
- after you upgrade from a version that stored only one timestamp in `.replay_timestamp`, when the first event
  of a type arrives late. The client does not know which events the earlier version handled, so your code
  can receive again those from ten minutes before that event onwards.

To receive events from an earlier time, stop the client, delete `.replay_timestamp`, and start the
client with the environment variable `FROM` set to that time e.g. `FROM="2026-01-01T00:00:00.000Z"`.
`FROM` has no effect on an event type that is in `.replay_timestamp`. Every type in `EVENTS` is, once the
client has subscribed without `FROM` or has handled an event. A type that you add later is not, so it
starts from `FROM`, or from ten minutes before the client starts. One that you remove and add back still
is, so it continues from its old position.

AttackForge keeps events for three weeks. Older ones are not received, whatever the value of `FROM` or the
position in `.replay_timestamp`.
