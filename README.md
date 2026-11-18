# Runtime Error Sentinel

Runtime Error Sentinel is a small Python service for collecting and deduplicating
browser and server runtime errors, suggesting a next debugging step, and notifying
an application owner. It does not read repositories or change code. Every
suggestion starts as **pending approval**; an owner must explicitly approve it
before anyone should act on it.

## Run locally

Python 3.11 or newer is required.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
$env:INGEST_API_KEY = "replace-with-a-long-random-value"
$env:ADMIN_API_KEY = "use-a-different-long-random-value"
uvicorn sentinel.main:app --reload
```

The service listens on `http://127.0.0.1:8000`. Check `/healthz` for readiness.
The default SQLite database is `./data/errors.db`; set `DATABASE_PATH` to change it.

## Report browser errors

Serve `web/runtime-error-sentinel.js` from your app, then initialize it after
you've decided to enable monitoring:

```html
<script src="/runtime-error-sentinel.js"></script>
<script>
  RuntimeErrorSentinel.init({
    endpoint: "https://your-sentinel.example.com",
    ingestKey: "your-public-ingest-key",
    environment: "production",
    release: "web-2026.11.09"
  });
</script>
```

The small browser client reports uncaught `error` and
`unhandledrejection` events to `POST /v1/errors`. It sends the page URL without
query parameters or fragments. The ingest key is intentionally usable in a
browser: it can submit reports only, never list incidents or approve proposals.
Set `ALLOWED_ORIGINS` to the exact origins of your web apps. The client does not
capture console output, network traffic, form data, or user identity. Install it
only where you have permission to monitor, and make any required privacy
disclosures to your users.

After `RuntimeErrorSentinel.init()` runs, browser reporting stays active for
that page until it is unloaded or `RuntimeErrorSentinel.destroy()` is called.
The browser client keeps a bounded in-memory cache and suppresses matching
reports for 10 seconds per tab, limiting event-handler error storms before
network requests are made. The cache is cleared when monitoring is initialized
or destroyed. It trims oversized reports and omits the page URL's query and
fragment; each request body is capped at 16 KiB. Reports use authenticated
`fetch` with `keepalive: true`, allowing an in-flight request to continue
during page teardown. `sendBeacon` cannot attach the required `X-Ingest-Key`
header, so it is not used; unload delivery remains best-effort and is not
guaranteed by browsers.

The server groups matching errors into one incident. Fingerprints normalize
URL query strings/fragments, common content hashes in asset filenames, UUIDs,
and ISO or Unix timestamps in messages and the leading stack frames. The
original message and stack are retained for diagnosis. This is continuous event
reporting while the app is running, not a background browser process or a code
debugger.

Server applications can submit the same JSON format directly:

```http
POST /v1/errors
X-Ingest-Key: your-public-ingest-key
Content-Type: application/json

{"kind":"server.exception","message":"KeyError: customer_id","stack":"...","url":"https://app.example.com/orders"}
```

`kind` and `message` are required; `stack`, `url`, `environment`, and `release`
are optional. Payload fields are length-limited. Reports with the same normalized
error kind, message, and top three stack frames share an incident and increment
its occurrence count. Fingerprints strip numeric IDs, UUIDs, timestamps, hex
addresses, URL query/fragment values, and common asset hashes before hashing;
stored diagnostic messages and stack traces remain unchanged. By default, SMTP
or the configured webhooks send alerts for new incidents. Repeat reports are
throttled with exponential backoff and stable per-incident jitter. Set
`ALERT_REPEAT_INTERVAL_SECONDS` to at least 60 to enable cadence reminders.
The multiplier defaults to `2.0`: with a five-minute base, the first reminder
is approximately five minutes later, then intervals double to 10, 20, and 40
minutes, capped at 24 hours. A deterministic +/-10% jitter staggers incidents;
`alert_count` increments for successful follow-up alerts and resets on
regression. The count is capped in exponent calculation to avoid overflow.
A reminder fires only on a new report after its delay; there is no timer while
the app is quiet. Reminder messages include occurrences since the prior alert
and the lifetime total. A high-rate incident also triggers a velocity alert
when its occurrence rate exceeds the configured rolling threshold, defaulting
to more than 50 events in 60 seconds. Velocity alerts are deduplicated and use
the backoff window for repeated spikes. Ingest responses include `alert_count`,
`notifications_sent`, and `occurrences_since_last_alert`.
The `ALERT_REPEAT_INTERVAL_SECONDS` environment variable sets the default
owner's base cadence; additional owners can choose their own base cadence and
backoff multiplier when provisioned.

## Multiple owners

The configured `INGEST_API_KEY` and `ADMIN_API_KEY` bootstrap the default owner.
The admin key is the platform provisioning key and is also scoped to the default
owner when it reads or approves incidents. Use it only from a trusted operator
environment. After SMTP is configured, provision each additional owner with a
Separate notification destinations and optional reminder settings:

```http
POST /v1/users
X-Admin-Key: your-platform-admin-key
Content-Type: application/json

{"display_name":"Payments team","email":"payments@example.com","alert_repeat_interval_seconds":3600,"alert_backoff_multiplier":2.0,"slack_webhook_url":"https://hooks.slack.com/services/T00000000/B00000000/secret"}
```

At least one destination is required: `email`, `slack_webhook_url`,
`discord_webhook_url`, a Telegram `telegram_bot_token` plus `telegram_chat_id`,
or a `generic_webhook_url`. Email requires SMTP configuration. Provider URLs
must use HTTPS; generic webhooks reject local/private addresses at send time.
The response contains a new `ingest_api_key` and `admin_api_key`; save them
securely because they are shown only once. Webhook URLs and Telegram credentials
are treated as secrets, stored in the service database, and never returned by
APIs after provisioning; protect the persistent database disk accordingly.
Put the ingest key in that owner's
browser/server reporter and keep their admin key server-side. The platform key
can list owners with `GET /v1/users`; it cannot read every tenant's incidents
through the incident API. Each owner admin key lists, reads, and approves only
that owner's incidents. Incident deduplication and reminder cadence are scoped
per owner, and each owner's alerts go to their configured email. SMTP transport
settings are shared by all owners.
Applications using an owner's ingest key can report failures and thereby notify
that owner; the reporting user does not gain approval rights. Email recipients
can inspect the read-only incident link, but only the owner can approve or reject
with their admin key.
An upgrade migrates existing incidents and notification history to the default
owner, preserving the original single-owner data.

Owners can manage an incident using `POST /v1/errors/INCIDENT_ID/status` with
their admin key and `{"status":"open"}`, `{"status":"acknowledged"}`,
`{"status":"resolved"}`, or `{"status":"ignored"}`. Acknowledged and ignored
incidents continue counting reports but suppress alerts until reopened; ignored
is the replacement for the older muted state. A resolved incident transitions
to the system-managed `regressed` state, resets its backoff, and immediately
sends a `[REGRESSION]` alert only when it reappears in a newer numeric dotted
release (for example, `web-1.2.0` to `web-1.2.1`). Unknown or non-version
release labels do not count as newer. Set status to `open` to resume alerts.

## Inspect and approve

Use the private admin key from a trusted server or operator tool, never in
browser code:

```powershell
curl.exe -H "X-Admin-Key: $env:ADMIN_API_KEY" http://127.0.0.1:8000/v1/errors
curl.exe -H "X-Admin-Key: $env:ADMIN_API_KEY" http://127.0.0.1:8000/v1/errors/INCIDENT_ID
```

Each incident includes a deterministic, heuristic suggestion (not an AI
diagnosis), an occurrence count, notification state, and an approval state. If
`PUBLIC_BASE_URL` is configured, an email includes a read-only incident link.
That link cannot approve or reject anything. Only an owner with that tenant's
admin key can decide through the API:

```http
POST /v1/errors/INCIDENT_ID/approval
X-Admin-Key: your-private-admin-key
Content-Type: application/json

{"decision":"approve"}
```

Approval records consent only. This MVP does not modify source code, deploy
changes, or run commands. An engineer still applies and verifies an approved
suggestion. Read-only email links are incident-scoped and expire after seven days.

## Configuration

| Variable | Required | Purpose |
|---|---:|---|
| `INGEST_API_KEY` | Yes | Default owner's public/write-only browser and server reporting credential |
| `ADMIN_API_KEY` | Yes | Default owner admin key and trusted platform provisioning key |
| `DATABASE_PATH` | No | SQLite file path; defaults to `./data/errors.db` |
| `ALLOWED_ORIGINS` | No | Comma-separated exact browser origins; empty disables CORS |
| `PUBLIC_BASE_URL` | For email links | Public service URL, with no trailing slash |
| `ALERT_EMAIL` | No | Default owner's recipient for new-incident email alerts |
| `SMTP_HOST` | With `ALERT_EMAIL` | SMTP server |
| `SMTP_PORT` | No | SMTP port, defaults to `587` |
| `SMTP_USERNAME` / `SMTP_PASSWORD` | No | Optional paired SMTP credentials |
| `SMTP_FROM` | With `ALERT_EMAIL` | Sender email address |
| `SMTP_USE_SSL` | No | Use implicit TLS (usually port 465); otherwise STARTTLS is required |
| `ALERT_REPEAT_INTERVAL_SECONDS` | No | Default owner's cadence: `0` sends once per incident; otherwise 60 seconds to 1 year. Additional owners set this in `POST /v1/users`. |
| `ALERT_BACKOFF_MULTIPLIER` | No | Exponential reminder multiplier, from `1.0` to `10.0` (default `2.0`); tenant owners can override at provisioning |
| `SLACK_WEBHOOK_URL` | No | Default owner's HTTPS Slack incoming webhook |
| `DISCORD_WEBHOOK_URL` | No | Default owner's HTTPS Discord webhook |
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` | No | Paired Telegram bot credentials for the default owner |
| `GENERIC_WEBHOOK_URL` | No | Default owner's public HTTPS JSON webhook |
| `VELOCITY_ALERT_THRESHOLD` | No | Number of events in the rolling window that triggers a spike alert (default `50`; alert fires above the threshold) |
| `VELOCITY_ALERT_WINDOW_SECONDS` | No | Rolling velocity window in seconds (default `60`; maximum `3600`) |

Use separate, randomly generated API keys of at least 32 characters and store them as environment secrets.
The service fails closed when either key is missing. Notification failures are
logged and exposed as `notification_status: "failed"`; a mix of successful and
failed channels is reported as `"partial"`. Webhook deliveries retry up to three times
on network errors, HTTP 429, and server errors. Every channel attempt records
its attempt number, delivery result, and HTTP status (when applicable) in
`alert_deliveries`; inspect these owner-scoped records with
`GET /v1/errors/{id}/deliveries`. Errors remain stored regardless of delivery.
SQLite is suitable for a single service instance with a persistent disk. Back up
the database and restrict disk and admin-key access.

**How long does it run?** The service monitors continuously for as long as its
host keeps the deployment healthy; there is no built-in session time limit.
Browser monitoring starts when the snippet is initialized on each page and
stops when that page unloads. Ingestion, deduplication, and heuristic
suggestions happen during each report request. SMTP delivery is attempted for
new incidents (and due reminders) as part of that request; SMTP socket
operations use a 10-second timeout. Webhook requests also use a 10-second
timeout per attempt and may retry three times; configured channels are called
sequentially, so the reporting request waits for the notification attempts to
finish. Notification failures are recorded rather than discarding the incident.
The database has no automatic incident-retention
policy, so stored incidents remain until an operator manages the database or
configures external retention.

## Deploy on Render

This repository includes `render.yaml`. In Render, create a Blueprint from the
repository and review the generated `INGEST_API_KEY` and `ADMIN_API_KEY` secrets.
The blueprint provisions a persistent disk at `/var/data` and stores incidents
at `/var/data/errors.db`. After the first deploy, set `PUBLIC_BASE_URL` to the
service's actual HTTPS URL. Configure email variables and `ALLOWED_ORIGINS` if
needed, then redeploy. A deployment is not live until Render has provisioned and
successfully started the service.

## API

- `GET /healthz` — readiness check
- `POST /v1/errors` — report an error (`X-Ingest-Key`)
- `GET /v1/errors` and `GET /v1/errors/{id}` — inspect incidents (`X-Admin-Key`)
- `GET /v1/errors/{id}/deliveries` — inspect channel delivery attempts (`X-Admin-Key`)
- `POST /v1/errors/{id}/approval` — explicitly approve or reject (`X-Admin-Key`)
- `POST /v1/errors/{id}/status` — open, acknowledge, resolve, or ignore (`X-Admin-Key`)
- `GET /v1/users` — list tenant owners (`X-Admin-Key`, platform key only)
- `POST /v1/users` — provision a tenant owner (`X-Admin-Key`, platform key only)
- `GET /approve/{id}#token=...` — confirmation page linked from email
- `POST /approve/{id}/details` — read-only incident details from the email link

Run the Python tests with `pytest`. With Node.js installed, run the browser
client tests with `node --test tests/runtime-error-sentinel.test.js`.
