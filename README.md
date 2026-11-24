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
    projectToken: "your-public-project-token",
    environment: "production",
    release: "web-2026.11.09"
  });
</script>
```

For provisioned tenants, use the one-time `ingest_api_key` value as
`projectToken`.

The browser client reports uncaught `error` and `unhandledrejection` events to
`POST /v1/errors`. A bounded 20-item breadcrumb buffer records clicks by element
type, console warnings, and fetch/XHR methods, sanitized URLs, and status codes.
It does not capture form values, request/response headers, or user identity.
Diagnostic text is scrubbed for password, token, authorization, cookie, and
secret values before it is stored. The public project token can submit reports
only, never list incidents or approve proposals. Set `ALLOWED_ORIGINS` to the
exact origins of your web apps; ingestion rejects missing or unlisted Origin
headers. Origin checks are a browser guardrail, not a substitute for the
low-privilege project token or rate limits. Install the client only where you
have permission to monitor, and make any required privacy disclosures.

After initialization, browser reporting stays active until the page unloads or
`RuntimeErrorSentinel.destroy()` is called. Matching reports are deduplicated
for 10 seconds per tab. Failed network, 429, and server-error reports are kept
in a bounded `localStorage` queue and retried on reconnect, reinitialization, or
with a five-second retry cadence. Queue writes are best-effort when browser
storage is unavailable. Requests use `fetch` with `keepalive: true`; when the
page becomes hidden or unloads, pending and queued reports are also sent with
`navigator.sendBeacon()` where available. Since sendBeacon cannot set custom
headers, it targets `POST /v1/errors/beacon` and includes the low-privilege
project token in the JSON body; the same Origin and token checks apply. The
browser payload is capped at 48 KiB and the server accepts at most 64 KiB.

The server groups matching errors into one incident. Fingerprints normalize
URL query strings/fragments, common content hashes in asset filenames, UUIDs,
and ISO or Unix timestamps in messages and the leading stack frames. Sensitive
key/value pairs are redacted before persistence. This is continuous event
reporting while the app is running, not a background browser process or a code
debugger.

Server applications can submit the same JSON format directly:

```http
POST /v1/errors
X-Sentinel-Key: your-public-project-token
Origin: https://app.example.com
Content-Type: application/json

{"kind":"server.exception","message":"KeyError: customer_id","stack":"...","url":"https://app.example.com/orders"}
```

`kind` and `message` are required; `stack`, `url`, `environment`, `release`, and
up to 20 `breadcrumbs` are optional. `X-Sentinel-Key` and an allowed `Origin`
are required. Payload fields are length-limited. Reports with the same normalized
error kind, message, and top three stack frames share an incident and increment
its occurrence count. Fingerprints strip numeric IDs, UUIDs, timestamps, hex
addresses, URL query/fragment values, and common asset hashes before hashing.
Sensitive key/value pairs in messages, stacks, and breadcrumb text are redacted
before hashing and storage. Ingestion enforces a 64 KiB body limit, a per-IP
token bucket (120-request burst, refilling at two requests/second), and a
per-tenant fingerprint bucket (20-request burst, refilling at one request per
three seconds). Rate-limited requests receive `429` and a `Retry-After` header.
Buckets are process-local; multi-worker deployments should enforce shared rate
limits at the gateway as well.

## Python SDK and middleware

The `sentinel_sdk` package uses only the Python standard library. Create one
client per application process with that owner's ingest key. `origin` must be
included in the Sentinel service's `ALLOWED_ORIGINS`. Release and environment
are attached to every SDK report when configured; they remain optional in the
HTTP API for compatibility with existing reporters.

```python
from sentinel_sdk import SentinelASGIMiddleware, SentinelClient

sentinel = SentinelClient(
    "https://your-sentinel.example.com",
    project_token="your-owner-ingest-key",
    origin="https://orders.internal.example",
    environment="production",
    release="v1.2.0",
)
app.add_middleware(SentinelASGIMiddleware, client=sentinel)
```

The ASGI middleware captures unhandled request exceptions, records the HTTP
method, matched route (or path), 500 status, and safe request headers, then
re-raises the original exception. For Flask, install Flask separately and wrap
the app to capture Flask's handled request exceptions without changing its
normal error response:

```python
from sentinel_sdk import SentinelClient, SentinelFlaskMiddleware

sentinel = SentinelClient(
    "https://your-sentinel.example.com",
    project_token="your-owner-ingest-key",
    origin="https://orders.internal.example",
    environment="production",
    release="v1.2.0",
)
flask_sentinel = SentinelFlaskMiddleware(app, sentinel)
```

`SentinelWSGIMiddleware` is also available for WSGI applications that let
exceptions escape. Global unhandled main-thread and `threading.Thread`
exceptions can be captured while preserving the previous Python hooks:

```python
from sentinel_sdk import install_global_hooks

remove_sentinel_hooks = install_global_hooks(sentinel)
```

All reports are serialized into a bounded in-memory queue and sent by one daemon
worker with a finite network timeout; host request and exception threads never
perform network I/O. If the queue is full, the report is dropped and counted in
`sentinel.dropped_reports`. Network failures are logged and dropped (not retried).
Call `sentinel.close()` during orderly shutdown to allow queued reports to drain;
it has a bounded wait. The SDK strips authorization, cookie, token, password,
secret, and API-key headers before enqueueing, and the Sentinel API applies the
same filtering before database storage.

## Production source maps

Upload each release's JavaScript source maps before sending browser events. Use
the tenant owner's admin key (not the browser ingest key); the source map JSON
can identify its bundle with the standard `file` field, or with the `file`
query parameter:

```sh
curl -X POST \
  "https://your-sentinel.example.com/api/releases/web-2026.11.09/sourcemaps?file=assets/app.min.js" \
  -H "X-Admin-Key: $SENTINEL_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  --data-binary "@dist/assets/app.min.js.map"
```

Uploads are scoped to the authenticated tenant and exact release, replace an
existing map for the same bundle, and are limited to 5 MiB. Absolute paths,
URLs, and path traversal in bundle names are rejected. At ingestion, stack
frames matching the uploaded bundle are symbolicated before fingerprinting,
triage, persistence, and notification; the original source location and mapped
function name appear in the incident stack. Unmatched frames remain unchanged.
Source map contents, including optional `sourcesContent`, are stored in the
service database, so protect its persistent disk and upload only trusted
artifacts.

Include `release` and `environment` in reporter configuration or event payloads
to group source maps correctly and filter incidents by deployment environment.
Both fields remain optional for existing integrations, but source-map
resolution requires a matching release. Incidents track first-seen and
last-seen release labels; semantic-version releases can trigger an immediate
`[REGRESSION]` alert when a resolved issue returns in a newer version.
Opaque commit SHAs are retained as metadata but cannot be ordered for
regression detection without repository/deployment history.

By default, SMTP or the configured webhooks send alerts for new incidents. Repeat reports are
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

## Embedded triage dashboard

Open `/dashboard` over HTTPS and authenticate with HTTP Basic: use `owner` as
the username and that tenant's admin API key as the password. The issue feed
filters by status and environment, shows total and last-24-hour occurrence
counts, and renders a compact hourly sparkline. Open an incident for its
formatted stack trace, request metadata, sanitized breadcrumb list, recent
occurrence timeline, and owner-only acknowledge, resolve, and ignore actions.
All dashboard data and mutations are restricted to the authenticated tenant.
Status actions require a short-lived CSRF token and same-origin request checks.
The dashboard is rendered directly by FastAPI with inline CSS/JavaScript; it
adds no frontend build or runtime dependency.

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
| `ALLOWED_ORIGINS` | No | Comma-separated exact allowed origins; required for ingestion. Empty rejects ingestion and disables CORS. |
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
| `RETENTION_DAYS` | No | Startup cleanup age in days (default `30`; maximum `3650`). Resolved incidents, older occurrence records, and old delivery-audit rows are pruned. |
| `AI_TRIAGE_MODEL` | No | Opt in to asynchronous local Ollama triage, for example `qwen2.5:3b`; unset disables AI and sends no diagnostic data to a model. |
| `AI_TRIAGE_ALERT_WAIT_SECONDS` | No | Maximum time an alert waits for local triage results (default `2`; maximum `10`). Background triage continues if this wait expires. |

Use separate, randomly generated API keys of at least 32 characters and store them as environment secrets.
The service fails closed when either key is missing. Notification failures are
logged and exposed as `notification_status: "failed"`; a mix of successful and
failed channels is reported as `"partial"`. Webhook deliveries retry up to three times
on network errors, HTTP 429, and server errors. Every channel attempt records
its attempt number, delivery result, and HTTP status (when applicable) in
`alert_deliveries`; inspect these owner-scoped records with
`GET /v1/errors/{id}/deliveries`. Errors remain stored regardless of delivery.
SQLite uses WAL mode, normal synchronous writes, foreign-key enforcement, and a
5-second busy timeout on every connection. Deduplication updates the incident
and its occurrence count with one atomic upsert. At startup, records older than
`RETENTION_DAYS` are pruned: resolved incidents and their history are deleted,
as are old occurrences and delivery-audit rows. The database is vacuumed when
pruning removes data to reclaim disk space. Open incidents are retained. The
cleanup runs at startup, not continuously, so regularly restart the service or
run it on a deployment with a controlled lifecycle to apply retention. SQLite
is suitable for a single service instance with a persistent disk. Back up the
database and restrict disk and admin-key access.

**Optional local AI triage:** Set `AI_TRIAGE_MODEL` only when Ollama is running
on the same host at `http://127.0.0.1:11434`. New unique incidents are sent to
that local model asynchronously with the scrubbed error message, stack, and
recent breadcrumbs. The worker stores a concise `root_cause_hint` and
`suggested_fix` per incident; alerts wait for up to
`AI_TRIAGE_ALERT_WAIT_SECONDS` for the first result so it can be included in the
initial notification. If local inference takes longer, the result is still
stored in the background and appears in incident reads and later alerts. AI
triage is advisory, never edits code or approves a proposal, and is disabled by
default. No external LLM endpoint is configured or contacted.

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
- `POST /v1/errors` — report an error (`X-Sentinel-Key` and allowed `Origin`)
- `POST /v1/errors/beacon` — browser-unload report (token in JSON body; allowed `Origin`)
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
