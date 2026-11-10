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
Each captured event is submitted once; the server groups matching errors into
one incident. This is continuous event reporting while the app is running, not
a background browser process or a code debugger.

Server applications can submit the same JSON format directly:

```http
POST /v1/errors
X-Ingest-Key: your-public-ingest-key
Content-Type: application/json

{"kind":"server.exception","message":"KeyError: customer_id","stack":"...","url":"https://app.example.com/orders"}
```

`kind` and `message` are required; `stack`, `url`, `environment`, and `release`
are optional. Payload fields are length-limited. Reports with the same normalized
kind, message, and leading stack frames share an incident and increment its
occurrence count. By default, SMTP sends one email for each new incident;
repeat reports do not send more email. Set
`ALERT_REPEAT_INTERVAL_SECONDS` to a value of at least 60 to enable reminder
emails while the error continues to be reported. For example, `3600` permits
at most one reminder per incident per hour. A reminder is triggered only when
a new matching report arrives after that interval; this service does not run a
timer to send reminders when the app is quiet. Only the first email includes
the one-time approval link; reminders direct operators to the authenticated
admin API. Ingest responses include
`notifications_sent` so operators can see the alert count.

## Inspect and approve

Use the private admin key from a trusted server or operator tool, never in
browser code:

```powershell
curl.exe -H "X-Admin-Key: $env:ADMIN_API_KEY" http://127.0.0.1:8000/v1/errors
curl.exe -H "X-Admin-Key: $env:ADMIN_API_KEY" http://127.0.0.1:8000/v1/errors/INCIDENT_ID
```

Each incident includes a deterministic, heuristic suggestion (not an AI
diagnosis), an occurrence count, notification state, and an approval state. If
`PUBLIC_BASE_URL` is configured, an email includes a link to a confirmation page.
The page does not change anything on `GET`; the owner must select **Approve** or
**Reject** and submit the form. Alternatively, an authenticated operator can
explicitly approve or reject with:

```http
POST /v1/errors/INCIDENT_ID/approval
X-Admin-Key: your-private-admin-key
Content-Type: application/json

{"decision":"approve"}
```

Approval records consent only. This MVP does not modify source code, deploy
changes, or run commands. An engineer still applies and verifies an approved
suggestion. Approval links are incident-scoped and expire after seven days.

## Configuration

| Variable | Required | Purpose |
|---|---:|---|
| `INGEST_API_KEY` | Yes | Public/write-only browser and server reporting credential |
| `ADMIN_API_KEY` | Yes | Private credential for incident and approval APIs |
| `DATABASE_PATH` | No | SQLite file path; defaults to `./data/errors.db` |
| `ALLOWED_ORIGINS` | No | Comma-separated exact browser origins; empty disables CORS |
| `PUBLIC_BASE_URL` | For email links | Public service URL, with no trailing slash |
| `ALERT_EMAIL` | No | Recipient for new-incident email alerts |
| `SMTP_HOST` | With `ALERT_EMAIL` | SMTP server |
| `SMTP_PORT` | No | SMTP port, defaults to `587` |
| `SMTP_USERNAME` / `SMTP_PASSWORD` | No | Optional paired SMTP credentials |
| `SMTP_FROM` | With `ALERT_EMAIL` | Sender email address |
| `SMTP_USE_SSL` | No | Use implicit TLS (usually port 465); otherwise STARTTLS is required |
| `ALERT_REPEAT_INTERVAL_SECONDS` | No | `0` sends once per incident (default); otherwise reminder cadence, 60 seconds to 1 year |

Use separate, randomly generated API keys of at least 32 characters and store them as environment secrets.
The service fails closed when either key is missing. SMTP failures are logged
and exposed as `notification_status: "failed"`; the error itself is still stored.
SQLite is suitable for a single service instance with a persistent disk. Back up
the database and restrict disk and admin-key access.

**How long does it run?** The service monitors continuously for as long as its
host keeps the deployment healthy; there is no built-in session time limit.
Browser monitoring starts when the snippet is initialized on each page and
stops when that page unloads. Ingestion, deduplication, and heuristic
suggestions happen during each report request. SMTP delivery is attempted for
new incidents (and due reminders) as part of that request; SMTP socket
operations use a 10-second timeout. Notification failures are recorded rather
than discarding the incident. The database has no automatic incident-retention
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
- `POST /v1/errors/{id}/approval` — explicitly approve or reject (`X-Admin-Key`)
- `GET /approve/{id}#token=...` — confirmation page linked from email
- `POST /approve/{id}` — submit the email-link decision

Run tests with `pytest`.
