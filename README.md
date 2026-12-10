# Model Portal

A small Rust workspace for your own models. Includes a landing page, private chat,
administrator-created users, and API key management. Uses Axum and the Rust-native
[Turso database](https://github.com/tursodatabase/turso) on local disk.

One user key works with every configured model. Change the model collection without
changing application credentials. Keys expire after 90 days or when revoked.
Disabling a user blocks their sessions and keys immediately.

## Run

Requires Rust 1.98 or later, Linux or macOS, and an OpenAI-compatible local gateway.
The gateway owns model routing, model credentials, and inference capacity limits.
The portal does not download or start models.

```sh
cargo build --release --locked
# Uses hidden password prompts. No password goes in shell history.
./target/release/model-portal bootstrap-admin admin@example.com
```

Configure the service with your process manager:

| Variable | Purpose |
| --- | --- |
| `PORTAL_ORIGIN` | Exact public HTTPS origin, without a trailing slash |
| `PORTAL_MODELS` | Comma-separated gateway model IDs |
| `PORTAL_GATEWAY_KEY` | General gateway credential, at least 32 bytes; supply through your secret manager |
| `PORTAL_RESTRICTED_GATEWAY_KEY` | Optional distinct gateway credential that enforces your application scope |
| `PORTAL_RESTRICTED_LABEL` | Display name for that scope; default `Restricted` |
| `PORTAL_GATEWAY_URL` | Local HTTP gateway; default `http://127.0.0.1:8080` |
| `PORTAL_LISTEN` | Loopback listener; default `127.0.0.1:8084` |
| `PORTAL_DATA_DIR` | Private database directory; default `data` |

Run `./target/release/model-portal` under the same operating-system user as bootstrap.
Put a TLS reverse proxy in front of the loopback listener. Route the entire origin to
this portal. Preserve the browser's `Origin` header. Do not enable cross-origin access.
The service refuses non-loopback listeners. The session cookie requires HTTPS.

The data directory must have mode `0700`. The database has mode `0600`. The process
holds an exclusive file lock to prevent simultaneous service and bootstrap processes.
Keep backups on encrypted storage. Stop the service before copying the complete data
directory, including any database sidecar files. Test restore before relying on backups.
Turso is SQLite-compatible SQL, rather than a NoSQL store.

## Accounts and keys

The first administrator signs in and uses **People** to create member accounts.
There is no sign-up route. Account passwords require 16–256 bytes.
Transfer initial passwords through your approved secure channel.

Portal accounts are for trusted key issuers. Give external clients API keys, rather than portal accounts.
Members can create and revoke their own API keys. Each new key appears once.
When a restricted gateway credential is configured, issuers select General or Restricted for each key.
The database stores that choice. Issuers can change it without rotating the key.
Inference request fields cannot change it. API keys cannot change their own policy.
The portal selects the backend credential from the stored policy on each request.
The upstream gateway must enforce the restricted credential's application scope.
A missing restricted credential returns an error for restricted keys.
Existing keys retain general access when the database migrates.
The database stores Argon2id password hashes and SHA-256 token hashes, rather than
passwords, session secrets, or complete API keys. Every request checks the user state.
API keys cannot manage accounts or create additional keys; those operations require
a browser session. Sessions expire after eight hours. Login attempts have a global
20-per-minute limit and two password-check workers.

Applications use the base URL `https://your-host.example/v1` with a generated bearer
key. Select a configured model through the request's `model` field. Chat Completions
and Responses requests pass through to the gateway; streaming responses pass through
without complete-response buffering. The optional `/v1/decide` route supports a
classifier gateway. Opaque service bearer keys and Azure-style `api-key` headers pass
to the gateway for its own authentication. User keys never grant administration or
production priority. The upstream gateway must independently validate service keys.

The portal saves each finished chat answer in the private database, per user.
The sidebar lists, searches, opens, renames, and deletes your own chats. A stopped
or failed answer is not saved. Limits: 200 chats per user, 200 messages per chat,
128 KiB per message, 80-character titles. A disabled account cannot read its chats.
Deleting a user row in the database also deletes that user's chats.
Performance history retains the latest redacted user prompt for each request.
The page renders model output as text; it does not execute HTML or Markdown.
Browser mutations require the configured HTTPS Origin and use Secure, HttpOnly,
SameSite=Strict cookies. No third-party scripts, web fonts, or frontend framework.
The service does not log request bodies, credentials, or upstream errors.
A five-second body-read deadline and a 512 KiB limit bound uploads. The
64-request limit includes active response streams, and releases capacity when
a response ends or its client disconnects.

## Check

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
node --test tests/ui.test.cjs
```

This is a single-process portal. It needs a TLS gateway, durable private disk,
and independent model authorization. It does not provide public registration,
email delivery, distributed replicas, or model hosting.

MIT license. Copyright 2026 anchoo2kewl.

### Account security

Accounts have no public sign-up. An administrator creates each account. Users can
change their password in **Account security**. A password change signs out all
browsers and leaves API keys active.

Users can add passkeys after they verify their current password. Subsequent
sign-ins require both the password and a passkey with device user verification.
Account and API key changes require a password sign-in within five minutes, plus
passkey verification when enrolled. Sign in again when this period expires.
Adding the first passkey invalidates old password-only sessions. Add a second
passkey for recovery. Users cannot remove their last passkey. Password reset does
not remove passkeys; an operator must handle lost-factor recovery through the
private database on the stopped server. Back up the private database first.

`PORTAL_ORIGIN` determines the exact WebAuthn origin and RP hostname. Keep that
hostname stable after passkeys are enrolled. Keep a single server process; pending
ceremonies live in bounded server memory for five minutes. A restart requires
users to restart any incomplete passkey operation. Credentials persist in the
private database. The service stores public credentials, never passkey private
keys.

Optional backend configuration:

| Variable | Purpose |
| --- | --- |
| `PORTAL_BRAND_NAME` | Display name; defaults to Model Portal |
| `PORTAL_BRAND_TAGLINE` | Plain text landing page description |
| `PORTAL_MAILGUN_KEY` | Backend mail credential; enables email password reset |
| `PORTAL_MAILGUN_DOMAIN` | Verified mail domain, for example `mail.example.com` |
| `PORTAL_MAIL_FROM` | Plain sender mailbox, for example `workspace@example.com` |
| `PORTAL_MAILGUN_REGION` | `us` (default) or `eu` |

Supply mail credentials through private backend configuration. Do not add them to
frontend assets, commands, source control, or logs. Use a domain-scoped mail key
when available. The service sends plain text reset links through Mailgun with
tracking disabled. It never sends mail when the mail credential is absent.

The public reset form gives the same response for unknown, disabled, rate-
limited, and eligible accounts. Links use the configured origin, expire after 15
minutes, and work once. The token is hashed in the database. The browser removes
the token fragment from its address bar. Reset signs out all browsers and
preserves API keys and passkeys. It does not sign the user in. Eligible-account
email, peer IP, and global quotas restrict reset mail abuse. Unknown accounts do
not consume those quotas. Two mail worker slots bound concurrent delivery.
Excess requests consume no quota. Generic server errors identify lookup, token,
and mail delivery failures without account or token details. The peer address
comes from the network connection; forwarded headers do not override it. A
loopback reverse proxy shares one conservative IP quota across clients.
Configure edge request rate limits before the proxy for anonymous request abuse
control; never log reset request bodies or full email content.

Tests use synthetic accounts, an in-memory mail stub, and a software authenticator
that creates real signatures and simulates device user verification. They do not
send email or certify physical device compatibility. Test a real passkey on your
HTTPS deployment before enforcing it for additional accounts.

## Performance history

Administrators use **Performance** to view request counts, latency, errors, reported
usage, model comparisons and recent requests. API keys and member sessions cannot
read this view. Responses use `Cache-Control: no-store`.

Request details last seven days, with a maximum of 25,000 rows. Daily summaries
last 90 UTC calendar days. The separate `portal.db.metrics` database uses a bounded
queue of 256 records. Queue drops and database errors appear in the dashboard.
A metrics failure does not stop inference. Include metrics sidecar files in private
backups. Apply the same encrypted storage and backup controls as the account database.

Performance history omits system prompts, response bodies, headers and classifier state.
It redacts quoted values and common credential, address and identifier forms.
Redaction uses text rules; it cannot remove every personal name or sensitive phrase.
Treat retained prompts and EQL as private data. The details view is limited to 100 rows.

First-content time measures when the gateway observes content. Token usage stays
unknown when the provider omits it. Output tokens per second use reported output
tokens divided by total gateway duration. They do not measure decoder throughput.
P95 uses fixed latency buckets, rather than an exact percentile.

Applications can submit bounded phase times to `POST /v1/telemetry` with a managed
bearer key. Payloads require a configured model, `operation`, `duration_ms`,
`status`, `prompt`, `eql` and `phases_ms`. Operations are `report_draft`, `chat_turn`,
`database_decision` or `report_question`. Status is `ready`, `clarification` or `error`.
An optional `request_id` must be a UUID. Allowed phases are `catalog`, `model`,
`validation`, `tools`, `network` and `queue`. Phase times must sum to at most the
request duration. The endpoint accepts at most 32 KiB and 300 records per user per
minute. Unknown fields are rejected. Never include credentials or customer rows.
Application traces are client reported. Parent IDs are reported links, not verified
proof that a caller owns another request. Cards and daily charts exclude these
traces to avoid double counts. The phase chart displays them separately.
