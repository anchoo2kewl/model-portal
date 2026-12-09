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

Chat history stays in browser memory. The portal does not save conversations.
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
