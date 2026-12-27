# davbay

[![Crates.io](https://img.shields.io/crates/v/davbay.svg)](https://crates.io/crates/davbay)
[![Docs.rs](https://docs.rs/davbay/badge.svg)](https://docs.rs/davbay)
[![CI](https://github.com/foisalislambd/davbay/actions/workflows/ci.yml/badge.svg)](https://github.com/foisalislambd/davbay/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Current release: **0.2.3**. Apache-2.0 only.

**davbay** is a lightweight, standards-compliant Rust CalDAV, CardDAV, and WebDAV server built with `#![forbid(unsafe_code)]`. It syncs calendars, tasks, and contacts cleanly across Apple Calendar/Contacts, Thunderbird, DAVx5 (Android), and webmail clients, with full `sync-collection` incremental sync, iCalendar/vCard validation, ACLs, and PostgreSQL or in-memory storage.

**Replaces:** SOGo / Radicale-style CalDAV+CardDAV groupware in a Mailcow-style stack.

## Architecture

```text
  Apple/Thunderbird/DAVx5 ─CalDAV/CardDAV─▶ ┌──────────── davbay ────────────┐
  mailox webmail ───────────DAV/HTTP───────▶│ principals · collections · ACLs │
  mailox panel ─POST /admin/principals─────▶│ iCalendar/vCard validation      │
        (service token)                     │ sync-collection incremental sync│
                                            │ storage: PostgreSQL or memory   │
                                            └─────────────────────────────────┘
```

## Role in the mailox suite

davbay is the groupware engine of [mailox](https://github.com/foisalislambd/mailox), a self-hosted mail server suite made of five focused Rust engines. mailox is the control plane (admin panel, webmail, provisioning, TLS); davbay serves each mailbox user's calendars, contacts and tasks to their devices over CalDAV/CardDAV/WebDAV, and powers the calendar and contacts views in the mailox webmail. When mailox creates a mailbox it provisions a matching davbay principal through the service-token admin API (see [Provisioning principals](#provisioning-principals-mailox-panel--service-api)), so users sign in to DAV with the same account.

It also runs standalone as a general-purpose CalDAV/CardDAV server with bootstrap principals declared in its config file.

## Features

- **Standards-first DAV** — WebDAV (RFC 4918), CalDAV (RFC 4791), CardDAV (RFC 6352), WebDAV Sync (RFC 6578), ACLs (RFC 3744), and `.well-known/caldav` & `.well-known/carddav` discovery.
- **Rich calendar & contact support** — iCalendar (`VEVENT`, `VTODO`, `VFREEBUSY`, RRULE expansion), vCard 3.0/4.0, ETags, conditional requests, and RFC 6638 scheduling inbox/outbox with implicit scheduling to local principals and free-busy queries (external iMIP email delivery is the MTA's job, not davbay's).
- **Easy deployment** — runs out of the box with in-memory storage for development or PostgreSQL for production, using Argon2id password hashing and optional bearer tokens.

## Quick Start

### 1. Install via Cargo

Available on [crates.io/crates/davbay](https://crates.io/crates/davbay):

```bash
cargo install davbay
```

### 2. Run with Docker (production: PostgreSQL + provisioning)

Use the bundled compose example — it wires PostgreSQL persistence and the
service token the mailox panel uses to provision principals:

```bash
cp docker-compose.example.yml docker-compose.yml
# create .env with POSTGRES_PASSWORD and DAVBAY_SERVICE_TOKEN (never commit it)
docker compose up -d
curl http://localhost:8082/health
```

Or run the image directly with environment configuration (no TOML needed;
`DATABASE_URL` alone selects the PostgreSQL backend):

```bash
docker run -d --name davbay -p 8082:8082 \
  -e DATABASE_URL=postgres://davbay:secret@db:5432/davbay \
  -e DAVBAY_BIND=0.0.0.0:8082 \
  -e DAVBAY_SERVICE_TOKEN=change-me-strong-random \
  ghcr.io/foisalislambd/davbay:latest serve
```

Without `DATABASE_URL` davbay runs on the in-memory backend (development
only: data and principals vanish on restart, and DAV requests 401 until a
principal exists).

Verify health:

```bash
curl http://localhost:8082/health
```

### 3. Build from Source

```bash
git clone https://github.com/foisalislambd/davbay.git
cd davbay
cargo build --release
./target/release/davbay --help
```

## Provisioning principals (mailox panel / service API)

Set `DAVBAY_SERVICE_TOKEN` (or `SERVICE_TOKEN`) to a strong random secret.
It guards the admin API with a constant-time Bearer check; without it the
admin API is disabled (404) and `/metrics` is unauthenticated, so bind
privately in that case.

```bash
# Create (or idempotently update) a principal with default calendar +
# contacts collections. Password is stored only as an Argon2id hash;
# a pre-computed "password_hash" ($argon2...) is also accepted.
curl -X POST http://localhost:8082/admin/principals \
  -H "Authorization: Bearer $DAVBAY_SERVICE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","email":"alice@example.com","display_name":"Alice","password":"strong-passphrase"}'

curl http://localhost:8082/admin/health -H "Authorization: Bearer $DAVBAY_SERVICE_TOKEN"
curl -I http://localhost:8082/.well-known/caldav   # 301 -> /dav/
```

Re-posting the same username returns `200` with `"created": false` and
updates display name/email/password when supplied. A principal whose
account authenticates (bootstrap/static/shared auth) but has no DAV row
yet is also auto-provisioned with default collections on first login.

## Configuration & usage

Copy the example configuration file:

```bash
cp davbay.example.toml davbay.toml
```

Environment variables override TOML: `DATABASE_URL` /
`DAVBAY_DATABASE_URL` (implies `backend = "postgres"` unless
`DAVBAY_BACKEND=memory` is set explicitly), `DAVBAY_BIND` / `BIND`,
`DAVBAY_BASE_PATH`, `DAVBAY_REALM`, and `DAVBAY_SERVICE_TOKEN` /
`SERVICE_TOKEN`.

### Configuration file

One TOML file, passed with `--config` (or the `DAVBAY_CONFIG` environment variable); see [`davbay.example.toml`](davbay.example.toml) for every option:

| Section | What it controls |
| :--- | :--- |
| `[server]` | HTTP `bind`, public `base_path` for DAV endpoints, `max_body_bytes`, `request_timeout_secs` |
| `[logging]` | Tracing `filter` directive and output `format` (`pretty` / `json`) |
| `[storage]` | `backend` (`memory` for development, `postgres` for production), PostgreSQL `database_url`, `max_connections` |
| `[auth]` | HTTP Basic `realm`, optional `service_token` for the admin API (prefer the `DAVBAY_SERVICE_TOKEN` env var), optional static `bearer_tokens` |
| `[[principals]]` | Bootstrap users created on startup: `username`, `display_name`, `email`, `password` (or an Argon2id hash), `create_defaults` |

Minimal `davbay.toml`:

```toml
[server]
bind = "0.0.0.0:8082"

[storage]
# Omit database_url for in-memory storage, or set a PostgreSQL URL for production:
# database_url = "postgres://davbay:secret@localhost:5432/davbay"
max_connections = 16

[auth]
realm = "davbay"
# Prefer DAVBAY_SERVICE_TOKEN env over putting the token in TOML.

[[principals]]
username = "alice"
display_name = "Alice Example"
email = "alice@example.com"
password = "change-me-in-production" # or an Argon2id hash from `davbay hash-password`
create_defaults = true
```

### Common CLI Commands

```bash
# Start the CalDAV / CardDAV / WebDAV HTTP server
davbay --config davbay.toml serve --bind 0.0.0.0:8082

# Hash a password with Argon2id for davbay.toml
davbay hash-password "strong-passphrase"

# Provision a principal (honours --config / DATABASE_URL; idempotent;
# --password stored only as Argon2id hash; memory backend warns ephemeral)
davbay --config davbay.toml principal create --username alice --email alice@example.com --display-name "Alice" --password "strong-passphrase"

# Print the embedded PostgreSQL SQL migration
davbay migration
```

### Ports & Endpoints

| Port / Path | Purpose |
| :--- | :--- |
| `8082` | CalDAV, CardDAV, and WebDAV HTTP server |
| `/.well-known/caldav` | Automatic CalDAV client discovery |
| `/.well-known/carddav` | Automatic CardDAV client discovery |
| `GET /health` | Liveness health check |
| `POST /admin/principals` | Service-token principal provisioning (idempotent) |
| `GET /admin/health` | Service-token detail health (backend, principal count) |
| `GET /metrics` | Prometheus metrics (service token required when configured) |

## Integration with mailox

In the full [mailox](https://github.com/foisalislambd/mailox) stack you normally do not configure davbay by hand — mailox generates its environment and provisions users as mailboxes are created in the panel:

- **Provisioning:** mailox calls `POST /admin/principals` with the shared `DAVBAY_SERVICE_TOKEN` whenever a mailbox is created or its password changes; the call is idempotent and creates the default calendar and contacts collections.
- **Discovery:** mailox's autodiscover points clients at davbay's `/.well-known/caldav` and `/.well-known/carddav` endpoints, usually behind the same TLS reverse proxy as the panel.
- **Storage:** mailox sets `DATABASE_URL` to the shared PostgreSQL, which alone selects the production backend — no TOML file is needed.
- **Health:** mailox's watchdog polls `GET /health` (and `GET /admin/health` with the service token for backend detail).

## Security

- `#![forbid(unsafe_code)]`; unprivileged user in Docker.
- Argon2id password hashing; service token compared in constant time; admin API disabled entirely when no token is configured.
- Serve behind a TLS reverse proxy; never expose `/admin/*` or `/metrics` publicly.
- Keep `DAVBAY_SERVICE_TOKEN` and database credentials in environment/secret files, never in git.

## Documentation

Full guides live in [`docs/`](docs/README.md): [installation](docs/installation.md) · [configuration reference](docs/configuration-reference.md) · [protocols & API reference](docs/protocols-or-api-reference.md) · [integration with mailox](docs/integration-with-mailox.md) · [operations](docs/operations.md) · [troubleshooting](docs/troubleshooting.md) · [AI agent guide](docs/ai-agent-guide.md).

## Development

Requires Rust 1.82+ (see `rust-version` in `Cargo.toml`).

```bash
git clone https://github.com/foisalislambd/davbay.git
cd davbay
cargo build --release
cargo test --workspace --all-targets
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

`#![forbid(unsafe_code)]` is enforced. See [CONTRIBUTING.md](CONTRIBUTING.md).

## The mailox suite

Mailox is built as five focused, standalone Rust engines that work seamlessly together or independently:

| Engine | Crate | Role |
| :--- | :--- | :--- |
| **[mailox](https://github.com/foisalislambd/mailox)** | [`mailox`](https://crates.io/crates/mailox) | Control plane, Admin API & Web UI, Webmail, ACME TLS, Autodiscover, Watchdog, and Backup CLI |
| **[mxwire](https://github.com/foisalislambd/mxwire)** | [`mxwire`](https://crates.io/crates/mxwire) | Async SMTP / MTA server, submission, outbound queue, DKIM signing, and MTA-STS / DANE |
| **[mxshield](https://github.com/foisalislambd/mxshield)** | [`mxshield`](https://crates.io/crates/mxshield) | Anti-spam, SPF/DKIM/DMARC/ARC authentication, Bayes classifier, and MIME/macro security |
| **[dovecrate](https://github.com/foisalislambd/dovecrate)** | [`dovecrate`](https://crates.io/crates/dovecrate) | Mail store, IMAP4rev2/IMAPS, POP3/POP3S, LMTP, ManageSieve, JMAP, and Tantivy full-text search |
| **[davbay](https://github.com/foisalislambd/davbay)** | [`davbay`](https://crates.io/crates/davbay) | CalDAV, CardDAV, and WebDAV server for calendars, contacts, tasks, and iMIP scheduling |

## License

Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE) or
<https://www.apache.org/licenses/LICENSE-2.0>).
