# davbay — AI agent guide

Exact, copy-pasteable instructions for an AI agent (or a human in a hurry) deploying, configuring and verifying davbay v0.2.1. davbay is the Rust CalDAV, CardDAV and WebDAV server of the [mailox](https://github.com/foisalislambd/mailox) suite; it replaces SOGo / Radicale-style CalDAV+CardDAV groupware in a Mailcow-style stack.

## Rules

- Prefer the Docker image `ghcr.io/foisalislambd/davbay:latest`. Do not invent config keys — the full list is in [configuration-reference.md](configuration-reference.md).
- Never commit secrets (database URLs, tokens, passwords, private keys). Pass them via environment or a `0600` config file.
- Keep private ports private (see the port table in [protocols-or-api-reference.md](protocols-or-api-reference.md)).
- If the user runs the full mailox stack, do not hand-edit davbay's config — mailox generates it; change settings in the mailox panel instead. See [integration-with-mailox.md](integration-with-mailox.md).

## Deploy (standalone, Docker)

Production (PostgreSQL + provisioning) via the bundled compose example:

```bash
cp docker-compose.example.yml docker-compose.yml
# create .env with POSTGRES_PASSWORD and DAVBAY_SERVICE_TOKEN (never commit it)
docker compose up -d
curl http://localhost:8082/health
```

Or run the image directly with environment configuration (no TOML needed; `DATABASE_URL` alone selects the PostgreSQL backend):

```bash
docker run -d --name davbay -p 8082:8082 \
  -e DATABASE_URL=postgres://davbay:secret@db:5432/davbay \
  -e DAVBAY_BIND=0.0.0.0:8082 \
  -e DAVBAY_SERVICE_TOKEN=<strong-random-secret> \
  ghcr.io/foisalislambd/davbay:latest serve
```

Without `DATABASE_URL` davbay runs on the in-memory backend (development only: data and principals vanish on restart, and DAV requests return 401 until a principal exists). Put davbay behind your TLS reverse proxy; do not expose `/admin/*` or `/metrics` to the internet.

## Configure

Configuration file: davbay.toml (`--config` flag or `DAVBAY_CONFIG` env; start from `davbay.example.toml`) — or pure environment configuration. Every key, default and environment variable: [configuration-reference.md](configuration-reference.md).

## Verify

```bash
curl -fsS http://localhost:8082/health
curl -I http://localhost:8082/.well-known/caldav
curl -fsS http://localhost:8082/admin/health -H "Authorization: Bearer $DAVBAY_SERVICE_TOKEN"
```

A healthy deployment passes every command above with exit code 0. If one fails, match the symptom in [troubleshooting.md](troubleshooting.md) before changing config.

## Operate

Health, metrics, logs and backup: [operations.md](operations.md).
