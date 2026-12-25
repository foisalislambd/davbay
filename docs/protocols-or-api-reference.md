# davbay protocols & API reference

## Ports

| Port / path | Protocol | Exposure |
| :--- | :--- | :--- |
| `8082` | HTTP CalDAV/CardDAV/WebDAV | Behind your TLS reverse proxy |
| `/.well-known/caldav`, `/.well-known/carddav` | Discovery (301 → `/dav/`) | Public via proxy |
| `GET /health` | Liveness | Private |
| `POST /admin/principals`, `GET /admin/health` | Service-token provisioning | Private only |
| `GET /metrics` | Prometheus (service token when configured) | Private only |

## DAV surface

- CalDAV, CardDAV and WebDAV under `base_path` (default `/dav`); discovery via `/.well-known/caldav` and `/.well-known/carddav` (301 → `/dav/`).
- `sync-collection` incremental sync, ETags/conditional requests, ACLs, iCalendar/vCard validation, RRULE expansion, scheduling/iMIP hooks.
- Authentication: HTTP Basic (Argon2id-verified) or configured static bearer tokens.

## Provisioning / admin API (service token)

Set `DAVBAY_SERVICE_TOKEN` (or `SERVICE_TOKEN`) to a strong random secret. It guards the admin API with a constant-time Bearer check; without it the admin API is disabled (404) and `/metrics` is unauthenticated, so bind privately in that case.

```bash
# Create (or idempotently update) a principal with default calendar +
# contacts collections. Password stored only as Argon2id hash;
# a pre-computed "password_hash" ($argon2...) is also accepted.
curl -X POST http://localhost:8082/admin/principals \
  -H "Authorization: Bearer $DAVBAY_SERVICE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","email":"alice@example.com","display_name":"Alice","password":"strong-passphrase"}'

curl http://localhost:8082/admin/health -H "Authorization: Bearer $DAVBAY_SERVICE_TOKEN"
curl -I http://localhost:8082/.well-known/caldav   # 301 -> /dav/
```

Re-posting the same username returns `200` with `"created": false` and updates display name/email/password when supplied. A principal whose account authenticates but has no DAV row yet is auto-provisioned with default collections on first login.

| Endpoint | Purpose |
| :--- | :--- |
| `GET /health` | Liveness |
| `POST /admin/principals` | Idempotent principal provisioning (service token) |
| `GET /admin/health` | Backend + principal count (service token) |
| `GET /metrics` | Prometheus metrics (service token required when configured) |

## CLI

```bash
davbay --config davbay.toml serve --bind 0.0.0.0:8082
davbay hash-password "strong-passphrase"
davbay --config davbay.toml principal create --username alice --email alice@example.com --display-name "Alice" --password "strong-passphrase"
davbay migration    # print the embedded PostgreSQL SQL migration
```

See also: [configuration reference](configuration-reference.md) · [integration with mailox](integration-with-mailox.md)
