# davbay configuration reference

Configuration file: davbay.toml (`--config` flag or `DAVBAY_CONFIG` env; start from `davbay.example.toml`) — or pure environment configuration.

| Key | Default (example) | Meaning |
| :--- | :--- | :--- |
| `[server] bind` | `127.0.0.1:8080` in example; Docker uses `0.0.0.0:8082` | HTTP/DAV listener |
| `[server] base_path` | `/dav` | Public base path for DAV endpoints (used in .well-known redirects) |
| `[server] max_body_bytes` | `10485760` (10 MiB) | Largest request body |
| `[server] request_timeout_secs` | `30` | Per-request timeout |
| `[logging] filter` / `format` | `info,davbay_server=debug` / `pretty` | Tracing filter; format `pretty` or `json` |
| `[storage] backend` | `memory` | `memory` (dev) or `postgres` (production) |
| `[storage] database_url` | unset | PostgreSQL URI; setting env `DATABASE_URL` implies `postgres` unless `DAVBAY_BACKEND=memory` |
| `[storage] max_connections` | `16` | PostgreSQL pool size |
| `[auth] realm` | `davbay` | HTTP Basic realm |
| `[auth] service_token` | unset | Guards admin API + metrics; prefer env `DAVBAY_SERVICE_TOKEN`. Without it the admin API is disabled (404) and `/metrics` is unauthenticated |
| `[auth.bearer_tokens]` | unset | Optional static bearer token → username map (automation/tests) |
| `[[principals]] username/display_name/email/password/create_defaults` | example `alice` | Bootstrap users created on startup; password may be plaintext or an Argon2id hash (`davbay hash-password`). On PostgreSQL the hash persists, so removing the entry does not lock the user out |

Environment overrides (win over TOML): `DATABASE_URL` / `DAVBAY_DATABASE_URL`, `DAVBAY_BACKEND`, `DAVBAY_BIND` / `BIND`, `DAVBAY_BASE_PATH`, `DAVBAY_REALM`, `DAVBAY_SERVICE_TOKEN` / `SERVICE_TOKEN`, `DAVBAY_CONFIG`.

See also: [installation](installation.md) · [troubleshooting](troubleshooting.md)
