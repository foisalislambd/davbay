# Operating davbay

- **Health:** `curl http://localhost:8082/health`; detail (backend, principal count) at `GET /admin/health` with the service token. Docker healthcheck uses `/health`.
- **Metrics:** `GET /metrics` (Prometheus; service token required when configured). Keep private.
- **Logs:** stdout/stderr; `[logging] filter` and `format` (`pretty`/`json`).
- **State to back up:** the PostgreSQL database (principals, collections, calendar/contact objects). In-memory backend is development-only.
- **Schema:** migrations are embedded; `davbay migration` prints the SQL for review.
- **Provisioning check:** re-POST an existing username — `200` with `"created": false` confirms idempotency without changing data (omit `password` to avoid resetting it).

See also: [troubleshooting](troubleshooting.md) · [configuration reference](configuration-reference.md)
