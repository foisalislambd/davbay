# Troubleshooting davbay

| Symptom | Likely cause / fix |
| :--- | :--- |
| DAV requests return 401 for everyone | In-memory backend with no principals (no `DATABASE_URL`, no `[[principals]]`), or data lost on restart — use PostgreSQL |
| `/admin/principals` returns 404 | `DAVBAY_SERVICE_TOKEN` not set — admin API is disabled without it |
| Admin API returns 401 | Bearer token mismatch between caller (mailox) and davbay |
| Client cannot discover account | `/.well-known/caldav` not reachable through the proxy, or `base_path` changed without updating proxy rules |
| Password change in panel not reflected | Provisioning call failed (check token/backend) — re-POST the principal; it is idempotent |
| Large calendar import fails | Body over `[server] max_body_bytes` (10 MiB default) or `request_timeout_secs` |

Still stuck? Check the logs first, then the [configuration reference](configuration-reference.md) for the exact key names — a typo'd key is the most common cause of "my setting does nothing".
