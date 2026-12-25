# davbay integration with mailox

In the full [mailox](https://github.com/foisalislambd/mailox) stack, mailox generates davbay's environment and provisions users — you do not configure it by hand.

- **Provisioning:** when a mailbox is created or its password changes in the panel, mailox calls `POST /admin/principals` with the shared `DAVBAY_SERVICE_TOKEN`; the call is idempotent and creates default calendar + contacts collections, so DAV login matches the mailbox account.
- **Discovery:** mailox autodiscover points clients at `/.well-known/caldav` / `/.well-known/carddav`, served behind the same TLS reverse proxy as the panel.
- **Webmail:** calendar/contacts views in the mailox webmail talk to davbay over HTTP inside the stack.
- **Storage:** mailox sets `DATABASE_URL` to the shared PostgreSQL (that alone selects the production backend).
- **Health:** the mailox watchdog polls `GET /health` / `GET /admin/health`.

Standalone: use the compose example or `[[principals]]` bootstrap users with any CalDAV/CardDAV client.

## The mailox suite

| Engine | Role |
| :--- | :--- |
| [mailox](https://github.com/foisalislambd/mailox) | Control plane: admin panel, webmail, provisioning, ACME TLS, watchdog, backup |
| [mxwire](https://github.com/foisalislambd/mxwire) | SMTP MTA: reception, submission, queue, DKIM signing, MTA-STS/DANE |
| [mxshield](https://github.com/foisalislambd/mxshield) | Anti-spam, SPF/DKIM/DMARC/ARC, Bayes, MIME/macro inspection |
| [dovecrate](https://github.com/foisalislambd/dovecrate) | Mail store: IMAP, POP3, LMTP, ManageSieve, JMAP, full-text search |
| [davbay](https://github.com/foisalislambd/davbay) | CalDAV, CardDAV, WebDAV: calendars, contacts, tasks |

See also: [protocols & API reference](protocols-or-api-reference.md) · [operations](operations.md)
