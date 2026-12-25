# Installing davbay

davbay replaces SOGo / Radicale-style CalDAV+CardDAV groupware in a Mailcow-style stack in the [mailox](https://github.com/foisalislambd/mailox) suite, and also runs standalone. If you want the full mail server, install mailox itself — it deploys and configures davbay for you. This page is for running davbay on its own.

## Docker (recommended)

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

## Cargo

Available on [crates.io/crates/davbay](https://crates.io/crates/davbay) (Rust 1.82+):

```bash
cargo install davbay
davbay --help
```

## Build from source

```bash
git clone https://github.com/foisalislambd/davbay.git
cd davbay
cargo build --release --locked
./target/release/davbay --help
```

## Next steps

- Configure it: [configuration reference](configuration-reference.md)
- Check ports and contracts: [protocols & API reference](protocols-or-api-reference.md)
- Running inside mailox instead: [integration with mailox](integration-with-mailox.md)
