use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

use davbay::server::{
    build_router, hash_password_argon2id, AppState, CompositeAuthBackend, PgAuthBackend,
    ServerConfig, StaticAuthenticator,
};
use davbay::store::{
    DavStore, InMemoryDavStore, NewPrincipal, PgDavStore, StoreError, INITIAL_MIGRATION_SQL,
    SECOND_MIGRATION_SQL,
};

use davbay::config::{AppConfig, BootstrapPrincipal};

/// `davbay` — standalone CalDAV, CardDAV, and WebDAV Sync server for the Mailox suite.
#[derive(Debug, Parser)]
#[command(name = "davbay", version, about)]
struct Cli {
    /// Path to a TOML configuration file.
    #[arg(short, long, env = "DAVBAY_CONFIG")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the HTTP CalDAV/CardDAV server.
    Serve {
        /// Override the bind address from configuration (e.g. `0.0.0.0:8080`).
        #[arg(long, env = "DAVBAY_BIND")]
        bind: Option<String>,
    },
    /// Manage user principals.
    Principal {
        #[command(subcommand)]
        action: PrincipalAction,
    },
    /// Print the embedded PostgreSQL SQL migration to stdout.
    Migration,
    /// Hash a password with Argon2id for use in `davbay.toml`.
    HashPassword {
        /// Plaintext password to hash.
        password: String,
    },
}

#[derive(Debug, Subcommand)]
enum PrincipalAction {
    /// Provision a principal with default calendar and contacts collections.
    /// Honours `--config` / `DATABASE_URL`: with the postgres backend the
    /// principal (and Argon2id password hash) is persisted; with the memory
    /// backend it is ephemeral and a warning is printed. Idempotent.
    Create {
        #[arg(long)]
        username: String,
        #[arg(long)]
        email: Option<String>,
        #[arg(long)]
        display_name: Option<String>,
        /// Plaintext password, stored only as an Argon2id hash.
        #[arg(long, env = "DAVBAY_PRINCIPAL_PASSWORD")]
        password: Option<String>,
        /// Pre-computed Argon2id PHC hash (alternative to --password).
        #[arg(long)]
        password_hash: Option<String>,
    },
}

fn init_tracing(filter: &str, format: &str) {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(filter));
    if format.eq_ignore_ascii_case("json") {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(env_filter).init();
    }
}

async fn bootstrap_principals<S: DavStore>(
    store: &S,
    principals: &[BootstrapPrincipal],
    mut auth: StaticAuthenticator,
) -> Result<StaticAuthenticator> {
    for p in principals {
        let existing = store.get_principal_by_username(&p.username).await;
        if matches!(existing, Err(StoreError::NotFound)) {
            if p.create_defaults {
                store
                    .provision_principal_with_defaults(&p.username, &p.display_name, &p.email)
                    .await
                    .with_context(|| format!("failed to provision principal {}", p.username))?;
            } else {
                store
                    .create_principal(NewPrincipal {
                        username: p.username.clone(),
                        display_name: p.display_name.clone(),
                        email: p.email.clone(),
                    })
                    .await
                    .with_context(|| format!("failed to create principal {}", p.username))?;
            }
            info!(username = %p.username, "provisioned bootstrap principal");
        }
        // Persist the bootstrap password as an Argon2id hash in the store
        // (dav_principals.password_hash on Postgres) so removing the TOML
        // entry later does not lock the user out. TOML is authoritative:
        // changing the password there updates the stored hash on startup.
        let phc = if p.password.starts_with("$argon2") {
            p.password.clone()
        } else {
            hash_password_argon2id(&p.password)?
        };
        if let Err(e) = store.set_principal_password_hash(&p.username, &phc).await {
            tracing::warn!(username = %p.username, error = %e, "could not persist bootstrap password hash");
        }
        auth = auth.with_user(p.username.clone(), p.password.clone());
    }
    Ok(auth)
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let cfg = AppConfig::load(cli.config.as_deref())?;
    init_tracing(&cfg.logging.filter, &cfg.logging.format);

    match cli.command {
        Commands::Serve { bind } => {
            let bind_addr = bind.unwrap_or_else(|| cfg.server.bind.clone());
            let mut auth = StaticAuthenticator::new();
            for (token, user) in &cfg.auth.bearer_tokens {
                auth = auth.with_bearer_token(token.clone(), user.clone());
            }

            let server_cfg = ServerConfig {
                base_path: cfg.server.base_path.clone(),
                realm: cfg.auth.realm.clone(),
                max_body_bytes: cfg.server.max_body_bytes,
                request_timeout: Duration::from_secs(cfg.server.request_timeout_secs),
                service_token: cfg.auth.service_token.clone(),
                backend: cfg.storage.backend.clone(),
                auto_provision: true,
            };
            if server_cfg
                .service_token
                .as_deref()
                .is_none_or(|t| t.trim().is_empty())
            {
                tracing::warn!(
                    "no DAVBAY_SERVICE_TOKEN/SERVICE_TOKEN set: /admin/* disabled and /metrics unauthenticated (bind privately)"
                );
            }

            let listener = TcpListener::bind(&bind_addr)
                .await
                .with_context(|| format!("failed to bind {bind_addr}"))?;

            if cfg.storage.backend == "postgres" {
                let db_url = cfg
                    .storage
                    .database_url
                    .as_deref()
                    .context("storage.database_url is required for postgres backend")?;
                let store = PgDavStore::connect(db_url, cfg.storage.max_connections)
                    .await
                    .context("failed to connect to PostgreSQL")?;
                store
                    .migrate()
                    .await
                    .context("failed to run PostgreSQL migrations")?;
                let static_auth = bootstrap_principals(&store, &cfg.principals, auth).await?;
                let mut pg_auth = PgAuthBackend::new(store.pool().clone());
                if let Some(mailox_url) = cfg
                    .auth
                    .mailox_database_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|u| !u.is_empty())
                {
                    // Lazy pool: davbay must still start (principal auth)
                    // if the mailox database is briefly unreachable.
                    match sqlx::postgres::PgPoolOptions::new()
                        .max_connections(4)
                        .connect_lazy(mailox_url)
                    {
                        Ok(mailox_pool) => {
                            pg_auth = pg_auth.with_mailox_pool(mailox_pool);
                            info!("mailbox/app-password auth via mailox database enabled");
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "invalid DAVBAY_MAILOX_DATABASE_URL; mailbox/app-password auth disabled");
                        }
                    }
                }
                let combined_auth = CompositeAuthBackend::new(pg_auth, static_auth);
                let router = build_router(AppState::new(store, combined_auth, server_cfg));
                info!(addr = %bind_addr, backend = "postgres", "davbay listening");
                axum::serve(listener, router)
                    .with_graceful_shutdown(shutdown_signal())
                    .await?;
            } else {
                let store = InMemoryDavStore::new();
                let auth = bootstrap_principals(&store, &cfg.principals, auth).await?;
                let router = build_router(AppState::new(store, auth, server_cfg));
                info!(addr = %bind_addr, backend = "memory", "davbay listening");
                axum::serve(listener, router)
                    .with_graceful_shutdown(shutdown_signal())
                    .await?;
            }
        }
        Commands::Principal {
            action:
                PrincipalAction::Create {
                    username,
                    email,
                    display_name,
                    password,
                    password_hash,
                },
        } => {
            async fn provision<S: DavStore>(
                store: &S,
                username: &str,
                display: &str,
                email: &str,
                phc: Option<&str>,
            ) -> Result<davbay::store::Principal> {
                let principal = match store.get_principal_by_username(username).await {
                    Ok(existing) => {
                        let updated = store
                            .update_principal(username, display, email)
                            .await
                            .unwrap_or(existing);
                        store.ensure_default_collections(&updated).await?;
                        updated
                    }
                    Err(StoreError::NotFound) => {
                        store
                            .provision_principal_with_defaults(username, display, email)
                            .await?
                    }
                    Err(e) => return Err(e.into()),
                };
                if let Some(hash) = phc {
                    store.set_principal_password_hash(username, hash).await?;
                }
                Ok(principal)
            }
            let display = display_name.unwrap_or_else(|| username.clone());
            let email = email.unwrap_or_else(|| {
                if username.contains('@') {
                    username.clone()
                } else {
                    format!("{username}@{}", cfg.auth.realm)
                }
            });
            let phc = match (password, password_hash) {
                (Some(pw), _) => Some(hash_password_argon2id(&pw)?),
                (None, Some(hash)) if hash.starts_with("$argon2") => Some(hash),
                (None, Some(_)) => {
                    anyhow::bail!("--password-hash must be an Argon2 PHC string ($argon2...)")
                }
                (None, None) => None,
            };
            let base = cfg.server.base_path.trim_end_matches('/');
            if cfg.storage.backend == "postgres" {
                let db_url = cfg.storage.database_url.as_deref().context(
                    "storage.database_url / DATABASE_URL is required for postgres backend",
                )?;
                let store = PgDavStore::connect(db_url, cfg.storage.max_connections)
                    .await
                    .context("failed to connect to PostgreSQL")?;
                store.migrate().await.context("failed to run migrations")?;
                let created =
                    provision(&store, &username, &display, &email, phc.as_deref()).await?;
                println!(
                    "Principal provisioned (postgres): id={} username={} email={} (default calendar: {base}/calendars/{}/default/, contacts: {base}/addressbooks/{}/contacts/)",
                    created.id, created.username, created.email, created.username, created.username
                );
            } else {
                eprintln!(
                    "warning: storage backend is 'memory' (no DATABASE_URL): principal is ephemeral and will not persist or be visible to a running server"
                );
                let store = InMemoryDavStore::new();
                let created =
                    provision(&store, &username, &display, &email, phc.as_deref()).await?;
                println!(
                    "Principal provisioned (memory, ephemeral): id={} username={} email={} (default calendar: {base}/calendars/{}/default/, contacts: {base}/addressbooks/{}/contacts/)",
                    created.id, created.username, created.email, created.username, created.username
                );
            }
        }
        Commands::Migration => {
            print!(
                "{INITIAL_MIGRATION_SQL}
{SECOND_MIGRATION_SQL}"
            );
        }
        Commands::HashPassword { password } => {
            let hash = hash_password_argon2id(&password)?;
            println!("{hash}");
        }
    }

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    info!("received shutdown signal, stopping davbay gracefully");
}
