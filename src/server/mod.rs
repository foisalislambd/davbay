//! Async Axum HTTP/WebDAV server implementing CalDAV (RFC 4791),
//! CardDAV (RFC 6352), WebDAV (RFC 4918), Sync Collection (RFC 6578),
//! WebDAV ACL (RFC 3744), and CalDAV Scheduling (RFC 6638).

pub mod auth;
pub mod error;
pub mod handlers;
pub mod imip;
pub mod metrics;
pub mod props;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::Router;
use tracing::Instrument;

use crate::store::DavStore;

pub use auth::{
    constant_time_eq, hash_bearer_token, hash_password_argon2id, verify_password_argon2id,
    Argon2Authenticator, AuthCredentials, AuthError, Authenticator, CompositeAuthBackend,
    DavAuthBackend, PgAuthBackend, StaticAuthenticator,
};
pub use error::ServerError;
pub use imip::{ImipMailer, ImipMessage, NoopImipMailer, RecordingImipMailer, WebhookImipMailer};
pub use metrics::DavMetrics;

/// Configuration options for the HTTP/WebDAV server.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Public WebDAV base path (default `"/dav"`).
    pub base_path: String,
    /// HTTP Basic authentication realm (default `"davbay"`).
    pub realm: String,
    /// Maximum HTTP request body size in bytes (default 10 MiB).
    pub max_body_bytes: usize,
    /// Per-request processing timeout (default 30 seconds).
    pub request_timeout: Duration,
    /// Shared secret guarding `POST /admin/principals`, `GET /admin/health`,
    /// and (when set) `/metrics`. `None`/empty disables the admin API (404).
    /// Set via `DAVBAY_SERVICE_TOKEN` / `SERVICE_TOKEN`; never commit it.
    pub service_token: Option<String>,
    /// Storage backend label reported by `GET /admin/health`
    /// (`"postgres"` or `"memory"`).
    pub backend: String,
    /// Auto-provision a principal (with default collections) on the first
    /// successful authentication when no principal row exists yet.
    pub auto_provision: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            base_path: "/dav".into(),
            realm: "davbay".into(),
            max_body_bytes: 10 * 1024 * 1024,
            request_timeout: Duration::from_secs(30),
            service_token: None,
            backend: "memory".into(),
            auto_provision: true,
        }
    }
}

/// Shared application state injected into Axum handlers.
#[derive(Debug)]
pub struct AppState<S, A> {
    pub store: S,
    pub auth: A,
    pub config: ServerConfig,
    pub imip: Arc<dyn ImipMailer>,
    pub metrics: Arc<DavMetrics>,
}

impl<S, A> AppState<S, A> {
    /// Create a new `AppState` wrapped in an `Arc` with the default `NoopImipMailer`.
    pub fn new(store: S, auth: A, config: ServerConfig) -> Arc<Self> {
        Arc::new(Self {
            store,
            auth,
            config,
            imip: Arc::new(NoopImipMailer),
            metrics: Arc::new(DavMetrics::new()),
        })
    }

    /// Create a new `AppState` with a custom RFC 6047 `ImipMailer` for external attendees.
    pub fn with_imip_mailer(
        store: S,
        auth: A,
        config: ServerConfig,
        imip: Arc<dyn ImipMailer>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store,
            auth,
            config,
            imip,
            metrics: Arc::new(DavMetrics::new()),
        })
    }
}

async fn trace_and_timeout<S, A>(
    State(state): State<Arc<AppState<S, A>>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let timeout = state.config.request_timeout;
    let span = tracing::info_span!("dav_request", %method, %path);

    async move {
        let resp = if let Ok(resp) = tokio::time::timeout(timeout, next.run(req)).await {
            tracing::info!(status = resp.status().as_u16(), "request completed");
            resp
        } else {
            tracing::warn!(timeout_ms = timeout.as_millis(), "request timed out");
            (StatusCode::GATEWAY_TIMEOUT, "request timeout").into_response()
        };
        state
            .metrics
            .record_http_request(method.as_str(), resp.status().as_u16());
        resp
    }
    .instrument(span)
    .await
}

/// Build the complete Axum `Router` with `.well-known` discovery, health check,
/// CalDAV/CardDAV endpoints, RFC 6638 scheduling inbox/outbox, tracing spans,
/// request timeouts, and body size limits.
pub fn build_router<S, A>(state: Arc<AppState<S, A>>) -> Router
where
    S: DavStore + 'static,
    A: DavAuthBackend + 'static,
{
    let limit = state.config.max_body_bytes;
    let base = state.config.base_path.trim_end_matches('/').to_owned();
    let base_slash = format!("{base}/");

    Router::new()
        .route("/health", get(handlers::healthz))
        .route("/healthz", get(handlers::healthz))
        .route("/metrics", get(handlers::metrics::<S, A>))
        .route(
            "/admin/principals",
            post(handlers::admin_create_principal::<S, A>),
        )
        .route("/admin/health", get(handlers::admin_health::<S, A>))
        .route(
            "/.well-known/caldav",
            any(handlers::well_known_redirect::<S, A>),
        )
        .route(
            "/.well-known/carddav",
            any(handlers::well_known_redirect::<S, A>),
        )
        .route(&base, any(handlers::dav_root::<S, A>))
        .route(&base_slash, any(handlers::dav_root::<S, A>))
        .route(
            &format!("{base}/principals"),
            any(handlers::principals_collection::<S, A>),
        )
        .route(
            &format!("{base}/principals/"),
            any(handlers::principals_collection::<S, A>),
        )
        .route(
            &format!("{base}/principals/{{username}}"),
            any(handlers::principal_resource::<S, A>),
        )
        .route(
            &format!("{base}/principals/{{username}}/calendar-proxy-read"),
            any(handlers::calendar_proxy_read::<S, A>),
        )
        .route(
            &format!("{base}/principals/{{username}}/calendar-proxy-read/"),
            any(handlers::calendar_proxy_read::<S, A>),
        )
        .route(
            &format!("{base}/principals/{{username}}/calendar-proxy-write"),
            any(handlers::calendar_proxy_write::<S, A>),
        )
        .route(
            &format!("{base}/principals/{{username}}/calendar-proxy-write/"),
            any(handlers::calendar_proxy_write::<S, A>),
        )
        .route(
            &format!("{base}/principals/{{username}}/"),
            any(handlers::principal_resource::<S, A>),
        )
        .route(
            &format!("{base}/principals/{{username}}/inbox"),
            any(handlers::schedule_inbox::<S, A>),
        )
        .route(
            &format!("{base}/principals/{{username}}/inbox/"),
            any(handlers::schedule_inbox::<S, A>),
        )
        .route(
            &format!("{base}/principals/{{username}}/inbox/{{msg_id}}"),
            any(handlers::schedule_inbox_item::<S, A>),
        )
        .route(
            &format!("{base}/principals/{{username}}/outbox"),
            any(handlers::schedule_outbox::<S, A>),
        )
        .route(
            &format!("{base}/principals/{{username}}/outbox/"),
            any(handlers::schedule_outbox::<S, A>),
        )
        .route(
            &format!("{base}/calendars/{{username}}"),
            any(handlers::calendar_home::<S, A>),
        )
        .route(
            &format!("{base}/calendars/{{username}}/"),
            any(handlers::calendar_home::<S, A>),
        )
        .route(
            &format!("{base}/calendars/{{username}}/{{slug}}"),
            any(handlers::calendar_collection::<S, A>),
        )
        .route(
            &format!("{base}/calendars/{{username}}/{{slug}}/"),
            any(handlers::calendar_collection::<S, A>),
        )
        .route(
            &format!("{base}/calendars/{{username}}/{{slug}}/{{object}}"),
            any(handlers::calendar_object::<S, A>),
        )
        .route(
            &format!("{base}/addressbooks/{{username}}"),
            any(handlers::addressbook_home::<S, A>),
        )
        .route(
            &format!("{base}/addressbooks/{{username}}/"),
            any(handlers::addressbook_home::<S, A>),
        )
        .route(
            &format!("{base}/addressbooks/{{username}}/{{slug}}"),
            any(handlers::addressbook_collection::<S, A>),
        )
        .route(
            &format!("{base}/addressbooks/{{username}}/{{slug}}/"),
            any(handlers::addressbook_collection::<S, A>),
        )
        .route(
            &format!("{base}/addressbooks/{{username}}/{{slug}}/{{object}}"),
            any(handlers::addressbook_object::<S, A>),
        )
        .layer(DefaultBodyLimit::max(limit))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            trace_and_timeout::<S, A>,
        ))
        .with_state(state)
}
