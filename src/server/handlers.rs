use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use uuid::Uuid;

use crate::ical::{build_free_busy_calendar, parse_ical_datetime, ComponentKind, ICalendar};
use crate::store::{
    compute_schedule_tag, format_sync_token, parse_sync_token, AclEntry, AclPrivilege,
    CollectionKind, CollectionPatch, DavStore, LockScope, NewCollection, NewLock, NewObject,
    NewScheduleMessage, Principal, PutCondition, PutOutcome, ScheduleBoxKind,
};
use crate::vcard::{CardFilter, FilterTest, MatchType, ParamFilter, PropFilter, TextMatch, VCard};
use crate::xml::{
    parse_acl, parse_lockinfo, parse_mkcalendar, parse_mkcol, parse_propfind, parse_proppatch,
    parse_report, serialize_lock_prop, serialize_principal_search_property_set, AceXml,
    ActiveLockXml, DavResponse, Multistatus, PropStat, PropUpdate, PropValue, PropfindRequest,
    ReportRequest, ScheduleRecipientResponse, ScheduleResponse, XmlAcePrincipal, XmlFilterTest,
    XmlLockScope, XmlMatchType, XmlPropFilter, NS_APPLE_ICAL, NS_CALDAV, NS_CARDDAV, NS_DAV,
};
use chrono::{Duration as ChronoDuration, Utc};

use crate::server::auth::{
    constant_time_eq, hash_password_argon2id, parse_authorization_header, AuthCredentials,
    DavAuthBackend,
};
use crate::server::error::ServerError;
use crate::server::imip::ImipMessage;
use crate::server::props;
use crate::server::AppState;
use crate::store::StoreError;

const DAV_CAPABILITIES: &str =
    "1, 2, 3, calendar-access, addressbook, calendar-auto-schedule, calendar-proxy, access-control, sync-collection, extended-mkcol";
const DAV_ALLOW_METHODS: &str =
    "OPTIONS, GET, HEAD, PUT, POST, DELETE, PROPFIND, PROPPATCH, REPORT, MKCALENDAR, MKCOL, COPY, MOVE, LOCK, UNLOCK, ACL";

/// Simple health check endpoint (`/health` and `/healthz`).
pub async fn healthz() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "service": "davbay"
    }))
}

/// Check the configured service token against `Authorization: Bearer <token>`
/// or `X-Service-Token: <token>` using a constant-time comparison.
/// Returns `Ok(())` only when a non-empty token is configured and matches;
/// `Err(404)` when the admin API is disabled, `Err(401)` on mismatch.
/// True only when a non-empty service token is configured and the
/// request presents it via `X-Service-Token` or `Authorization: Bearer`.
fn service_token_valid<S, A>(state: &AppState<S, A>, headers: &HeaderMap) -> bool {
    let Some(expected) = state
        .config
        .service_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    else {
        return false;
    };
    let presented = headers
        .get("x-service-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .or_else(|| match parse_authorization_header(headers) {
            Some(AuthCredentials::Bearer { token }) => Some(token),
            _ => None,
        });
    matches!(presented, Some(token) if constant_time_eq(token.as_bytes(), expected.as_bytes()))
}

fn check_service_token<S, A>(state: &AppState<S, A>, headers: &HeaderMap) -> Result<(), Response> {
    if state
        .config
        .service_token
        .as_deref()
        .is_none_or(|t| t.trim().is_empty())
    {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": "admin api disabled"})),
        )
            .into_response());
    }
    if service_token_valid(state, headers) {
        Ok(())
    } else {
        state.metrics.inc_auth_failures();
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid or missing service token"})),
        )
            .into_response();
        resp.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        Err(resp)
    }
}

/// Prometheus `/metrics` endpoint. When a service token is configured it is
/// required here too; without one, bind davbay to a private interface only.
pub async fn metrics<S, A>(
    State(state): State<Arc<AppState<S, A>>>,
    headers: HeaderMap,
) -> Response {
    if state
        .config
        .service_token
        .as_deref()
        .is_some_and(|t| !t.trim().is_empty())
    {
        if let Err(resp) = check_service_token(&state, &headers) {
            return resp;
        }
    }
    let body = state.metrics.render_prometheus();
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

/// RFC 6764 `.well-known/caldav` and `.well-known/carddav` permanent discovery redirect.
pub async fn well_known_redirect<S, A>(State(state): State<Arc<AppState<S, A>>>) -> Response {
    let target = format!("{}/", state.config.base_path.trim_end_matches('/'));
    let mut resp = StatusCode::MOVED_PERMANENTLY.into_response();
    if let Ok(val) = HeaderValue::from_str(&target) {
        resp.headers_mut().insert(header::LOCATION, val);
    }
    resp
}

fn options_response() -> Response {
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut()
        .insert("DAV", HeaderValue::from_static(DAV_CAPABILITIES));
    resp.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static(DAV_ALLOW_METHODS));
    resp
}

fn multistatus_response(ms: &Multistatus) -> Result<Response, ServerError> {
    let xml = ms.to_xml()?;
    let mut resp = (StatusCode::MULTI_STATUS, xml).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    resp.headers_mut()
        .insert("DAV", HeaderValue::from_static(DAV_CAPABILITIES));
    Ok(resp)
}

fn parse_depth(headers: &HeaderMap) -> u8 {
    match headers
        .get("Depth")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        Some("0") => 0,
        _ => 1,
    }
}

async fn authenticate_principal<S: DavStore, A: DavAuthBackend>(
    state: &AppState<S, A>,
    headers: &HeaderMap,
) -> Result<Principal, ServerError> {
    // Trusted service impersonation (mailox webmail proxy): the panel
    // has already authenticated the mailbox session, so it forwards
    // DAV calls with the shared service token plus the principal it
    // acts for. The public edge proxy strips both headers from client
    // requests; without the exact token this path never triggers.
    if let Some(username) = headers
        .get("x-davbay-principal")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty() && !v.contains('/') && !v.contains(".."))
    {
        if service_token_valid(state, headers) {
            return match state.store.get_principal_by_username(&username).await {
                Ok(principal) => {
                    let _ = state.store.ensure_default_collections(&principal).await;
                    Ok(principal)
                }
                Err(StoreError::NotFound) if state.config.auto_provision => {
                    let email = if username.contains('@') {
                        username.clone()
                    } else {
                        format!("{username}@{}", state.config.realm)
                    };
                    match state
                        .store
                        .provision_principal_with_defaults(&username, &username, &email)
                        .await
                    {
                        Ok(principal) => Ok(principal),
                        Err(StoreError::AlreadyExists) => state
                            .store
                            .get_principal_by_username(&username)
                            .await
                            .map_err(ServerError::from),
                        Err(e) => Err(ServerError::from(e)),
                    }
                }
                Err(e) => Err(ServerError::from(e)),
            };
        }
        state.metrics.inc_auth_failures();
        return Err(ServerError::Unauthorized {
            realm: state.config.realm.clone(),
        });
    }
    let Some(creds) = parse_authorization_header(headers) else {
        state.metrics.inc_auth_failures();
        return Err(ServerError::Unauthorized {
            realm: state.config.realm.clone(),
        });
    };
    let Some(username) = state.auth.authenticate(creds.clone()).await? else {
        state.metrics.inc_auth_failures();
        return Err(ServerError::Unauthorized {
            realm: state.config.realm.clone(),
        });
    };
    match state.store.get_principal_by_username(&username).await {
        Ok(principal) => Ok(principal),
        Err(StoreError::NotFound) if state.config.auto_provision => {
            // First successful login for an account the panel never
            // provisioned: create the principal + default collections
            // instead of locking the user out with 401 forever.
            let email = if username.contains('@') {
                username.clone()
            } else {
                format!("{username}@{}", state.config.realm)
            };
            let provisioned = state
                .store
                .provision_principal_with_defaults(&username, &username, &email)
                .await;
            let principal = match provisioned {
                Ok(p) => p,
                // Lost a race with a concurrent first login / provisioning.
                Err(StoreError::AlreadyExists) => {
                    let p = state
                        .store
                        .get_principal_by_username(&username)
                        .await
                        .map_err(ServerError::from)?;
                    state.store.ensure_default_collections(&p).await?;
                    p
                }
                Err(e) => return Err(ServerError::from(e)),
            };
            // Persist the just-verified Basic password as an Argon2id hash
            // so later logins work from the database alone.
            if let AuthCredentials::Basic { password, .. } = &creds {
                if let Ok(phc) = hash_password_argon2id(password) {
                    let _ = state
                        .store
                        .set_principal_password_hash(&username, &phc)
                        .await;
                }
            }
            tracing::info!(username = %username, "auto-provisioned principal on first login");
            Ok(principal)
        }
        Err(_) => {
            state.metrics.inc_auth_failures();
            Err(ServerError::Unauthorized {
                realm: state.config.realm.clone(),
            })
        }
    }
}

/// `GET /admin/health` — service-token guarded detail health (backend,
/// principal count, whether the admin API is enabled).
pub async fn admin_health<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_service_token(&state, &headers) {
        return resp;
    }
    let principals = state.store.list_principals().await.map(|p| p.len()).ok();
    Json(json!({
        "status": "ok",
        "service": "davbay",
        "backend": state.config.backend,
        "base_path": state.config.base_path,
        "principals": principals,
    }))
    .into_response()
}

/// `POST /admin/principals` — service-token guarded, idempotent principal
/// provisioning for the mailox panel. Body (JSON): `username` (required),
/// `email`, `display_name`, and `password` (plaintext, hashed with Argon2id)
/// or `password_hash` (pre-computed `$argon2...` PHC). Creating requires a
/// password/hash; re-posting an existing username returns it (200) and
/// updates display name/email/password when supplied. Default calendar and
/// contacts collections are ensured either way.
pub async fn admin_create_principal<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_service_token(&state, &headers) {
        return resp;
    }
    let bad = |msg: &str| (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))).into_response();
    let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&body) else {
        return bad("request body must be a JSON object");
    };
    let field = |name: &str| {
        payload
            .get(name)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    };
    let Some(username) = field("username") else {
        return bad("username is required");
    };
    if username.contains('/') || username.contains("..") || username.contains('\0') {
        return bad("username contains illegal characters");
    }
    let email = field("email").unwrap_or_else(|| {
        if username.contains('@') {
            username.clone()
        } else {
            format!("{username}@{}", state.config.realm)
        }
    });
    let display_name = field("display_name").unwrap_or_else(|| username.clone());
    let phc = match (field("password"), field("password_hash")) {
        (Some(password), _) => match hash_password_argon2id(&password) {
            Ok(h) => Some(h),
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": e.to_string()})),
                )
                    .into_response()
            }
        },
        (None, Some(hash)) if hash.starts_with("$argon2") => Some(hash),
        (None, Some(_)) => return bad("password_hash must be an Argon2 PHC string ($argon2...)"),
        (None, None) => None,
    };

    let existing = state.store.get_principal_by_username(&username).await;
    let (principal, created) = match existing {
        Ok(p) => {
            let p = if p.display_name != display_name || p.email != email {
                match state
                    .store
                    .update_principal(&username, &display_name, &email)
                    .await
                {
                    Ok(updated) => updated,
                    Err(_) => p,
                }
            } else {
                p
            };
            (p, false)
        }
        Err(StoreError::NotFound) => {
            if phc.is_none() {
                return bad("password or password_hash is required when creating a principal");
            }
            match state
                .store
                .provision_principal_with_defaults(&username, &display_name, &email)
                .await
            {
                Ok(p) => (p, true),
                Err(StoreError::AlreadyExists) => {
                    match state.store.get_principal_by_username(&username).await {
                        Ok(p) => (p, false),
                        Err(e) => return ServerError::from(e).into_response(),
                    }
                }
                Err(e) => return ServerError::from(e).into_response(),
            }
        }
        Err(e) => return ServerError::from(e).into_response(),
    };

    if let Err(e) = state.store.ensure_default_collections(&principal).await {
        return ServerError::from(e).into_response();
    }
    if let Some(hash) = &phc {
        // Persist in the store (Postgres password_hash) and in the auth
        // backend so Basic login works immediately in every mode.
        let stored = state
            .store
            .set_principal_password_hash(&username, hash)
            .await;
        let authed = state.auth.set_user_password_hash(&username, hash).await;
        if stored.is_err() && authed.is_err() {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "failed to persist password hash"})),
            )
                .into_response();
        }
    }

    let base = state.config.base_path.trim_end_matches('/');
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(json!({
            "id": principal.id,
            "username": principal.username,
            "display_name": principal.display_name,
            "email": principal.email,
            "created": created,
            "principal_href": format!("{base}/principals/{}/", principal.username),
            "calendar_home": format!("{base}/calendars/{}/", principal.username),
            "addressbook_home": format!("{base}/addressbooks/{}/", principal.username),
            "default_calendar": format!("{base}/calendars/{}/default/", principal.username),
            "default_addressbook": format!("{base}/addressbooks/{}/contacts/", principal.username),
        })),
    )
        .into_response()
}

async fn ensure_privilege<S: DavStore>(
    store: &S,
    collection_id: Uuid,
    actor_id: Uuid,
    required: AclPrivilege,
) -> Result<(), ServerError> {
    if store
        .check_privilege(collection_id, actor_id, required)
        .await?
    {
        Ok(())
    } else {
        Err(ServerError::Forbidden)
    }
}

async fn effective_privilege_names<S: DavStore>(
    store: &S,
    collection_id: Uuid,
    actor_id: Uuid,
) -> Result<Vec<String>, ServerError> {
    let mut out = Vec::new();
    for p in [
        AclPrivilege::Read,
        AclPrivilege::Write,
        AclPrivilege::WriteContent,
        AclPrivilege::WriteProperties,
        AclPrivilege::Bind,
        AclPrivilege::Unbind,
    ] {
        if store.check_privilege(collection_id, actor_id, p).await? {
            out.push(p.as_dav_name().to_owned());
        }
    }
    Ok(out)
}

/// Handler for `/dav` and `/dav/`.
pub async fn dav_root<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    if method == Method::OPTIONS {
        return Ok(options_response());
    }
    let actor = authenticate_principal(&state, &headers).await?;
    let base = state.config.base_path.trim_end_matches('/');

    match method.as_str() {
        "PROPFIND" => {
            let req = parse_propfind(&body)?;
            let ms = Multistatus::new(vec![props::root_response(base, &actor.username, &req)]);
            multistatus_response(&ms)
        }
        _ => Err(ServerError::MethodNotAllowed),
    }
}

/// Handler for `/dav/principals` and `/dav/principals/` (RFC 3744 principal discovery & search).
pub async fn principals_collection<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    if method == Method::OPTIONS {
        return Ok(options_response());
    }
    let _actor = authenticate_principal(&state, &headers).await?;
    let base = state.config.base_path.trim_end_matches('/');

    match method.as_str() {
        "PROPFIND" => {
            let req = parse_propfind(&body)?;
            let depth = parse_depth(&headers);
            let mut responses = vec![props::principals_collection_response(base, &req)];
            if depth >= 1 {
                for p in state.store.list_principals().await? {
                    responses.push(props::principal_response(base, &p, &req));
                }
            }
            multistatus_response(&Multistatus::new(responses))
        }
        "REPORT" => handle_principal_report(&state.store, base, &body).await,
        _ => Err(ServerError::MethodNotAllowed),
    }
}

/// Handler for `/dav/principals/{username}` and `/dav/principals/{username}/`.
pub async fn principal_resource<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    Path(username): Path<String>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    if method == Method::OPTIONS {
        return Ok(options_response());
    }
    // Mailbox deletion in the panel: DELETE with the service token
    // removes the principal and everything it owns. (Previously this
    // fell into Basic auth and always 401'd, leaking DAV data.)
    if method == Method::DELETE && service_token_valid(&state, &headers) {
        return match state.store.delete_principal(&username).await {
            Ok(()) => {
                state.auth.forget_user(&username).await;
                Ok(StatusCode::NO_CONTENT.into_response())
            }
            Err(StoreError::NotFound) => Ok(StatusCode::NOT_FOUND.into_response()),
            Err(e) => Err(ServerError::from(e)),
        };
    }
    let actor = authenticate_principal(&state, &headers).await?;
    if method == Method::DELETE {
        if actor.username != username {
            return Err(ServerError::Forbidden);
        }
        state.store.delete_principal(&username).await?;
        state.auth.forget_user(&username).await;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let principal = state.store.get_principal_by_username(&username).await?;
    let base = state.config.base_path.trim_end_matches('/');

    match method.as_str() {
        "PROPFIND" => {
            let req = parse_propfind(&body)?;
            let delegated = state.store.list_delegated_collections(principal.id).await?;
            let mut read_for = Vec::new();
            let mut write_for = Vec::new();
            for d in delegated {
                let owner_href = format!("{base}/principals/{}/", d.owner.username);
                if AclPrivilege::satisfies(&d.privileges, AclPrivilege::Write) {
                    if !write_for.contains(&owner_href) {
                        write_for.push(owner_href);
                    }
                } else if AclPrivilege::satisfies(&d.privileges, AclPrivilege::Read)
                    && !read_for.contains(&owner_href)
                {
                    read_for.push(owner_href);
                }
            }
            let ms = Multistatus::new(vec![props::principal_response_with_delegation(
                base, &principal, &read_for, &write_for, &req,
            )]);
            multistatus_response(&ms)
        }
        "REPORT" => handle_principal_report(&state.store, base, &body).await,
        _ => Err(ServerError::MethodNotAllowed),
    }
}

/// Handler for Apple Calendar `/dav/principals/{username}/calendar-proxy-read/`.
pub async fn calendar_proxy_read<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    Path(username): Path<String>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    calendar_proxy_handler(state, username, false, method, headers, body).await
}

/// Handler for Apple Calendar `/dav/principals/{username}/calendar-proxy-write/`.
pub async fn calendar_proxy_write<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    Path(username): Path<String>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    calendar_proxy_handler(state, username, true, method, headers, body).await
}

async fn calendar_proxy_handler<S: DavStore, A: DavAuthBackend>(
    state: Arc<AppState<S, A>>,
    username: String,
    is_write: bool,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    if method == Method::OPTIONS {
        return Ok(options_response());
    }
    let _actor = authenticate_principal(&state, &headers).await?;
    let owner = state.store.get_principal_by_username(&username).await?;
    let base = state.config.base_path.trim_end_matches('/');

    match method.as_str() {
        "PROPFIND" => {
            let req = parse_propfind(&body)?;
            let cals = state
                .store
                .list_collections(owner.id, CollectionKind::Calendar)
                .await?;
            let mut members = Vec::new();
            for col in cals {
                for entry in state.store.get_acls(col.id).await? {
                    let has_write = AclPrivilege::satisfies(&entry.privileges, AclPrivilege::Write);
                    let has_read = AclPrivilege::satisfies(&entry.privileges, AclPrivilege::Read);
                    let matches = if is_write {
                        has_write
                    } else {
                        has_read && !has_write
                    };
                    if matches {
                        if let Ok(grantee) = state
                            .store
                            .get_principal_by_id(entry.grantee_principal_id)
                            .await
                        {
                            let href = format!("{base}/principals/{}/", grantee.username);
                            if !members.contains(&href) {
                                members.push(href);
                            }
                        }
                    }
                }
            }
            let ms = Multistatus::new(vec![props::calendar_proxy_response(
                base,
                &owner.username,
                is_write,
                &members,
                &req,
            )]);
            multistatus_response(&ms)
        }
        _ => Err(ServerError::MethodNotAllowed),
    }
}

async fn handle_principal_report<S: DavStore>(
    store: &S,
    base: &str,
    body: &[u8],
) -> Result<Response, ServerError> {
    match parse_report(body)? {
        ReportRequest::PrincipalSearchPropertySet => {
            let xml = serialize_principal_search_property_set()?;
            let mut resp = (StatusCode::OK, xml).into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/xml; charset=utf-8"),
            );
            Ok(resp)
        }
        ReportRequest::PrincipalPropertySearch { clauses, props } => {
            let prop_req = if props.is_empty() {
                PropfindRequest::AllProp
            } else {
                PropfindRequest::Prop(props)
            };
            let candidates = if clauses.is_empty() {
                store.list_principals().await?
            } else if clauses.len() == 1 {
                store.search_principals(&clauses[0].match_text).await?
            } else {
                let all = store.list_principals().await?;
                all.into_iter()
                    .filter(|p| {
                        clauses.iter().all(|c| {
                            let q = c.match_text.trim().to_ascii_lowercase();
                            p.username.to_ascii_lowercase().contains(&q)
                                || p.display_name.to_ascii_lowercase().contains(&q)
                                || p.email.to_ascii_lowercase().contains(&q)
                        })
                    })
                    .collect()
            };
            let responses: Vec<DavResponse> = candidates
                .iter()
                .map(|p| props::principal_response(base, p, &prop_req))
                .collect();
            multistatus_response(&Multistatus::new(responses))
        }
        _ => Err(ServerError::MethodNotAllowed),
    }
}

/// Handler for `/dav/calendars/{username}` and `/dav/calendars/{username}/`.
pub async fn calendar_home<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    Path(username): Path<String>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    home_set_handler(
        state,
        username,
        CollectionKind::Calendar,
        method,
        headers,
        body,
    )
    .await
}

/// Handler for `/dav/addressbooks/{username}` and `/dav/addressbooks/{username}/`.
pub async fn addressbook_home<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    Path(username): Path<String>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    home_set_handler(
        state,
        username,
        CollectionKind::Addressbook,
        method,
        headers,
        body,
    )
    .await
}

async fn home_set_handler<S: DavStore, A: DavAuthBackend>(
    state: Arc<AppState<S, A>>,
    username: String,
    kind: CollectionKind,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    if method == Method::OPTIONS {
        return Ok(options_response());
    }
    let actor = authenticate_principal(&state, &headers).await?;
    let owner = state.store.get_principal_by_username(&username).await?;
    let base = state.config.base_path.trim_end_matches('/');

    match method.as_str() {
        "PROPFIND" => {
            let req = parse_propfind(&body)?;
            let depth = parse_depth(&headers);
            let mut responses = vec![props::home_set_response(base, &owner.username, kind, &req)];

            if depth >= 1 {
                let cols = state.store.list_collections(owner.id, kind).await?;
                for col in &cols {
                    if state
                        .store
                        .check_privilege(col.id, actor.id, AclPrivilege::Read)
                        .await?
                    {
                        let privs =
                            effective_privilege_names(&state.store, col.id, actor.id).await?;
                        responses.push(props::collection_response(
                            base,
                            &owner.username,
                            col,
                            &privs,
                            &req,
                        ));
                    }
                }
            }
            multistatus_response(&Multistatus::new(responses))
        }
        _ => Err(ServerError::MethodNotAllowed),
    }
}

/// Handler for `/dav/calendars/{username}/{slug}` and trailing slash.
pub async fn calendar_collection<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    Path((username, slug)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    collection_handler(
        state,
        username,
        slug,
        CollectionKind::Calendar,
        method,
        headers,
        body,
    )
    .await
}

/// Handler for `/dav/addressbooks/{username}/{slug}` and trailing slash.
pub async fn addressbook_collection<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    Path((username, slug)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    collection_handler(
        state,
        username,
        slug,
        CollectionKind::Addressbook,
        method,
        headers,
        body,
    )
    .await
}

async fn collection_handler<S: DavStore, A: DavAuthBackend>(
    state: Arc<AppState<S, A>>,
    username: String,
    slug: String,
    kind: CollectionKind,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    if method == Method::OPTIONS {
        return Ok(options_response());
    }
    let actor = authenticate_principal(&state, &headers).await?;
    let owner = state.store.get_principal_by_username(&username).await?;
    let base = state.config.base_path.trim_end_matches('/');

    match method.as_str() {
        "MKCALENDAR" => {
            if kind != CollectionKind::Calendar {
                return Err(ServerError::MethodNotAllowed);
            }
            if actor.id != owner.id {
                return Err(ServerError::Forbidden);
            }
            let req = parse_mkcalendar(&body)?;
            let supported = if req.supported_components.is_empty() {
                vec!["VEVENT".into(), "VTODO".into()]
            } else {
                req.supported_components
            };
            state
                .store
                .create_collection(NewCollection {
                    owner_id: owner.id,
                    kind: CollectionKind::Calendar,
                    slug: slug.clone(),
                    display_name: req.display_name.unwrap_or(slug),
                    description: req.description,
                    color: req.color,
                    supported_components: supported,
                })
                .await?;
            Ok(StatusCode::CREATED.into_response())
        }
        "MKCOL" => {
            if actor.id != owner.id {
                return Err(ServerError::Forbidden);
            }
            let req = parse_mkcol(&body)?;
            let effective_kind = if req.is_calendar {
                CollectionKind::Calendar
            } else if req.is_addressbook {
                CollectionKind::Addressbook
            } else {
                kind
            };
            if effective_kind != kind {
                return Err(ServerError::BadRequest(
                    "MKCOL resourcetype does not match target home set".into(),
                ));
            }
            let supported = if kind == CollectionKind::Calendar {
                vec!["VEVENT".into(), "VTODO".into()]
            } else {
                Vec::new()
            };
            state
                .store
                .create_collection(NewCollection {
                    owner_id: owner.id,
                    kind,
                    slug: slug.clone(),
                    display_name: req.display_name.unwrap_or(slug),
                    description: req.description,
                    color: None,
                    supported_components: supported,
                })
                .await?;
            Ok(StatusCode::CREATED.into_response())
        }
        "PROPFIND" => {
            let col = state.store.get_collection(owner.id, kind, &slug).await?;
            ensure_privilege(&state.store, col.id, actor.id, AclPrivilege::Read).await?;
            let req = parse_propfind(&body)?;
            let depth = parse_depth(&headers);
            let privs = effective_privilege_names(&state.store, col.id, actor.id).await?;
            let aces = build_collection_aces(&state.store, base, &owner, col.id).await?;
            let col_path = format!(
                "{base}/{}/{}/{}/",
                kind.path_segment(),
                owner.username,
                col.slug
            );
            let col_locks = state.store.get_locks(&col_path).await?;
            let mut responses = vec![props::collection_response_full(
                base,
                &owner.username,
                &col,
                &privs,
                &aces,
                &col_locks,
                &req,
            )];

            if depth >= 1 {
                let objs = state.store.list_objects(col.id).await?;
                for obj in &objs {
                    let obj_path = format!("{col_path}{}", obj.href_name);
                    let obj_locks = state.store.get_locks(&obj_path).await?;
                    responses.push(props::object_response_full(
                        base,
                        &owner.username,
                        kind,
                        &col.slug,
                        obj,
                        None,
                        &obj_locks,
                        &req,
                    ));
                }
            }
            multistatus_response(&Multistatus::new(responses))
        }
        "ACL" => {
            let col = state.store.get_collection(owner.id, kind, &slug).await?;
            if actor.id != owner.id {
                ensure_privilege(&state.store, col.id, actor.id, AclPrivilege::WriteAcl).await?;
            }
            let acl_req = parse_acl(&body)?;
            let mut entries = Vec::new();
            for ace in acl_req.aces {
                let grantee = match ace.principal {
                    XmlAcePrincipal::Href(href) => {
                        let uname =
                            extract_principal_username_from_href(&href).ok_or_else(|| {
                                ServerError::BadRequest(format!("invalid principal href: {href}"))
                            })?;
                        state.store.get_principal_by_username(uname).await?
                    }
                    XmlAcePrincipal::SelfPrincipal => actor.clone(),
                    XmlAcePrincipal::All
                    | XmlAcePrincipal::Authenticated
                    | XmlAcePrincipal::Unauthenticated => {
                        continue;
                    }
                };
                if grantee.id == owner.id {
                    continue;
                }
                let privs: Vec<AclPrivilege> = ace
                    .privileges
                    .iter()
                    .filter_map(|p| AclPrivilege::from_dav_name(p))
                    .collect();
                if !privs.is_empty() {
                    entries.push(AclEntry {
                        collection_id: col.id,
                        grantee_principal_id: grantee.id,
                        privileges: privs,
                    });
                }
            }
            state.store.replace_acls(col.id, entries).await?;
            Ok(StatusCode::OK.into_response())
        }
        "LOCK" => {
            let col = state.store.get_collection(owner.id, kind, &slug).await?;
            ensure_privilege(&state.store, col.id, actor.id, AclPrivilege::Write).await?;
            let col_path = format!(
                "{base}/{}/{}/{}/",
                kind.path_segment(),
                owner.username,
                col.slug
            );
            handle_lock(
                &state.store,
                &state.metrics,
                &col_path,
                &actor,
                &headers,
                &body,
            )
            .await
        }
        "UNLOCK" => {
            let col = state.store.get_collection(owner.id, kind, &slug).await?;
            ensure_privilege(&state.store, col.id, actor.id, AclPrivilege::Write).await?;
            handle_unlock(&state.store, &state.metrics, &headers).await
        }
        "PROPPATCH" => {
            let col = state.store.get_collection(owner.id, kind, &slug).await?;
            ensure_privilege(
                &state.store,
                col.id,
                actor.id,
                AclPrivilege::WriteProperties,
            )
            .await?;
            let req = parse_proppatch(&body)?;
            let mut patch = CollectionPatch::default();
            let mut updated_props = Vec::new();
            let mut failed_props = Vec::new();

            for update in req.updates {
                match update {
                    PropUpdate::Set(pname, val) => {
                        match (pname.namespace.as_str(), pname.local_name.as_str()) {
                            (NS_DAV, "displayname") => {
                                patch.display_name = Some(val);
                                updated_props.push(PropValue::Empty(pname));
                            }
                            (NS_CALDAV, "calendar-description")
                            | (NS_CARDDAV, "addressbook-description") => {
                                patch.description = Some(Some(val));
                                updated_props.push(PropValue::Empty(pname));
                            }
                            (NS_APPLE_ICAL, "calendar-color") => {
                                patch.color = Some(Some(val));
                                updated_props.push(PropValue::Empty(pname));
                            }
                            _ => failed_props.push(pname),
                        }
                    }
                    PropUpdate::Remove(pname) => {
                        match (pname.namespace.as_str(), pname.local_name.as_str()) {
                            (NS_CALDAV, "calendar-description")
                            | (NS_CARDDAV, "addressbook-description") => {
                                patch.description = Some(None);
                                updated_props.push(PropValue::Empty(pname));
                            }
                            (NS_APPLE_ICAL, "calendar-color") => {
                                patch.color = Some(None);
                                updated_props.push(PropValue::Empty(pname));
                            }
                            _ => failed_props.push(pname),
                        }
                    }
                }
            }

            state.store.update_collection(col.id, patch).await?;
            let href = format!(
                "{base}/{}/{}/{}/",
                kind.path_segment(),
                owner.username,
                col.slug
            );
            let mut propstats = Vec::new();
            if !updated_props.is_empty() {
                propstats.push(PropStat::ok(updated_props));
            }
            if !failed_props.is_empty() {
                propstats.push(PropStat {
                    props: failed_props.into_iter().map(PropValue::Empty).collect(),
                    status: "HTTP/1.1 403 Forbidden".into(),
                });
            }
            multistatus_response(&Multistatus::new(vec![DavResponse::with_propstats(
                href, propstats,
            )]))
        }
        "REPORT" => {
            let col = state.store.get_collection(owner.id, kind, &slug).await?;
            ensure_privilege(&state.store, col.id, actor.id, AclPrivilege::Read).await?;
            let report = parse_report(&body)?;
            handle_report(&state.store, base, &owner.username, &col, report).await
        }
        "DELETE" => {
            if actor.id != owner.id {
                return Err(ServerError::Forbidden);
            }
            let col = state.store.get_collection(owner.id, kind, &slug).await?;
            state.store.delete_collection(col.id).await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        _ => Err(ServerError::MethodNotAllowed),
    }
}

fn convert_xml_test(t: XmlFilterTest) -> FilterTest {
    match t {
        XmlFilterTest::AnyOf => FilterTest::AnyOf,
        XmlFilterTest::AllOf => FilterTest::AllOf,
    }
}

fn convert_xml_match_type(mt: XmlMatchType) -> MatchType {
    match mt {
        XmlMatchType::Contains => MatchType::Contains,
        XmlMatchType::Equals => MatchType::Equals,
        XmlMatchType::StartsWith => MatchType::StartsWith,
        XmlMatchType::EndsWith => MatchType::EndsWith,
    }
}

fn convert_xml_prop_filter(pf: &XmlPropFilter) -> PropFilter {
    PropFilter {
        name: pf.name.clone(),
        test: convert_xml_test(pf.test),
        is_not_defined: pf.is_not_defined,
        param_filters: pf
            .param_filters
            .iter()
            .map(|p| ParamFilter {
                name: p.name.clone(),
                is_not_defined: p.is_not_defined,
                text_match: p.text_match.as_ref().map(|tm| TextMatch {
                    value: tm.value.clone(),
                    match_type: convert_xml_match_type(tm.match_type),
                    negate_condition: tm.negate_condition,
                    case_sensitive: tm
                        .collation
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case("i;octet")),
                }),
            })
            .collect(),
        text_matches: pf
            .text_matches
            .iter()
            .map(|tm| TextMatch {
                value: tm.value.clone(),
                match_type: convert_xml_match_type(tm.match_type),
                negate_condition: tm.negate_condition,
                case_sensitive: tm
                    .collation
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case("i;octet")),
            })
            .collect(),
    }
}

fn cal_matches_prop_filters(
    cal: &ICalendar,
    component_filter: Option<&str>,
    prop_filters: &[XmlPropFilter],
) -> bool {
    if prop_filters.is_empty() {
        return true;
    }
    let target = component_filter.map(ComponentKind::from_name);
    let comps: Vec<_> = cal
        .components
        .iter()
        .filter(|c| match &target {
            Some(k) => &c.kind == k,
            None => matches!(
                c.kind,
                ComponentKind::VEvent | ComponentKind::VTodo | ComponentKind::VJournal
            ),
        })
        .collect();

    comps.iter().any(|comp| {
        prop_filters.iter().all(|pf| {
            let props: Vec<_> = comp.properties_named(&pf.name).collect();
            if pf.is_not_defined {
                return props.is_empty();
            }
            if props.is_empty() {
                return false;
            }
            if pf.text_matches.is_empty() {
                return true;
            }
            props.iter().any(|prop| {
                pf.text_matches.iter().all(|tm| {
                    let matcher = TextMatch {
                        value: tm.value.clone(),
                        match_type: convert_xml_match_type(tm.match_type),
                        negate_condition: tm.negate_condition,
                        case_sensitive: tm
                            .collation
                            .as_deref()
                            .is_some_and(|c| c.eq_ignore_ascii_case("i;octet")),
                    };
                    matcher.matches(&prop.value)
                })
            })
        })
    })
}

async fn handle_report<S: DavStore>(
    store: &S,
    base: &str,
    username: &str,
    col: &crate::store::Collection,
    report: ReportRequest,
) -> Result<Response, ServerError> {
    match report {
        ReportRequest::CalendarQuery {
            props: req_props,
            filter,
        } => {
            let objs = store.list_objects(col.id).await?;
            let start = filter
                .time_range
                .as_ref()
                .and_then(|tr| tr.start.as_deref())
                .and_then(parse_ical_datetime);
            let end = filter
                .time_range
                .as_ref()
                .and_then(|tr| tr.end.as_deref())
                .and_then(parse_ical_datetime);

            let prop_req = if req_props.is_empty() {
                PropfindRequest::AllProp
            } else {
                PropfindRequest::Prop(req_props)
            };

            let expand_bounds = filter.expand.as_ref().and_then(|tr| {
                Some((
                    parse_ical_datetime(tr.start.as_deref()?)?,
                    parse_ical_datetime(tr.end.as_deref()?)?,
                ))
            });
            let limit_rec_bounds = filter.limit_recurrence_set.as_ref().and_then(|tr| {
                Some((
                    parse_ical_datetime(tr.start.as_deref()?)?,
                    parse_ical_datetime(tr.end.as_deref()?)?,
                ))
            });

            let mut responses = Vec::new();
            for obj in &objs {
                if let Ok(cal) = ICalendar::parse(&obj.data) {
                    let matches = cal.matches_time_range(filter.component.as_deref(), start, end)
                        && cal_matches_prop_filters(
                            &cal,
                            filter.component.as_deref(),
                            &filter.prop_filters,
                        );
                    if matches {
                        let transformed = if let Some((es, ee)) = expand_bounds {
                            Some(cal.expand_for_range(es, ee).to_ical_string())
                        } else if let Some((ls, le)) = limit_rec_bounds {
                            Some(cal.limit_recurrence_set(ls, le).to_ical_string())
                        } else {
                            None
                        };
                        responses.push(props::object_response_full(
                            base,
                            username,
                            col.kind,
                            &col.slug,
                            obj,
                            transformed.as_deref(),
                            &[],
                            &prop_req,
                        ));
                    }
                }
            }
            multistatus_response(&Multistatus::new(responses))
        }
        ReportRequest::FreeBusyQuery { time_range } => {
            let start = time_range
                .start
                .as_deref()
                .and_then(parse_ical_datetime)
                .ok_or_else(|| {
                    ServerError::BadRequest("free-busy-query requires valid start time".into())
                })?;
            let end = time_range
                .end
                .as_deref()
                .and_then(parse_ical_datetime)
                .ok_or_else(|| {
                    ServerError::BadRequest("free-busy-query requires valid end time".into())
                })?;

            let objs = store.list_objects(col.id).await?;
            let cals: Vec<ICalendar> = objs
                .iter()
                .filter_map(|o| ICalendar::parse(&o.data).ok())
                .collect();
            let fb = build_free_busy_calendar(&cals, start, end, None, None, None);
            let mut resp = (StatusCode::OK, fb.to_ical_string()).into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/calendar; charset=utf-8"),
            );
            Ok(resp)
        }
        ReportRequest::CalendarMultiget {
            props: req_props,
            hrefs,
        }
        | ReportRequest::AddressbookMultiget {
            props: req_props,
            hrefs,
        } => {
            let prop_req = if req_props.is_empty() {
                PropfindRequest::AllProp
            } else {
                PropfindRequest::Prop(req_props)
            };
            let mut responses = Vec::new();
            for href in hrefs {
                let name = href.rsplit('/').next().unwrap_or(&href);
                if let Ok(obj) = store.get_object(col.id, name).await {
                    responses.push(props::object_response(
                        base, username, col.kind, &col.slug, &obj, &prop_req,
                    ));
                } else {
                    responses.push(DavResponse::with_status(href, "HTTP/1.1 404 Not Found"));
                }
            }
            multistatus_response(&Multistatus::new(responses))
        }
        ReportRequest::AddressbookQuery {
            props: req_props,
            filter,
        } => {
            let objs = store.list_objects(col.id).await?;
            let prop_req = if req_props.is_empty() {
                PropfindRequest::AllProp
            } else {
                PropfindRequest::Prop(req_props)
            };
            let card_filter = CardFilter {
                test: convert_xml_test(filter.test),
                prop_filters: filter
                    .prop_filters
                    .iter()
                    .map(convert_xml_prop_filter)
                    .collect(),
            };

            let mut responses = Vec::new();
            for obj in &objs {
                let matches = VCard::parse(&obj.data)
                    .is_ok_and(|card| card.matches_card_filter(&card_filter));
                if matches {
                    responses.push(props::object_response(
                        base, username, col.kind, &col.slug, obj, &prop_req,
                    ));
                }
            }
            multistatus_response(&Multistatus::new(responses))
        }
        ReportRequest::SyncCollection {
            sync_token,
            limit,
            props: req_props,
            ..
        } => {
            let since = match sync_token {
                None => None,
                Some(ref raw) if raw.is_empty() => None,
                Some(ref raw) => {
                    let rev = parse_sync_token(raw).ok_or(ServerError::PreconditionFailed)?;
                    Some(rev)
                }
            };
            let (current_rev, mut changes) = store.changes_since(col.id, since).await?;
            // RFC 6578 limit: when truncating, the returned sync-token must
            // be the revision of the last returned change, not the current
            // revision, or the client would skip the truncated changes
            // forever. Changes are sorted by revision (see DavStore).
            let mut return_rev = current_rev;
            if let Some(max) = limit {
                if changes.len() > max {
                    if max == 0 {
                        return_rev = since.unwrap_or(0);
                    } else {
                        let last = changes[max - 1].sync_token;
                        let next_same = changes[max].sync_token == last;
                        // Same-revision remainder would be skipped by
                        // `last`; step back one so it is replayed.
                        return_rev = if next_same {
                            last.saturating_sub(1)
                        } else {
                            last
                        };
                    }
                    changes.truncate(max);
                }
            }
            let prop_req = if req_props.is_empty() {
                PropfindRequest::AllProp
            } else {
                PropfindRequest::Prop(req_props)
            };
            let mut responses = Vec::with_capacity(changes.len());
            for change in changes {
                if change.deleted {
                    let href = format!(
                        "{base}/{}/{username}/{}/{}",
                        col.kind.path_segment(),
                        col.slug,
                        change.href_name
                    );
                    responses.push(DavResponse::with_status(href, "HTTP/1.1 404 Not Found"));
                } else if let Some(ref obj) = change.object {
                    responses.push(props::object_response(
                        base, username, col.kind, &col.slug, obj, &prop_req,
                    ));
                }
            }
            let ms = Multistatus::new(responses).with_sync_token(format_sync_token(return_rev));
            multistatus_response(&ms)
        }
        ReportRequest::PrincipalPropertySearch { .. }
        | ReportRequest::PrincipalSearchPropertySet => Err(ServerError::MethodNotAllowed),
    }
}

/// Handler for `/dav/calendars/{username}/{slug}/{object}`.
pub async fn calendar_object<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    Path((username, slug, object)): Path<(String, String, String)>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    object_handler(
        state,
        username,
        slug,
        object,
        CollectionKind::Calendar,
        method,
        headers,
        body,
    )
    .await
}

/// Handler for `/dav/addressbooks/{username}/{slug}/{object}`.
pub async fn addressbook_object<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    Path((username, slug, object)): Path<(String, String, String)>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    object_handler(
        state,
        username,
        slug,
        object,
        CollectionKind::Addressbook,
        method,
        headers,
        body,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn object_handler<S: DavStore, A: DavAuthBackend>(
    state: Arc<AppState<S, A>>,
    username: String,
    slug: String,
    object_name: String,
    kind: CollectionKind,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    if method == Method::OPTIONS {
        return Ok(options_response());
    }
    let actor = authenticate_principal(&state, &headers).await?;
    let owner = state.store.get_principal_by_username(&username).await?;
    let col = state.store.get_collection(owner.id, kind, &slug).await?;
    let base = state.config.base_path.trim_end_matches('/');
    let col_path = format!(
        "{base}/{}/{}/{}/",
        kind.path_segment(),
        owner.username,
        col.slug
    );
    let obj_path = format!("{col_path}{object_name}");

    match method.as_str() {
        "GET" | "HEAD" => {
            ensure_privilege(&state.store, col.id, actor.id, AclPrivilege::Read).await?;
            let obj = state.store.get_object(col.id, &object_name).await?;
            let body_out = if method == Method::HEAD {
                String::new()
            } else {
                obj.data.clone()
            };
            let mut resp = (StatusCode::OK, body_out).into_response();
            if let Ok(ct) = HeaderValue::from_str(&obj.content_type) {
                resp.headers_mut().insert(header::CONTENT_TYPE, ct);
            }
            if let Ok(et) = HeaderValue::from_str(&obj.etag) {
                resp.headers_mut().insert(header::ETAG, et);
            }
            if kind == CollectionKind::Calendar {
                if let Ok(cal) = ICalendar::parse(&obj.data) {
                    if cal.organizer().is_some() {
                        if let Ok(st) = HeaderValue::from_str(&compute_schedule_tag(&obj.data)) {
                            resp.headers_mut().insert("Schedule-Tag", st);
                        }
                    }
                }
            }
            Ok(resp)
        }
        "PUT" => {
            ensure_privilege(&state.store, col.id, actor.id, AclPrivilege::WriteContent).await?;
            ensure_not_locked(&state.store, &obj_path, &col_path, &headers).await?;

            // Enforce RFC 6638 If-Schedule-Tag-Match precondition if present.
            if let Some(expected_st) = headers
                .get("If-Schedule-Tag-Match")
                .and_then(|v| v.to_str().ok())
            {
                let existing = state.store.get_object(col.id, &object_name).await?;
                let actual_st = compute_schedule_tag(&existing.data);
                if expected_st.trim().trim_matches('"') != actual_st.trim().trim_matches('"') {
                    return Err(ServerError::PreconditionFailed);
                }
            }

            let text = std::str::from_utf8(&body)
                .map_err(|e| ServerError::BadRequest(format!("invalid UTF-8 body: {e}")))?
                .to_owned();

            let mut parsed_cal: Option<ICalendar> = None;
            let (uid, content_type, summary, component_kind, dtstart, dtend) = match kind {
                CollectionKind::Calendar => {
                    let cal = ICalendar::parse(&text)
                        .map_err(|e| ServerError::BadRequest(format!("invalid iCalendar: {e}")))?;
                    let uid = cal.uid().unwrap_or(&object_name).to_owned();
                    let tuple = (
                        uid,
                        "text/calendar; charset=utf-8".to_owned(),
                        cal.summary().map(str::to_owned),
                        cal.primary_component_kind().map(str::to_owned),
                        cal.dtstart_utc(),
                        cal.dtend_utc(),
                    );
                    parsed_cal = Some(cal);
                    tuple
                }
                CollectionKind::Addressbook => {
                    let card = VCard::parse(&text)
                        .map_err(|e| ServerError::BadRequest(format!("invalid vCard: {e}")))?;
                    let uid = card.uid().unwrap_or(&object_name).to_owned();
                    (
                        uid,
                        "text/vcard; charset=utf-8".to_owned(),
                        card.fn_name().map(str::to_owned),
                        Some("VCARD".to_owned()),
                        None,
                        None,
                    )
                }
            };

            let condition = if headers
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| s.trim() == "*")
            {
                PutCondition::IfNoneMatchAny
            } else if let Some(expected) =
                headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok())
            {
                PutCondition::IfMatch(expected.to_owned())
            } else {
                PutCondition::None
            };

            let outcome = state
                .store
                .put_object(
                    NewObject {
                        collection_id: col.id,
                        href_name: object_name,
                        uid,
                        content_type,
                        data: text.clone(),
                        summary,
                        component_kind,
                        dtstart,
                        dtend,
                    },
                    condition,
                )
                .await?;

            // RFC 6638 Implicit Auto-Scheduling on PUT of a scheduled VEVENT.
            let mut schedule_tag_out: Option<String> = None;
            if let Some(ref cal) = parsed_cal {
                if cal.organizer().is_some() && !cal.attendees().is_empty() {
                    schedule_tag_out = Some(compute_schedule_tag(&text));
                    run_implicit_scheduling_on_put(&state, &actor, cal).await;
                }
            }

            let (status, etag) = match outcome {
                PutOutcome::Created(obj) => {
                    match kind {
                        CollectionKind::Calendar => state.metrics.inc_calendar_items(),
                        CollectionKind::Addressbook => state.metrics.inc_addressbook_items(),
                    }
                    (StatusCode::CREATED, obj.etag)
                }
                PutOutcome::Updated(obj) => (StatusCode::NO_CONTENT, obj.etag),
            };
            let mut resp = status.into_response();
            if let Ok(et) = HeaderValue::from_str(&etag) {
                resp.headers_mut().insert(header::ETAG, et);
            }
            if let Some(st) = schedule_tag_out {
                if let Ok(hv) = HeaderValue::from_str(&st) {
                    resp.headers_mut().insert("Schedule-Tag", hv);
                }
            }
            Ok(resp)
        }
        "DELETE" => {
            ensure_privilege(&state.store, col.id, actor.id, AclPrivilege::Unbind).await?;
            ensure_not_locked(&state.store, &obj_path, &col_path, &headers).await?;
            let existing_cal = if kind == CollectionKind::Calendar {
                state
                    .store
                    .get_object(col.id, &object_name)
                    .await
                    .ok()
                    .and_then(|o| ICalendar::parse(&o.data).ok())
            } else {
                None
            };
            let if_match = headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok());
            state
                .store
                .delete_object(col.id, &object_name, if_match)
                .await?;
            match kind {
                CollectionKind::Calendar => state.metrics.dec_calendar_items(),
                CollectionKind::Addressbook => state.metrics.dec_addressbook_items(),
            }
            if let Some(ref cal) = existing_cal {
                if cal.organizer().is_some() && !cal.attendees().is_empty() {
                    run_implicit_scheduling_on_delete(&state, &actor, cal).await;
                }
            }
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        "COPY" | "MOVE" => {
            let is_move = method.as_str() == "MOVE";
            ensure_privilege(&state.store, col.id, actor.id, AclPrivilege::Read).await?;
            if is_move {
                ensure_privilege(&state.store, col.id, actor.id, AclPrivilege::Unbind).await?;
                ensure_not_locked(&state.store, &obj_path, &col_path, &headers).await?;
            }
            let dest_raw = headers
                .get("Destination")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| ServerError::BadRequest("missing Destination header".into()))?;
            let (dst_kind, dst_user, dst_slug, dst_href) =
                parse_destination_object(dest_raw, base)?;
            if dst_kind != kind {
                return Err(ServerError::Conflict(
                    "cannot copy/move between calendar and addressbook collections".into(),
                ));
            }
            let dst_owner = state.store.get_principal_by_username(&dst_user).await?;
            let dst_col = state
                .store
                .get_collection(dst_owner.id, dst_kind, &dst_slug)
                .await?;
            ensure_privilege(
                &state.store,
                dst_col.id,
                actor.id,
                AclPrivilege::WriteContent,
            )
            .await?;
            let dst_col_path = format!(
                "{base}/{}/{}/{}/",
                dst_kind.path_segment(),
                dst_owner.username,
                dst_col.slug
            );
            let dst_obj_path = format!("{dst_col_path}{dst_href}");
            ensure_not_locked(&state.store, &dst_obj_path, &dst_col_path, &headers).await?;

            let overwrite = !headers
                .get("Overwrite")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("F"));

            let outcome = if is_move {
                state
                    .store
                    .move_object(col.id, &object_name, dst_col.id, &dst_href, overwrite)
                    .await?
            } else {
                state
                    .store
                    .copy_object(col.id, &object_name, dst_col.id, &dst_href, overwrite)
                    .await?
            };
            let status = match outcome {
                PutOutcome::Created(_) => StatusCode::CREATED,
                PutOutcome::Updated(_) => StatusCode::NO_CONTENT,
            };
            Ok(status.into_response())
        }
        "LOCK" => {
            ensure_privilege(&state.store, col.id, actor.id, AclPrivilege::Write).await?;
            handle_lock(
                &state.store,
                &state.metrics,
                &obj_path,
                &actor,
                &headers,
                &body,
            )
            .await
        }
        "UNLOCK" => {
            ensure_privilege(&state.store, col.id, actor.id, AclPrivilege::Write).await?;
            handle_unlock(&state.store, &state.metrics, &headers).await
        }
        _ => Err(ServerError::MethodNotAllowed),
    }
}

/// Handler for RFC 6638 scheduling inbox (`/dav/principals/{username}/inbox/`).
pub async fn schedule_inbox<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    Path(username): Path<String>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    if method == Method::OPTIONS {
        return Ok(options_response());
    }
    let actor = authenticate_principal(&state, &headers).await?;
    let owner = state.store.get_principal_by_username(&username).await?;
    if actor.id != owner.id {
        return Err(ServerError::Forbidden);
    }
    let base = state.config.base_path.trim_end_matches('/');

    match method.as_str() {
        "PROPFIND" => {
            let req = parse_propfind(&body)?;
            let depth = parse_depth(&headers);
            let mut responses = vec![props::schedule_box_response(
                base,
                &owner.username,
                ScheduleBoxKind::Inbox,
                &req,
            )];
            if depth >= 1 {
                let msgs = state
                    .store
                    .list_schedule_messages(owner.id, ScheduleBoxKind::Inbox)
                    .await?;
                for msg in &msgs {
                    responses.push(props::schedule_message_response(
                        base,
                        &owner.username,
                        msg,
                        &req,
                    ));
                }
            }
            multistatus_response(&Multistatus::new(responses))
        }
        _ => Err(ServerError::MethodNotAllowed),
    }
}

/// Handler for a single RFC 6638 inbox message (`/dav/principals/{username}/inbox/{msg_id}`).
pub async fn schedule_inbox_item<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    Path((username, msg_id)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ServerError> {
    if method == Method::OPTIONS {
        return Ok(options_response());
    }
    let actor = authenticate_principal(&state, &headers).await?;
    let owner = state.store.get_principal_by_username(&username).await?;
    if actor.id != owner.id {
        return Err(ServerError::Forbidden);
    }
    let id = Uuid::parse_str(msg_id.trim_end_matches(".ics"))
        .map_err(|_| ServerError::BadRequest("invalid schedule message id".into()))?;

    match method.as_str() {
        "GET" | "HEAD" => {
            let msg = state
                .store
                .get_schedule_message(owner.id, ScheduleBoxKind::Inbox, id)
                .await?;
            let out = if method == Method::HEAD {
                String::new()
            } else {
                msg.data
            };
            let mut resp = (StatusCode::OK, out).into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/calendar; charset=utf-8"),
            );
            if let Ok(et) = HeaderValue::from_str(&msg.etag) {
                resp.headers_mut().insert(header::ETAG, et);
            }
            Ok(resp)
        }
        "DELETE" => {
            state
                .store
                .delete_schedule_message(owner.id, ScheduleBoxKind::Inbox, id)
                .await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        _ => Err(ServerError::MethodNotAllowed),
    }
}

/// Handler for RFC 6638 scheduling outbox (`/dav/principals/{username}/outbox/`).
///
/// Supports `POST` for free-busy requests (`VFREEBUSY`) and iTIP `REQUEST`/`REPLY`/`CANCEL`
/// delivery to local principals' inboxes.
pub async fn schedule_outbox<S: DavStore, A: DavAuthBackend>(
    State(state): State<Arc<AppState<S, A>>>,
    Path(username): Path<String>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ServerError> {
    if method == Method::OPTIONS {
        return Ok(options_response());
    }
    let actor = authenticate_principal(&state, &headers).await?;
    let owner = state.store.get_principal_by_username(&username).await?;
    if actor.id != owner.id {
        return Err(ServerError::Forbidden);
    }
    let base = state.config.base_path.trim_end_matches('/');

    match method.as_str() {
        "PROPFIND" => {
            let req = parse_propfind(&body)?;
            let ms = Multistatus::new(vec![props::schedule_box_response(
                base,
                &owner.username,
                ScheduleBoxKind::Outbox,
                &req,
            )]);
            multistatus_response(&ms)
        }
        "POST" => {
            let text = std::str::from_utf8(&body)
                .map_err(|e| ServerError::BadRequest(format!("invalid UTF-8 body: {e}")))?
                .to_owned();
            let cal = ICalendar::parse(&text)
                .map_err(|e| ServerError::BadRequest(format!("invalid iTIP iCalendar: {e}")))?;

            let itip_method = cal.method().unwrap_or("REQUEST").to_ascii_uppercase();
            let uid = cal
                .uid()
                .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);
            let sender = cal
                .organizer()
                .map_or_else(|| format!("mailto:{}", owner.email), str::to_owned);

            // Collect recipients from RFC 6638 Recipient header or ATTENDEE properties.
            let mut recipients: Vec<String> = headers
                .get_all("Recipient")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|s| s.split(','))
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();

            if recipients.is_empty() {
                recipients = cal.attendees().into_iter().map(str::to_owned).collect();
            }
            if recipients.is_empty() {
                return Err(ServerError::BadRequest(
                    "scheduling POST requires at least one Recipient or ATTENDEE".into(),
                ));
            }

            let is_freebusy = cal
                .primary_component()
                .is_some_and(|c| c.kind == ComponentKind::VFreeBusy);

            let mut results = Vec::with_capacity(recipients.len());

            for recip_raw in recipients {
                let email = strip_mailto(&recip_raw);
                let Ok(target_principal) = state.store.get_principal_by_email(email).await else {
                    if is_freebusy {
                        results.push(ScheduleRecipientResponse {
                            recipient_href: recip_raw,
                            request_status: "3.7;Invalid Calendar User".into(),
                            calendar_data: None,
                        });
                    } else {
                        let imip_msg = ImipMessage {
                            sender: strip_mailto(&sender).to_owned(),
                            recipient: email.to_owned(),
                            method: itip_method.clone(),
                            uid: uid.clone(),
                            summary: cal.summary().map(str::to_owned),
                            ical_data: text.clone(),
                        };
                        let status = match state.imip.send_itip(imip_msg).await {
                            Ok(()) => "2.0;Success".into(),
                            Err(_) => "3.7;Invalid Calendar User".into(),
                        };
                        results.push(ScheduleRecipientResponse {
                            recipient_href: recip_raw,
                            request_status: status,
                            calendar_data: None,
                        });
                    }
                    continue;
                };

                if is_freebusy {
                    let start = cal.dtstart_utc().ok_or_else(|| {
                        ServerError::BadRequest("VFREEBUSY requires DTSTART".into())
                    })?;
                    let end = cal.dtend_utc().ok_or_else(|| {
                        ServerError::BadRequest("VFREEBUSY requires DTEND".into())
                    })?;

                    let target_cals = state
                        .store
                        .list_collections(target_principal.id, CollectionKind::Calendar)
                        .await?;
                    let mut parsed_cals = Vec::new();
                    for c in target_cals {
                        if let Ok(objs) = state.store.list_objects(c.id).await {
                            for o in objs {
                                if let Ok(parsed) = ICalendar::parse(&o.data) {
                                    parsed_cals.push(parsed);
                                }
                            }
                        }
                    }

                    let fb_cal = build_free_busy_calendar(
                        &parsed_cals,
                        start,
                        end,
                        Some(&sender),
                        Some(&recip_raw),
                        Some(&uid),
                    );
                    results.push(ScheduleRecipientResponse {
                        recipient_href: recip_raw,
                        request_status: "2.0;Success".into(),
                        calendar_data: Some(fb_cal.to_ical_string()),
                    });
                } else {
                    // Deliver iTIP REQUEST / REPLY / CANCEL to recipient's inbox.
                    state.metrics.inc_scheduling_deliveries();
                    state
                        .store
                        .create_schedule_message(NewScheduleMessage {
                            principal_id: target_principal.id,
                            box_kind: ScheduleBoxKind::Inbox,
                            sender: sender.clone(),
                            recipient: recip_raw.clone(),
                            method: itip_method.clone(),
                            uid: uid.clone(),
                            data: text.clone(),
                        })
                        .await?;
                    results.push(ScheduleRecipientResponse {
                        recipient_href: recip_raw,
                        request_status: "2.0;Success".into(),
                        calendar_data: None,
                    });
                }
            }

            let xml = ScheduleResponse { responses: results }.to_xml()?;
            let mut resp = (StatusCode::OK, xml).into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/xml; charset=utf-8"),
            );
            Ok(resp)
        }
        _ => Err(ServerError::MethodNotAllowed),
    }
}

fn strip_mailto(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("mailto:") {
        &trimmed[7..]
    } else {
        trimmed
    }
}

async fn build_collection_aces<S: DavStore>(
    store: &S,
    base: &str,
    owner: &Principal,
    collection_id: Uuid,
) -> Result<Vec<AceXml>, ServerError> {
    let mut aces = vec![AceXml {
        principal_href: format!("{base}/principals/{}/", owner.username),
        privileges: vec!["all".into()],
        protected: true,
    }];
    for entry in store.get_acls(collection_id).await? {
        if let Ok(grantee) = store.get_principal_by_id(entry.grantee_principal_id).await {
            aces.push(AceXml {
                principal_href: format!("{base}/principals/{}/", grantee.username),
                privileges: entry
                    .privileges
                    .iter()
                    .map(|p| p.as_dav_name().to_owned())
                    .collect(),
                protected: false,
            });
        }
    }
    Ok(aces)
}

fn extract_principal_username_from_href(href: &str) -> Option<&str> {
    let trimmed = href.trim().trim_end_matches('/');
    let (_, rest) = trimmed.rsplit_once("/principals/")?;
    if rest.is_empty() || rest.contains('/') {
        None
    } else {
        Some(rest)
    }
}

fn parse_destination_object(
    dest_raw: &str,
    base: &str,
) -> Result<(CollectionKind, String, String, String), ServerError> {
    let path = if let Some(idx) = dest_raw.find("://") {
        let after_scheme = &dest_raw[idx + 3..];
        after_scheme
            .find('/')
            .map_or("", |slash| &after_scheme[slash..])
    } else {
        dest_raw
    };
    let stripped = path
        .trim()
        .strip_prefix(base)
        .unwrap_or(path.trim())
        .trim_start_matches('/');
    let parts: Vec<&str> = stripped.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() != 4 {
        return Err(ServerError::BadRequest(format!(
            "invalid Destination path: {dest_raw}"
        )));
    }
    let kind = match parts[0] {
        "calendars" => CollectionKind::Calendar,
        "addressbooks" => CollectionKind::Addressbook,
        _ => {
            return Err(ServerError::BadRequest(format!(
                "unsupported Destination collection kind: {}",
                parts[0]
            )));
        }
    };
    Ok((
        kind,
        parts[1].to_owned(),
        parts[2].to_owned(),
        parts[3].to_owned(),
    ))
}

fn extract_lock_tokens_from_if(headers: &HeaderMap) -> Vec<String> {
    let Some(raw) = headers.get("If").and_then(|v| v.to_str().ok()) else {
        return Vec::new();
    };
    let mut tokens = Vec::new();
    let mut rest = raw;
    while let Some(start) = rest.find('<') {
        let after = &rest[start + 1..];
        if let Some(end) = after.find('>') {
            let tok = after[..end].trim();
            if tok.starts_with("opaquelocktoken:") {
                tokens.push(tok.to_owned());
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    tokens
}

fn parse_lock_timeout_secs(headers: &HeaderMap) -> i64 {
    let Some(raw) = headers.get("Timeout").and_then(|v| v.to_str().ok()) else {
        return 3600;
    };
    for part in raw.split(',') {
        let trimmed = part.trim();
        if let Some(secs_str) = trimmed
            .strip_prefix("Second-")
            .or_else(|| trimmed.strip_prefix("second-"))
        {
            if let Ok(secs) = secs_str.trim().parse::<i64>() {
                return secs.clamp(60, 86_400);
            }
        }
    }
    3600
}

async fn ensure_not_locked<S: DavStore>(
    store: &S,
    obj_path: &str,
    col_path: &str,
    headers: &HeaderMap,
) -> Result<(), ServerError> {
    let mut active = store.get_locks(obj_path).await?;
    active.extend(store.get_locks(col_path).await?);
    if active.is_empty() {
        return Ok(());
    }
    let supplied = extract_lock_tokens_from_if(headers);
    if active
        .iter()
        .any(|l| supplied.iter().any(|t| t == &l.token))
    {
        Ok(())
    } else {
        Err(ServerError::Locked)
    }
}

async fn handle_lock<S: DavStore>(
    store: &S,
    metrics: &crate::server::metrics::DavMetrics,
    resource_path: &str,
    actor: &Principal,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, ServerError> {
    let timeout_secs = parse_lock_timeout_secs(headers);
    let expires_at = Utc::now() + ChronoDuration::seconds(timeout_secs);

    let lock = if body.iter().all(u8::is_ascii_whitespace) {
        let tokens = extract_lock_tokens_from_if(headers);
        let tok = tokens.first().ok_or_else(|| {
            ServerError::BadRequest("LOCK refresh requires If header with lock token".into())
        })?;
        store.refresh_lock(tok, expires_at).await?
    } else {
        let req = parse_lockinfo(body)?;
        let scope = match req.scope {
            XmlLockScope::Exclusive => LockScope::Exclusive,
            XmlLockScope::Shared => LockScope::Shared,
        };
        let depth = headers
            .get("Depth")
            .and_then(|v| v.to_str().ok())
            .map_or_else(|| "0".into(), |s| s.trim().to_owned());
        store
            .create_lock(NewLock {
                resource_path: resource_path.to_owned(),
                owner_principal_id: actor.id,
                owner_label: req
                    .owner
                    .or_else(|| Some(format!("mailto:{}", actor.email))),
                scope,
                depth,
                expires_at,
            })
            .await
            .inspect(|_| metrics.inc_active_locks())?
    };

    let active_xml = ActiveLockXml {
        scope_exclusive: lock.scope == LockScope::Exclusive,
        depth: lock.depth.clone(),
        owner: lock.owner_label.clone(),
        timeout_seconds: u64::try_from(timeout_secs).unwrap_or(3600),
        token: lock.token.clone(),
    };
    let xml = serialize_lock_prop(&active_xml)?;
    let mut resp = (StatusCode::OK, xml).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    if let Ok(hv) = HeaderValue::from_str(&format!("<{}>", lock.token)) {
        resp.headers_mut().insert("Lock-Token", hv);
    }
    Ok(resp)
}

async fn handle_unlock<S: DavStore>(
    store: &S,
    metrics: &crate::server::metrics::DavMetrics,
    headers: &HeaderMap,
) -> Result<Response, ServerError> {
    let raw = headers
        .get("Lock-Token")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ServerError::BadRequest("UNLOCK requires Lock-Token header".into()))?;
    let token = raw
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim();
    store.delete_lock(token).await?;
    metrics.dec_active_locks();
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn run_implicit_scheduling_on_put<S: DavStore, A: DavAuthBackend>(
    state: &AppState<S, A>,
    actor: &Principal,
    cal: &ICalendar,
) {
    let Some(org_raw) = cal.organizer() else {
        return;
    };
    let org_email = strip_mailto(org_raw);
    let uid = cal.uid().unwrap_or("unknown").to_owned();

    if org_email.eq_ignore_ascii_case(&actor.email) {
        // Organizer created/updated event -> send iTIP REQUEST to all attendees.
        let itip_data = cal.with_method("REQUEST").to_ical_string();
        for att_raw in cal.attendees() {
            let att_email = strip_mailto(att_raw);
            if att_email.eq_ignore_ascii_case(&actor.email) {
                continue;
            }
            if let Ok(target) = state.store.get_principal_by_email(att_email).await {
                state.metrics.inc_scheduling_deliveries();
                let _ = state
                    .store
                    .create_schedule_message(NewScheduleMessage {
                        principal_id: target.id,
                        box_kind: ScheduleBoxKind::Inbox,
                        sender: format!("mailto:{}", actor.email),
                        recipient: format!("mailto:{att_email}"),
                        method: "REQUEST".into(),
                        uid: uid.clone(),
                        data: itip_data.clone(),
                    })
                    .await;
            } else {
                let _ = state
                    .imip
                    .send_itip(ImipMessage {
                        sender: actor.email.clone(),
                        recipient: att_email.to_owned(),
                        method: "REQUEST".into(),
                        uid: uid.clone(),
                        summary: cal.summary().map(str::to_owned),
                        ical_data: itip_data.clone(),
                    })
                    .await;
            }
        }
    } else if let Some(partstat) = cal.attendee_partstat(&actor.email) {
        // Attendee updated their PARTSTAT -> deliver iTIP REPLY to organizer & update organizer's event!
        let itip_data = cal.with_method("REPLY").to_ical_string();
        if let Ok(org_principal) = state.store.get_principal_by_email(org_email).await {
            state.metrics.inc_scheduling_deliveries();
            state.metrics.inc_scheduling_deliveries();
            let _ = state
                .store
                .create_schedule_message(NewScheduleMessage {
                    principal_id: org_principal.id,
                    box_kind: ScheduleBoxKind::Inbox,
                    sender: format!("mailto:{}", actor.email),
                    recipient: format!("mailto:{org_email}"),
                    method: "REPLY".into(),
                    uid: uid.clone(),
                    data: itip_data,
                })
                .await;

            // Propagate PARTSTAT directly into organizer's calendar object matching UID.
            if let Ok(org_cals) = state
                .store
                .list_collections(org_principal.id, CollectionKind::Calendar)
                .await
            {
                for org_col in org_cals {
                    if let Ok(Some(org_obj)) =
                        state.store.find_object_by_uid(org_col.id, &uid).await
                    {
                        if let Ok(mut org_cal) = ICalendar::parse(&org_obj.data) {
                            if org_cal.update_attendee_partstat(&actor.email, &partstat) {
                                let updated_data = org_cal.to_ical_string();
                                let _ = state
                                    .store
                                    .put_object(
                                        NewObject {
                                            collection_id: org_col.id,
                                            href_name: org_obj.href_name,
                                            uid: org_obj.uid,
                                            content_type: org_obj.content_type,
                                            data: updated_data,
                                            summary: org_obj.summary,
                                            component_kind: org_obj.component_kind,
                                            dtstart: org_obj.dtstart,
                                            dtend: org_obj.dtend,
                                        },
                                        PutCondition::None,
                                    )
                                    .await;
                                break;
                            }
                        }
                    }
                }
            }
        } else {
            let _ = state
                .imip
                .send_itip(ImipMessage {
                    sender: actor.email.clone(),
                    recipient: org_email.to_owned(),
                    method: "REPLY".into(),
                    uid,
                    summary: cal.summary().map(str::to_owned),
                    ical_data: itip_data,
                })
                .await;
        }
    }
}

async fn run_implicit_scheduling_on_delete<S: DavStore, A: DavAuthBackend>(
    state: &AppState<S, A>,
    actor: &Principal,
    cal: &ICalendar,
) {
    let Some(org_raw) = cal.organizer() else {
        return;
    };
    let org_email = strip_mailto(org_raw);
    if !org_email.eq_ignore_ascii_case(&actor.email) {
        return;
    }
    let uid = cal.uid().unwrap_or("unknown").to_owned();
    let itip_data = cal.with_method("CANCEL").to_ical_string();

    for att_raw in cal.attendees() {
        let att_email = strip_mailto(att_raw);
        if att_email.eq_ignore_ascii_case(&actor.email) {
            continue;
        }
        if let Ok(target) = state.store.get_principal_by_email(att_email).await {
            let _ = state
                .store
                .create_schedule_message(NewScheduleMessage {
                    principal_id: target.id,
                    box_kind: ScheduleBoxKind::Inbox,
                    sender: format!("mailto:{}", actor.email),
                    recipient: format!("mailto:{att_email}"),
                    method: "CANCEL".into(),
                    uid: uid.clone(),
                    data: itip_data.clone(),
                })
                .await;
        } else {
            let _ = state
                .imip
                .send_itip(ImipMessage {
                    sender: actor.email.clone(),
                    recipient: att_email.to_owned(),
                    method: "CANCEL".into(),
                    uid: uid.clone(),
                    summary: cal.summary().map(str::to_owned),
                    ical_data: itip_data.clone(),
                })
                .await;
        }
    }
}
