//! Provisioning regression tests (mailox wave2): env config, service-token
//! admin endpoint, auto-provision on first login, and the sync-collection
//! limit/token truncation bug.

use axum::body::Body;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

use davbay::config::AppConfig;
use davbay::server::{build_router, AppState, ServerConfig, StaticAuthenticator};
use davbay::store::MemoryStore;

const SERVICE_TOKEN: &str = "test-service-token";

fn basic_auth(user: &str, pass: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{user}:{pass}")))
}

fn app_with_service_token() -> axum::Router {
    let cfg = ServerConfig {
        service_token: Some(SERVICE_TOKEN.into()),
        backend: "memory".into(),
        ..ServerConfig::default()
    };
    build_router(AppState::new(
        MemoryStore::new(),
        StaticAuthenticator::new(),
        cfg,
    ))
}

async fn body_string(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    auth: Option<&str>,
    body: impl Into<Body>,
) -> (StatusCode, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(auth) = auth {
        builder = builder.header(header::AUTHORIZATION, auth);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(body.into()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    (status, body_string(resp).await)
}

fn method(name: &str) -> Method {
    Method::from_bytes(name.as_bytes()).unwrap()
}

#[test]
fn env_config_database_url_implies_postgres_and_token() {
    let mut cfg = AppConfig::default();
    cfg.apply_env(|key| match key {
        "DATABASE_URL" => Some("postgres://u:p@db:5432/davbay".into()),
        "SERVICE_TOKEN" => Some("svc".into()),
        "BIND" => Some("0.0.0.0:8082".into()),
        _ => None,
    });
    assert_eq!(cfg.storage.backend, "postgres");
    assert_eq!(cfg.auth.service_token.as_deref(), Some("svc"));
    assert_eq!(cfg.server.bind, "0.0.0.0:8082");
    cfg.validate().expect("env config validates");
}

#[tokio::test]
async fn service_create_principal_then_dav_event_and_contact_flow() {
    let app = app_with_service_token();
    let svc = format!("Bearer {SERVICE_TOKEN}");

    // Create principal via the admin endpoint (panel -> davbay).
    let (status, body) = send(
        &app,
        Method::POST,
        "/admin/principals",
        Some(&svc),
        Body::from(
            r#"{"username":"carol","email":"carol@example.com","display_name":"Carol","password":"carol-secret"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body.contains(r#""created":true"#), "{body}");
    assert!(body.contains("/dav/calendars/carol/default/"), "{body}");
    assert!(body.contains("/dav/addressbooks/carol/contacts/"), "{body}");

    // Idempotent re-post: 200, not created, defaults still there.
    let (status, body) = send(
        &app,
        Method::POST,
        "/admin/principals",
        Some(&svc),
        Body::from(r#"{"username":"carol","password":"carol-secret"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains(r#""created":false"#), "{body}");

    // Admin health detail behind the same token.
    let (status, body) = send(
        &app,
        Method::GET,
        "/admin/health",
        Some(&svc),
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains(r#""backend":"memory""#), "{body}");

    // The provisioned password logs in immediately (Argon2id hash).
    let auth = basic_auth("carol", "carol-secret");
    let (status, body) = send(
        &app,
        method("PROPFIND"),
        "/dav/",
        Some(&auth),
        Body::from(
            r#"<D:propfind xmlns:D="DAV:"><D:prop><D:current-user-principal/></D:prop></D:propfind>"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");
    assert!(body.contains("/dav/principals/carol/"), "{body}");

    // PUT + GET + REPORT an event in the default calendar.
    let ics = "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//davbay//Test//EN\nBEGIN:VEVENT\nUID:ev-1@example.com\nDTSTART:20261220T100000Z\nDTEND:20261220T110000Z\nSUMMARY:Provisioned Event\nEND:VEVENT\nEND:VCALENDAR\n";
    let (status, body) = send(
        &app,
        Method::PUT,
        "/dav/calendars/carol/default/ev-1.ics",
        Some(&auth),
        Body::from(ics),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = send(
        &app,
        Method::GET,
        "/dav/calendars/carol/default/ev-1.ics",
        Some(&auth),
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Provisioned Event"), "{body}");
    let (status, body) = send(
        &app,
        method("REPORT"),
        "/dav/calendars/carol/default/",
        Some(&auth),
        Body::from(
            r#"<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
                 <D:prop><D:getetag/><C:calendar-data/></D:prop>
                 <C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">
                   <C:time-range start="20261220T000000Z" end="20261221T000000Z"/>
                 </C:comp-filter></C:comp-filter></C:filter>
               </C:calendar-query>"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");
    assert!(body.contains("ev-1.ics"), "{body}");
    assert!(body.contains("Provisioned Event"), "{body}");

    // PUT + GET + REPORT a contact in the default address book.
    let vcard =
        "BEGIN:VCARD\nVERSION:4.0\nUID:c-1\nFN:Dana Doe\nEMAIL:dana@example.com\nEND:VCARD\n";
    let (status, body) = send(
        &app,
        Method::PUT,
        "/dav/addressbooks/carol/contacts/dana.vcf",
        Some(&auth),
        Body::from(vcard),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = send(
        &app,
        Method::GET,
        "/dav/addressbooks/carol/contacts/dana.vcf",
        Some(&auth),
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Dana Doe"), "{body}");
    let (status, body) = send(
        &app,
        method("REPORT"),
        "/dav/addressbooks/carol/contacts/",
        Some(&auth),
        Body::from(
            r#"<CARD:addressbook-query xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
                 <D:prop><D:getetag/><CARD:address-data/></D:prop>
                 <CARD:filter><CARD:prop-filter name="EMAIL">
                   <CARD:text-match>example.com</CARD:text-match>
                 </CARD:prop-filter></CARD:filter>
               </CARD:addressbook-query>"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");
    assert!(body.contains("dana.vcf"), "{body}");
    assert!(body.contains("Dana Doe"), "{body}");
}

#[tokio::test]
async fn admin_endpoint_requires_service_token() {
    let app = app_with_service_token();
    let payload = r#"{"username":"mallory","password":"x"}"#;

    let (status, _) = send(
        &app,
        Method::POST,
        "/admin/principals",
        None,
        Body::from(payload),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = send(
        &app,
        Method::POST,
        "/admin/principals",
        Some("Bearer wrong-token"),
        Body::from(payload),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // A DAV user password is not a service token.
    let (status, _) = send(
        &app,
        Method::POST,
        "/admin/principals",
        Some(&basic_auth("mallory", "x")),
        Body::from(payload),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Creating without a password/hash is a 400, not a passwordless account.
    let svc = format!("Bearer {SERVICE_TOKEN}");
    let (status, _) = send(
        &app,
        Method::POST,
        "/admin/principals",
        Some(&svc),
        Body::from(r#"{"username":"nopass"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // /metrics requires the token when one is configured.
    let (status, _) = send(&app, Method::GET, "/metrics", None, Body::empty()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send(&app, Method::GET, "/metrics", Some(&svc), Body::empty()).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn admin_api_disabled_without_service_token() {
    let app = build_router(AppState::new(
        MemoryStore::new(),
        StaticAuthenticator::new(),
        ServerConfig::default(),
    ));
    let (status, _) = send(
        &app,
        Method::POST,
        "/admin/principals",
        Some("Bearer anything"),
        Body::from(r#"{"username":"x","password":"y"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn auto_provision_on_first_successful_login() {
    // Auth knows dave (e.g. bootstrap/shared account) but no principal row.
    let auth_backend = StaticAuthenticator::new().with_user("dave", "dave-secret");
    let app = build_router(AppState::new(
        MemoryStore::new(),
        auth_backend,
        ServerConfig::default(),
    ));

    // Wrong password: still 401, nothing provisioned.
    let (status, _) = send(
        &app,
        method("PROPFIND"),
        "/dav/",
        Some(&basic_auth("dave", "wrong")),
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // First good login provisions principal + defaults instead of 401.
    let auth = basic_auth("dave", "dave-secret");
    let (status, body) = send(
        &app,
        method("PROPFIND"),
        "/dav/",
        Some(&auth),
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");
    assert!(body.contains("/dav/principals/dave/"), "{body}");

    let ics = "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//davbay//Test//EN\nBEGIN:VEVENT\nUID:ev-dave@example.com\nDTSTART:20261220T100000Z\nDTEND:20261220T110000Z\nSUMMARY:Auto Provisioned\nEND:VEVENT\nEND:VCALENDAR\n";
    let (status, body) = send(
        &app,
        Method::PUT,
        "/dav/calendars/dave/default/ev.ics",
        Some(&auth),
        Body::from(ics),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn sync_collection_limit_returns_resumable_token() {
    let app = app_with_service_token();
    let svc = format!("Bearer {SERVICE_TOKEN}");
    let (status, _) = send(
        &app,
        Method::POST,
        "/admin/principals",
        Some(&svc),
        Body::from(r#"{"username":"erin","password":"erin-secret"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let auth = basic_auth("erin", "erin-secret");

    for n in 1..=3 {
        let ics = format!(
            "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//davbay//Test//EN\nBEGIN:VEVENT\nUID:ev-{n}@example.com\nDTSTART:20261220T100000Z\nDTEND:20261220T110000Z\nSUMMARY:Event {n}\nEND:VEVENT\nEND:VCALENDAR\n"
        );
        let (status, body) = send(
            &app,
            Method::PUT,
            &format!("/dav/calendars/erin/default/ev-{n}.ics"),
            Some(&auth),
            Body::from(ics),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    // Initial sync truncated to 1 result must not hand back the current
    // token (that would skip ev-2/ev-3 forever).
    let (status, body) = send(
        &app,
        method("REPORT"),
        "/dav/calendars/erin/default/",
        Some(&auth),
        Body::from(
            r#"<D:sync-collection xmlns:D="DAV:">
                 <D:sync-token/><D:sync-level>1</D:sync-level>
                 <D:limit><D:nresults>1</D:nresults></D:limit>
                 <D:prop><D:getetag/></D:prop>
               </D:sync-collection>"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");
    assert!(body.contains("ev-1.ics"), "{body}");
    assert!(!body.contains("ev-3.ics"), "{body}");
    let token = extract_sync_token(&body).expect("sync token present");

    // Resuming from the truncated token yields the remaining changes.
    let resume = format!(
        r#"<D:sync-collection xmlns:D="DAV:">
             <D:sync-token>{token}</D:sync-token><D:sync-level>1</D:sync-level>
             <D:prop><D:getetag/></D:prop>
           </D:sync-collection>"#
    );
    let (status, body) = send(
        &app,
        method("REPORT"),
        "/dav/calendars/erin/default/",
        Some(&auth),
        Body::from(resume),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");
    assert!(body.contains("ev-2.ics"), "{body}");
    assert!(body.contains("ev-3.ics"), "{body}");
}

fn extract_sync_token(xml: &str) -> Option<String> {
    let start = xml.find("urn:davbay:sync:")?;
    let rest = &xml[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_alphanumeric() && c != ':' && c != '-')
        .unwrap_or(rest.len());
    Some(rest[..end].to_owned())
}

async fn send_headers(
    app: &axum::Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: impl Into<Body>,
) -> (StatusCode, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(body.into()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    (status, body_string(resp).await)
}

/// Webmail proxy path: service token + X-Davbay-Principal acts as the
/// mailbox user (no mailbox password available to the panel). A wrong
/// token must 401, and DELETE principal with the token must remove it.
#[tokio::test]
async fn service_impersonation_and_principal_delete_work() {
    let app = app_with_service_token();
    let svc = format!("Bearer {SERVICE_TOKEN}");
    let (status, _) = send(
        &app,
        Method::POST,
        "/admin/principals",
        Some(&svc),
        Body::from(
            r#"{"username":"frank@example.com","email":"frank@example.com","password":"frank-secret"}"#,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let propfind = r#"<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:prop><D:current-user-principal/></D:prop></D:propfind>"#;
    // Impersonated PROPFIND (what the mailox webmail davProxy sends).
    let (status, body) = send_headers(
        &app,
        method("PROPFIND"),
        "/dav/calendars/frank@example.com/",
        &[
            ("x-service-token", SERVICE_TOKEN),
            ("x-davbay-principal", "frank@example.com"),
            ("depth", "0"),
        ],
        Body::from(propfind),
    )
    .await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");

    // Impersonated PUT + GET round-trip.
    let ics = "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//davbay//Test//EN\nBEGIN:VEVENT\nUID:imp-1@example.com\nDTSTART:20261220T100000Z\nDTEND:20261220T110000Z\nSUMMARY:Impersonated\nEND:VEVENT\nEND:VCALENDAR\n";
    let (status, body) = send_headers(
        &app,
        Method::PUT,
        "/dav/calendars/frank@example.com/default/imp-1.ics",
        &[
            ("x-service-token", SERVICE_TOKEN),
            ("x-davbay-principal", "frank@example.com"),
            ("content-type", "text/calendar"),
        ],
        Body::from(ics),
    )
    .await;
    assert!(
        status == StatusCode::CREATED || status == StatusCode::NO_CONTENT,
        "{status} {body}"
    );

    // Wrong service token: impersonation must not trigger.
    let (status, _) = send_headers(
        &app,
        method("PROPFIND"),
        "/dav/calendars/frank@example.com/",
        &[
            ("x-service-token", "wrong-token"),
            ("x-davbay-principal", "frank@example.com"),
        ],
        Body::from(propfind),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Principal header without any token: also 401.
    let (status, _) = send_headers(
        &app,
        method("PROPFIND"),
        "/dav/calendars/frank@example.com/",
        &[("x-davbay-principal", "frank@example.com")],
        Body::from(propfind),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Mailbox deletion: DELETE principal with the service token.
    let (status, _) = send_headers(
        &app,
        Method::DELETE,
        "/dav/principals/frank@example.com/",
        &[("x-service-token", SERVICE_TOKEN)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Gone: Basic auth now fails and a second delete is 404.
    let auth = basic_auth("frank@example.com", "frank-secret");
    let (status, _) = send(
        &app,
        method("PROPFIND"),
        "/dav/",
        Some(&auth),
        Body::from(propfind),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = send_headers(
        &app,
        Method::DELETE,
        "/dav/principals/frank@example.com/",
        &[("x-service-token", SERVICE_TOKEN)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
