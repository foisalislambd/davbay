use std::sync::Arc;

use davbay::server::{
    build_router, AppState, Argon2Authenticator, RecordingImipMailer, ServerConfig,
    StaticAuthenticator,
};
use davbay::store::{AclEntry, AclPrivilege, CollectionKind, DavStore, InMemoryDavStore};
use http::{header, Method, StatusCode};
use reqwest::redirect::Policy;
use tokio::net::TcpListener;

struct LiveServer {
    base_url: String,
    store: Arc<InMemoryDavStore>,
    imip: Arc<RecordingImipMailer>,
    client: reqwest::Client,
}

async fn spawn_live_server() -> LiveServer {
    let store = Arc::new(InMemoryDavStore::new());
    store
        .provision_principal_with_defaults("alice", "Alice Example", "alice@mailox.local")
        .await
        .expect("provision alice");
    store
        .provision_principal_with_defaults("bob", "Bob Example", "bob@mailox.local")
        .await
        .expect("provision bob");

    let auth = Argon2Authenticator::new()
        .with_argon2_user("alice", "alice-secret-pass")
        .expect("argon2 alice")
        .with_argon2_user("bob", "bob-secret-pass")
        .expect("argon2 bob")
        .with_bearer_token("alice-bearer-token-123", "alice");

    // Share the store via a thin Arc wrapper or directly; AppState owns S, so wrap Arc<InMemoryDavStore>
    // Actually we can use a cloned handle by spawning with our own store wrapper.
    let store_for_server = SharedStore(Arc::clone(&store));
    let imip = Arc::new(RecordingImipMailer::new());
    let state = AppState::with_imip_mailer(
        store_for_server,
        auth,
        ServerConfig::default(),
        Arc::clone(&imip) as Arc<dyn davbay::server::ImipMailer>,
    );
    let router = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .expect("reqwest client");

    LiveServer {
        base_url: format!("http://{addr}"),
        store,
        imip,
        client,
    }
}

#[derive(Debug, Clone)]
struct SharedStore(Arc<InMemoryDavStore>);

#[async_trait::async_trait]
impl DavStore for SharedStore {
    async fn create_principal(
        &self,
        input: davbay::store::NewPrincipal,
    ) -> Result<davbay::store::Principal, davbay::store::StoreError> {
        self.0.create_principal(input).await
    }
    async fn get_principal_by_username(
        &self,
        username: &str,
    ) -> Result<davbay::store::Principal, davbay::store::StoreError> {
        self.0.get_principal_by_username(username).await
    }
    async fn get_principal_by_email(
        &self,
        email: &str,
    ) -> Result<davbay::store::Principal, davbay::store::StoreError> {
        self.0.get_principal_by_email(email).await
    }
    async fn get_principal_by_id(
        &self,
        id: uuid::Uuid,
    ) -> Result<davbay::store::Principal, davbay::store::StoreError> {
        self.0.get_principal_by_id(id).await
    }
    async fn list_principals(
        &self,
    ) -> Result<Vec<davbay::store::Principal>, davbay::store::StoreError> {
        self.0.list_principals().await
    }
    async fn search_principals(
        &self,
        query: &str,
    ) -> Result<Vec<davbay::store::Principal>, davbay::store::StoreError> {
        self.0.search_principals(query).await
    }
    async fn update_principal(
        &self,
        username: &str,
        display_name: &str,
        email: &str,
    ) -> Result<davbay::store::Principal, davbay::store::StoreError> {
        self.0.update_principal(username, display_name, email).await
    }
    async fn set_principal_password_hash(
        &self,
        username: &str,
        phc_hash: &str,
    ) -> Result<(), davbay::store::StoreError> {
        self.0.set_principal_password_hash(username, phc_hash).await
    }
    async fn get_principal_password_hash(
        &self,
        username: &str,
    ) -> Result<Option<String>, davbay::store::StoreError> {
        self.0.get_principal_password_hash(username).await
    }
    async fn create_collection(
        &self,
        input: davbay::store::NewCollection,
    ) -> Result<davbay::store::Collection, davbay::store::StoreError> {
        self.0.create_collection(input).await
    }
    async fn get_collection(
        &self,
        owner_id: uuid::Uuid,
        kind: CollectionKind,
        slug: &str,
    ) -> Result<davbay::store::Collection, davbay::store::StoreError> {
        self.0.get_collection(owner_id, kind, slug).await
    }
    async fn list_collections(
        &self,
        owner_id: uuid::Uuid,
        kind: CollectionKind,
    ) -> Result<Vec<davbay::store::Collection>, davbay::store::StoreError> {
        self.0.list_collections(owner_id, kind).await
    }
    async fn update_collection(
        &self,
        collection_id: uuid::Uuid,
        patch: davbay::store::CollectionPatch,
    ) -> Result<davbay::store::Collection, davbay::store::StoreError> {
        self.0.update_collection(collection_id, patch).await
    }
    async fn delete_collection(
        &self,
        collection_id: uuid::Uuid,
    ) -> Result<(), davbay::store::StoreError> {
        self.0.delete_collection(collection_id).await
    }
    async fn get_object(
        &self,
        collection_id: uuid::Uuid,
        href_name: &str,
    ) -> Result<davbay::store::DavObject, davbay::store::StoreError> {
        self.0.get_object(collection_id, href_name).await
    }
    async fn list_objects(
        &self,
        collection_id: uuid::Uuid,
    ) -> Result<Vec<davbay::store::DavObject>, davbay::store::StoreError> {
        self.0.list_objects(collection_id).await
    }
    async fn find_object_by_uid(
        &self,
        collection_id: uuid::Uuid,
        uid: &str,
    ) -> Result<Option<davbay::store::DavObject>, davbay::store::StoreError> {
        self.0.find_object_by_uid(collection_id, uid).await
    }
    async fn copy_object(
        &self,
        src_collection_id: uuid::Uuid,
        src_href: &str,
        dst_collection_id: uuid::Uuid,
        dst_href: &str,
        overwrite: bool,
    ) -> Result<davbay::store::PutOutcome, davbay::store::StoreError> {
        self.0
            .copy_object(
                src_collection_id,
                src_href,
                dst_collection_id,
                dst_href,
                overwrite,
            )
            .await
    }
    async fn move_object(
        &self,
        src_collection_id: uuid::Uuid,
        src_href: &str,
        dst_collection_id: uuid::Uuid,
        dst_href: &str,
        overwrite: bool,
    ) -> Result<davbay::store::PutOutcome, davbay::store::StoreError> {
        self.0
            .move_object(
                src_collection_id,
                src_href,
                dst_collection_id,
                dst_href,
                overwrite,
            )
            .await
    }
    async fn put_object(
        &self,
        input: davbay::store::NewObject,
        condition: davbay::store::PutCondition,
    ) -> Result<davbay::store::PutOutcome, davbay::store::StoreError> {
        self.0.put_object(input, condition).await
    }
    async fn delete_object(
        &self,
        collection_id: uuid::Uuid,
        href_name: &str,
        if_match: Option<&str>,
    ) -> Result<(), davbay::store::StoreError> {
        self.0
            .delete_object(collection_id, href_name, if_match)
            .await
    }
    async fn changes_since(
        &self,
        collection_id: uuid::Uuid,
        since_token: Option<u64>,
    ) -> Result<(u64, Vec<davbay::store::SyncChange>), davbay::store::StoreError> {
        self.0.changes_since(collection_id, since_token).await
    }
    async fn set_acl(&self, entry: AclEntry) -> Result<(), davbay::store::StoreError> {
        self.0.set_acl(entry).await
    }
    async fn replace_acls(
        &self,
        collection_id: uuid::Uuid,
        entries: Vec<AclEntry>,
    ) -> Result<Vec<AclEntry>, davbay::store::StoreError> {
        self.0.replace_acls(collection_id, entries).await
    }
    async fn list_delegated_collections(
        &self,
        grantee_principal_id: uuid::Uuid,
    ) -> Result<Vec<davbay::store::DelegatedCollection>, davbay::store::StoreError> {
        self.0
            .list_delegated_collections(grantee_principal_id)
            .await
    }
    async fn get_acls(
        &self,
        collection_id: uuid::Uuid,
    ) -> Result<Vec<AclEntry>, davbay::store::StoreError> {
        self.0.get_acls(collection_id).await
    }
    async fn check_privilege(
        &self,
        collection_id: uuid::Uuid,
        principal_id: uuid::Uuid,
        privilege: AclPrivilege,
    ) -> Result<bool, davbay::store::StoreError> {
        self.0
            .check_privilege(collection_id, principal_id, privilege)
            .await
    }
    async fn create_schedule_message(
        &self,
        msg: davbay::store::NewScheduleMessage,
    ) -> Result<davbay::store::ScheduleMessage, davbay::store::StoreError> {
        self.0.create_schedule_message(msg).await
    }
    async fn list_schedule_messages(
        &self,
        principal_id: uuid::Uuid,
        box_kind: davbay::store::ScheduleBoxKind,
    ) -> Result<Vec<davbay::store::ScheduleMessage>, davbay::store::StoreError> {
        self.0.list_schedule_messages(principal_id, box_kind).await
    }
    async fn get_schedule_message(
        &self,
        principal_id: uuid::Uuid,
        box_kind: davbay::store::ScheduleBoxKind,
        id: uuid::Uuid,
    ) -> Result<davbay::store::ScheduleMessage, davbay::store::StoreError> {
        self.0
            .get_schedule_message(principal_id, box_kind, id)
            .await
    }
    async fn delete_schedule_message(
        &self,
        principal_id: uuid::Uuid,
        box_kind: davbay::store::ScheduleBoxKind,
        id: uuid::Uuid,
    ) -> Result<(), davbay::store::StoreError> {
        self.0
            .delete_schedule_message(principal_id, box_kind, id)
            .await
    }
    async fn create_lock(
        &self,
        lock: davbay::store::NewLock,
    ) -> Result<davbay::store::DavLock, davbay::store::StoreError> {
        self.0.create_lock(lock).await
    }
    async fn get_locks(
        &self,
        resource_path: &str,
    ) -> Result<Vec<davbay::store::DavLock>, davbay::store::StoreError> {
        self.0.get_locks(resource_path).await
    }
    async fn refresh_lock(
        &self,
        token: &str,
        expires_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<davbay::store::DavLock, davbay::store::StoreError> {
        self.0.refresh_lock(token, expires_at).await
    }
    async fn delete_lock(&self, token: &str) -> Result<(), davbay::store::StoreError> {
        self.0.delete_lock(token).await
    }
}

fn m(name: &str) -> Method {
    Method::from_bytes(name.as_bytes()).expect("valid method")
}

#[tokio::test]
async fn e2e_discovery_mkcalendar_proppatch_and_auth() {
    let srv = spawn_live_server().await;

    // 1. .well-known/caldav & .well-known/carddav -> 301 /dav/
    for path in ["/.well-known/caldav", "/.well-known/carddav"] {
        let resp = srv
            .client
            .get(format!("{}{path}", srv.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(resp.headers().get(header::LOCATION).unwrap(), "/dav/");
    }

    // 2. OPTIONS advertises calendar-auto-schedule and access-control
    let opts = srv
        .client
        .request(Method::OPTIONS, format!("{}/dav/", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(opts.status(), StatusCode::NO_CONTENT);
    let dav_hdr = opts.headers().get("DAV").unwrap().to_str().unwrap();
    assert!(dav_hdr.contains("calendar-access"));
    assert!(dav_hdr.contains("addressbook"));
    assert!(dav_hdr.contains("calendar-auto-schedule"));
    assert!(dav_hdr.contains("access-control"));

    // 3. PROPFIND principal via Argon2id Basic Auth + Bearer Auth
    let pf_body = r#"<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
      <D:prop>
        <C:calendar-home-set/>
        <CARD:addressbook-home-set/>
        <C:schedule-inbox-URL/>
        <C:schedule-outbox-URL/>
      </D:prop>
    </D:propfind>"#;

    let pf = srv
        .client
        .request(
            m("PROPFIND"),
            format!("{}/dav/principals/alice/", srv.base_url),
        )
        .basic_auth("alice", Some("alice-secret-pass"))
        .header("Depth", "0")
        .body(pf_body)
        .send()
        .await
        .unwrap();
    assert_eq!(pf.status(), StatusCode::MULTI_STATUS);
    let xml = pf.text().await.unwrap();
    assert!(xml.contains("/dav/calendars/alice/"));
    assert!(xml.contains("/dav/addressbooks/alice/"));
    assert!(xml.contains("/dav/principals/alice/inbox/"));
    assert!(xml.contains("/dav/principals/alice/outbox/"));

    // Wrong password -> 401
    let bad = srv
        .client
        .request(
            m("PROPFIND"),
            format!("{}/dav/principals/alice/", srv.base_url),
        )
        .basic_auth("alice", Some("wrong-pass"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

    // 4. MKCALENDAR using Bearer token
    let mkcal = srv
        .client
        .request(m("MKCALENDAR"), format!("{}/dav/calendars/alice/work/", srv.base_url))
        .bearer_auth("alice-bearer-token-123")
        .body(
            r#"<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:A="http://apple.com/ns/ical/">
              <D:set><D:prop>
                <D:displayname>Work</D:displayname>
                <A:calendar-color>#112233FF</A:calendar-color>
              </D:prop></D:set>
            </C:mkcalendar>"#,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(mkcal.status(), StatusCode::CREATED);

    // 5. PROPPATCH color & displayname
    let patch = srv
        .client
        .request(
            m("PROPPATCH"),
            format!("{}/dav/calendars/alice/work/", srv.base_url),
        )
        .bearer_auth("alice-bearer-token-123")
        .body(
            r#"<D:propertyupdate xmlns:D="DAV:" xmlns:A="http://apple.com/ns/ical/">
              <D:set><D:prop>
                <D:displayname>Work Projects</D:displayname>
                <A:calendar-color>#FF5733FF</A:calendar-color>
              </D:prop></D:set>
            </D:propertyupdate>"#,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(patch.status(), StatusCode::MULTI_STATUS);

    let verify = srv
        .client
        .request(
            m("PROPFIND"),
            format!("{}/dav/calendars/alice/work/", srv.base_url),
        )
        .bearer_auth("alice-bearer-token-123")
        .header("Depth", "0")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(verify.contains("Work Projects"));
    assert!(verify.contains("#FF5733FF"));
}

#[tokio::test]
async fn e2e_rrule_calendar_query_and_free_busy_query() {
    let srv = spawn_live_server().await;

    // PUT recurring VEVENT: Mondays & Wednesdays starting 2026-01-05 (Mon), COUNT=6, EXDATE Jan 12
    let recurring_ics = "BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Mailox//E2E//EN
BEGIN:VEVENT
UID:standup-2026@mailox.local
DTSTART:20260105T100000Z
DTEND:20260105T110000Z
RRULE:FREQ=WEEKLY;BYDAY=MO,WE;COUNT=6
EXDATE:20260112T100000Z
SUMMARY:Engineering Standup
END:VEVENT
END:VCALENDAR
";

    let put = srv
        .client
        .put(format!(
            "{}/dav/calendars/alice/default/standup.ics",
            srv.base_url
        ))
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(recurring_ics)
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), StatusCode::CREATED);

    // Also PUT a transparent event on Jan 19 to ensure free-busy ignores it
    let transp_ics = "BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:fyi-2026@mailox.local
DTSTART:20260119T140000Z
DTEND:20260119T150000Z
TRANSP:TRANSPARENT
SUMMARY:Optional Reminder
END:VEVENT
END:VCALENDAR
";
    assert_eq!(
        srv.client
            .put(format!(
                "{}/dav/calendars/alice/default/fyi.ics",
                srv.base_url
            ))
            .basic_auth("alice", Some("alice-secret-pass"))
            .body(transp_ics)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    // REPORT calendar-query for excluded Monday Jan 12 -> should NOT return standup.ics
    let q_excluded = r#"<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
      <D:prop><D:getetag/><C:calendar-data/></D:prop>
      <C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">
        <C:time-range start="20260112T000000Z" end="20260113T000000Z"/>
      </C:comp-filter></C:comp-filter></C:filter>
    </C:calendar-query>"#;
    let resp_ex = srv
        .client
        .request(
            m("REPORT"),
            format!("{}/dav/calendars/alice/default/", srv.base_url),
        )
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(q_excluded)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_ex.status(), StatusCode::MULTI_STATUS);
    assert!(!resp_ex.text().await.unwrap().contains("standup.ics"));

    // REPORT calendar-query for Jan 19 -> SHOULD match standup.ics (occurrence #5)
    let q_match = r#"<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
      <D:prop><D:getetag/><C:calendar-data/></D:prop>
      <C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">
        <C:time-range start="20260119T000000Z" end="20260120T000000Z"/>
      </C:comp-filter></C:comp-filter></C:filter>
    </C:calendar-query>"#;
    let resp_ok = srv
        .client
        .request(
            m("REPORT"),
            format!("{}/dav/calendars/alice/default/", srv.base_url),
        )
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(q_match)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), StatusCode::MULTI_STATUS);
    let body_ok = resp_ok.text().await.unwrap();
    assert!(body_ok.contains("standup.ics"));
    assert!(body_ok.contains("Engineering Standup"));

    // REPORT free-busy-query over Jan 19 -> busy 10:00-11:00, transparent 14:00-15:00 excluded
    let fb_req = r#"<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">
      <C:time-range start="20260119T080000Z" end="20260119T180000Z"/>
    </C:free-busy-query>"#;
    let fb_resp = srv
        .client
        .request(
            m("REPORT"),
            format!("{}/dav/calendars/alice/default/", srv.base_url),
        )
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(fb_req)
        .send()
        .await
        .unwrap();
    assert_eq!(fb_resp.status(), StatusCode::OK);
    let fb_text = fb_resp.text().await.unwrap();
    assert!(fb_text.contains("BEGIN:VFREEBUSY"));
    assert!(fb_text.contains("FREEBUSY;FBTYPE=BUSY:20260119T100000Z/20260119T110000Z"));
    assert!(!fb_text.contains("20260119T140000Z"));
}

#[tokio::test]
async fn e2e_sync_collection_etag_conflicts_and_shared_acl() {
    let srv = spawn_live_server().await;

    let ev1 = "BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:e1
DTSTART:20260201T090000Z
DTEND:20260201T100000Z
SUMMARY:One
END:VEVENT
END:VCALENDAR
";
    let ev2 = "BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:e2
DTSTART:20260202T090000Z
DTEND:20260202T100000Z
SUMMARY:Two
END:VEVENT
END:VCALENDAR
";

    let p1 = srv
        .client
        .put(format!(
            "{}/dav/calendars/alice/default/e1.ics",
            srv.base_url
        ))
        .basic_auth("alice", Some("alice-secret-pass"))
        .header(header::IF_NONE_MATCH, "*")
        .body(ev1)
        .send()
        .await
        .unwrap();
    assert_eq!(p1.status(), StatusCode::CREATED);
    let etag1 = p1
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    // ETag conflict: stale If-Match -> 412 Precondition Failed
    let conflict = srv
        .client
        .put(format!(
            "{}/dav/calendars/alice/default/e1.ics",
            srv.base_url
        ))
        .basic_auth("alice", Some("alice-secret-pass"))
        .header(header::IF_MATCH, r#""stale-etag""#)
        .body(ev1)
        .send()
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::PRECONDITION_FAILED);

    assert_eq!(
        srv.client
            .put(format!(
                "{}/dav/calendars/alice/default/e2.ics",
                srv.base_url
            ))
            .basic_auth("alice", Some("alice-secret-pass"))
            .body(ev2)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    // Initial sync-collection (empty token)
    let sync1 = srv
        .client
        .request(m("REPORT"), format!("{}/dav/calendars/alice/default/", srv.base_url))
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(r#"<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>"#)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(sync1.contains("e1.ics"));
    assert!(sync1.contains("e2.ics"));
    let tok_start = sync1.find("<D:sync-token>").unwrap() + "<D:sync-token>".len();
    let tok_end = sync1[tok_start..].find("</D:sync-token>").unwrap() + tok_start;
    let token1 = &sync1[tok_start..tok_end];

    // Modify e1.ics (with matching ETag) and delete e2.ics
    let ev1_mod = ev1.replace("One", "One Updated");
    let upd = srv
        .client
        .put(format!(
            "{}/dav/calendars/alice/default/e1.ics",
            srv.base_url
        ))
        .basic_auth("alice", Some("alice-secret-pass"))
        .header(header::IF_MATCH, &etag1)
        .body(ev1_mod)
        .send()
        .await
        .unwrap();
    assert_eq!(upd.status(), StatusCode::NO_CONTENT);

    let del = srv
        .client
        .delete(format!(
            "{}/dav/calendars/alice/default/e2.ics",
            srv.base_url
        ))
        .basic_auth("alice", Some("alice-secret-pass"))
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::NO_CONTENT);

    // Incremental sync-collection with token1 -> e1.ics updated + e2.ics 404 tombstone
    let sync2_req = format!(
        r#"<D:sync-collection xmlns:D="DAV:"><D:sync-token>{token1}</D:sync-token><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>"#
    );
    let sync2 = srv
        .client
        .request(
            m("REPORT"),
            format!("{}/dav/calendars/alice/default/", srv.base_url),
        )
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(sync2_req)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(sync2.contains("e1.ics"));
    assert!(sync2.contains("e2.ics"));
    assert!(sync2.contains("404 Not Found"));

    // Shared calendar ACL: Alice grants Read to Bob
    let alice = srv.store.get_principal_by_username("alice").await.unwrap();
    let bob = srv.store.get_principal_by_username("bob").await.unwrap();
    let col = srv
        .store
        .get_collection(alice.id, CollectionKind::Calendar, "default")
        .await
        .unwrap();

    // Before ACL: Bob gets 403 Forbidden on GET
    assert_eq!(
        srv.client
            .get(format!(
                "{}/dav/calendars/alice/default/e1.ics",
                srv.base_url
            ))
            .basic_auth("bob", Some("bob-secret-pass"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    srv.store
        .set_acl(AclEntry {
            collection_id: col.id,
            grantee_principal_id: bob.id,
            privileges: vec![AclPrivilege::Read],
        })
        .await
        .unwrap();

    // After Read ACL: Bob can GET (200), but PUT returns 403 Forbidden
    let bob_get = srv
        .client
        .get(format!(
            "{}/dav/calendars/alice/default/e1.ics",
            srv.base_url
        ))
        .basic_auth("bob", Some("bob-secret-pass"))
        .send()
        .await
        .unwrap();
    assert_eq!(bob_get.status(), StatusCode::OK);
    assert!(bob_get.text().await.unwrap().contains("One Updated"));

    let bob_put = srv
        .client
        .put(format!(
            "{}/dav/calendars/alice/default/e1.ics",
            srv.base_url
        ))
        .basic_auth("bob", Some("bob-secret-pass"))
        .body(ev1)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_put.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn e2e_carddav_and_rfc6638_scheduling() {
    let srv = spawn_live_server().await;

    // 1. CardDAV MKCOL addressbook -> PUT vCards -> addressbook-query + addressbook-multiget
    let mkcol = srv
        .client
        .request(
            m("MKCOL"),
            format!("{}/dav/addressbooks/alice/team/", srv.base_url),
        )
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(
            r#"<D:mkcol xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
              <D:set><D:prop>
                <D:resourcetype><D:collection/><CARD:addressbook/></D:resourcetype>
                <D:displayname>Team Directory</D:displayname>
              </D:prop></D:set>
            </D:mkcol>"#,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(mkcol.status(), StatusCode::CREATED);

    let vcard_bob = "BEGIN:VCARD
VERSION:4.0
UID:bob-uid
FN:Bob Example
item1.EMAIL;TYPE=WORK:bob@mailox.local
item1.X-ABLabel:Work
END:VCARD
";
    let vcard_carol = "BEGIN:VCARD
VERSION:3.0
UID:carol-uid
FN:Carol External
EMAIL;HOME:carol@other.org
END:VCARD
";

    assert_eq!(
        srv.client
            .put(format!(
                "{}/dav/addressbooks/alice/team/bob.vcf",
                srv.base_url
            ))
            .basic_auth("alice", Some("alice-secret-pass"))
            .body(vcard_bob)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        srv.client
            .put(format!(
                "{}/dav/addressbooks/alice/team/carol.vcf",
                srv.base_url
            ))
            .basic_auth("alice", Some("alice-secret-pass"))
            .body(vcard_carol)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    // Rich addressbook-query: TYPE=WORK and ends-with @mailox.local -> matches bob.vcf only
    let ab_query = r#"<CARD:addressbook-query xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
      <D:prop><D:getetag/><CARD:address-data/></D:prop>
      <CARD:filter test="allof">
        <CARD:prop-filter name="EMAIL" test="allof">
          <CARD:param-filter name="TYPE"><CARD:text-match match-type="equals">WORK</CARD:text-match></CARD:param-filter>
          <CARD:text-match match-type="ends-with">@mailox.local</CARD:text-match>
        </CARD:prop-filter>
      </CARD:filter>
    </CARD:addressbook-query>"#;
    let ab_resp = srv
        .client
        .request(
            m("REPORT"),
            format!("{}/dav/addressbooks/alice/team/", srv.base_url),
        )
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(ab_query)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(ab_resp.contains("bob.vcf"));
    assert!(!ab_resp.contains("carol.vcf"));

    // addressbook-multiget (1 valid + 1 missing)
    let ab_mg = r#"<CARD:addressbook-multiget xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
      <D:prop><D:getetag/><CARD:address-data/></D:prop>
      <D:href>/dav/addressbooks/alice/team/carol.vcf</D:href>
      <D:href>/dav/addressbooks/alice/team/missing.vcf</D:href>
    </CARD:addressbook-multiget>"#;
    let mg_resp = srv
        .client
        .request(
            m("REPORT"),
            format!("{}/dav/addressbooks/alice/team/", srv.base_url),
        )
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(ab_mg)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(mg_resp.contains("Carol External"));
    assert!(mg_resp.contains("404 Not Found"));

    // 2. RFC 6638 Scheduling: Bob has a busy meeting on 2026-06-01 10:00-11:00Z
    let bob_meeting = "BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:bob-busy
DTSTART:20260601T100000Z
DTEND:20260601T110000Z
SUMMARY:Bob Busy
END:VEVENT
END:VCALENDAR
";
    assert_eq!(
        srv.client
            .put(format!(
                "{}/dav/calendars/bob/default/busy.ics",
                srv.base_url
            ))
            .basic_auth("bob", Some("bob-secret-pass"))
            .body(bob_meeting)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::CREATED
    );

    // Alice POSTs VFREEBUSY request to her outbox for Bob
    let fb_post = "BEGIN:VCALENDAR
VERSION:2.0
METHOD:REQUEST
BEGIN:VFREEBUSY
UID:fb-req-1
DTSTART:20260601T080000Z
DTEND:20260601T180000Z
ORGANIZER:mailto:alice@mailox.local
ATTENDEE:mailto:bob@mailox.local
END:VFREEBUSY
END:VCALENDAR
";
    let fb_out = srv
        .client
        .post(format!("{}/dav/principals/alice/outbox/", srv.base_url))
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(fb_post)
        .send()
        .await
        .unwrap();
    assert_eq!(fb_out.status(), StatusCode::OK);
    let fb_xml = fb_out.text().await.unwrap();
    assert!(fb_xml.contains("<C:schedule-response"));
    assert!(fb_xml.contains("2.0;Success"));
    assert!(fb_xml.contains("FREEBUSY;FBTYPE=BUSY:20260601T100000Z/20260601T110000Z"));

    // Alice POSTs an iTIP VEVENT REQUEST invite to her outbox -> delivered to Bob's inbox
    let invite = "BEGIN:VCALENDAR
VERSION:2.0
METHOD:REQUEST
BEGIN:VEVENT
UID:invite-1
DTSTART:20260601T140000Z
DTEND:20260601T150000Z
ORGANIZER:mailto:alice@mailox.local
ATTENDEE:mailto:bob@mailox.local
SUMMARY:Design Review
END:VEVENT
END:VCALENDAR
";
    let inv_out = srv
        .client
        .post(format!("{}/dav/principals/alice/outbox/", srv.base_url))
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(invite)
        .send()
        .await
        .unwrap();
    assert_eq!(inv_out.status(), StatusCode::OK);
    assert!(inv_out.text().await.unwrap().contains("2.0;Success"));

    // Bob PROPFINDs his inbox -> sees the queued invite
    let inbox_pf = srv
        .client
        .request(
            m("PROPFIND"),
            format!("{}/dav/principals/bob/inbox/", srv.base_url),
        )
        .basic_auth("bob", Some("bob-secret-pass"))
        .header("Depth", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(inbox_pf.status(), StatusCode::MULTI_STATUS);
    let inbox_xml = inbox_pf.text().await.unwrap();
    assert!(inbox_xml.contains("/dav/principals/bob/inbox/"));

    // Verify Bob can GET and DELETE the inbox message
    let bob_principal = srv.store.get_principal_by_username("bob").await.unwrap();
    let msgs = srv
        .store
        .list_schedule_messages(bob_principal.id, davbay::store::ScheduleBoxKind::Inbox)
        .await
        .unwrap();
    assert_eq!(msgs.len(), 1);
    let msg_url = format!("{}/dav/principals/bob/inbox/{}", srv.base_url, msgs[0].id);

    let got = srv
        .client
        .get(&msg_url)
        .basic_auth("bob", Some("bob-secret-pass"))
        .send()
        .await
        .unwrap();
    assert_eq!(got.status(), StatusCode::OK);
    assert!(got.text().await.unwrap().contains("Design Review"));

    let del = srv
        .client
        .delete(&msg_url)
        .basic_auth("bob", Some("bob-secret-pass"))
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::NO_CONTENT);

    // Sanity check StaticAuthenticator alias works too
    let _static_auth = StaticAuthenticator::new().with_user("u", "p");
}

#[tokio::test]
async fn e2e_webdav_copy_move_lock_unlock() {
    let srv = spawn_live_server().await;
    let src_url = format!("{}/dav/calendars/alice/default/source.ics", srv.base_url);
    let copy_url = format!("{}/dav/calendars/alice/default/copied.ics", srv.base_url);
    let moved_url = format!("{}/dav/calendars/alice/default/moved.ics", srv.base_url);

    let ics = "BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Mailox//E2E//EN
BEGIN:VEVENT
UID:copy-move-1@mailox.local
DTSTART:20260701T100000Z
DTEND:20260701T110000Z
SUMMARY:Original Event
END:VEVENT
END:VCALENDAR
";

    let put = srv
        .client
        .put(&src_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .header(header::CONTENT_TYPE, "text/calendar; charset=utf-8")
        .body(ics)
        .send()
        .await
        .expect("PUT source");
    assert_eq!(put.status(), StatusCode::CREATED);

    // COPY to copied.ics
    let copy_method = Method::from_bytes(b"COPY").expect("COPY");
    let copy_resp = srv
        .client
        .request(copy_method.clone(), &src_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .header("Destination", &copy_url)
        .header("Overwrite", "F")
        .send()
        .await
        .expect("COPY");
    assert_eq!(copy_resp.status(), StatusCode::CREATED);

    // Second COPY with Overwrite: F must fail with 412 Precondition Failed
    let copy_conflict = srv
        .client
        .request(copy_method, &src_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .header("Destination", &copy_url)
        .header("Overwrite", "F")
        .send()
        .await
        .expect("COPY conflict");
    assert_eq!(copy_conflict.status(), StatusCode::PRECONDITION_FAILED);

    // MOVE copied.ics -> moved.ics
    let move_method = Method::from_bytes(b"MOVE").expect("MOVE");
    let move_resp = srv
        .client
        .request(move_method, &copy_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .header("Destination", &moved_url)
        .send()
        .await
        .expect("MOVE");
    assert_eq!(move_resp.status(), StatusCode::CREATED);

    // Old path is gone; new path exists
    let gone = srv
        .client
        .get(&copy_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .send()
        .await
        .expect("GET old");
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);

    // LOCK moved.ics exclusively
    let lock_method = Method::from_bytes(b"LOCK").expect("LOCK");
    let lock_body = r#"<?xml version="1.0" encoding="utf-8"?>
<D:lockinfo xmlns:D="DAV:">
  <D:lockscope><D:exclusive/></D:lockscope>
  <D:locktype><D:write/></D:locktype>
  <D:owner><D:href>mailto:alice@mailox.local</D:href></D:owner>
</D:lockinfo>"#;
    let lock_resp = srv
        .client
        .request(lock_method.clone(), &moved_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .header("Timeout", "Second-600")
        .body(lock_body)
        .send()
        .await
        .expect("LOCK");
    assert_eq!(lock_resp.status(), StatusCode::OK);
    let lock_token = lock_resp
        .headers()
        .get("Lock-Token")
        .expect("Lock-Token header")
        .to_str()
        .expect("utf8")
        .to_owned();
    assert!(lock_token.contains("opaquelocktoken:"));
    let lock_xml = lock_resp.text().await.expect("lock body");
    assert!(lock_xml.contains("<D:lockdiscovery>"));

    // PUT without If lock token must be rejected with 423 Locked
    let locked_put = srv
        .client
        .put(&moved_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(ics)
        .send()
        .await
        .expect("PUT locked");
    assert_eq!(locked_put.status(), StatusCode::LOCKED);

    // PUT with matching If: (<opaquelocktoken:...>) succeeds
    let unlocked_put = srv
        .client
        .put(&moved_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .header("If", format!("({lock_token})"))
        .body(ics)
        .send()
        .await
        .expect("PUT with lock token");
    assert_eq!(unlocked_put.status(), StatusCode::NO_CONTENT);

    // Refresh lock (empty body + If header)
    let refresh = srv
        .client
        .request(lock_method, &moved_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .header("If", format!("({lock_token})"))
        .header("Timeout", "Second-900")
        .send()
        .await
        .expect("LOCK refresh");
    assert_eq!(refresh.status(), StatusCode::OK);

    // UNLOCK
    let unlock_method = Method::from_bytes(b"UNLOCK").expect("UNLOCK");
    let unlock = srv
        .client
        .request(unlock_method, &moved_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .header("Lock-Token", &lock_token)
        .send()
        .await
        .expect("UNLOCK");
    assert_eq!(unlock.status(), StatusCode::NO_CONTENT);

    // Now DELETE without If header succeeds
    let del = srv
        .client
        .delete(&moved_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .send()
        .await
        .expect("DELETE after unlock");
    assert_eq!(del.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn e2e_rfc3744_acl_principal_search_and_delegation() {
    let srv = spawn_live_server().await;
    let cal_url = format!("{}/dav/calendars/alice/default/", srv.base_url);
    let ev_url = format!("{}/dav/calendars/alice/default/shared.ics", srv.base_url);
    let ics = "BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Mailox//E2E//EN
BEGIN:VEVENT
UID:acl-ev-1@mailox.local
DTSTART:20260710T090000Z
DTEND:20260710T100000Z
SUMMARY:Shared Event
END:VEVENT
END:VCALENDAR
";

    // Alice puts an event
    let put = srv
        .client
        .put(&ev_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(ics)
        .send()
        .await
        .expect("alice PUT");
    assert_eq!(put.status(), StatusCode::CREATED);

    // Bob initially denied (403)
    let bob_denied = srv
        .client
        .get(&ev_url)
        .basic_auth("bob", Some("bob-secret-pass"))
        .send()
        .await
        .expect("bob GET denied");
    assert_eq!(bob_denied.status(), StatusCode::FORBIDDEN);

    // Alice grants Bob read-only via HTTP ACL method
    let acl_method = Method::from_bytes(b"ACL").expect("ACL");
    let acl_ro = r#"<?xml version="1.0" encoding="utf-8"?>
<D:acl xmlns:D="DAV:">
  <D:ace>
    <D:principal><D:href>/dav/principals/bob/</D:href></D:principal>
    <D:grant><D:privilege><D:read/></D:privilege></D:grant>
  </D:ace>
</D:acl>"#;
    let acl_resp = srv
        .client
        .request(acl_method.clone(), &cal_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(acl_ro)
        .send()
        .await
        .expect("ACL read-only");
    assert_eq!(acl_resp.status(), StatusCode::OK);

    // Bob can now GET (200) but cannot PUT (403)
    let bob_get = srv
        .client
        .get(&ev_url)
        .basic_auth("bob", Some("bob-secret-pass"))
        .send()
        .await
        .expect("bob GET ok");
    assert_eq!(bob_get.status(), StatusCode::OK);

    let bob_put_denied = srv
        .client
        .put(&ev_url)
        .basic_auth("bob", Some("bob-secret-pass"))
        .body(ics)
        .send()
        .await
        .expect("bob PUT denied");
    assert_eq!(bob_put_denied.status(), StatusCode::FORBIDDEN);

    // PROPFIND <D:acl> and <D:current-user-privilege-set> on Alice's calendar
    let propfind = Method::from_bytes(b"PROPFIND").expect("PROPFIND");
    let pf_acl = srv
        .client
        .request(propfind.clone(), &cal_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .header("Depth", "0")
        .body(r#"<D:propfind xmlns:D="DAV:"><D:prop><D:acl/><D:current-user-privilege-set/></D:prop></D:propfind>"#)
        .send()
        .await
        .expect("PROPFIND acl");
    assert_eq!(pf_acl.status(), StatusCode::MULTI_STATUS);
    let pf_acl_xml = pf_acl.text().await.expect("acl xml");
    assert!(pf_acl_xml.contains("/dav/principals/bob/"));
    assert!(pf_acl_xml.contains("<D:current-user-privilege-set>"));

    // Apple Calendar delegation: Bob's principal advertises CS:calendar-proxy-read-for Alice
    let pf_bob = srv
        .client
        .request(propfind.clone(), format!("{}/dav/principals/bob/", srv.base_url))
        .basic_auth("bob", Some("bob-secret-pass"))
        .header("Depth", "0")
        .body(r#"<D:propfind xmlns:D="DAV:" xmlns:CS="http://calendarserver.org/ns/"><D:prop><CS:calendar-proxy-read-for/><CS:calendar-proxy-write-for/></D:prop></D:propfind>"#)
        .send()
        .await
        .expect("PROPFIND bob delegation");
    assert_eq!(pf_bob.status(), StatusCode::MULTI_STATUS);
    let bob_del_xml = pf_bob.text().await.expect("bob del xml");
    assert!(bob_del_xml.contains("/dav/principals/alice/"));

    // Upgrade Bob to read+write via ACL
    let acl_read_write = r#"<?xml version="1.0" encoding="utf-8"?>
<D:acl xmlns:D="DAV:">
  <D:ace>
    <D:principal><D:href>/dav/principals/bob/</D:href></D:principal>
    <D:grant><D:privilege><D:read/></D:privilege><D:privilege><D:write/></D:privilege></D:grant>
  </D:ace>
</D:acl>"#;
    let acl_resp2 = srv
        .client
        .request(acl_method.clone(), &cal_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(acl_read_write)
        .send()
        .await
        .expect("ACL rw");
    assert_eq!(acl_resp2.status(), StatusCode::OK);

    let bob_put_ok = srv
        .client
        .put(&ev_url)
        .basic_auth("bob", Some("bob-secret-pass"))
        .body(ics)
        .send()
        .await
        .expect("bob PUT ok");
    assert_eq!(bob_put_ok.status(), StatusCode::NO_CONTENT);

    // Revoke Bob via empty <D:acl/>
    let acl_clear = srv
        .client
        .request(acl_method, &cal_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(r#"<D:acl xmlns:D="DAV:"/>"#)
        .send()
        .await
        .expect("ACL clear");
    assert_eq!(acl_clear.status(), StatusCode::OK);

    let bob_revoked = srv
        .client
        .get(&ev_url)
        .basic_auth("bob", Some("bob-secret-pass"))
        .send()
        .await
        .expect("bob revoked");
    assert_eq!(bob_revoked.status(), StatusCode::FORBIDDEN);

    // RFC 3744 principal-search-property-set & principal-property-search REPORT
    let report = Method::from_bytes(b"REPORT").expect("REPORT");
    let psps = srv
        .client
        .request(report.clone(), format!("{}/dav/principals/", srv.base_url))
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(r#"<D:principal-search-property-set xmlns:D="DAV:"/>"#)
        .send()
        .await
        .expect("principal-search-property-set");
    assert_eq!(psps.status(), StatusCode::OK);
    assert!(psps
        .text()
        .await
        .expect("psps")
        .contains("principal-search-property"));

    let search_resp = srv
        .client
        .request(report, format!("{}/dav/principals/", srv.base_url))
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(r#"<D:principal-property-search xmlns:D="DAV:"><D:property-search><D:prop><D:displayname/></D:prop><D:match>bob</D:match></D:property-search><D:prop><D:displayname/></D:prop></D:principal-property-search>"#)
        .send()
        .await
        .expect("principal-property-search");
    assert_eq!(search_resp.status(), StatusCode::MULTI_STATUS);
    let pps_xml = search_resp.text().await.expect("pps xml");
    assert!(pps_xml.contains("/dav/principals/bob/"));
    assert!(!pps_xml.contains("/dav/principals/alice/"));
}

#[tokio::test]
async fn e2e_rfc6638_implicit_scheduling_imip_and_calendar_expand() {
    let srv = spawn_live_server().await;

    // 1. Alice PUTs a scheduled VEVENT with local attendee Bob and external attendee partner@external.org
    let alice_ev_url = format!("{}/dav/calendars/alice/default/invite.ics", srv.base_url);
    let invite_ics = "BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Mailox//E2E//EN
BEGIN:VEVENT
UID:sched-auto-1@mailox.local
DTSTART:20260801T140000Z
DTEND:20260801T150000Z
SUMMARY:Architecture Sync
ORGANIZER:mailto:alice@mailox.local
ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@mailox.local
ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:partner@external.org
END:VEVENT
END:VCALENDAR
";

    let put_alice = srv
        .client
        .put(&alice_ev_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(invite_ics)
        .send()
        .await
        .expect("alice PUT invite");
    assert_eq!(put_alice.status(), StatusCode::CREATED);
    assert!(put_alice.headers().get("Schedule-Tag").is_some());

    // Bob's schedule-inbox automatically received iTIP REQUEST
    let propfind = Method::from_bytes(b"PROPFIND").expect("PROPFIND");
    let bob_inbox = srv
        .client
        .request(
            propfind,
            format!("{}/dav/principals/bob/inbox/", srv.base_url),
        )
        .basic_auth("bob", Some("bob-secret-pass"))
        .header("Depth", "1")
        .send()
        .await
        .expect("bob inbox PROPFIND");
    assert_eq!(bob_inbox.status(), StatusCode::MULTI_STATUS);
    let bob_inbox_xml = bob_inbox.text().await.expect("bob inbox xml");
    assert!(bob_inbox_xml.contains("/dav/principals/bob/inbox/"));

    // External attendee partner@external.org received RFC 6047 iMIP REQUEST via RecordingImipMailer
    let sent_imip = srv.imip.sent_messages().await;
    assert_eq!(sent_imip.len(), 1);
    assert_eq!(sent_imip[0].recipient, "partner@external.org");
    assert_eq!(sent_imip[0].method, "REQUEST");

    // 2. Bob PUTs his copy with PARTSTAT=ACCEPTED -> triggers implicit REPLY & updates Alice's event!
    let bob_ev_url = format!("{}/dav/calendars/bob/default/invite.ics", srv.base_url);
    let reply_ics = "BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Mailox//E2E//EN
BEGIN:VEVENT
UID:sched-auto-1@mailox.local
DTSTART:20260801T140000Z
DTEND:20260801T150000Z
SUMMARY:Architecture Sync
ORGANIZER:mailto:alice@mailox.local
ATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@mailox.local
END:VEVENT
END:VCALENDAR
";
    let put_bob = srv
        .client
        .put(&bob_ev_url)
        .basic_auth("bob", Some("bob-secret-pass"))
        .body(reply_ics)
        .send()
        .await
        .expect("bob PUT accepted");
    assert_eq!(put_bob.status(), StatusCode::CREATED);

    // Verify Alice's stored VEVENT now has PARTSTAT=ACCEPTED for Bob!
    let alice_get = srv
        .client
        .get(&alice_ev_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .send()
        .await
        .expect("alice GET updated");
    assert_eq!(alice_get.status(), StatusCode::OK);
    assert!(alice_get.headers().get("Schedule-Tag").is_some());
    let alice_body = alice_get.text().await.expect("alice body");
    assert!(
        alice_body.contains("PARTSTAT=ACCEPTED:mailto:bob@mailox.local"),
        "expected Bob's PARTSTAT=ACCEPTED propagated to Alice's event, got: {alice_body}"
    );

    // 3. Alice DELETEs the event -> triggers implicit CANCEL to Bob and external partner!
    let del_alice = srv
        .client
        .delete(&alice_ev_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .send()
        .await
        .expect("alice DELETE");
    assert_eq!(del_alice.status(), StatusCode::NO_CONTENT);
    let sent_imip2 = srv.imip.sent_messages().await;
    assert_eq!(sent_imip2.len(), 2);
    assert_eq!(sent_imip2[1].method, "CANCEL");

    // 4. CalDAV calendar-query with <C:calendar-data><C:expand .../></C:calendar-data>
    let rec_url = format!("{}/dav/calendars/alice/default/recurring.ics", srv.base_url);
    let rec_ics = "BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Mailox//E2E//EN
BEGIN:VEVENT
UID:expand-e2e-1@mailox.local
DTSTART:20260901T090000Z
DTEND:20260901T100000Z
RRULE:FREQ=DAILY;COUNT=5
SUMMARY:Morning Standup
END:VEVENT
END:VCALENDAR
";
    let put_rec = srv
        .client
        .put(&rec_url)
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(rec_ics)
        .send()
        .await
        .expect("PUT recurring");
    assert_eq!(put_rec.status(), StatusCode::CREATED);

    let report = Method::from_bytes(b"REPORT").expect("REPORT");
    let expand_q = r#"<?xml version="1.0" encoding="utf-8"?>
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:getetag/>
    <C:calendar-data>
      <C:expand start="20260902T000000Z" end="20260905T000000Z"/>
    </C:calendar-data>
  </D:prop>
  <C:filter>
    <C:comp-filter name="VCALENDAR">
      <C:comp-filter name="VEVENT">
        <C:time-range start="20260902T000000Z" end="20260905T000000Z"/>
      </C:comp-filter>
    </C:comp-filter>
  </C:filter>
</C:calendar-query>"#;
    let exp_resp = srv
        .client
        .request(
            report,
            format!("{}/dav/calendars/alice/default/", srv.base_url),
        )
        .basic_auth("alice", Some("alice-secret-pass"))
        .body(expand_q)
        .send()
        .await
        .expect("REPORT expand");
    assert_eq!(exp_resp.status(), StatusCode::MULTI_STATUS);
    let exp_xml = exp_resp.text().await.expect("expand xml");
    assert!(exp_xml.contains("RECURRENCE-ID:20260902T090000Z"));
    assert!(exp_xml.contains("RECURRENCE-ID:20260904T090000Z"));
    assert!(!exp_xml.contains("RRULE:"));
}
