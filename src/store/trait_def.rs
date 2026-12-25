use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::store::error::StoreError;
use crate::store::models::{
    AclEntry, AclPrivilege, Collection, CollectionKind, CollectionPatch, DavLock, DavObject,
    DelegatedCollection, NewCollection, NewLock, NewObject, NewPrincipal, NewScheduleMessage,
    Principal, PutCondition, PutOutcome, ScheduleBoxKind, ScheduleMessage, SyncChange,
};

/// Async storage abstraction for `davbay`.
///
/// Implementations must enforce atomic ETag concurrency checks (`If-Match` / `If-None-Match`),
/// monotonic `sync_token` / `ctag` updates on every collection mutation, RFC 6578 tombstones,
/// RFC 3744 ACL checks, and RFC 6638 scheduling inbox/outbox storage.
#[async_trait]
pub trait DavStore: Send + Sync {
    // -- Principals --

    async fn create_principal(&self, input: NewPrincipal) -> Result<Principal, StoreError>;
    async fn get_principal_by_username(&self, username: &str) -> Result<Principal, StoreError>;
    async fn get_principal_by_email(&self, email: &str) -> Result<Principal, StoreError>;
    async fn get_principal_by_id(&self, id: Uuid) -> Result<Principal, StoreError>;
    async fn list_principals(&self) -> Result<Vec<Principal>, StoreError>;
    async fn search_principals(&self, query: &str) -> Result<Vec<Principal>, StoreError>;

    /// Update display name / email of an existing principal (idempotent
    /// re-provisioning from the panel). Default: unsupported.
    async fn update_principal(
        &self,
        _username: &str,
        _display_name: &str,
        _email: &str,
    ) -> Result<Principal, StoreError> {
        Err(StoreError::Internal(
            "update_principal not supported by this store".into(),
        ))
    }

    /// Persist an Argon2id PHC password hash for a principal
    /// (`dav_principals.password_hash` on Postgres). Default: unsupported.
    async fn set_principal_password_hash(
        &self,
        _username: &str,
        _phc_hash: &str,
    ) -> Result<(), StoreError> {
        Err(StoreError::Internal(
            "set_principal_password_hash not supported by this store".into(),
        ))
    }

    /// Delete a principal and everything it owns (collections, objects,
    /// ACLs, tokens, schedule messages). Default: unsupported.
    async fn delete_principal(&self, _username: &str) -> Result<(), StoreError> {
        Err(StoreError::Internal(
            "delete_principal not supported by this store".into(),
        ))
    }

    /// Read back the stored Argon2id PHC hash, if any. Default: none.
    async fn get_principal_password_hash(
        &self,
        _username: &str,
    ) -> Result<Option<String>, StoreError> {
        Ok(None)
    }

    /// Convenience helper: create a principal along with default `default` calendar and
    /// `contacts` address book collections.
    async fn provision_principal_with_defaults(
        &self,
        username: &str,
        display_name: &str,
        email: &str,
    ) -> Result<Principal, StoreError> {
        let principal = self
            .create_principal(NewPrincipal {
                username: username.to_owned(),
                display_name: display_name.to_owned(),
                email: email.to_owned(),
            })
            .await?;
        self.ensure_default_collections(&principal).await?;
        Ok(principal)
    }

    /// Idempotently create the default `default` calendar and `contacts`
    /// address book if missing (safe on re-provision / auto-provision races).
    async fn ensure_default_collections(&self, principal: &Principal) -> Result<(), StoreError> {
        for input in [
            NewCollection {
                owner_id: principal.id,
                kind: CollectionKind::Calendar,
                slug: "default".into(),
                display_name: "Personal".into(),
                description: Some("Default personal calendar".into()),
                color: Some("#0E61B9FF".into()),
                supported_components: vec!["VEVENT".into(), "VTODO".into()],
            },
            NewCollection {
                owner_id: principal.id,
                kind: CollectionKind::Addressbook,
                slug: "contacts".into(),
                display_name: "Contacts".into(),
                description: Some("Default address book".into()),
                color: None,
                supported_components: Vec::new(),
            },
        ] {
            match self.create_collection(input).await {
                Ok(_) | Err(StoreError::AlreadyExists) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    // -- Collections --

    async fn create_collection(&self, input: NewCollection) -> Result<Collection, StoreError>;
    async fn get_collection(
        &self,
        owner_id: Uuid,
        kind: CollectionKind,
        slug: &str,
    ) -> Result<Collection, StoreError>;
    async fn list_collections(
        &self,
        owner_id: Uuid,
        kind: CollectionKind,
    ) -> Result<Vec<Collection>, StoreError>;
    async fn update_collection(
        &self,
        collection_id: Uuid,
        patch: CollectionPatch,
    ) -> Result<Collection, StoreError>;
    async fn delete_collection(&self, collection_id: Uuid) -> Result<(), StoreError>;

    // -- Objects --

    async fn get_object(
        &self,
        collection_id: Uuid,
        href_name: &str,
    ) -> Result<DavObject, StoreError>;
    async fn list_objects(&self, collection_id: Uuid) -> Result<Vec<DavObject>, StoreError>;
    async fn find_object_by_uid(
        &self,
        collection_id: Uuid,
        uid: &str,
    ) -> Result<Option<DavObject>, StoreError>;
    async fn copy_object(
        &self,
        src_collection_id: Uuid,
        src_href: &str,
        dst_collection_id: Uuid,
        dst_href: &str,
        overwrite: bool,
    ) -> Result<PutOutcome, StoreError>;
    async fn move_object(
        &self,
        src_collection_id: Uuid,
        src_href: &str,
        dst_collection_id: Uuid,
        dst_href: &str,
        overwrite: bool,
    ) -> Result<PutOutcome, StoreError>;
    async fn put_object(
        &self,
        input: NewObject,
        condition: PutCondition,
    ) -> Result<PutOutcome, StoreError>;
    async fn delete_object(
        &self,
        collection_id: Uuid,
        href_name: &str,
        if_match: Option<&str>,
    ) -> Result<(), StoreError>;

    // -- Sync (RFC 6578) --

    /// Return `(current_sync_token, changes)` since `since_token`.
    /// When `since_token` is `None`, returns all currently live objects in the collection.
    async fn changes_since(
        &self,
        collection_id: Uuid,
        since_token: Option<u64>,
    ) -> Result<(u64, Vec<SyncChange>), StoreError>;

    // -- ACLs (RFC 3744) --

    async fn set_acl(&self, entry: AclEntry) -> Result<(), StoreError>;
    async fn replace_acls(
        &self,
        collection_id: Uuid,
        entries: Vec<AclEntry>,
    ) -> Result<Vec<AclEntry>, StoreError>;
    async fn get_acls(&self, collection_id: Uuid) -> Result<Vec<AclEntry>, StoreError>;
    async fn list_delegated_collections(
        &self,
        grantee_principal_id: Uuid,
    ) -> Result<Vec<DelegatedCollection>, StoreError>;
    async fn check_privilege(
        &self,
        collection_id: Uuid,
        principal_id: Uuid,
        privilege: AclPrivilege,
    ) -> Result<bool, StoreError>;

    // -- CalDAV Scheduling (RFC 6638) --

    async fn create_schedule_message(
        &self,
        msg: NewScheduleMessage,
    ) -> Result<ScheduleMessage, StoreError>;
    async fn list_schedule_messages(
        &self,
        principal_id: Uuid,
        box_kind: ScheduleBoxKind,
    ) -> Result<Vec<ScheduleMessage>, StoreError>;
    async fn get_schedule_message(
        &self,
        principal_id: Uuid,
        box_kind: ScheduleBoxKind,
        id: Uuid,
    ) -> Result<ScheduleMessage, StoreError>;
    async fn delete_schedule_message(
        &self,
        principal_id: Uuid,
        box_kind: ScheduleBoxKind,
        id: Uuid,
    ) -> Result<(), StoreError>;

    // -- WebDAV Locks (RFC 4918) --

    async fn create_lock(&self, lock: NewLock) -> Result<DavLock, StoreError>;
    async fn get_locks(&self, resource_path: &str) -> Result<Vec<DavLock>, StoreError>;
    async fn refresh_lock(
        &self,
        token: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<DavLock, StoreError>;
    async fn delete_lock(&self, token: &str) -> Result<(), StoreError>;
}
