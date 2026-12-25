use std::collections::HashMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::store::error::StoreError;
use crate::store::models::{
    compute_etag, AclEntry, AclPrivilege, Collection, CollectionKind, CollectionPatch, DavLock,
    DavObject, DelegatedCollection, LockScope, NewCollection, NewLock, NewObject, NewPrincipal,
    NewScheduleMessage, Principal, PutCondition, PutOutcome, ScheduleBoxKind, ScheduleMessage,
    SyncChange,
};
use crate::store::trait_def::DavStore;

#[derive(Debug, Clone)]
struct SyncLogEntry {
    sync_token: u64,
    href_name: String,
    deleted: bool,
}

#[derive(Debug, Default)]
struct Inner {
    principals: HashMap<Uuid, Principal>,
    principals_by_username: HashMap<String, Uuid>,
    password_hashes: HashMap<String, String>,
    collections: HashMap<Uuid, Collection>,
    objects: HashMap<(Uuid, String), DavObject>,
    sync_log: HashMap<Uuid, Vec<SyncLogEntry>>,
    acls: HashMap<(Uuid, Uuid), Vec<AclPrivilege>>,
    schedule_messages: HashMap<Uuid, ScheduleMessage>,
    locks: HashMap<String, DavLock>,
}

/// Thread-safe in-memory implementation of `DavStore` suitable for tests and standalone dev mode.
#[derive(Debug, Default)]
pub struct MemoryStore {
    inner: RwLock<Inner>,
}

/// Alias matching the naming convention alongside `PgDavStore`.
pub type InMemoryDavStore = MemoryStore;

impl MemoryStore {
    /// Create a new empty `MemoryStore`.
    pub fn new() -> Self {
        Self::default()
    }
}

fn validate_segment(val: &str, field: &str) -> Result<(), StoreError> {
    if val.is_empty() || val.contains('/') || val.contains("..") || val.contains('\0') {
        return Err(StoreError::InvalidInput(format!("invalid {field}: {val}")));
    }
    Ok(())
}

fn bump_collection(col: &mut Collection) -> u64 {
    col.sync_token += 1;
    col.updated_at = Utc::now();
    col.ctag = format!("ctag-{}-{}", col.id.simple(), col.sync_token);
    col.sync_token
}

fn etag_matches(expected: &str, actual: &str) -> bool {
    fn norm(s: &str) -> &str {
        s.trim().trim_start_matches("W/").trim_matches('"')
    }
    let exp = expected.trim();
    if exp == "*" {
        return true;
    }
    exp.split(',').any(|part| norm(part) == norm(actual))
}

#[async_trait]
impl DavStore for MemoryStore {
    async fn create_principal(&self, input: NewPrincipal) -> Result<Principal, StoreError> {
        validate_segment(&input.username, "username")?;
        let mut guard = self.inner.write().await;
        if guard.principals_by_username.contains_key(&input.username) {
            return Err(StoreError::AlreadyExists);
        }
        let p = Principal {
            id: Uuid::new_v4(),
            username: input.username.clone(),
            display_name: input.display_name,
            email: input.email,
            created_at: Utc::now(),
        };
        guard.principals_by_username.insert(input.username, p.id);
        guard.principals.insert(p.id, p.clone());
        Ok(p)
    }

    async fn get_principal_by_username(&self, username: &str) -> Result<Principal, StoreError> {
        let guard = self.inner.read().await;
        let id = guard
            .principals_by_username
            .get(username)
            .ok_or(StoreError::NotFound)?;
        guard
            .principals
            .get(id)
            .cloned()
            .ok_or(StoreError::NotFound)
    }

    async fn get_principal_by_email(&self, email: &str) -> Result<Principal, StoreError> {
        let guard = self.inner.read().await;
        guard
            .principals
            .values()
            .find(|p| p.email.eq_ignore_ascii_case(email))
            .cloned()
            .ok_or(StoreError::NotFound)
    }

    async fn get_principal_by_id(&self, id: Uuid) -> Result<Principal, StoreError> {
        let guard = self.inner.read().await;
        guard
            .principals
            .get(&id)
            .cloned()
            .ok_or(StoreError::NotFound)
    }

    async fn search_principals(&self, query: &str) -> Result<Vec<Principal>, StoreError> {
        let q = query.trim().to_ascii_lowercase();
        let guard = self.inner.read().await;
        let mut out: Vec<Principal> = guard
            .principals
            .values()
            .filter(|p| {
                q.is_empty()
                    || p.username.to_ascii_lowercase().contains(&q)
                    || p.display_name.to_ascii_lowercase().contains(&q)
                    || p.email.to_ascii_lowercase().contains(&q)
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| a.username.cmp(&b.username));
        Ok(out)
    }

    async fn list_principals(&self) -> Result<Vec<Principal>, StoreError> {
        let guard = self.inner.read().await;
        let mut list: Vec<Principal> = guard.principals.values().cloned().collect();
        list.sort_by(|a, b| a.username.cmp(&b.username));
        Ok(list)
    }

    async fn update_principal(
        &self,
        username: &str,
        display_name: &str,
        email: &str,
    ) -> Result<Principal, StoreError> {
        let mut guard = self.inner.write().await;
        let id = *guard
            .principals_by_username
            .get(username)
            .ok_or(StoreError::NotFound)?;
        let p = guard.principals.get_mut(&id).ok_or(StoreError::NotFound)?;
        display_name.clone_into(&mut p.display_name);
        email.clone_into(&mut p.email);
        Ok(p.clone())
    }

    async fn delete_principal(&self, username: &str) -> Result<(), StoreError> {
        let mut guard = self.inner.write().await;
        let id = guard
            .principals_by_username
            .remove(username)
            .ok_or(StoreError::NotFound)?;
        guard.principals.remove(&id);
        guard.password_hashes.remove(username);
        let owned: Vec<Uuid> = guard
            .collections
            .values()
            .filter(|c| c.owner_id == id)
            .map(|c| c.id)
            .collect();
        for cid in &owned {
            guard.collections.remove(cid);
            guard.sync_log.remove(cid);
        }
        guard.objects.retain(|(cid, _), _| !owned.contains(cid));
        guard
            .acls
            .retain(|(cid, grantee), _| !owned.contains(cid) && *grantee != id);
        guard.schedule_messages.retain(|_, m| m.principal_id != id);
        guard.locks.retain(|_, l| l.owner_principal_id != id);
        Ok(())
    }

    async fn set_principal_password_hash(
        &self,
        username: &str,
        phc_hash: &str,
    ) -> Result<(), StoreError> {
        let mut guard = self.inner.write().await;
        if !guard.principals_by_username.contains_key(username) {
            return Err(StoreError::NotFound);
        }
        guard
            .password_hashes
            .insert(username.to_owned(), phc_hash.to_owned());
        Ok(())
    }

    async fn get_principal_password_hash(
        &self,
        username: &str,
    ) -> Result<Option<String>, StoreError> {
        let guard = self.inner.read().await;
        Ok(guard.password_hashes.get(username).cloned())
    }

    async fn create_collection(&self, input: NewCollection) -> Result<Collection, StoreError> {
        validate_segment(&input.slug, "slug")?;
        let mut guard = self.inner.write().await;
        if !guard.principals.contains_key(&input.owner_id) {
            return Err(StoreError::NotFound);
        }
        let dup = guard
            .collections
            .values()
            .any(|c| c.owner_id == input.owner_id && c.kind == input.kind && c.slug == input.slug);
        if dup {
            return Err(StoreError::AlreadyExists);
        }

        let now = Utc::now();
        let id = Uuid::new_v4();
        let col = Collection {
            id,
            owner_id: input.owner_id,
            kind: input.kind,
            slug: input.slug,
            display_name: input.display_name,
            description: input.description,
            color: input.color,
            supported_components: input.supported_components,
            ctag: format!("ctag-{}-1", id.simple()),
            sync_token: 1,
            created_at: now,
            updated_at: now,
        };
        guard.collections.insert(id, col.clone());
        guard.sync_log.insert(id, Vec::new());
        Ok(col)
    }

    async fn get_collection(
        &self,
        owner_id: Uuid,
        kind: CollectionKind,
        slug: &str,
    ) -> Result<Collection, StoreError> {
        let guard = self.inner.read().await;
        guard
            .collections
            .values()
            .find(|c| c.owner_id == owner_id && c.kind == kind && c.slug == slug)
            .cloned()
            .ok_or(StoreError::NotFound)
    }

    async fn list_collections(
        &self,
        owner_id: Uuid,
        kind: CollectionKind,
    ) -> Result<Vec<Collection>, StoreError> {
        let guard = self.inner.read().await;
        let mut list: Vec<Collection> = guard
            .collections
            .values()
            .filter(|c| c.owner_id == owner_id && c.kind == kind)
            .cloned()
            .collect();
        list.sort_by(|a, b| a.slug.cmp(&b.slug));
        Ok(list)
    }

    async fn update_collection(
        &self,
        collection_id: Uuid,
        patch: CollectionPatch,
    ) -> Result<Collection, StoreError> {
        let mut guard = self.inner.write().await;
        let col = guard
            .collections
            .get_mut(&collection_id)
            .ok_or(StoreError::NotFound)?;

        if let Some(name) = patch.display_name {
            col.display_name = name;
        }
        if let Some(desc) = patch.description {
            col.description = desc;
        }
        if let Some(color) = patch.color {
            col.color = color;
        }
        bump_collection(col);
        Ok(col.clone())
    }

    async fn delete_collection(&self, collection_id: Uuid) -> Result<(), StoreError> {
        let mut guard = self.inner.write().await;
        if guard.collections.remove(&collection_id).is_none() {
            return Err(StoreError::NotFound);
        }
        guard.objects.retain(|(cid, _), _| *cid != collection_id);
        guard.sync_log.remove(&collection_id);
        guard.acls.retain(|(cid, _), _| *cid != collection_id);
        Ok(())
    }

    async fn get_object(
        &self,
        collection_id: Uuid,
        href_name: &str,
    ) -> Result<DavObject, StoreError> {
        let guard = self.inner.read().await;
        guard
            .objects
            .get(&(collection_id, href_name.to_owned()))
            .cloned()
            .ok_or(StoreError::NotFound)
    }

    async fn find_object_by_uid(
        &self,
        collection_id: Uuid,
        uid: &str,
    ) -> Result<Option<DavObject>, StoreError> {
        let guard = self.inner.read().await;
        if !guard.collections.contains_key(&collection_id) {
            return Err(StoreError::NotFound);
        }
        Ok(guard
            .objects
            .values()
            .find(|o| o.collection_id == collection_id && o.uid == uid)
            .cloned())
    }

    async fn copy_object(
        &self,
        src_collection_id: Uuid,
        src_href: &str,
        dst_collection_id: Uuid,
        dst_href: &str,
        overwrite: bool,
    ) -> Result<PutOutcome, StoreError> {
        let src = self.get_object(src_collection_id, src_href).await?;
        let cond = if overwrite {
            PutCondition::None
        } else {
            PutCondition::IfNoneMatchAny
        };
        self.put_object(
            NewObject {
                collection_id: dst_collection_id,
                href_name: dst_href.to_owned(),
                uid: src.uid,
                content_type: src.content_type,
                data: src.data,
                summary: src.summary,
                component_kind: src.component_kind,
                dtstart: src.dtstart,
                dtend: src.dtend,
            },
            cond,
        )
        .await
    }

    async fn move_object(
        &self,
        src_collection_id: Uuid,
        src_href: &str,
        dst_collection_id: Uuid,
        dst_href: &str,
        overwrite: bool,
    ) -> Result<PutOutcome, StoreError> {
        if src_collection_id == dst_collection_id && src_href == dst_href {
            let obj = self.get_object(src_collection_id, src_href).await?;
            return Ok(PutOutcome::Updated(obj));
        }
        let outcome = self
            .copy_object(
                src_collection_id,
                src_href,
                dst_collection_id,
                dst_href,
                overwrite,
            )
            .await?;
        self.delete_object(src_collection_id, src_href, None)
            .await?;
        Ok(outcome)
    }

    async fn list_objects(&self, collection_id: Uuid) -> Result<Vec<DavObject>, StoreError> {
        let guard = self.inner.read().await;
        if !guard.collections.contains_key(&collection_id) {
            return Err(StoreError::NotFound);
        }
        let mut list: Vec<DavObject> = guard
            .objects
            .iter()
            .filter(|((cid, _), _)| *cid == collection_id)
            .map(|(_, o)| o.clone())
            .collect();
        list.sort_by(|a, b| a.href_name.cmp(&b.href_name));
        Ok(list)
    }

    async fn put_object(
        &self,
        input: NewObject,
        condition: PutCondition,
    ) -> Result<PutOutcome, StoreError> {
        validate_segment(&input.href_name, "href_name")?;
        let mut guard = self.inner.write().await;
        if !guard.collections.contains_key(&input.collection_id) {
            return Err(StoreError::NotFound);
        }

        let key = (input.collection_id, input.href_name.clone());
        let existing = guard.objects.get(&key).cloned();

        match &condition {
            PutCondition::None => {}
            PutCondition::IfNoneMatchAny => {
                if existing.is_some() {
                    return Err(StoreError::PreconditionFailed);
                }
            }
            PutCondition::IfMatch(expected) => match &existing {
                Some(obj) if etag_matches(expected, &obj.etag) => {}
                _ => return Err(StoreError::PreconditionFailed),
            },
        }

        let now = Utc::now();
        let etag = compute_etag(&input.data);
        let is_update = existing.is_some();
        let obj = DavObject {
            id: existing.as_ref().map_or_else(Uuid::new_v4, |e| e.id),
            collection_id: input.collection_id,
            href_name: input.href_name.clone(),
            uid: input.uid,
            content_type: input.content_type,
            etag,
            data: input.data,
            summary: input.summary,
            component_kind: input.component_kind,
            dtstart: input.dtstart,
            dtend: input.dtend,
            created_at: existing.as_ref().map_or(now, |e| e.created_at),
            updated_at: now,
        };

        guard.objects.insert(key, obj.clone());
        let col = guard
            .collections
            .get_mut(&input.collection_id)
            .ok_or(StoreError::NotFound)?;
        let rev = bump_collection(col);
        guard
            .sync_log
            .entry(input.collection_id)
            .or_default()
            .push(SyncLogEntry {
                sync_token: rev,
                href_name: input.href_name,
                deleted: false,
            });

        if is_update {
            Ok(PutOutcome::Updated(obj))
        } else {
            Ok(PutOutcome::Created(obj))
        }
    }

    async fn delete_object(
        &self,
        collection_id: Uuid,
        href_name: &str,
        if_match: Option<&str>,
    ) -> Result<(), StoreError> {
        let mut guard = self.inner.write().await;
        let key = (collection_id, href_name.to_owned());
        let existing = guard.objects.get(&key).ok_or(StoreError::NotFound)?;

        if let Some(expected) = if_match {
            if !etag_matches(expected, &existing.etag) {
                return Err(StoreError::PreconditionFailed);
            }
        }

        guard.objects.remove(&key);
        let col = guard
            .collections
            .get_mut(&collection_id)
            .ok_or(StoreError::NotFound)?;
        let rev = bump_collection(col);
        guard
            .sync_log
            .entry(collection_id)
            .or_default()
            .push(SyncLogEntry {
                sync_token: rev,
                href_name: href_name.to_owned(),
                deleted: true,
            });
        Ok(())
    }

    async fn changes_since(
        &self,
        collection_id: Uuid,
        since_token: Option<u64>,
    ) -> Result<(u64, Vec<SyncChange>), StoreError> {
        let guard = self.inner.read().await;
        let col = guard
            .collections
            .get(&collection_id)
            .ok_or(StoreError::NotFound)?;
        let current = col.sync_token;

        match since_token {
            None => {
                // Per-object last-modified revision from the sync log so a
                // truncated (limit) initial sync can resume from the last
                // returned token instead of skipping the remainder.
                let mut latest_rev: HashMap<String, u64> = HashMap::new();
                if let Some(entries) = guard.sync_log.get(&collection_id) {
                    for entry in entries {
                        latest_rev.insert(entry.href_name.clone(), entry.sync_token);
                    }
                }
                let mut changes: Vec<SyncChange> = guard
                    .objects
                    .iter()
                    .filter(|((cid, _), _)| *cid == collection_id)
                    .map(|((_, href), obj)| SyncChange {
                        sync_token: latest_rev.get(href).copied().unwrap_or(current),
                        href_name: href.clone(),
                        deleted: false,
                        object: Some(obj.clone()),
                    })
                    .collect();
                changes.sort_by(|a, b| {
                    a.sync_token
                        .cmp(&b.sync_token)
                        .then_with(|| a.href_name.cmp(&b.href_name))
                });
                Ok((current, changes))
            }
            Some(since) => {
                if since > current {
                    return Err(StoreError::InvalidSyncToken);
                }
                if since == current {
                    return Ok((current, Vec::new()));
                }

                let mut latest: HashMap<String, SyncLogEntry> = HashMap::new();
                if let Some(entries) = guard.sync_log.get(&collection_id) {
                    for entry in entries {
                        if entry.sync_token > since {
                            latest.insert(entry.href_name.clone(), entry.clone());
                        }
                    }
                }

                let mut changes: Vec<SyncChange> = latest
                    .into_values()
                    .map(|entry| {
                        let obj = if entry.deleted {
                            None
                        } else {
                            guard
                                .objects
                                .get(&(collection_id, entry.href_name.clone()))
                                .cloned()
                        };
                        SyncChange {
                            sync_token: entry.sync_token,
                            href_name: entry.href_name,
                            deleted: entry.deleted,
                            object: obj,
                        }
                    })
                    .collect();
                changes.sort_by(|a, b| {
                    a.sync_token
                        .cmp(&b.sync_token)
                        .then_with(|| a.href_name.cmp(&b.href_name))
                });
                Ok((current, changes))
            }
        }
    }

    async fn set_acl(&self, entry: AclEntry) -> Result<(), StoreError> {
        let mut guard = self.inner.write().await;
        if !guard.collections.contains_key(&entry.collection_id)
            || !guard.principals.contains_key(&entry.grantee_principal_id)
        {
            return Err(StoreError::NotFound);
        }
        if entry.privileges.is_empty() {
            guard
                .acls
                .remove(&(entry.collection_id, entry.grantee_principal_id));
        } else {
            guard.acls.insert(
                (entry.collection_id, entry.grantee_principal_id),
                entry.privileges,
            );
        }
        Ok(())
    }

    async fn replace_acls(
        &self,
        collection_id: Uuid,
        entries: Vec<AclEntry>,
    ) -> Result<Vec<AclEntry>, StoreError> {
        let mut guard = self.inner.write().await;
        if !guard.collections.contains_key(&collection_id) {
            return Err(StoreError::NotFound);
        }
        for entry in &entries {
            if !guard.principals.contains_key(&entry.grantee_principal_id) {
                return Err(StoreError::NotFound);
            }
        }
        guard.acls.retain(|(cid, _), _| *cid != collection_id);
        let mut out = Vec::new();
        for entry in entries {
            if !entry.privileges.is_empty() {
                guard.acls.insert(
                    (collection_id, entry.grantee_principal_id),
                    entry.privileges.clone(),
                );
                out.push(AclEntry {
                    collection_id,
                    grantee_principal_id: entry.grantee_principal_id,
                    privileges: entry.privileges,
                });
            }
        }
        Ok(out)
    }

    async fn list_delegated_collections(
        &self,
        grantee_principal_id: Uuid,
    ) -> Result<Vec<DelegatedCollection>, StoreError> {
        let guard = self.inner.read().await;
        let mut out = Vec::new();
        for ((cid, gid), privs) in &guard.acls {
            if *gid != grantee_principal_id || privs.is_empty() {
                continue;
            }
            if let Some(col) = guard.collections.get(cid) {
                if col.owner_id == grantee_principal_id {
                    continue;
                }
                if let Some(owner) = guard.principals.get(&col.owner_id) {
                    out.push(DelegatedCollection {
                        collection: col.clone(),
                        owner: owner.clone(),
                        privileges: privs.clone(),
                    });
                }
            }
        }
        out.sort_by(|a, b| {
            a.owner
                .username
                .cmp(&b.owner.username)
                .then_with(|| a.collection.slug.cmp(&b.collection.slug))
        });
        Ok(out)
    }

    async fn get_acls(&self, collection_id: Uuid) -> Result<Vec<AclEntry>, StoreError> {
        let guard = self.inner.read().await;
        if !guard.collections.contains_key(&collection_id) {
            return Err(StoreError::NotFound);
        }
        Ok(guard
            .acls
            .iter()
            .filter(|((cid, _), _)| *cid == collection_id)
            .map(|((_, grantee), privs)| AclEntry {
                collection_id,
                grantee_principal_id: *grantee,
                privileges: privs.clone(),
            })
            .collect())
    }

    async fn check_privilege(
        &self,
        collection_id: Uuid,
        principal_id: Uuid,
        privilege: AclPrivilege,
    ) -> Result<bool, StoreError> {
        let guard = self.inner.read().await;
        let col = guard
            .collections
            .get(&collection_id)
            .ok_or(StoreError::NotFound)?;

        if col.owner_id == principal_id {
            return Ok(true);
        }

        let Some(granted) = guard.acls.get(&(collection_id, principal_id)) else {
            return Ok(false);
        };

        Ok(AclPrivilege::satisfies(granted, privilege))
    }

    async fn create_schedule_message(
        &self,
        msg: NewScheduleMessage,
    ) -> Result<ScheduleMessage, StoreError> {
        let mut guard = self.inner.write().await;
        if !guard.principals.contains_key(&msg.principal_id) {
            return Err(StoreError::NotFound);
        }
        let etag = compute_etag(&msg.data);
        let stored = ScheduleMessage {
            id: Uuid::new_v4(),
            principal_id: msg.principal_id,
            box_kind: msg.box_kind,
            sender: msg.sender,
            recipient: msg.recipient,
            method: msg.method,
            uid: msg.uid,
            etag,
            data: msg.data,
            created_at: Utc::now(),
        };
        guard.schedule_messages.insert(stored.id, stored.clone());
        Ok(stored)
    }

    async fn list_schedule_messages(
        &self,
        principal_id: Uuid,
        box_kind: ScheduleBoxKind,
    ) -> Result<Vec<ScheduleMessage>, StoreError> {
        let guard = self.inner.read().await;
        let mut list: Vec<ScheduleMessage> = guard
            .schedule_messages
            .values()
            .filter(|m| m.principal_id == principal_id && m.box_kind == box_kind)
            .cloned()
            .collect();
        list.sort_by_key(|m| m.created_at);
        Ok(list)
    }

    async fn get_schedule_message(
        &self,
        principal_id: Uuid,
        box_kind: ScheduleBoxKind,
        id: Uuid,
    ) -> Result<ScheduleMessage, StoreError> {
        let guard = self.inner.read().await;
        guard
            .schedule_messages
            .get(&id)
            .filter(|m| m.principal_id == principal_id && m.box_kind == box_kind)
            .cloned()
            .ok_or(StoreError::NotFound)
    }

    async fn delete_schedule_message(
        &self,
        principal_id: Uuid,
        box_kind: ScheduleBoxKind,
        id: Uuid,
    ) -> Result<(), StoreError> {
        let mut guard = self.inner.write().await;
        let matches = guard
            .schedule_messages
            .get(&id)
            .is_some_and(|m| m.principal_id == principal_id && m.box_kind == box_kind);
        if !matches {
            return Err(StoreError::NotFound);
        }
        guard.schedule_messages.remove(&id);
        Ok(())
    }

    async fn create_lock(&self, lock: NewLock) -> Result<DavLock, StoreError> {
        let mut guard = self.inner.write().await;
        let now = Utc::now();
        guard.locks.retain(|_, l| l.expires_at > now);

        let existing: Vec<&DavLock> = guard
            .locks
            .values()
            .filter(|l| l.resource_path == lock.resource_path)
            .collect();

        if !existing.is_empty() {
            let conflict = lock.scope == LockScope::Exclusive
                || existing.iter().any(|l| l.scope == LockScope::Exclusive);
            if conflict {
                return Err(StoreError::Locked);
            }
        }

        let token = format!("opaquelocktoken:{}", Uuid::new_v4());
        let record = DavLock {
            token: token.clone(),
            resource_path: lock.resource_path,
            owner_principal_id: lock.owner_principal_id,
            owner_label: lock.owner_label,
            scope: lock.scope,
            depth: lock.depth,
            expires_at: lock.expires_at,
            created_at: now,
        };
        guard.locks.insert(token, record.clone());
        Ok(record)
    }

    async fn get_locks(&self, resource_path: &str) -> Result<Vec<DavLock>, StoreError> {
        let guard = self.inner.read().await;
        let now = Utc::now();
        Ok(guard
            .locks
            .values()
            .filter(|l| l.expires_at > now && l.resource_path == resource_path)
            .cloned()
            .collect())
    }

    async fn refresh_lock(
        &self,
        token: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<DavLock, StoreError> {
        let mut guard = self.inner.write().await;
        let lock = guard.locks.get_mut(token).ok_or(StoreError::NotFound)?;
        lock.expires_at = expires_at;
        Ok(lock.clone())
    }

    async fn delete_lock(&self, token: &str) -> Result<(), StoreError> {
        let mut guard = self.inner.write().await;
        guard
            .locks
            .remove(token)
            .map(|_| ())
            .ok_or(StoreError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::INITIAL_MIGRATION_SQL;

    #[tokio::test]
    async fn etag_concurrency_and_sync_tombstones() {
        let store = InMemoryDavStore::new();
        let alice = store
            .provision_principal_with_defaults("alice", "Alice", "alice@example.com")
            .await
            .unwrap();
        let cal = store
            .get_collection(alice.id, CollectionKind::Calendar, "default")
            .await
            .unwrap();

        let created = store
            .put_object(
                NewObject {
                    collection_id: cal.id,
                    href_name: "ev1.ics".into(),
                    uid: "ev1".into(),
                    content_type: "text/calendar; charset=utf-8".into(),
                    data: "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n".into(),
                    summary: Some("First".into()),
                    component_kind: Some("VEVENT".into()),
                    dtstart: None,
                    dtend: None,
                },
                PutCondition::IfNoneMatchAny,
            )
            .await
            .unwrap();
        let etag1 = created.object().etag.clone();

        let dup = store
            .put_object(
                NewObject {
                    collection_id: cal.id,
                    href_name: "ev1.ics".into(),
                    uid: "ev1".into(),
                    content_type: "text/calendar; charset=utf-8".into(),
                    data: "dup".into(),
                    summary: None,
                    component_kind: None,
                    dtstart: None,
                    dtend: None,
                },
                PutCondition::IfNoneMatchAny,
            )
            .await;
        assert_eq!(dup, Err(StoreError::PreconditionFailed));

        let (rev1, initial) = store.changes_since(cal.id, None).await.unwrap();
        assert_eq!(initial.len(), 1);

        let bad_del = store
            .delete_object(cal.id, "ev1.ics", Some(r#""wrong""#))
            .await;
        assert_eq!(bad_del, Err(StoreError::PreconditionFailed));

        store
            .delete_object(cal.id, "ev1.ics", Some(&etag1))
            .await
            .unwrap();

        let (rev2, delta) = store.changes_since(cal.id, Some(rev1)).await.unwrap();
        assert!(rev2 > rev1);
        assert_eq!(delta.len(), 1);
        assert!(delta[0].deleted);
        assert_eq!(delta[0].href_name, "ev1.ics");
    }

    #[tokio::test]
    async fn acl_owner_and_shared_privileges() {
        let store = InMemoryDavStore::new();
        let alice = store
            .provision_principal_with_defaults("alice", "Alice", "alice@example.com")
            .await
            .unwrap();
        let bob = store
            .provision_principal_with_defaults("bob", "Bob", "bob@example.com")
            .await
            .unwrap();
        let cal = store
            .get_collection(alice.id, CollectionKind::Calendar, "default")
            .await
            .unwrap();

        assert!(store
            .check_privilege(cal.id, alice.id, AclPrivilege::All)
            .await
            .unwrap());
        assert!(!store
            .check_privilege(cal.id, bob.id, AclPrivilege::Read)
            .await
            .unwrap());

        store
            .set_acl(AclEntry {
                collection_id: cal.id,
                grantee_principal_id: bob.id,
                privileges: vec![AclPrivilege::Read],
            })
            .await
            .unwrap();

        assert!(store
            .check_privilege(cal.id, bob.id, AclPrivilege::Read)
            .await
            .unwrap());
        assert!(!store
            .check_privilege(cal.id, bob.id, AclPrivilege::WriteContent)
            .await
            .unwrap());
    }

    #[test]
    fn initial_migration_sql_contains_core_tables() {
        for table in [
            "dav_principals",
            "dav_collections",
            "dav_objects",
            "dav_sync_log",
            "dav_acls",
            "dav_schedule_messages",
        ] {
            assert!(
                INITIAL_MIGRATION_SQL.contains(table),
                "missing table {table} in migration"
            );
        }
    }

    #[tokio::test]
    async fn copy_move_locks_replace_acls_and_principal_search() {
        let store = InMemoryDavStore::new();
        let alice = store
            .provision_principal_with_defaults("alice", "Alice Admin", "alice@example.com")
            .await
            .unwrap();
        let bob = store
            .provision_principal_with_defaults("bob", "Bob Builder", "bob@example.com")
            .await
            .unwrap();

        // Principal search
        let hits = store.search_principals("builder").await.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].username, "bob");

        let cal = store
            .get_collection(alice.id, CollectionKind::Calendar, "default")
            .await
            .unwrap();
        store
            .put_object(
                NewObject {
                    collection_id: cal.id,
                    href_name: "orig.ics".into(),
                    uid: "uid-copy-1".into(),
                    content_type: "text/calendar; charset=utf-8".into(),
                    data: "BEGIN:VCALENDAR
END:VCALENDAR
"
                    .into(),
                    summary: Some("Orig".into()),
                    component_kind: Some("VEVENT".into()),
                    dtstart: None,
                    dtend: None,
                },
                PutCondition::None,
            )
            .await
            .unwrap();

        // find_object_by_uid
        let found = store
            .find_object_by_uid(cal.id, "uid-copy-1")
            .await
            .unwrap();
        assert!(found.is_some());

        // COPY with overwrite=false then conflict
        store
            .copy_object(cal.id, "orig.ics", cal.id, "copy.ics", false)
            .await
            .unwrap();
        let conflict = store
            .copy_object(cal.id, "orig.ics", cal.id, "copy.ics", false)
            .await;
        assert_eq!(conflict.unwrap_err(), StoreError::PreconditionFailed);

        // MOVE
        store
            .move_object(cal.id, "copy.ics", cal.id, "moved.ics", true)
            .await
            .unwrap();
        assert_eq!(
            store.get_object(cal.id, "copy.ics").await.unwrap_err(),
            StoreError::NotFound
        );
        assert!(store.get_object(cal.id, "moved.ics").await.is_ok());

        // Atomic replace_acls + delegation listing
        store
            .replace_acls(
                cal.id,
                vec![AclEntry {
                    collection_id: cal.id,
                    grantee_principal_id: bob.id,
                    privileges: vec![AclPrivilege::Read, AclPrivilege::Write],
                }],
            )
            .await
            .unwrap();
        let delegated = store.list_delegated_collections(bob.id).await.unwrap();
        assert_eq!(delegated.len(), 1);
        assert_eq!(delegated[0].owner.username, "alice");

        // Exclusive lock conflict + refresh + unlock
        let lock = store
            .create_lock(NewLock {
                resource_path: "/dav/calendars/alice/default/moved.ics".into(),
                owner_principal_id: alice.id,
                owner_label: Some("alice".into()),
                scope: LockScope::Exclusive,
                depth: "0".into(),
                expires_at: Utc::now() + chrono::Duration::seconds(300),
            })
            .await
            .unwrap();
        let second = store
            .create_lock(NewLock {
                resource_path: "/dav/calendars/alice/default/moved.ics".into(),
                owner_principal_id: bob.id,
                owner_label: Some("bob".into()),
                scope: LockScope::Exclusive,
                depth: "0".into(),
                expires_at: Utc::now() + chrono::Duration::seconds(300),
            })
            .await;
        assert_eq!(second.unwrap_err(), StoreError::Locked);
        store
            .refresh_lock(&lock.token, Utc::now() + chrono::Duration::seconds(600))
            .await
            .unwrap();
        store.delete_lock(&lock.token).await.unwrap();
        assert_eq!(
            store
                .get_locks("/dav/calendars/alice/default/moved.ics")
                .await
                .unwrap()
                .len(),
            0
        );

        // Verify second migration SQL contains new tables/columns
        assert!(crate::store::SECOND_MIGRATION_SQL.contains("dav_locks"));
        assert!(crate::store::SECOND_MIGRATION_SQL.contains("dav_auth_tokens"));
        assert!(crate::store::SECOND_MIGRATION_SQL.contains("password_hash"));
        assert!(crate::store::SECOND_MIGRATION_SQL.contains("schedule_tag"));
    }
}
