use std::collections::HashMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::store::error::StoreError;
use crate::store::models::{
    compute_etag, AclEntry, AclPrivilege, Collection, CollectionKind, CollectionPatch, DavLock,
    DavObject, DelegatedCollection, LockScope, NewCollection, NewLock, NewObject, NewPrincipal,
    NewScheduleMessage, Principal, PutCondition, PutOutcome, ScheduleBoxKind, ScheduleMessage,
    SyncChange,
};
use crate::store::trait_def::DavStore;

/// Production PostgreSQL implementation of `DavStore` backed by `sqlx::PgPool`.
#[derive(Debug, Clone)]
pub struct PgDavStore {
    pool: PgPool,
}

impl PgDavStore {
    /// Connect to a PostgreSQL database and return a `PgDavStore`.
    pub async fn connect(database_url: &str, max_connections: u32) -> Result<Self, StoreError> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections.max(1))
            .connect(database_url)
            .await
            .map_err(map_sqlx_err)?;
        Ok(Self { pool })
    }

    /// Wrap an existing `sqlx::PgPool`.
    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Borrow the underlying `PgPool`.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Run embedded SQL migrations from `migrations/`.
    pub async fn migrate(&self) -> Result<(), StoreError> {
        sqlx::raw_sql(crate::store::INITIAL_MIGRATION_SQL)
            .execute(&self.pool)
            .await
            .map_err(|e| StoreError::Internal(format!("migration 0001 failed: {e}")))?;
        sqlx::raw_sql(crate::store::SECOND_MIGRATION_SQL)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|e| StoreError::Internal(format!("migration 0002 failed: {e}")))
    }
}

fn map_sqlx_err(err: sqlx::Error) -> StoreError {
    match err {
        sqlx::Error::RowNotFound => StoreError::NotFound,
        sqlx::Error::Database(db_err) => {
            if db_err.code().as_deref() == Some("23505") {
                StoreError::AlreadyExists
            } else if db_err.code().as_deref() == Some("23503") {
                StoreError::NotFound
            } else {
                StoreError::Internal(db_err.message().to_owned())
            }
        }
        other => StoreError::Internal(other.to_string()),
    }
}

fn validate_segment(val: &str, field: &str) -> Result<(), StoreError> {
    if val.is_empty() || val.contains('/') || val.contains("..") || val.contains('\0') {
        return Err(StoreError::InvalidInput(format!("invalid {field}: {val}")));
    }
    Ok(())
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

fn i64_to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn u64_to_i64(v: u64) -> Result<i64, StoreError> {
    i64::try_from(v).map_err(|_| StoreError::InvalidSyncToken)
}

fn row_to_principal(row: &sqlx::postgres::PgRow) -> Result<Principal, StoreError> {
    Ok(Principal {
        id: row.try_get("id").map_err(map_sqlx_err)?,
        username: row.try_get("username").map_err(map_sqlx_err)?,
        display_name: row.try_get("display_name").map_err(map_sqlx_err)?,
        email: row.try_get("email").map_err(map_sqlx_err)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
    })
}

fn row_to_collection(row: &sqlx::postgres::PgRow) -> Result<Collection, StoreError> {
    let kind_str: String = row.try_get("kind").map_err(map_sqlx_err)?;
    let kind = CollectionKind::from_db_str(&kind_str)
        .ok_or_else(|| StoreError::Internal(format!("invalid collection kind: {kind_str}")))?;
    let sync_token: i64 = row.try_get("sync_token").map_err(map_sqlx_err)?;
    Ok(Collection {
        id: row.try_get("id").map_err(map_sqlx_err)?,
        owner_id: row.try_get("owner_id").map_err(map_sqlx_err)?,
        kind,
        slug: row.try_get("slug").map_err(map_sqlx_err)?,
        display_name: row.try_get("display_name").map_err(map_sqlx_err)?,
        description: row.try_get("description").map_err(map_sqlx_err)?,
        color: row.try_get("color").map_err(map_sqlx_err)?,
        supported_components: row.try_get("supported_components").map_err(map_sqlx_err)?,
        ctag: row.try_get("ctag").map_err(map_sqlx_err)?,
        sync_token: i64_to_u64(sync_token),
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
        updated_at: row.try_get("updated_at").map_err(map_sqlx_err)?,
    })
}

fn row_to_object(row: &sqlx::postgres::PgRow) -> Result<DavObject, StoreError> {
    Ok(DavObject {
        id: row.try_get("id").map_err(map_sqlx_err)?,
        collection_id: row.try_get("collection_id").map_err(map_sqlx_err)?,
        href_name: row.try_get("href_name").map_err(map_sqlx_err)?,
        uid: row.try_get("uid").map_err(map_sqlx_err)?,
        content_type: row.try_get("content_type").map_err(map_sqlx_err)?,
        etag: row.try_get("etag").map_err(map_sqlx_err)?,
        data: row.try_get("data").map_err(map_sqlx_err)?,
        summary: row.try_get("summary").map_err(map_sqlx_err)?,
        component_kind: row.try_get("component_kind").map_err(map_sqlx_err)?,
        dtstart: row.try_get("dtstart").map_err(map_sqlx_err)?,
        dtend: row.try_get("dtend").map_err(map_sqlx_err)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
        updated_at: row.try_get("updated_at").map_err(map_sqlx_err)?,
    })
}

fn row_to_schedule_message(row: &sqlx::postgres::PgRow) -> Result<ScheduleMessage, StoreError> {
    let box_str: String = row.try_get("box_kind").map_err(map_sqlx_err)?;
    let box_kind = ScheduleBoxKind::from_db_str(&box_str)
        .ok_or_else(|| StoreError::Internal(format!("invalid schedule box_kind: {box_str}")))?;
    Ok(ScheduleMessage {
        id: row.try_get("id").map_err(map_sqlx_err)?,
        principal_id: row.try_get("principal_id").map_err(map_sqlx_err)?,
        box_kind,
        sender: row.try_get("sender").map_err(map_sqlx_err)?,
        recipient: row.try_get("recipient").map_err(map_sqlx_err)?,
        method: row.try_get("method").map_err(map_sqlx_err)?,
        uid: row.try_get("uid").map_err(map_sqlx_err)?,
        etag: row.try_get("etag").map_err(map_sqlx_err)?,
        data: row.try_get("data").map_err(map_sqlx_err)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
    })
}

#[async_trait]
impl DavStore for PgDavStore {
    async fn create_principal(&self, input: NewPrincipal) -> Result<Principal, StoreError> {
        validate_segment(&input.username, "username")?;
        let id = Uuid::new_v4();
        let row = sqlx::query(
            "INSERT INTO dav_principals (id, username, display_name, email)
             VALUES ($1, $2, $3, $4)
             RETURNING id, username, display_name, email, created_at",
        )
        .bind(id)
        .bind(&input.username)
        .bind(&input.display_name)
        .bind(&input.email)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row_to_principal(&row)
    }

    async fn get_principal_by_username(&self, username: &str) -> Result<Principal, StoreError> {
        let row = sqlx::query(
            "SELECT id, username, display_name, email, created_at
             FROM dav_principals WHERE username = $1",
        )
        .bind(username)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row_to_principal(&row)
    }

    async fn get_principal_by_email(&self, email: &str) -> Result<Principal, StoreError> {
        let row = sqlx::query(
            "SELECT id, username, display_name, email, created_at
             FROM dav_principals WHERE LOWER(email) = LOWER($1) LIMIT 1",
        )
        .bind(email)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row_to_principal(&row)
    }

    async fn get_principal_by_id(&self, id: Uuid) -> Result<Principal, StoreError> {
        let row = sqlx::query(
            "SELECT id, username, display_name, email, created_at
             FROM dav_principals WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row_to_principal(&row)
    }

    async fn search_principals(&self, query: &str) -> Result<Vec<Principal>, StoreError> {
        let pattern = format!("%{}%", query.trim());
        let rows = sqlx::query(
            "SELECT id, username, display_name, email, created_at
             FROM dav_principals
             WHERE username ILIKE $1 OR display_name ILIKE $1 OR email ILIKE $1
             ORDER BY username ASC",
        )
        .bind(&pattern)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.iter().map(row_to_principal).collect()
    }

    async fn list_principals(&self) -> Result<Vec<Principal>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, username, display_name, email, created_at
             FROM dav_principals ORDER BY username ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.iter().map(row_to_principal).collect()
    }

    async fn update_principal(
        &self,
        username: &str,
        display_name: &str,
        email: &str,
    ) -> Result<Principal, StoreError> {
        let row = sqlx::query(
            "UPDATE dav_principals SET display_name = $2, email = $3
             WHERE username = $1
             RETURNING id, username, display_name, email, created_at",
        )
        .bind(username)
        .bind(display_name)
        .bind(email)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row_to_principal(&row)
    }

    async fn delete_principal(&self, username: &str) -> Result<(), StoreError> {
        // Child rows (collections/objects, ACLs, auth tokens, schedule
        // messages, locks) cascade via ON DELETE CASCADE foreign keys.
        let res = sqlx::query("DELETE FROM dav_principals WHERE username = $1")
            .bind(username)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        if res.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    async fn set_principal_password_hash(
        &self,
        username: &str,
        phc_hash: &str,
    ) -> Result<(), StoreError> {
        let res = sqlx::query("UPDATE dav_principals SET password_hash = $2 WHERE username = $1")
            .bind(username)
            .bind(phc_hash)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        if res.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    async fn get_principal_password_hash(
        &self,
        username: &str,
    ) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT password_hash FROM dav_principals WHERE username = $1")
            .bind(username)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        match row {
            None => Err(StoreError::NotFound),
            Some(r) => r.try_get("password_hash").map_err(map_sqlx_err),
        }
    }

    async fn create_collection(&self, input: NewCollection) -> Result<Collection, StoreError> {
        validate_segment(&input.slug, "slug")?;
        let id = Uuid::new_v4();
        let ctag = format!("ctag-{}-1", id.simple());
        let row = sqlx::query(
            "INSERT INTO dav_collections
                (id, owner_id, kind, slug, display_name, description, color, supported_components, ctag, sync_token)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1)
             RETURNING id, owner_id, kind, slug, display_name, description, color, supported_components, ctag, sync_token, created_at, updated_at",
        )
        .bind(id)
        .bind(input.owner_id)
        .bind(input.kind.as_db_str())
        .bind(&input.slug)
        .bind(&input.display_name)
        .bind(&input.description)
        .bind(&input.color)
        .bind(&input.supported_components)
        .bind(&ctag)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row_to_collection(&row)
    }

    async fn get_collection(
        &self,
        owner_id: Uuid,
        kind: CollectionKind,
        slug: &str,
    ) -> Result<Collection, StoreError> {
        let row = sqlx::query(
            "SELECT id, owner_id, kind, slug, display_name, description, color, supported_components, ctag, sync_token, created_at, updated_at
             FROM dav_collections
             WHERE owner_id = $1 AND kind = $2 AND slug = $3",
        )
        .bind(owner_id)
        .bind(kind.as_db_str())
        .bind(slug)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row_to_collection(&row)
    }

    async fn list_collections(
        &self,
        owner_id: Uuid,
        kind: CollectionKind,
    ) -> Result<Vec<Collection>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, owner_id, kind, slug, display_name, description, color, supported_components, ctag, sync_token, created_at, updated_at
             FROM dav_collections
             WHERE owner_id = $1 AND kind = $2
             ORDER BY slug ASC",
        )
        .bind(owner_id)
        .bind(kind.as_db_str())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.iter().map(row_to_collection).collect()
    }

    async fn update_collection(
        &self,
        collection_id: Uuid,
        patch: CollectionPatch,
    ) -> Result<Collection, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let existing_row = sqlx::query(
            "SELECT id, owner_id, kind, slug, display_name, description, color, supported_components, ctag, sync_token, created_at, updated_at
             FROM dav_collections WHERE id = $1 FOR UPDATE",
        )
        .bind(collection_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;
        let mut col = row_to_collection(&existing_row)?;

        if let Some(name) = patch.display_name {
            col.display_name = name;
        }
        if let Some(desc) = patch.description {
            col.description = desc;
        }
        if let Some(color) = patch.color {
            col.color = color;
        }
        let next_rev = col.sync_token + 1;
        let next_ctag = format!("ctag-{}-{next_rev}", col.id.simple());
        let next_rev_i64 = u64_to_i64(next_rev)?;

        let updated = sqlx::query(
            "UPDATE dav_collections
             SET display_name = $2, description = $3, color = $4, ctag = $5, sync_token = $6, updated_at = NOW()
             WHERE id = $1
             RETURNING id, owner_id, kind, slug, display_name, description, color, supported_components, ctag, sync_token, created_at, updated_at",
        )
        .bind(collection_id)
        .bind(&col.display_name)
        .bind(&col.description)
        .bind(&col.color)
        .bind(&next_ctag)
        .bind(next_rev_i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        row_to_collection(&updated)
    }

    async fn delete_collection(&self, collection_id: Uuid) -> Result<(), StoreError> {
        let res = sqlx::query("DELETE FROM dav_collections WHERE id = $1")
            .bind(collection_id)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        if res.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    async fn get_object(
        &self,
        collection_id: Uuid,
        href_name: &str,
    ) -> Result<DavObject, StoreError> {
        let row = sqlx::query(
            "SELECT id, collection_id, href_name, uid, content_type, etag, data, summary, component_kind, dtstart, dtend, created_at, updated_at
             FROM dav_objects WHERE collection_id = $1 AND href_name = $2",
        )
        .bind(collection_id)
        .bind(href_name)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row_to_object(&row)
    }

    async fn find_object_by_uid(
        &self,
        collection_id: Uuid,
        uid: &str,
    ) -> Result<Option<DavObject>, StoreError> {
        let row = sqlx::query(
            "SELECT id, collection_id, href_name, uid, content_type, etag, data,
                    summary, component_kind, dtstart, dtend, created_at, updated_at
             FROM dav_objects
             WHERE collection_id = $1 AND uid = $2
             LIMIT 1",
        )
        .bind(collection_id)
        .bind(uid)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row.as_ref().map(row_to_object).transpose()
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
        let exists: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM dav_collections WHERE id = $1")
                .bind(collection_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx_err)?;
        if exists.is_none() {
            return Err(StoreError::NotFound);
        }

        let rows = sqlx::query(
            "SELECT id, collection_id, href_name, uid, content_type, etag, data, summary, component_kind, dtstart, dtend, created_at, updated_at
             FROM dav_objects WHERE collection_id = $1 ORDER BY href_name ASC",
        )
        .bind(collection_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.iter().map(row_to_object).collect()
    }

    async fn put_object(
        &self,
        input: NewObject,
        condition: PutCondition,
    ) -> Result<PutOutcome, StoreError> {
        validate_segment(&input.href_name, "href_name")?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;

        // Lock collection row to serialize sync_token increments.
        let col_row =
            sqlx::query("SELECT sync_token FROM dav_collections WHERE id = $1 FOR UPDATE")
                .bind(input.collection_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx_err)?
                .ok_or(StoreError::NotFound)?;
        let cur_rev: i64 = col_row.try_get("sync_token").map_err(map_sqlx_err)?;

        let existing_row = sqlx::query(
            "SELECT id, etag FROM dav_objects WHERE collection_id = $1 AND href_name = $2 FOR UPDATE",
        )
        .bind(input.collection_id)
        .bind(&input.href_name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        let existing_etag: Option<String> = match &existing_row {
            Some(r) => Some(r.try_get("etag").map_err(map_sqlx_err)?),
            None => None,
        };

        match &condition {
            PutCondition::None => {}
            PutCondition::IfNoneMatchAny => {
                if existing_etag.is_some() {
                    return Err(StoreError::PreconditionFailed);
                }
            }
            PutCondition::IfMatch(expected) => match &existing_etag {
                Some(actual) if etag_matches(expected, actual) => {}
                _ => return Err(StoreError::PreconditionFailed),
            },
        }

        let etag = compute_etag(&input.data);
        let is_update = existing_row.is_some();
        let obj_row = if is_update {
            sqlx::query(
                "UPDATE dav_objects
                 SET uid = $3, content_type = $4, etag = $5, data = $6, summary = $7,
                     component_kind = $8, dtstart = $9, dtend = $10, updated_at = NOW()
                 WHERE collection_id = $1 AND href_name = $2
                 RETURNING id, collection_id, href_name, uid, content_type, etag, data, summary, component_kind, dtstart, dtend, created_at, updated_at",
            )
            .bind(input.collection_id)
            .bind(&input.href_name)
            .bind(&input.uid)
            .bind(&input.content_type)
            .bind(&etag)
            .bind(&input.data)
            .bind(&input.summary)
            .bind(&input.component_kind)
            .bind(input.dtstart)
            .bind(input.dtend)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx_err)?
        } else {
            sqlx::query(
                "INSERT INTO dav_objects
                    (id, collection_id, href_name, uid, content_type, etag, data, summary, component_kind, dtstart, dtend)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 RETURNING id, collection_id, href_name, uid, content_type, etag, data, summary, component_kind, dtstart, dtend, created_at, updated_at",
            )
            .bind(Uuid::new_v4())
            .bind(input.collection_id)
            .bind(&input.href_name)
            .bind(&input.uid)
            .bind(&input.content_type)
            .bind(&etag)
            .bind(&input.data)
            .bind(&input.summary)
            .bind(&input.component_kind)
            .bind(input.dtstart)
            .bind(input.dtend)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx_err)?
        };

        let next_rev = cur_rev + 1;
        let next_ctag = format!("ctag-{}-{next_rev}", input.collection_id.simple());
        sqlx::query(
            "UPDATE dav_collections SET sync_token = $2, ctag = $3, updated_at = NOW() WHERE id = $1",
        )
        .bind(input.collection_id)
        .bind(next_rev)
        .bind(&next_ctag)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        sqlx::query(
            "INSERT INTO dav_sync_log (collection_id, sync_token, href_name, deleted)
             VALUES ($1, $2, $3, FALSE)",
        )
        .bind(input.collection_id)
        .bind(next_rev)
        .bind(&input.href_name)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        let obj = row_to_object(&obj_row)?;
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
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        let col_row =
            sqlx::query("SELECT sync_token FROM dav_collections WHERE id = $1 FOR UPDATE")
                .bind(collection_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx_err)?
                .ok_or(StoreError::NotFound)?;
        let cur_rev: i64 = col_row.try_get("sync_token").map_err(map_sqlx_err)?;

        let existing = sqlx::query(
            "SELECT etag FROM dav_objects WHERE collection_id = $1 AND href_name = $2 FOR UPDATE",
        )
        .bind(collection_id)
        .bind(href_name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_err)?
        .ok_or(StoreError::NotFound)?;

        if let Some(expected) = if_match {
            let actual: String = existing.try_get("etag").map_err(map_sqlx_err)?;
            if !etag_matches(expected, &actual) {
                return Err(StoreError::PreconditionFailed);
            }
        }

        sqlx::query("DELETE FROM dav_objects WHERE collection_id = $1 AND href_name = $2")
            .bind(collection_id)
            .bind(href_name)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

        let next_rev = cur_rev + 1;
        let next_ctag = format!("ctag-{}-{next_rev}", collection_id.simple());
        sqlx::query(
            "UPDATE dav_collections SET sync_token = $2, ctag = $3, updated_at = NOW() WHERE id = $1",
        )
        .bind(collection_id)
        .bind(next_rev)
        .bind(&next_ctag)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        sqlx::query(
            "INSERT INTO dav_sync_log (collection_id, sync_token, href_name, deleted)
             VALUES ($1, $2, $3, TRUE)",
        )
        .bind(collection_id)
        .bind(next_rev)
        .bind(href_name)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn changes_since(
        &self,
        collection_id: Uuid,
        since_token: Option<u64>,
    ) -> Result<(u64, Vec<SyncChange>), StoreError> {
        let cur_i64: i64 =
            sqlx::query_scalar("SELECT sync_token FROM dav_collections WHERE id = $1")
                .bind(collection_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx_err)?
                .ok_or(StoreError::NotFound)?;
        let current = i64_to_u64(cur_i64);

        match since_token {
            None => {
                // Per-object last-modified revision (see memory store) so a
                // truncated initial sync can resume without skipping objects.
                let log_rows = sqlx::query(
                    "SELECT sync_token, href_name FROM dav_sync_log
                     WHERE collection_id = $1 ORDER BY id ASC",
                )
                .bind(collection_id)
                .fetch_all(&self.pool)
                .await
                .map_err(map_sqlx_err)?;
                let mut latest_rev: HashMap<String, u64> = HashMap::new();
                for r in log_rows {
                    let rev: i64 = r.try_get("sync_token").map_err(map_sqlx_err)?;
                    let href: String = r.try_get("href_name").map_err(map_sqlx_err)?;
                    latest_rev.insert(href, i64_to_u64(rev));
                }
                let objs = self.list_objects(collection_id).await?;
                let mut changes: Vec<SyncChange> = objs
                    .into_iter()
                    .map(|obj| SyncChange {
                        sync_token: latest_rev.get(&obj.href_name).copied().unwrap_or(current),
                        href_name: obj.href_name.clone(),
                        deleted: false,
                        object: Some(obj),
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
                let since_i64 = u64_to_i64(since)?;
                let log_rows = sqlx::query(
                    "SELECT sync_token, href_name, deleted
                     FROM dav_sync_log
                     WHERE collection_id = $1 AND sync_token > $2
                     ORDER BY id ASC",
                )
                .bind(collection_id)
                .bind(since_i64)
                .fetch_all(&self.pool)
                .await
                .map_err(map_sqlx_err)?;

                let mut latest: HashMap<String, (u64, bool)> = HashMap::new();
                for r in log_rows {
                    let rev: i64 = r.try_get("sync_token").map_err(map_sqlx_err)?;
                    let href: String = r.try_get("href_name").map_err(map_sqlx_err)?;
                    let deleted: bool = r.try_get("deleted").map_err(map_sqlx_err)?;
                    latest.insert(href, (i64_to_u64(rev), deleted));
                }

                let mut changes = Vec::with_capacity(latest.len());
                for (href, (rev, deleted)) in latest {
                    let obj = if deleted {
                        None
                    } else {
                        self.get_object(collection_id, &href).await.ok()
                    };
                    changes.push(SyncChange {
                        sync_token: rev,
                        href_name: href,
                        deleted,
                        object: obj,
                    });
                }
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
        if entry.privileges.is_empty() {
            sqlx::query(
                "DELETE FROM dav_acls WHERE collection_id = $1 AND grantee_principal_id = $2",
            )
            .bind(entry.collection_id)
            .bind(entry.grantee_principal_id)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
            return Ok(());
        }

        let names: Vec<String> = entry
            .privileges
            .iter()
            .map(|p| p.as_dav_name().to_owned())
            .collect();
        sqlx::query(
            "INSERT INTO dav_acls (collection_id, grantee_principal_id, privileges)
             VALUES ($1, $2, $3)
             ON CONFLICT (collection_id, grantee_principal_id)
             DO UPDATE SET privileges = EXCLUDED.privileges",
        )
        .bind(entry.collection_id)
        .bind(entry.grantee_principal_id)
        .bind(&names)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        Ok(())
    }

    async fn replace_acls(
        &self,
        collection_id: Uuid,
        entries: Vec<AclEntry>,
    ) -> Result<Vec<AclEntry>, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        sqlx::query("DELETE FROM dav_acls WHERE collection_id = $1")
            .bind(collection_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

        let mut out = Vec::new();
        for entry in entries {
            if entry.privileges.is_empty() {
                continue;
            }
            let priv_strs: Vec<String> = entry
                .privileges
                .iter()
                .map(|p| p.as_dav_name().to_owned())
                .collect();
            sqlx::query(
                "INSERT INTO dav_acls (collection_id, grantee_principal_id, privileges)
                 VALUES ($1, $2, $3)",
            )
            .bind(collection_id)
            .bind(entry.grantee_principal_id)
            .bind(&priv_strs)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;
            out.push(AclEntry {
                collection_id,
                grantee_principal_id: entry.grantee_principal_id,
                privileges: entry.privileges,
            });
        }
        tx.commit().await.map_err(map_sqlx_err)?;
        Ok(out)
    }

    async fn list_delegated_collections(
        &self,
        grantee_principal_id: Uuid,
    ) -> Result<Vec<DelegatedCollection>, StoreError> {
        let rows = sqlx::query(
            "SELECT c.id, c.owner_id, c.kind, c.slug, c.display_name, c.description, c.color,
                    c.supported_components, c.ctag, c.sync_token, c.created_at, c.updated_at,
                    p.id AS p_id, p.username AS p_username, p.display_name AS p_display_name,
                    p.email AS p_email, p.created_at AS p_created_at,
                    a.privileges
             FROM dav_acls a
             JOIN dav_collections c ON c.id = a.collection_id
             JOIN dav_principals p ON p.id = c.owner_id
             WHERE a.grantee_principal_id = $1 AND c.owner_id <> $1
             ORDER BY p.username ASC, c.slug ASC",
        )
        .bind(grantee_principal_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        let mut out = Vec::new();
        for row in &rows {
            let collection = row_to_collection(row)?;
            let owner = Principal {
                id: row.try_get("p_id").map_err(map_sqlx_err)?,
                username: row.try_get("p_username").map_err(map_sqlx_err)?,
                display_name: row.try_get("p_display_name").map_err(map_sqlx_err)?,
                email: row.try_get("p_email").map_err(map_sqlx_err)?,
                created_at: row.try_get("p_created_at").map_err(map_sqlx_err)?,
            };
            let raw_privs: Vec<String> = row.try_get("privileges").map_err(map_sqlx_err)?;
            let privileges: Vec<AclPrivilege> = raw_privs
                .iter()
                .filter_map(|s| AclPrivilege::from_dav_name(s))
                .collect();
            if !privileges.is_empty() {
                out.push(DelegatedCollection {
                    collection,
                    owner,
                    privileges,
                });
            }
        }
        Ok(out)
    }

    async fn get_acls(&self, collection_id: Uuid) -> Result<Vec<AclEntry>, StoreError> {
        let rows = sqlx::query(
            "SELECT grantee_principal_id, privileges FROM dav_acls WHERE collection_id = $1",
        )
        .bind(collection_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let grantee: Uuid = r.try_get("grantee_principal_id").map_err(map_sqlx_err)?;
            let raw_privs: Vec<String> = r.try_get("privileges").map_err(map_sqlx_err)?;
            let privileges = raw_privs
                .iter()
                .filter_map(|s| AclPrivilege::from_dav_name(s))
                .collect();
            out.push(AclEntry {
                collection_id,
                grantee_principal_id: grantee,
                privileges,
            });
        }
        Ok(out)
    }

    async fn check_privilege(
        &self,
        collection_id: Uuid,
        principal_id: Uuid,
        privilege: AclPrivilege,
    ) -> Result<bool, StoreError> {
        let owner_id: Uuid =
            sqlx::query_scalar("SELECT owner_id FROM dav_collections WHERE id = $1")
                .bind(collection_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(map_sqlx_err)?
                .ok_or(StoreError::NotFound)?;

        if owner_id == principal_id {
            return Ok(true);
        }

        let raw_privs: Option<Vec<String>> = sqlx::query_scalar(
            "SELECT privileges FROM dav_acls WHERE collection_id = $1 AND grantee_principal_id = $2",
        )
        .bind(collection_id)
        .bind(principal_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_err)?;

        let Some(names) = raw_privs else {
            return Ok(false);
        };
        let granted: Vec<AclPrivilege> = names
            .iter()
            .filter_map(|s| AclPrivilege::from_dav_name(s))
            .collect();
        Ok(AclPrivilege::satisfies(&granted, privilege))
    }

    async fn create_schedule_message(
        &self,
        msg: NewScheduleMessage,
    ) -> Result<ScheduleMessage, StoreError> {
        let id = Uuid::new_v4();
        let etag = compute_etag(&msg.data);
        let row = sqlx::query(
            "INSERT INTO dav_schedule_messages
                (id, principal_id, box_kind, sender, recipient, method, uid, etag, data)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             RETURNING id, principal_id, box_kind, sender, recipient, method, uid, etag, data, created_at",
        )
        .bind(id)
        .bind(msg.principal_id)
        .bind(msg.box_kind.as_db_str())
        .bind(&msg.sender)
        .bind(&msg.recipient)
        .bind(&msg.method)
        .bind(&msg.uid)
        .bind(&etag)
        .bind(&msg.data)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row_to_schedule_message(&row)
    }

    async fn list_schedule_messages(
        &self,
        principal_id: Uuid,
        box_kind: ScheduleBoxKind,
    ) -> Result<Vec<ScheduleMessage>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, principal_id, box_kind, sender, recipient, method, uid, etag, data, created_at
             FROM dav_schedule_messages
             WHERE principal_id = $1 AND box_kind = $2
             ORDER BY created_at ASC",
        )
        .bind(principal_id)
        .bind(box_kind.as_db_str())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.iter().map(row_to_schedule_message).collect()
    }

    async fn get_schedule_message(
        &self,
        principal_id: Uuid,
        box_kind: ScheduleBoxKind,
        id: Uuid,
    ) -> Result<ScheduleMessage, StoreError> {
        let row = sqlx::query(
            "SELECT id, principal_id, box_kind, sender, recipient, method, uid, etag, data, created_at
             FROM dav_schedule_messages
             WHERE principal_id = $1 AND box_kind = $2 AND id = $3",
        )
        .bind(principal_id)
        .bind(box_kind.as_db_str())
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row_to_schedule_message(&row)
    }

    async fn delete_schedule_message(
        &self,
        principal_id: Uuid,
        box_kind: ScheduleBoxKind,
        id: Uuid,
    ) -> Result<(), StoreError> {
        let res = sqlx::query(
            "DELETE FROM dav_schedule_messages
             WHERE principal_id = $1 AND box_kind = $2 AND id = $3",
        )
        .bind(principal_id)
        .bind(box_kind.as_db_str())
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        if res.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    async fn create_lock(&self, lock: NewLock) -> Result<DavLock, StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_err)?;
        sqlx::query("DELETE FROM dav_locks WHERE expires_at <= NOW()")
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_err)?;

        let existing = sqlx::query(
            "SELECT scope FROM dav_locks WHERE resource_path = $1 AND expires_at > NOW()",
        )
        .bind(&lock.resource_path)
        .fetch_all(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        if !existing.is_empty() {
            let has_exclusive = existing
                .iter()
                .any(|r| r.try_get::<String, _>("scope").ok().as_deref() == Some("exclusive"));
            if lock.scope == LockScope::Exclusive || has_exclusive {
                return Err(StoreError::Locked);
            }
        }

        let token = format!("opaquelocktoken:{}", Uuid::new_v4());
        let row = sqlx::query(
            "INSERT INTO dav_locks
                (token, resource_path, owner_principal_id, owner_label, scope, depth, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             RETURNING token, resource_path, owner_principal_id, owner_label, scope, depth, expires_at, created_at",
        )
        .bind(&token)
        .bind(&lock.resource_path)
        .bind(lock.owner_principal_id)
        .bind(&lock.owner_label)
        .bind(lock.scope.as_db_str())
        .bind(&lock.depth)
        .bind(lock.expires_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx_err)?;

        tx.commit().await.map_err(map_sqlx_err)?;
        row_to_lock(&row)
    }

    async fn get_locks(&self, resource_path: &str) -> Result<Vec<DavLock>, StoreError> {
        let rows = sqlx::query(
            "SELECT token, resource_path, owner_principal_id, owner_label, scope, depth, expires_at, created_at
             FROM dav_locks
             WHERE resource_path = $1 AND expires_at > NOW()",
        )
        .bind(resource_path)
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        rows.iter().map(row_to_lock).collect()
    }

    async fn refresh_lock(
        &self,
        token: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<DavLock, StoreError> {
        let row = sqlx::query(
            "UPDATE dav_locks SET expires_at = $2
             WHERE token = $1
             RETURNING token, resource_path, owner_principal_id, owner_label, scope, depth, expires_at, created_at",
        )
        .bind(token)
        .bind(expires_at)
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_err)?;
        row_to_lock(&row)
    }

    async fn delete_lock(&self, token: &str) -> Result<(), StoreError> {
        let res = sqlx::query("DELETE FROM dav_locks WHERE token = $1")
            .bind(token)
            .execute(&self.pool)
            .await
            .map_err(map_sqlx_err)?;
        if res.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }
}

fn row_to_lock(row: &sqlx::postgres::PgRow) -> Result<DavLock, StoreError> {
    let scope_str: String = row.try_get("scope").map_err(map_sqlx_err)?;
    let scope = LockScope::from_db_str(&scope_str)
        .ok_or_else(|| StoreError::Internal(format!("invalid lock scope: {scope_str}")))?;
    Ok(DavLock {
        token: row.try_get("token").map_err(map_sqlx_err)?,
        resource_path: row.try_get("resource_path").map_err(map_sqlx_err)?,
        owner_principal_id: row.try_get("owner_principal_id").map_err(map_sqlx_err)?,
        owner_label: row.try_get("owner_label").map_err(map_sqlx_err)?,
        scope,
        depth: row.try_get("depth").map_err(map_sqlx_err)?,
        expires_at: row.try_get("expires_at").map_err(map_sqlx_err)?,
        created_at: row.try_get("created_at").map_err(map_sqlx_err)?,
    })
}

#[allow(dead_code)]
fn _assert_datetime_type(_: DateTime<Utc>) {}
