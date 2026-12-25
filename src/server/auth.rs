use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use async_trait::async_trait;
use axum::http::{header, HeaderMap};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use thiserror::Error;
use uuid::Uuid;

/// Credentials extracted from an HTTP `Authorization` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthCredentials {
    Basic { username: String, password: String },
    Bearer { token: String },
}

/// Errors produced by an authentication backend.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("authentication backend error: {0}")]
    Backend(String),
}

/// Hash a plaintext password using Argon2id (RFC 9106 recommended parameters).
pub fn hash_password_argon2id(password: &str) -> Result<String, AuthError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AuthError::Backend(format!("argon2id hash failed: {e}")))
}

/// Verify a plaintext password against a PHC-formatted Argon2id hash string.
pub fn verify_password_argon2id(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Pluggable authentication backend trait. Returns `Some(username)` when credentials are valid.
#[async_trait]
pub trait DavAuthBackend: Send + Sync {
    async fn authenticate(&self, creds: AuthCredentials) -> Result<Option<String>, AuthError>;

    /// Persist an Argon2id PHC password hash for `username` so a principal
    /// provisioned via `/admin/principals` (or bootstrap) can log in with
    /// HTTP Basic immediately and after restarts. Backends that cannot
    /// store credentials return an error; callers that also write the hash
    /// to the `DavStore` may treat that as non-fatal.
    async fn set_user_password_hash(
        &self,
        _username: &str,
        _phc_hash: &str,
    ) -> Result<(), AuthError> {
        Err(AuthError::Backend(
            "auth backend does not support credential provisioning".into(),
        ))
    }

    /// Drop any in-memory credential for `username` after principal
    /// deletion, so a mirrored hash cannot resurrect the account via
    /// auto-provision on the next login. Default: nothing cached.
    async fn forget_user(&self, _username: &str) {}
}

/// Backwards-compatible alias for `DavAuthBackend`.
pub use DavAuthBackend as Authenticator;

/// Stored credential entry supporting Argon2id hashes or plain dev passwords.
#[derive(Debug, Clone)]
enum StoredSecret {
    Argon2Hash(String),
    Plain(String),
}

impl StoredSecret {
    fn verify(&self, candidate: &str) -> bool {
        match self {
            Self::Argon2Hash(hash) => verify_password_argon2id(candidate, hash),
            Self::Plain(expected) => constant_time_eq(expected.as_bytes(), candidate.as_bytes()),
        }
    }
}

/// Constant-time byte comparison for service tokens and plain secrets.
/// Length mismatch still walks the longer input to avoid trivial timing leaks.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut diff = left.len() ^ right.len();
    let longest = left.len().max(right.len());
    for index in 0..longest {
        let left_byte = left.get(index).copied().unwrap_or(0);
        let right_byte = right.get(index).copied().unwrap_or(0);
        diff |= usize::from(left_byte ^ right_byte);
    }
    diff == 0
}

/// Authenticator supporting Argon2id password hashes, plaintext dev passwords, and Bearer tokens.
#[derive(Debug, Default, Clone)]
pub struct StaticAuthenticator {
    users: Arc<RwLock<HashMap<String, StoredSecret>>>,
    tokens: Arc<RwLock<HashMap<String, String>>>,
}

/// Alias emphasizing Argon2id support.
pub type Argon2Authenticator = StaticAuthenticator;

impl StaticAuthenticator {
    /// Create an empty authenticator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a username/password pair. If `password_or_hash` starts with `$argon2`,
    /// it is verified with Argon2id; otherwise it is matched directly (for dev/tests).
    #[must_use]
    pub fn with_user(
        self,
        username: impl Into<String>,
        password_or_hash: impl Into<String>,
    ) -> Self {
        let raw = password_or_hash.into();
        let secret = if raw.starts_with("$argon2") {
            StoredSecret::Argon2Hash(raw)
        } else {
            StoredSecret::Plain(raw)
        };
        self.users
            .write()
            .expect("auth lock")
            .insert(username.into(), secret);
        self
    }

    /// Register a user by hashing their plaintext password with Argon2id immediately.
    pub fn with_argon2_user(
        self,
        username: impl Into<String>,
        plaintext_password: &str,
    ) -> Result<Self, AuthError> {
        let hash = hash_password_argon2id(plaintext_password)?;
        self.users
            .write()
            .expect("auth lock")
            .insert(username.into(), StoredSecret::Argon2Hash(hash));
        Ok(self)
    }

    /// Register an explicit PHC Argon2id hash for `username`.
    #[must_use]
    pub fn with_argon2_hash(
        self,
        username: impl Into<String>,
        phc_hash: impl Into<String>,
    ) -> Self {
        self.users
            .write()
            .expect("auth lock")
            .insert(username.into(), StoredSecret::Argon2Hash(phc_hash.into()));
        self
    }

    /// Register a Bearer token mapping to `username`.
    #[must_use]
    pub fn with_bearer_token(self, token: impl Into<String>, username: impl Into<String>) -> Self {
        self.tokens
            .write()
            .expect("auth lock")
            .insert(token.into(), username.into());
        self
    }
}

#[async_trait]
impl DavAuthBackend for StaticAuthenticator {
    async fn authenticate(&self, creds: AuthCredentials) -> Result<Option<String>, AuthError> {
        match creds {
            AuthCredentials::Basic { username, password } => {
                let secret = self
                    .users
                    .read()
                    .expect("auth lock")
                    .get(&username)
                    .cloned();
                match secret {
                    Some(secret) if secret.verify(&password) => Ok(Some(username)),
                    _ => Ok(None),
                }
            }
            AuthCredentials::Bearer { token } => {
                let tokens = self.tokens.read().expect("auth lock");
                let mut found = None;
                for (known, user) in tokens.iter() {
                    if constant_time_eq(known.as_bytes(), token.as_bytes()) {
                        found = Some(user.clone());
                    }
                }
                Ok(found)
            }
        }
    }

    async fn set_user_password_hash(
        &self,
        username: &str,
        phc_hash: &str,
    ) -> Result<(), AuthError> {
        self.users.write().expect("auth lock").insert(
            username.to_owned(),
            StoredSecret::Argon2Hash(phc_hash.to_owned()),
        );
        Ok(())
    }

    async fn forget_user(&self, username: &str) {
        self.users.write().expect("auth lock").remove(username);
        self.tokens
            .write()
            .expect("auth lock")
            .retain(|_, user| user != username);
    }
}

/// Extract `AuthCredentials` from an HTTP `Authorization` header.
pub fn parse_authorization_header(headers: &HeaderMap) -> Option<AuthCredentials> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    if let Some(b64) = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))
    {
        let decoded = STANDARD.decode(b64.trim()).ok()?;
        let text = String::from_utf8(decoded).ok()?;
        let (user, pass) = text.split_once(':')?;
        return Some(AuthCredentials::Basic {
            username: user.to_owned(),
            password: pass.to_owned(),
        });
    }
    if let Some(tok) = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
    {
        let tok = tok.trim();
        if !tok.is_empty() {
            return Some(AuthCredentials::Bearer {
                token: tok.to_owned(),
            });
        }
    }
    None
}

/// Compute the SHA-256 hex digest of a Bearer or app-password token for storage in `dav_auth_tokens`.
pub fn hash_bearer_token(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Production PostgreSQL-backed authentication backend verifying Argon2id password hashes
/// stored in `dav_principals.password_hash` and SHA-256 hashed Bearer / app-password tokens
/// stored in `dav_auth_tokens` (supporting expiration and revocation).
#[derive(Debug, Clone)]
pub struct PgAuthBackend {
    pool: PgPool,
    /// Optional mailox control-plane pool (read-only): mailbox password
    /// and `dav` app passwords from `mailboxes` / `app_passwords`.
    mailox_pool: Option<PgPool>,
}

impl PgAuthBackend {
    /// Create a new `PgAuthBackend` sharing an existing `sqlx::PgPool`.
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            mailox_pool: None,
        }
    }

    /// Also accept mailox mailbox credentials / app passwords (see
    /// `DAVBAY_MAILOX_DATABASE_URL`). The pool is only ever read.
    #[must_use]
    pub fn with_mailox_pool(mut self, mailox_pool: PgPool) -> Self {
        self.mailox_pool = Some(mailox_pool);
        self
    }

    /// Mailbox gate + credential check against the mailox database.
    ///
    /// Returns `Some(true)` when the mailbox exists, is active, has DAV
    /// access, and `password` matches the mailbox password or an active
    /// `dav` app password; `Some(false)` when the mailbox exists but is
    /// inactive, DAV-disabled, or the credential matches neither the
    /// mailbox password nor an app password (hard deny: mailox is
    /// authoritative for its mailboxes, so a stale principal hash left
    /// over from before a panel password change must not keep working);
    /// `None` when there is no mailox pool, no such mailbox, or the
    /// lookup failed (standalone principals must keep working if the
    /// mailox database is unreachable).
    async fn mailox_authenticate(&self, username: &str, password: &str) -> Option<bool> {
        let pool = self.mailox_pool.as_ref()?;
        let row = sqlx::query(
            "SELECT password_hash, active, dav_access FROM mailboxes WHERE username = $1",
        )
        .bind(username)
        .fetch_optional(pool)
        .await;
        let row = match row {
            Ok(Some(row)) => row,
            Ok(None) => return None,
            Err(e) => {
                tracing::warn!(error = %e, "mailox mailbox lookup failed; falling back to principal auth");
                return None;
            }
        };
        let active: bool = row.try_get("active").unwrap_or(false);
        let dav_access: bool = row.try_get("dav_access").unwrap_or(false);
        if !active || !dav_access {
            return Some(false);
        }
        if let Ok(phc) = row.try_get::<String, _>("password_hash") {
            if verify_password_argon2id(password, &phc) {
                return Some(true);
            }
        }
        // App passwords: Argon2id PHC in `app_passwords`, protocol-scoped.
        let hashes = sqlx::query(
            "SELECT password_hash FROM app_passwords
             WHERE mailbox_username = $1 AND active AND 'dav' = ANY(protocols)",
        )
        .bind(username)
        .fetch_all(pool)
        .await;
        match hashes {
            Ok(rows) => {
                for r in rows {
                    if let Ok(phc) = r.try_get::<String, _>("password_hash") {
                        if verify_password_argon2id(password, &phc) {
                            return Some(true);
                        }
                    }
                }
                Some(false)
            }
            Err(e) => {
                tracing::warn!(error = %e, "mailox app-password lookup failed");
                None
            }
        }
    }

    /// Hash `plaintext_password` with Argon2id and store it on `dav_principals.password_hash`.
    pub async fn set_user_password(
        &self,
        username: &str,
        plaintext_password: &str,
    ) -> Result<(), AuthError> {
        let phc = hash_password_argon2id(plaintext_password)?;
        self.set_user_password_hash(username, &phc).await
    }

    /// Store an already-computed Argon2id PHC hash on `dav_principals.password_hash`.
    pub async fn set_user_password_hash(
        &self,
        username: &str,
        phc_hash: &str,
    ) -> Result<(), AuthError> {
        let res = sqlx::query("UPDATE dav_principals SET password_hash = $2 WHERE username = $1")
            .bind(username)
            .bind(phc_hash)
            .execute(&self.pool)
            .await
            .map_err(|e| AuthError::Backend(e.to_string()))?;
        if res.rows_affected() == 0 {
            return Err(AuthError::Backend(format!(
                "principal not found: {username}"
            )));
        }
        Ok(())
    }

    /// Issue a new SHA-256 hashed Bearer / app-password token for `principal_id`.
    pub async fn create_bearer_token(
        &self,
        principal_id: Uuid,
        raw_token: &str,
        label: &str,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<Uuid, AuthError> {
        let id = Uuid::new_v4();
        let token_hash = hash_bearer_token(raw_token);
        sqlx::query(
            "INSERT INTO dav_auth_tokens (id, principal_id, token_hash, label, expires_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(principal_id)
        .bind(&token_hash)
        .bind(label)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| AuthError::Backend(e.to_string()))?;
        Ok(id)
    }

    /// Revoke an existing Bearer / app-password token by its ID.
    pub async fn revoke_bearer_token(&self, token_id: Uuid) -> Result<(), AuthError> {
        sqlx::query("UPDATE dav_auth_tokens SET revoked_at = NOW() WHERE id = $1")
            .bind(token_id)
            .execute(&self.pool)
            .await
            .map_err(|e| AuthError::Backend(e.to_string()))?;
        Ok(())
    }
}

#[async_trait]
impl DavAuthBackend for PgAuthBackend {
    async fn authenticate(&self, creds: AuthCredentials) -> Result<Option<String>, AuthError> {
        match creds {
            AuthCredentials::Basic { username, password } => {
                // Mailbox/principal usernames are full addresses stored
                // lower-case; clients may send any case.
                let username = username.trim().to_ascii_lowercase();
                // Mailox gate first when configured: an inactive or
                // DAV-disabled mailbox is denied even if a stale
                // principal hash still matches, and a matching mailbox
                // password / app password authenticates even when the
                // principal was never provisioned (the handler then
                // auto-provisions it).
                match self.mailox_authenticate(&username, &password).await {
                    Some(true) => return Ok(Some(username)),
                    Some(false) => return Ok(None),
                    None => {}
                }
                let row =
                    sqlx::query("SELECT password_hash FROM dav_principals WHERE username = $1")
                        .bind(&username)
                        .fetch_optional(&self.pool)
                        .await
                        .map_err(|e| AuthError::Backend(e.to_string()))?;

                if let Some(row) = row {
                    let hash: Option<String> = row
                        .try_get("password_hash")
                        .map_err(|e| AuthError::Backend(e.to_string()))?;
                    if let Some(phc) = hash {
                        if verify_password_argon2id(&password, &phc) {
                            return Ok(Some(username));
                        }
                    }
                }
                // Also allow Basic app-password authentication where password is a valid token.
                let token_hash = hash_bearer_token(&password);
                let token_row = sqlx::query(
                    "SELECT p.username
                     FROM dav_auth_tokens t
                     JOIN dav_principals p ON p.id = t.principal_id
                     WHERE p.username = $1
                       AND t.token_hash = $2
                       AND t.revoked_at IS NULL
                       AND (t.expires_at IS NULL OR t.expires_at > NOW())",
                )
                .bind(&username)
                .bind(&token_hash)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| AuthError::Backend(e.to_string()))?;
                Ok(token_row.and_then(|r| r.try_get("username").ok()))
            }
            AuthCredentials::Bearer { token } => {
                let token_hash = hash_bearer_token(&token);
                let row = sqlx::query(
                    "SELECT p.username
                     FROM dav_auth_tokens t
                     JOIN dav_principals p ON p.id = t.principal_id
                     WHERE t.token_hash = $1
                       AND t.revoked_at IS NULL
                       AND (t.expires_at IS NULL OR t.expires_at > NOW())",
                )
                .bind(&token_hash)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| AuthError::Backend(e.to_string()))?;
                Ok(row.and_then(|r| r.try_get("username").ok()))
            }
        }
    }

    async fn set_user_password_hash(
        &self,
        username: &str,
        phc_hash: &str,
    ) -> Result<(), AuthError> {
        PgAuthBackend::set_user_password_hash(self, username, phc_hash).await
    }
}

/// Chains a primary authentication backend (e.g. `PgAuthBackend`) with a fallback
/// backend (e.g. `StaticAuthenticator` for config-bootstrapped accounts/tokens).
#[derive(Debug, Clone)]
pub struct CompositeAuthBackend<A, B> {
    primary: A,
    fallback: B,
}

impl<A, B> CompositeAuthBackend<A, B> {
    /// Create a composite backend that checks `primary` first, then `fallback`.
    pub fn new(primary: A, fallback: B) -> Self {
        Self { primary, fallback }
    }
}

#[async_trait]
impl<A: DavAuthBackend, B: DavAuthBackend> DavAuthBackend for CompositeAuthBackend<A, B> {
    async fn authenticate(&self, creds: AuthCredentials) -> Result<Option<String>, AuthError> {
        if let Some(user) = self.primary.authenticate(creds.clone()).await? {
            return Ok(Some(user));
        }
        self.fallback.authenticate(creds).await
    }

    async fn set_user_password_hash(
        &self,
        username: &str,
        phc_hash: &str,
    ) -> Result<(), AuthError> {
        // Persist in the primary (e.g. Postgres); mirror into the fallback
        // (e.g. static) so either path can authenticate immediately.
        let primary = self
            .primary
            .set_user_password_hash(username, phc_hash)
            .await;
        let fallback = self
            .fallback
            .set_user_password_hash(username, phc_hash)
            .await;
        primary.or(fallback)
    }

    async fn forget_user(&self, username: &str) {
        self.primary.forget_user(username).await;
        self.fallback.forget_user(username).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn argon2id_and_bearer_token_hashing_work() {
        let auth = StaticAuthenticator::new()
            .with_argon2_user("alice", "s3cret-pass")
            .expect("argon2 hash")
            .with_bearer_token("tok-123", "alice");

        let ok_basic = auth
            .authenticate(AuthCredentials::Basic {
                username: "alice".into(),
                password: "s3cret-pass".into(),
            })
            .await
            .expect("auth");
        assert_eq!(ok_basic.as_deref(), Some("alice"));

        let bad_basic = auth
            .authenticate(AuthCredentials::Basic {
                username: "alice".into(),
                password: "wrong".into(),
            })
            .await
            .expect("auth");
        assert!(bad_basic.is_none());

        let ok_bearer = auth
            .authenticate(AuthCredentials::Bearer {
                token: "tok-123".into(),
            })
            .await
            .expect("auth");
        assert_eq!(ok_bearer.as_deref(), Some("alice"));

        let h1 = hash_bearer_token("app-pass-xyz");
        let h2 = hash_bearer_token("app-pass-xyz");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
    }
}
