use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;

use serde::Deserialize;
use thiserror::Error;

/// Configuration loading and validation errors.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse TOML config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

/// Top-level `davbay.toml` configuration schema.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct AppConfig {
    #[serde(default)]
    pub server: ServerSection,
    #[serde(default)]
    pub logging: LoggingSection,
    #[serde(default)]
    pub storage: StorageSection,
    #[serde(default)]
    pub auth: AuthSection,
    #[serde(default)]
    pub principals: Vec<BootstrapPrincipal>,
}

/// HTTP server bind, path, body limit, and timeout settings.
#[derive(Debug, Clone, Deserialize)]
pub struct ServerSection {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_base_path")]
    pub base_path: String,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            base_path: default_base_path(),
            max_body_bytes: default_max_body_bytes(),
            request_timeout_secs: default_request_timeout_secs(),
        }
    }
}

/// Tracing subscriber filter and output format settings.
#[derive(Debug, Clone, Deserialize)]
pub struct LoggingSection {
    #[serde(default = "default_log_filter")]
    pub filter: String,
    #[serde(default = "default_log_format")]
    pub format: String,
}

impl Default for LoggingSection {
    fn default() -> Self {
        Self {
            filter: default_log_filter(),
            format: default_log_format(),
        }
    }
}

/// Storage backend settings (`memory` or `postgres`).
#[derive(Debug, Clone, Deserialize)]
pub struct StorageSection {
    #[serde(default = "default_backend")]
    pub backend: String,
    pub database_url: Option<String>,
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
}

impl Default for StorageSection {
    fn default() -> Self {
        Self {
            backend: default_backend(),
            database_url: None,
            max_connections: default_max_connections(),
        }
    }
}

/// Authentication realm, optional static Bearer tokens, and the service
/// token guarding `/admin/*` (and `/metrics` when set). Prefer the
/// `DAVBAY_SERVICE_TOKEN` / `SERVICE_TOKEN` environment variable over TOML.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthSection {
    #[serde(default = "default_realm")]
    pub realm: String,
    #[serde(default)]
    pub bearer_tokens: HashMap<String, String>,
    #[serde(default)]
    pub service_token: Option<String>,
    /// Optional mailox control-plane database URL. When set, HTTP Basic
    /// auth also accepts the mailbox password and `dav` app passwords
    /// from mailox's `mailboxes` / `app_passwords` tables (read-only),
    /// so panel-created credentials work for CalDAV/CardDAV even before
    /// (or without) principal password-hash sync. Prefer the
    /// `DAVBAY_MAILOX_DATABASE_URL` environment variable over TOML.
    #[serde(default)]
    pub mailox_database_url: Option<String>,
}

impl Default for AuthSection {
    fn default() -> Self {
        Self {
            realm: default_realm(),
            bearer_tokens: HashMap::new(),
            service_token: None,
            mailox_database_url: None,
        }
    }
}

/// Bootstrap principal provisioned on startup (supports Argon2id `$argon2id$...` hashes or dev passwords).
#[derive(Debug, Clone, Deserialize)]
pub struct BootstrapPrincipal {
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub password: String,
    #[serde(default = "default_true")]
    pub create_defaults: bool,
}

fn default_bind() -> String {
    "127.0.0.1:8080".into()
}
fn default_base_path() -> String {
    "/dav".into()
}
fn default_max_body_bytes() -> usize {
    10 * 1024 * 1024
}
fn default_request_timeout_secs() -> u64 {
    30
}
fn default_log_filter() -> String {
    "info,davbay::server=debug".into()
}
fn default_log_format() -> String {
    "pretty".into()
}
fn default_backend() -> String {
    "memory".into()
}
fn default_max_connections() -> u32 {
    16
}
fn default_realm() -> String {
    "davbay".into()
}
fn default_true() -> bool {
    true
}

impl AppConfig {
    /// Load configuration from a TOML file if provided, otherwise return defaults,
    /// then validate all settings before startup.
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        let mut cfg = match path {
            Some(p) => {
                let raw = std::fs::read_to_string(p)?;
                toml::from_str(&raw)?
            }
            None => Self::default(),
        };
        cfg.apply_process_env();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Apply environment overrides from the real process environment.
    /// Environment always wins over TOML. Recognised variables:
    /// `DATABASE_URL` / `DAVBAY_DATABASE_URL` (implies the `postgres`
    /// backend unless `DAVBAY_BACKEND=memory` is set explicitly),
    /// `DAVBAY_BACKEND`, `DAVBAY_BIND` / `BIND`, `DAVBAY_BASE_PATH`,
    /// `DAVBAY_REALM`, `DAVBAY_SERVICE_TOKEN` / `SERVICE_TOKEN`, and
    /// `DAVBAY_MAILOX_DATABASE_URL` (mailbox/app-password auth).
    /// Empty values are ignored. The in-memory backend remains the
    /// default only when no database URL is configured anywhere.
    pub fn apply_process_env(&mut self) {
        self.apply_env(|key| std::env::var(key).ok());
    }

    /// Testable core of [`Self::apply_process_env`].
    pub fn apply_env(&mut self, get: impl Fn(&str) -> Option<String>) {
        let pick = |keys: &[&str]| -> Option<String> {
            keys.iter()
                .filter_map(|k| get(k))
                .map(|v| v.trim().to_owned())
                .find(|v| !v.is_empty())
        };
        let explicit_backend = pick(&["DAVBAY_BACKEND"]);
        if let Some(url) = pick(&["DAVBAY_DATABASE_URL", "DATABASE_URL"]) {
            self.storage.database_url = Some(url);
            if explicit_backend.is_none() {
                // A database URL alone must never silently run on memory.
                self.storage.backend = "postgres".into();
            }
        }
        if let Some(backend) = explicit_backend {
            self.storage.backend = backend.to_ascii_lowercase();
        }
        if let Some(bind) = pick(&["DAVBAY_BIND", "BIND"]) {
            self.server.bind = bind;
        }
        if let Some(base) = pick(&["DAVBAY_BASE_PATH"]) {
            self.server.base_path = base;
        }
        if let Some(realm) = pick(&["DAVBAY_REALM"]) {
            self.auth.realm = realm;
        }
        if let Some(token) = pick(&["DAVBAY_SERVICE_TOKEN", "SERVICE_TOKEN"]) {
            self.auth.service_token = Some(token);
        }
        if let Some(url) = pick(&["DAVBAY_MAILOX_DATABASE_URL", "MAILOX_DATABASE_URL"]) {
            self.auth.mailox_database_url = Some(url);
        }
    }

    /// Validate all configuration invariants at startup.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.server.bind.parse::<SocketAddr>().is_err() {
            return Err(ConfigError::Validation(format!(
                "server.bind must be a valid host:port socket address, got '{}'",
                self.server.bind
            )));
        }
        if !self.server.base_path.starts_with('/') {
            return Err(ConfigError::Validation(format!(
                "server.base_path must start with '/', got '{}'",
                self.server.base_path
            )));
        }
        if self.server.max_body_bytes == 0 || self.server.max_body_bytes > 256 * 1024 * 1024 {
            return Err(ConfigError::Validation(format!(
                "server.max_body_bytes must be between 1 and 268435456, got {}",
                self.server.max_body_bytes
            )));
        }
        if self.server.request_timeout_secs == 0 {
            return Err(ConfigError::Validation(
                "server.request_timeout_secs must be >= 1".into(),
            ));
        }
        match self.storage.backend.as_str() {
            "memory" => {}
            "postgres" => {
                let url = self.storage.database_url.as_deref().unwrap_or("");
                if !url.starts_with("postgres://") && !url.starts_with("postgresql://") {
                    return Err(ConfigError::Validation(
                        "storage.database_url must be a postgres:// or postgresql:// URI when backend = 'postgres'".into(),
                    ));
                }
                if self.storage.max_connections == 0 {
                    return Err(ConfigError::Validation(
                        "storage.max_connections must be >= 1".into(),
                    ));
                }
            }
            other => {
                return Err(ConfigError::Validation(format!(
                    "unsupported storage.backend '{other}' (expected 'memory' or 'postgres')"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k| map.get(k).cloned()
    }

    #[test]
    fn database_url_env_implies_postgres() {
        let mut cfg = AppConfig::default();
        cfg.apply_env(env(&[("DATABASE_URL", "postgres://u:p@db:5432/davbay")]));
        assert_eq!(cfg.storage.backend, "postgres");
        assert_eq!(
            cfg.storage.database_url.as_deref(),
            Some("postgres://u:p@db:5432/davbay")
        );
        cfg.validate().expect("valid");
    }

    #[test]
    fn explicit_memory_backend_wins_over_database_url() {
        let mut cfg = AppConfig::default();
        cfg.apply_env(env(&[
            ("DATABASE_URL", "postgres://u:p@db:5432/davbay"),
            ("DAVBAY_BACKEND", "memory"),
        ]));
        assert_eq!(cfg.storage.backend, "memory");
    }

    #[test]
    fn bind_and_service_token_env_override_toml() {
        let mut cfg = AppConfig::default();
        cfg.server.bind = "127.0.0.1:8080".into();
        cfg.apply_env(env(&[
            ("BIND", "0.0.0.0:8082"),
            ("SERVICE_TOKEN", "svc-secret"),
            ("DAVBAY_BASE_PATH", "/dav"),
        ]));
        assert_eq!(cfg.server.bind, "0.0.0.0:8082");
        assert_eq!(cfg.auth.service_token.as_deref(), Some("svc-secret"));
        // Empty values never clobber.
        cfg.apply_env(env(&[("DAVBAY_BIND", "  "), ("SERVICE_TOKEN", "")]));
        assert_eq!(cfg.server.bind, "0.0.0.0:8082");
        assert_eq!(cfg.auth.service_token.as_deref(), Some("svc-secret"));
    }

    #[test]
    fn no_env_keeps_memory_default() {
        let mut cfg = AppConfig::default();
        cfg.apply_env(env(&[]));
        assert_eq!(cfg.storage.backend, "memory");
        assert!(cfg.auth.service_token.is_none());
    }
}
