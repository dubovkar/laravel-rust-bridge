//! Read-only access to Laravel PHP sessions.

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use sha1::{Digest, Sha1};

use crate::{Encrypter, Error, Value, unserialize};

/// Reads raw session payloads written by Laravel PHP. The bridge only ever
/// reads: writing PHP sessions from Rust would race with PHP rewriting the
/// same session at the end of its own requests.
pub trait Store: Send + Sync {
    /// Returns the raw payload for a session id, or [`Error::NoSession`].
    fn read(&self, id: &str) -> impl std::future::Future<Output = Result<Vec<u8>, Error>> + Send;
}

/// The "file" session driver (`storage/framework/sessions`). `lifetime`
/// mirrors `SESSION_LIFETIME`: older files count as expired, like
/// `FileSessionHandler::read`.
#[derive(Clone, Debug)]
pub struct FileStore {
    pub dir: PathBuf,
    pub lifetime: Option<Duration>,
}

impl Store for FileStore {
    async fn read(&self, id: &str) -> Result<Vec<u8>, Error> {
        let path = self.dir.join(id);
        let meta = std::fs::metadata(&path).map_err(|_| Error::NoSession)?;
        if let (Some(lifetime), Ok(modified)) = (self.lifetime, meta.modified()) {
            if SystemTime::now()
                .duration_since(modified)
                .unwrap_or_default()
                > lifetime
            {
                return Err(Error::NoSession);
            }
        }
        std::fs::read(path).map_err(|_| Error::NoSession)
    }
}

/// The "redis" session driver. Laravel stores sessions through its cache
/// layer: key = `database.redis.options.prefix` + `cache.prefix` + id, value
/// = `serialize(payload)`. Expiry is the Redis TTL.
#[cfg(feature = "redis")]
#[derive(Clone)]
pub struct RedisStore {
    pub client: redis::Client,
    /// Full key prefix, e.g. `"myapp_database_myapp_cache"`.
    pub prefix: String,
}

#[cfg(feature = "redis")]
impl Store for RedisStore {
    async fn read(&self, id: &str) -> Result<Vec<u8>, Error> {
        let mut c = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|_| Error::NoSession)?;
        let raw: Option<Vec<u8>> = redis::cmd("GET")
            .arg(format!("{}{id}", self.prefix))
            .query_async(&mut c)
            .await
            .map_err(|_| Error::NoSession)?;
        Ok(unwrap_serialized_string(raw.ok_or(Error::NoSession)?))
    }
}

/// The "database" session driver: rows of `(payload base64, last_activity)`.
/// Plug in any database layer through `fetch`.
pub struct DatabaseStore<F> {
    /// Returns `(payload, last_activity)` for an id.
    pub fetch: F,
    pub lifetime: Option<Duration>,
}

impl<F, Fut> Store for DatabaseStore<F>
where
    F: Fn(String) -> Fut + Send + Sync,
    Fut: std::future::Future<Output = Option<(String, i64)>> + Send,
{
    async fn read(&self, id: &str) -> Result<Vec<u8>, Error> {
        let (payload, last) = (self.fetch)(id.to_string()).await.ok_or(Error::NoSession)?;
        if let Some(lifetime) = self.lifetime {
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            if now - last > lifetime.as_secs() as i64 {
                return Err(Error::NoSession);
            }
        }
        B64.decode(payload).map_err(|_| Error::NoSession)
    }
}

/// Values stored through Laravel's cache layer are `serialize()`d once more.
pub(crate) fn unwrap_serialized_string(raw: Vec<u8>) -> Vec<u8> {
    match unserialize(&raw) {
        Ok(Value::Str(inner)) => inner,
        _ => raw,
    }
}

/// Loads Laravel PHP sessions for incoming requests.
pub struct Sessions<S> {
    pub encrypter: Encrypter,
    /// `config('session.cookie')`, e.g. `laravel_session` or
    /// `Str::slug(APP_NAME, '_').'_session'`.
    pub cookie_name: String,
    pub store: S,
    /// Mirrors `config('session.encrypt')`.
    pub encrypted: bool,
}

/// A read-only view of a Laravel PHP session.
#[derive(Clone, Debug)]
pub struct Session {
    pub id: String,
    pub data: Value,
}

impl<S: Store> Sessions<S> {
    /// Loads the session from a `Cookie` header value.
    pub async fn load_from_cookie_header(&self, cookie_header: &str) -> Result<Session, Error> {
        let raw = cookie_header
            .split(';')
            .filter_map(|p| p.trim().split_once('='))
            .find(|(k, _)| *k == self.cookie_name)
            .map(|(_, v)| v.to_string())
            .ok_or(Error::NoSession)?;
        let id = self
            .encrypter
            .cookie_value(&self.cookie_name, &raw)
            .map_err(|_| Error::NoSession)?;
        if !valid_session_id(&id) {
            return Err(Error::NoSession);
        }
        let mut raw = self.store.read(&id).await?;
        if self.encrypted {
            let text = String::from_utf8(raw).map_err(|_| Error::NoSession)?;
            raw = unwrap_serialized_string(
                self.encrypter
                    .decrypt(&text)
                    .map_err(|_| Error::NoSession)?,
            );
        }
        let data = unserialize(&raw).map_err(|_| Error::NoSession)?;
        if !matches!(data, Value::Array(_)) {
            return Err(Error::NoSession);
        }
        Ok(Session { id, data })
    }

    /// Loads the session of an HTTP request (any `http` / axum request).
    #[cfg(feature = "proxy")]
    pub async fn load(&self, headers: &axum::http::HeaderMap) -> Result<Session, Error> {
        let mut joined = String::new();
        for v in headers.get_all(axum::http::header::COOKIE) {
            if let Ok(s) = v.to_str() {
                if !joined.is_empty() {
                    joined.push_str("; ");
                }
                joined.push_str(s);
            }
        }
        self.load_from_cookie_header(&joined).await
    }
}

/// `Session::isValidId` — 40 alphanumeric characters.
fn valid_session_id(id: &str) -> bool {
    id.len() == 40 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The session key `SessionGuard` uses for a guard:
/// `'login_'.$name.'_'.sha1(SessionGuard::class)`.
pub fn login_key(guard: &str) -> String {
    format!(
        "login_{guard}_{}",
        hex::encode(Sha1::digest(br"Illuminate\Auth\SessionGuard"))
    )
}

impl Session {
    /// A top-level session value.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.data.get(key)
    }

    /// The authenticated user's identifier for a guard (`"web"`, or a custom
    /// guard name), as stored by `SessionGuard`.
    pub fn user_id(&self, guard: &str) -> Option<&Value> {
        self.data
            .get(&login_key(guard))
            .filter(|v| **v != Value::Null)
    }
}
