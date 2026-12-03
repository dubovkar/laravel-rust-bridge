//! # laravel-rust-bridge
//!
//! Run Laravel PHP and [Laravel Rust](https://laravel.com/rust) side by side
//! and move an application to Rust one endpoint at a time — same domain,
//! same frontend, same logged-in users.
//!
//! - [`Encrypter`] reads values and cookies encrypted by Laravel PHP
//!   (`APP_KEY`, `APP_PREVIOUS_KEYS`, all four Laravel ciphers) and verifies
//!   the cookie value prefix like `EncryptCookies`.
//! - [`Sessions`] reads Laravel PHP sessions (file, redis, database drivers)
//!   and `SessionGuard` logins — read-only by design.
//! - [`PhpProxy`] (feature `proxy`, default) forwards everything not ported
//!   yet to PHP, and lets a ported handler hand a request back.
//!
//! Unofficial community crate, not affiliated with the Laravel team. The Go
//! counterpart is `laravel-go-bridge`; pair either with `laravel-parity` to
//! prove each ported endpoint answers like the PHP original.

mod encrypter;
#[cfg(feature = "proxy")]
mod proxy;
mod session;
mod unserialize;

pub use encrypter::{Cipher, Encrypter};
#[cfg(feature = "proxy")]
pub use proxy::{BACKEND_HEADER, PhpProxy, tag_rust};
#[cfg(feature = "redis")]
pub use session::RedisStore;
pub use session::{DatabaseStore, FileStore, Session, Sessions, Store, login_key};
pub use unserialize::{Key, Value, unserialize};

/// Errors returned by the bridge.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("invalid encrypted payload")]
    InvalidPayload,
    #[error("invalid MAC")]
    InvalidMac,
    #[error("invalid cookie")]
    InvalidCookie,
    #[error("no session")]
    NoSession,
    #[error("unserialize: {0}")]
    Unserialize(String),
    #[error("unsupported PHP serialized type {0:?}")]
    UnsupportedType(char),
}
