//! Write tracking: a fallback to PHP after the Rust side already changed
//! data would make PHP perform the same action a second time.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Per-request flag recording that the request changed state. Create one
/// per request (or let the [`write_guard`](crate::write_guard) middleware
/// put one in the request extensions), call [`WriteFlag::mark`] after every
/// write, and [`PhpProxy::fallback_buffered`](crate::PhpProxy) refuses to
/// hand the request to PHP once it is marked.
#[derive(Clone, Debug, Default)]
pub struct WriteFlag(Arc<AtomicBool>);

impl WriteFlag {
    /// A new, unmarked flag.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that the request changed state (a SQL write, a queued job,
    /// a payment API call, a file write...).
    pub fn mark(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Whether the request has changed state so far.
    pub fn is_marked(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Marks the flag when `sql` may change data (see [`is_write_sql`]).
    pub fn observe_sql(&self, sql: &str) {
        if is_write_sql(sql) {
            self.mark();
        }
    }
}

/// Whether a statement may change data. Reads are SELECT, SHOW, DESCRIBE,
/// EXPLAIN and `WITH ... SELECT`; anything else counts as a write, so
/// unknown statements err on the safe side.
pub fn is_write_sql(sql: &str) -> bool {
    let mut s = sql.trim();
    while let Some(rest) = s.strip_prefix("/*") {
        match rest.find("*/") {
            Some(end) => s = rest[end + 2..].trim(),
            None => return true,
        }
    }
    let s = s.trim_start_matches('(');
    let first: String = s
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect::<String>()
        .to_ascii_uppercase();
    match first.as_str() {
        "SELECT" | "SHOW" | "DESCRIBE" | "DESC" | "EXPLAIN" | "PRAGMA" => false,
        "WITH" => {
            let up = s.to_ascii_uppercase();
            ["INSERT ", "UPDATE ", "DELETE ", "MERGE "]
                .iter()
                .any(|w| up.contains(w))
        }
        _ => true,
    }
}
