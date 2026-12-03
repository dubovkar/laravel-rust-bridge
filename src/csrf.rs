//! CSRF verification compatible with Laravel PHP's `PreventRequestForgery`
//! (formerly `VerifyCsrfToken`).

use subtle::ConstantTimeEq;

use crate::{Encrypter, Session};

/// The status Laravel PHP returns on a CSRF mismatch (Page Expired).
pub const STATUS_PAGE_EXPIRED: u16 = 419;

impl Encrypter {
    /// Checks a request the way Laravel PHP does, against the PHP session:
    ///
    /// - `GET`, `HEAD` and `OPTIONS` are never checked;
    /// - the token comes from the `_token` form field (`form_token`), else
    ///   the `X-CSRF-TOKEN` header, else the `X-XSRF-TOKEN` header (the
    ///   encrypted `XSRF-TOKEN` cookie that axios sends automatically);
    /// - it must equal the session `_token` (constant-time comparison).
    ///
    /// `header` looks a header up by its lowercase name. Use it on every
    /// ported route that changes state and is called by a browser with a
    /// session cookie; bearer-token clients do not use CSRF.
    pub fn verify_csrf<'a>(
        &self,
        method: &str,
        header: impl Fn(&str) -> Option<&'a str>,
        session: Option<&Session>,
        form_token: Option<&str>,
    ) -> bool {
        if matches!(
            method.to_ascii_uppercase().as_str(),
            "GET" | "HEAD" | "OPTIONS"
        ) {
            return true;
        }
        let Some(want) = session
            .and_then(|s| s.get("_token"))
            .and_then(|v| v.as_str())
        else {
            return false;
        };
        if want.is_empty() {
            return false;
        }
        let mut got = form_token.filter(|t| !t.is_empty()).map(str::to_string);
        if got.is_none() {
            got = header("x-csrf-token")
                .filter(|t| !t.is_empty())
                .map(str::to_string);
        }
        if got.is_none() {
            if let Some(h) = header("x-xsrf-token") {
                // decrypt($header, serialized: false), then CookieValuePrefix::remove:
                // the 41-byte prefix is dropped without being verified, as in PHP.
                if let Ok(plain) = self.decrypt(h) {
                    if plain.len() > 41 {
                        got = String::from_utf8(plain[41..].to_vec()).ok();
                    }
                }
            }
        }
        match got {
            Some(g) => g.as_bytes().ct_eq(want.as_bytes()).unwrap_u8() == 1,
            None => false,
        }
    }
}
