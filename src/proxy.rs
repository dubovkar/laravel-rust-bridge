//! Forwarding requests to the Laravel PHP application.

use axum::body::{Body, Bytes, to_bytes};
use axum::http::request::Parts;

use crate::WriteFlag;
use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue};
use axum::response::Response;

/// Response header telling which backend answered: `rust`, `php`, or
/// `php (fallback: <reason>)`.
pub const BACKEND_HEADER: &str = "x-backend";

const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
];

/// Forwards requests to the Laravel PHP app unchanged, keeping the original
/// `Host` header (tenancy by domain keeps working) and returning PHP's
/// status, headers (including `Set-Cookie`) and body.
///
/// With Laravel Rust, register it as the fallback route so every route not
/// yet ported is answered by PHP, and call [`PhpProxy::fallback`] from a
/// ported handler that meets a case it does not support yet:
///
/// ```ignore
/// fn routes(route: &mut Router) {
///     route.get("/api/patients/search", patients::search); // ported
///     route.fallback(|req| async move { php().forward(req).await });
/// }
///
/// // inside a ported handler:
/// if needs_session_write {
///     return php().fallback(Request::from_parts(parts, body), "session-write").await;
/// }
/// ```
#[derive(Clone, Debug)]
pub struct PhpProxy {
    base: String,
    client: reqwest::Client,
    max_body: usize,
}

impl PhpProxy {
    /// `base` is the PHP app's URL, e.g. `http://127.0.0.1:8000`.
    pub fn new(base: impl Into<String>) -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("reqwest client");
        Self {
            base: base.into().trim_end_matches('/').to_string(),
            client,
            max_body: 64 << 20,
        }
    }

    /// Maximum request body forwarded (default 64 MiB).
    pub fn max_body(mut self, bytes: usize) -> Self {
        self.max_body = bytes;
        self
    }

    /// Forwards the request and tags the response `x-backend: php`.
    pub async fn forward(&self, req: Request) -> Response {
        self.send(req, "php").await
    }

    /// Hands a request a ported handler declined back to PHP, tagged
    /// `x-backend: php (fallback: <reason>)`. Use it when the handler has
    /// not read the body yet; otherwise use [`PhpProxy::fallback_buffered`].
    pub async fn fallback(&self, req: Request, reason: &str) -> Response {
        self.send(req, &format!("php (fallback: {reason})")).await
    }

    /// Hands a request back to PHP after the handler buffered its body with
    /// [`buffer`] — required for POST/PUT/PATCH/DELETE handlers that parse
    /// the body before deciding. Refused with 500 when `writes` is marked:
    /// PHP would perform the same action a second time.
    pub async fn fallback_buffered(
        &self,
        parts: &Parts,
        body: &Bytes,
        writes: Option<&WriteFlag>,
        reason: &str,
    ) -> Response {
        if writes.is_some_and(WriteFlag::is_marked) {
            let mut r = status(500, r#"{"message":"Server Error"}"#);
            r.headers_mut()
                .insert("content-type", HeaderValue::from_static("application/json"));
            r.headers_mut().insert(
                HeaderName::from_static(BACKEND_HEADER),
                HeaderValue::from_static("rust (fallback refused)"),
            );
            return r;
        }
        let mut req = Request::new(Body::from(body.clone()));
        *req.method_mut() = parts.method.clone();
        *req.uri_mut() = parts.uri.clone();
        *req.version_mut() = parts.version;
        *req.headers_mut() = parts.headers.clone();
        self.send(req, &format!("php (fallback: {reason})")).await
    }

    async fn send(&self, req: Request, tag: &str) -> Response {
        let (parts, body) = req.into_parts();
        let path = parts
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        let body = match to_bytes(body, self.max_body).await {
            Ok(b) => b,
            Err(_) => return status(413, "request body too large for the PHP proxy"),
        };
        let mut out = self
            .client
            .request(parts.method.clone(), format!("{}{path}", self.base));
        for (k, v) in &parts.headers {
            if !HOP_BY_HOP.contains(&k.as_str()) {
                out = out.header(k, v);
            }
        }
        let res = match out.body(body).send().await {
            Ok(r) => r,
            Err(e) => return status(502, &format!("PHP upstream unavailable: {e}")),
        };
        let code = res.status();
        let headers = res.headers().clone();
        let bytes = res.bytes().await.unwrap_or_default();
        let mut response = Response::new(Body::from(bytes));
        *response.status_mut() = code;
        for (k, v) in &headers {
            if !HOP_BY_HOP.contains(&k.as_str()) {
                response.headers_mut().append(k.clone(), v.clone());
            }
        }
        if let Ok(v) = HeaderValue::from_str(tag) {
            response
                .headers_mut()
                .insert(HeaderName::from_static(BACKEND_HEADER), v);
        }
        response
    }
}

fn status(code: u16, msg: &str) -> Response {
    let mut r = Response::new(Body::from(msg.to_string()));
    *r.status_mut() =
        axum::http::StatusCode::from_u16(code).unwrap_or(axum::http::StatusCode::BAD_GATEWAY);
    r
}

/// Splits a request into its parts and the fully buffered body (up to
/// `limit` bytes), so a handler can parse the body and still hand the
/// original request to PHP with [`PhpProxy::fallback_buffered`].
pub async fn buffer(req: Request, limit: usize) -> Result<(Parts, Bytes), Response> {
    let (parts, body) = req.into_parts();
    match to_bytes(body, limit).await {
        Ok(b) => Ok((parts, b)),
        Err(_) => Err(status(413, "request body too large")),
    }
}

/// axum middleware that puts a fresh [`WriteFlag`] into the request
/// extensions, so handlers can take `Extension<WriteFlag>`:
///
/// ```ignore
/// router.layer(axum::middleware::from_fn(laravel_bridge::write_guard))
/// ```
pub async fn write_guard(mut req: Request, next: axum::middleware::Next) -> Response {
    req.extensions_mut().insert(WriteFlag::new());
    next.run(req).await
}

/// Tags a response produced by the Rust side (`x-backend: rust`), so
/// browser dev tools and parity runs can tell which side answered.
pub fn tag_rust(mut res: Response) -> Response {
    res.headers_mut().insert(
        HeaderName::from_static(BACKEND_HEADER),
        HeaderValue::from_static("rust"),
    );
    res
}
