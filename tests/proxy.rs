#![cfg(feature = "proxy")]

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::http::HeaderMap;
use axum::routing::any;
use laravel_bridge::{BACKEND_HEADER, PhpProxy, tag_rust};

async fn spawn_php() -> String {
    let app = Router::new().fallback(any(|headers: HeaderMap, req: Request| async move {
        let host = headers
            .get("host")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_string();
        let path = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_default();
        let body =
            String::from_utf8(to_bytes(req.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap();
        axum::response::Response::builder()
            .status(201)
            .header("set-cookie", "laravel_session=abc; path=/")
            .body(Body::from(format!("php:{host}{path}:{body}")))
            .unwrap()
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

fn request(method: &str, uri: &str, body: &str) -> Request {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "acme.example.com")
        .body(Body::from(body.to_string()))
        .unwrap()
}

#[tokio::test]
async fn forwards_with_host_status_cookies_and_body() {
    let php = PhpProxy::new(spawn_php().await);
    let res = php
        .forward(request("POST", "/api/visits?x=1", "payload"))
        .await;
    assert_eq!(res.status(), 201);
    assert_eq!(res.headers()[BACKEND_HEADER], "php");
    assert_eq!(res.headers()["set-cookie"], "laravel_session=abc; path=/");
    let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    assert_eq!(&body[..], b"php:acme.example.com/api/visits?x=1:payload");
}

#[tokio::test]
async fn fallback_is_tagged_with_reason() {
    let php = PhpProxy::new(spawn_php().await);
    let res = php
        .fallback(request("GET", "/api/calendar/data", ""), "session-write")
        .await;
    assert_eq!(
        res.headers()[BACKEND_HEADER],
        "php (fallback: session-write)"
    );
}

#[tokio::test]
async fn unreachable_upstream_is_502() {
    let php = PhpProxy::new("http://127.0.0.1:1");
    assert_eq!(php.forward(request("GET", "/", "")).await.status(), 502);
}

#[test]
fn rust_responses_are_tagged() {
    let res = tag_rust(axum::response::Response::new(Body::empty()));
    assert_eq!(res.headers()[BACKEND_HEADER], "rust");
}

#[tokio::test]
async fn buffered_fallback_replays_body_and_refuses_after_write() {
    use laravel_bridge::{WriteFlag, buffer};
    let php = PhpProxy::new(spawn_php().await);
    let (parts, body) = buffer(
        request("POST", "/api/visits/9/pay", r#"{"kind":"certificate"}"#),
        1 << 20,
    )
    .await
    .unwrap();
    // The handler parsed the body, then declined.
    let flag = WriteFlag::new();
    let res = php
        .fallback_buffered(&parts, &body, Some(&flag), "certificate")
        .await;
    assert_eq!(res.headers()[BACKEND_HEADER], "php (fallback: certificate)");
    let out = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    assert_eq!(
        &out[..],
        br#"php:acme.example.com/api/visits/9/pay:{"kind":"certificate"}"#
    );

    flag.mark();
    let refused = php
        .fallback_buffered(&parts, &body, Some(&flag), "too-late")
        .await;
    assert_eq!(refused.status(), 500);
    assert_eq!(refused.headers()[BACKEND_HEADER], "rust (fallback refused)");
}
