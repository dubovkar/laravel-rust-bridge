# laravel-rust-bridge

Run **Laravel PHP and [Laravel Rust](https://laravel.com/rust) side by side** and move your
application to Rust one endpoint at a time — same domain, same frontend, same logged-in users.

> **Work in progress — not ready for production.** The API may change before 0.1 is tagged.
> Unofficial community crate, not affiliated with the Laravel team.

## What problem it solves

Rewriting a Laravel PHP application in one go is risky: months of parallel work, a big-bang switch
and no way back. The safer path is the *strangler fig* pattern — put the new backend in front, serve
the endpoints you have already ported, and pass everything else to the old application. With Laravel
that needs three things, which this crate provides:

1. **Shared login.** Users keep logging in through Laravel PHP. The Rust side reads the same
   encrypted session cookie with your `APP_KEY` and the same session store, so it knows who the user
   is — no second login, no changes to the PHP app.
2. **Everything not ported yet goes to PHP.** `PhpProxy` forwards requests unchanged (method, path,
   query, headers, body, original `Host` for tenancy by domain) and returns PHP's response, cookies
   included. Register it as your Laravel Rust fallback route.
3. **A safe way out.** A ported handler that meets a case it does not support yet calls
   `PhpProxy::fallback(req, "reason")`, and PHP answers instead — the user never notices.

Pair it with [laravel-parity](https://github.com/dubovkar/laravel-parity) to prove each ported
endpoint returns the same responses as the PHP original. The Go counterpart is
[laravel-go-bridge](https://github.com/dubovkar/laravel-go-bridge).

## Features

- Decrypts Laravel PHP values and cookies: `aes-128-cbc`, `aes-256-cbc`, `aes-128-gcm`, `aes-256-gcm`,
  key rotation through `APP_PREVIOUS_KEYS`, constant-time MAC checks.
- Verifies the cookie value prefix (`CookieValuePrefix`): a value encrypted for another cookie name is
  rejected, exactly like in PHP.
- Reads sessions from the **file**, **redis** (feature `redis`) and **database** drivers, encrypted
  sessions included. Read-only by design.
- Strict PHP `unserialize` decoder (null, bool, int, float, string, arrays) with a nesting limit.
  **PHP objects are refused.**
- `SessionGuard` logins: `session.user_id("web")` for any guard name.
- `PhpProxy` (feature `proxy`, default) with an `x-backend` header telling which side answered.
- Tested against vectors produced by Laravel PHP itself (`tests/data/vectors.json`).

## Install

```toml
[dependencies]
laravel-rust-bridge = { git = "https://github.com/dubovkar/laravel-rust-bridge", features = ["redis"] }
```

Rust 1.85+ (Laravel Rust itself needs 1.99+). Features: `proxy` (default), `redis`, `rustls`
(HTTPS upstreams).

## Usage with Laravel Rust

```rust
use laravel_bridge::{Cipher, Encrypter, PhpProxy, RedisStore, Sessions, tag_rust};

let sessions = Sessions {
    encrypter: Encrypter::new(&std::env::var("APP_KEY")?, &[], Cipher::Aes256Cbc)?,
    cookie_name: "laravel_session".into(),          // config('session.cookie')
    store: RedisStore {
        client: redis::Client::open("redis://127.0.0.1/")?,
        prefix: "laravel_database_laravel_cache".into(), // redis prefix + cache prefix
    },
    encrypted: false,                                // config('session.encrypt')
};
let php = PhpProxy::new("http://127.0.0.1:8000");

// Routes: ported endpoints in Rust, the rest answered by PHP.
fn routes(route: &mut Router) {
    route.get("/api/patients/search", patients::search);
    route.fallback(|req: Request| async move { php().forward(req).await });
}

// Inside a ported handler:
async fn search(req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let Ok(session) = sessions().load(&parts.headers).await else {
        return unauthenticated();
    };
    let user_id = session.user_id("web").and_then(|v| v.as_i64());
    if needs_session_write(&parts) {
        return php().fallback(Request::from_parts(parts, body), "session-write").await;
    }
    tag_rust(json(&results))
}
```

## Migration workflow

1. Put Laravel Rust in front of Laravel PHP with only the fallback route — everything still served
   by PHP.
2. Port one read endpoint, keep the URL and JSON shape, hand unsupported cases back with `fallback`.
3. Prove parity with laravel-parity, then ship it.
4. Watch the `x-backend` header: `rust`, `php`, `php (fallback: …)`. A route is done when fallbacks
   are near zero. Roll back by removing the route.
5. Repeat. Move login and session writing last.

## What it deliberately does not do

- **Write PHP sessions** — PHP rewrites the whole session at the end of its requests, so concurrent
  writes from Rust would be lost. Requests that must change the session go to PHP.
- **Decode PHP objects.**
- Stream bodies: `PhpProxy` buffers requests and responses (default limit 64 MiB). Route large file
  transfers at nginx/your load balancer.

## Security

Report vulnerabilities privately — see [SECURITY.md](SECURITY.md). `APP_KEY` grants access to every
session: keep it in your secret store.

## License

MIT — see [LICENSE](LICENSE).
