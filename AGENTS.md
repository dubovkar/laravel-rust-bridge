# laravel-rust-bridge — guide for AI agents

Lets a Laravel Rust service take over routes of a running Laravel PHP application — usually just the
few heaviest ones — with the same logged-in users. Every case a ported handler declines is answered by
PHP.

## The three packages together

- [laravel-go-bridge](https://github.com/dubovkar/laravel-go-bridge) — Laravel Go next to Laravel PHP (shared session, fallback to PHP).
- [laravel-rust-bridge](https://github.com/dubovkar/laravel-rust-bridge) — the same for Laravel Rust.
- [laravel-parity](https://github.com/dubovkar/laravel-parity) — proves the moved route answers like PHP; CI gate.

Always in this order: port behind a bridge → prove with laravel-parity (zero unexpected differences)
→ switch the route → watch `X-Backend` for fallbacks → stop or move the next route.

## Use this crate when

- **You want to speed up a few heavy routes of a Laravel PHP app by rewriting only them in Laravel
  Rust** (the main use case — the rest of the app stays PHP, possibly forever).
- You migrate a whole Laravel PHP API to Laravel Rust route by route.
- You need the logged-in user in Rust from the existing Laravel PHP session.

## Do not use it when

- There is no PHP app behind the Rust service.
- You need Rust to write PHP sessions (login, logout, flash data) — keep those routes in PHP.
- The route streams large files — route those at nginx (bodies are buffered, 64 MiB default).

## Choose the mode

| Goal | Mode | Front door |
|---|---|---|
| Make 1–5 slow routes fast, keep the app on PHP | **A: offload** | nginx sends only those paths to the Rust service; handlers hand declined requests to PHP with `PhpProxy` |
| Replace the PHP app over time | **B: migrate** | the Rust app in front of everything, `PhpProxy::forward` as the fallback route |

Pick routes by measured cost (APM, slow logs, Telescope/Pulse). The gain comes from routes where PHP
spends its time building large responses or looping over data, not from a single slow SQL query.

## Install and wire up

```toml
[dependencies]
laravel-rust-bridge = { git = "https://github.com/dubovkar/laravel-rust-bridge", features = ["redis"] }
```

```rust
use std::sync::OnceLock;
use laravel_bridge::{Cipher, Encrypter, PhpCache, PhpProxy, RedisStore, Sessions};

static SESSIONS: OnceLock<Sessions<RedisStore>> = OnceLock::new();
static PHP: OnceLock<PhpProxy> = OnceLock::new();
static CACHE: OnceLock<PhpCache> = OnceLock::new();

fn init() -> Result<(), Box<dyn std::error::Error>> {
    let enc = Encrypter::new(&std::env::var("APP_KEY")?, &[], Cipher::Aes256Cbc)?; // config('app.cipher')
    let _ = SESSIONS.set(Sessions {
        encrypter: enc,
        cookie_name: "laravel_session".into(), // config('session.cookie')
        store: RedisStore {
            client: redis::Client::open("redis://127.0.0.1/0")?, // config('session.connection')
            prefix: "laravel_database_laravel_cache".into(),    // redis options.prefix + cache.prefix
        },
        encrypted: false, // config('session.encrypt')
    });
    let _ = PHP.set(PhpProxy::new(std::env::var("PHP_UPSTREAM")?)); // e.g. http://127.0.0.1:8000
    let _ = CACHE.set(PhpCache {
        client: redis::Client::open("redis://127.0.0.1/1")?, // the PHP cache store's connection
        prefix: "laravel_database_laravel_cache".into(),
    });
    Ok(())
}
```

`SESSION_DRIVER=file` → `FileStore { dir, lifetime }`; `database` → `DatabaseStore { fetch, lifetime }`.

## Decision table

| Situation | What to do |
|---|---|
| Need the logged-in user | `let s = SESSIONS.get().unwrap().load(&parts.headers).await` → `s.user_id("web")` (guard name from `config/auth.php`). No session → answer like PHP (usually 401 `{"message":"Unauthenticated."}`). |
| Session value (filters, locale, tenant) | `s.get("key").and_then(Value::as_str / as_i64 / as_bool)` |
| Read handler meets an unsupported case | `return PHP.get().unwrap().fallback(Request::from_parts(parts, body), "reason").await` (body not read yet). |
| Write handler (POST/PUT/PATCH/DELETE) | First `let (parts, body) = laravel_bridge::buffer(req, 10 << 20).await?;` then parse `body`; decline with `fallback_buffered(&parts, &body, Some(&flag), "reason")`. |
| Track writes | Add `axum::middleware::from_fn(laravel_bridge::write_guard)` and take `Extension<WriteFlag>`; call `flag.mark()` after every write or `flag.observe_sql(sql)`. |
| CSRF on a state-changing browser route | `enc.verify_csrf(method, \|h\| parts.headers.get(h).and_then(\|v\| v.to_str().ok()), Some(&s), None)`; false → status `STATUS_PAGE_EXPIRED` (419). |
| Bearer-token (Sanctum) client | No CSRF; verify the token instead. |
| Rust wrote rows PHP caches | `CACHE.get().unwrap().forget(&[key])`, `forget_tagged(&tags, key)`, `flush_tags(&tags)` — the exact keys/tags the PHP code uses. |
| Mark responses produced in Rust | `laravel_bridge::tag_rust(response)` → `x-backend: rust`. |
| Route not ported (mode B) | `route.fallback(\|req\| async move { PHP.get().unwrap().forward(req).await })`. |

## Rules (MUST / MUST NOT)

1. MUST keep URL, status codes and JSON meaning identical to the PHP route; prove it with laravel-parity.
2. MUST decide every fallback before the first write; a marked `WriteFlag` makes `fallback_buffered` refuse (PHP would repeat the action).
3. MUST `buffer` the body before parsing it in any handler that may fall back.
4. MUST verify CSRF on state-changing routes called with a session cookie.
5. MUST invalidate the PHP cache entries the PHP code would invalidate after the same write.
6. MUST use the same `APP_KEY`, previous keys, cipher, cookie name and session store as the PHP app.
7. MUST read MySQL `JSON`/`TIME` columns with `CAST(col AS CHAR)` in Laravel Rust raw queries — they do not decode as strings and come back empty otherwise.
8. MUST NOT hold `&Request` across `.await` in handlers (futures stop being `Send`); split into parts first.
9. MUST NOT write PHP sessions or set the PHP session cookie from Rust.
10. MUST NOT log `APP_KEY`, cookie values or session payloads.

## Recipe: a write route

```rust
async fn pay(Extension(flag): Extension<WriteFlag>, req: Request) -> Response {
    let (parts, body) = match laravel_bridge::buffer(req, 10 << 20).await {
        Ok(x) => x,
        Err(too_large) => return too_large,
    };
    let sessions = SESSIONS.get().unwrap();
    let Ok(s) = sessions.load(&parts.headers).await else { return unauthenticated() };
    let header = |h: &str| parts.headers.get(h).and_then(|v| v.to_str().ok());
    if !sessions.encrypter.verify_csrf(parts.method.as_str(), header, Some(&s), None) {
        return status(laravel_bridge::STATUS_PAGE_EXPIRED);
    }
    let input: PayInput = match serde_json::from_slice(&body) { Ok(v) => v, Err(_) => return status(422) };
    if input.method == "certificate" {
        // decided before any write
        return PHP.get().unwrap().fallback_buffered(&parts, &body, Some(&flag), "certificate").await;
    }
    if let Err(e) = pay_visit(&input).await { return server_error(e) } // writes
    flag.mark();
    let _ = CACHE.get().unwrap().flush_tags(&[&format!("visit_{}", input.visit_id)]).await;
    laravel_bridge::tag_rust(json(&serde_json::json!({ "success": true })))
}
```

## Errors and fixes

| Symptom | Cause | Fix |
|---|---|---|
| Every Rust route answers 401 | Wrong key, cipher, cookie name, store, prefix or redis DB | Compare with the PHP `.env` / `config/session.php`; check the key exists in redis. |
| Empty values from a working query | MySQL JSON/TIME column read as `String` | `CAST(col AS CHAR)`. |
| `x-backend: rust (fallback refused)` | Fallback after `flag.mark()` | Move all checks before the write. |
| PHP got an empty body on fallback | Body consumed without `buffer` | Use `buffer` + `fallback_buffered`. |
| 419 in Rust, works in PHP | CSRF header missing / different session | Send `X-XSRF-TOKEN`; load the same session. |
| Stale PHP pages after a Rust write | PHP cache not invalidated | Mirror the PHP invalidation with `PhpCache`. |

## How to verify

```sh
cargo test --all-features
parity -config parity.json   # https://github.com/dubovkar/laravel-parity — PHP vs Rust, every user and input
```

## Related

- https://github.com/dubovkar/laravel-parity — prove PHP and Rust answer identically.
- https://github.com/dubovkar/laravel-go-bridge — the same bridge for Laravel Go (with more packages: tenancy, sanctum, permission, openapi).
