# laravel-rust-bridge

**Move only your heaviest Laravel routes to [Laravel Rust](https://laravel.com/rust)** — the report
that takes seconds, the schedule grid, the search — and keep the rest of the application on Laravel
PHP. Same domain, same frontend, same logged-in users. When you are ready, the same crate lets you
migrate the whole app route by route.

> **Work in progress — not ready for production.** The API may change before 0.1 is tagged.
> Unofficial community crate, not affiliated with the Laravel team.

## What problem it solves

Most Laravel apps are fast enough everywhere except a few routes that build big responses or crunch
data in PHP. Rewriting the whole app for them makes no sense. This crate lets you rewrite **just those
routes** in Rust:

1. **Shared login.** Users keep logging in through Laravel PHP. Rust reads the same encrypted session
   cookie with your `APP_KEY` and the same session store, so it knows who the user is.
2. **One origin.** nginx sends the chosen paths to the Rust service; everything else stays on PHP.
3. **A safe way out.** A ported handler that meets a case it does not support yet hands the request
   back to PHP (`PhpProxy::fallback` / `fallback_buffered`) — write requests included, with the body
   replayed intact; a hand-back after Rust already wrote data is refused (`WriteFlag`).
4. **PHP stays consistent.** CSRF is verified like Laravel (`Encrypter::verify_csrf`), and PHP cache
   keys/tags are invalidated after Rust writes (`PhpCache`).

In our own benchmark (2 vCPU staging, ~12,000 patients) a day-schedule endpoint ported to Laravel Rust
went from 222 ms to 26 ms median, and from 1.2 s to 133 ms under 10 concurrent users, with responses
verified identical to PHP.

Pair it with [laravel-parity](https://github.com/dubovkar/laravel-parity) to prove each ported
endpoint returns the same responses as the PHP original. The Go counterpart is
[laravel-go-bridge](https://github.com/dubovkar/laravel-go-bridge).

## How the three fit together

| Package | Role |
|---|---|
| [laravel-go-bridge](https://github.com/dubovkar/laravel-go-bridge) | Runs **Laravel Go** next to your Laravel PHP app: reads the PHP session, serves the routes you moved, hands everything else (and every case it does not support yet) back to PHP. |
| [laravel-rust-bridge](https://github.com/dubovkar/laravel-rust-bridge) | The same for **Laravel Rust**. |
| [laravel-parity](https://github.com/dubovkar/laravel-parity) | Proves a moved route answers **exactly like the PHP original** before you switch, and keeps proving it in CI. Works with either bridge (or any backend). |

```
                    ┌─► /api/heavy-route ─► Laravel Go / Rust service ──(fallback)──┐
browser / mobile ─► nginx                    (laravel-go-bridge or                   │
                    │                         laravel-rust-bridge)                   ▼
                    └─► everything else ───────────────────────────────────────► Laravel PHP

laravel-parity:  same requests, several users ─► PHP and Go/Rust ─► semantic JSON diff ─► CI
```

The workflow:

1. **Pick** a slow route (APM, slow logs, Telescope/Pulse).
2. **Port** it to Go or Rust behind the bridge — same URL, same JSON; unsupported cases fall back to PHP.
3. **Prove** it with laravel-parity: the same requests as different users against both backends, zero
   unexpected differences.
4. **Switch** the route (nginx or the bridge's route list) and watch the `X-Backend` header — parity
   reports how many requests the new code served and how many it handed back to PHP.
5. **Stop or continue.** Keep only the heavy routes on Go/Rust, or repeat route by route until PHP is
   gone. Rolling a route back is one line.

## Two ways to use it

**A. Offload selected routes (recommended start).** nginx routes a handful of paths to the Rust
service; the Rust handlers authenticate users from the PHP session and hand anything they decline
back to PHP.

```nginx
location = /api/calendar/data { proxy_pass http://rust_app; proxy_set_header Host $host; }
location / { try_files $uri /index.php?$query_string; }
```

**B. Migrate the whole app.** Put the Rust app in front of everything with `PhpProxy` as the fallback
route and move routes over one by one.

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

## For AI agents

Start with [AGENTS.md](AGENTS.md) and the skill
[`.agents/skills/port-laravel-route-to-rust`](.agents/skills/port-laravel-route-to-rust/SKILL.md);
[llms.txt](llms.txt) is the machine-readable index.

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
