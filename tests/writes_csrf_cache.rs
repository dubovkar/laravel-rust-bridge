use laravel_bridge::{
    Cipher, Encrypter, Session, Value, WriteFlag, is_write_sql, tagged_key, unserialize,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct V {
    app_key: String,
    session_token: String,
    xsrf_header: String,
    xsrf_header_other: String,
    tags: Vec<String>,
    item: String,
    tagged_item_key: String,
}

fn v() -> V {
    serde_json::from_str(include_str!("data/vectors_csrf_cache.json")).unwrap()
}

#[test]
fn write_sql_detection() {
    for (sql, want) in [
        ("select * from visits", false),
        ("  SELECT 1 FOR UPDATE", false),
        ("(select 1) union (select 2)", false),
        ("/* app */ select 1", false),
        ("with x as (select 1) select * from x", false),
        ("with x as (select 1) update visits set paid=1", true),
        ("insert into visits values (1)", true),
        ("UPDATE visits SET paid = 1", true),
        ("delete from visits", true),
        ("call proc()", true),
        ("/* unterminated", true),
    ] {
        assert_eq!(is_write_sql(sql), want, "{sql}");
    }
    let f = WriteFlag::new();
    f.observe_sql("select 1");
    assert!(!f.is_marked());
    f.clone().observe_sql("update t set a=1");
    assert!(f.is_marked(), "clones share the flag");
}

fn session(token: &str) -> Session {
    let payload = format!(r#"a:1:{{s:6:"_token";s:{}:"{}";}}"#, token.len(), token);
    Session {
        id: "x".repeat(40),
        data: unserialize(payload.as_bytes()).unwrap(),
    }
}

#[test]
fn csrf_like_laravel() {
    let v = v();
    let e = Encrypter::new(&v.app_key, &[], Cipher::Aes256Cbc).unwrap();
    let s = session(&v.session_token);
    let none = |_: &str| None;
    assert!(e.verify_csrf("GET", none, Some(&s), None));
    assert!(e.verify_csrf(
        "POST",
        |h: &str| (h == "x-xsrf-token").then_some(v.xsrf_header.as_str()),
        Some(&s),
        None
    ));
    assert!(e.verify_csrf(
        "PUT",
        |h: &str| (h == "x-csrf-token").then_some(v.session_token.as_str()),
        Some(&s),
        None
    ));
    assert!(e.verify_csrf("POST", none, Some(&s), Some(&v.session_token)));
    assert!(!e.verify_csrf("POST", none, Some(&s), None));
    assert!(!e.verify_csrf(
        "POST",
        |h: &str| (h == "x-xsrf-token").then_some(v.xsrf_header_other.as_str()),
        Some(&s),
        None
    ));
    assert!(!e.verify_csrf(
        "DELETE",
        |h: &str| (h == "x-csrf-token").then_some("wrong"),
        Some(&s),
        None
    ));
    assert!(!e.verify_csrf(
        "PATCH",
        |h: &str| (h == "x-xsrf-token").then_some("garbage"),
        Some(&s),
        None
    ));
    assert!(!e.verify_csrf(
        "POST",
        |h: &str| (h == "x-csrf-token").then_some(v.session_token.as_str()),
        None,
        None
    ));
    assert_eq!(
        s.get("_token").and_then(Value::as_str),
        Some(v.session_token.as_str())
    );
}

#[test]
fn tagged_key_matches_php() {
    let v = v();
    let tags: Vec<&str> = v.tags.iter().map(String::as_str).collect();
    assert_eq!(tagged_key(&tags, &v.item), v.tagged_item_key);
}
