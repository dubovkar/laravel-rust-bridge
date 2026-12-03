//! Tests against vectors produced by Laravel PHP itself
//! (Illuminate\Encryption\Encrypter + CookieValuePrefix + serialize).

use laravel_bridge::{Cipher, Encrypter, FileStore, Sessions, Value, login_key, unserialize};
use serde::Deserialize;
use std::time::Duration;

#[derive(Deserialize)]
struct Vectors {
    encrypter: Vec<Case>,
    session_payload: String,
    redis_value: String,
}

#[derive(Deserialize)]
struct Case {
    cipher: String,
    app_key: String,
    previous_key: String,
    cookie_name: String,
    session_id: String,
    cookie: String,
    cookie_old_key: String,
    cookie_wrong_name: String,
    serialized: String,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("data/vectors.json")).unwrap()
}

#[test]
fn cookies_from_php() {
    for c in vectors().encrypter {
        let cipher = Cipher::parse(&c.cipher).unwrap();
        let e = Encrypter::new(&c.app_key, &[], cipher).unwrap();
        assert_eq!(
            e.cookie_value(&c.cookie_name, &c.cookie).unwrap(),
            c.session_id,
            "{}",
            c.cipher
        );
        assert!(
            e.cookie_value(&c.cookie_name, &c.cookie_wrong_name)
                .is_err(),
            "{}: other cookie name must fail",
            c.cipher
        );
        assert!(
            e.cookie_value(&c.cookie_name, &c.cookie_old_key).is_err(),
            "{}: old key without rotation must fail",
            c.cipher
        );
        let rotated = Encrypter::new(&c.app_key, &[&c.previous_key], cipher).unwrap();
        assert_eq!(
            rotated
                .cookie_value(&c.cookie_name, &c.cookie_old_key)
                .unwrap(),
            c.session_id,
            "{}: rotation",
            c.cipher
        );
    }
}

#[test]
fn serialized_value_from_php() {
    for c in vectors().encrypter {
        let e = Encrypter::new(&c.app_key, &[], Cipher::parse(&c.cipher).unwrap()).unwrap();
        let v = unserialize(&e.decrypt(&c.serialized).unwrap()).unwrap();
        assert_eq!(v.get("a").and_then(Value::as_i64), Some(1));
        let list = v.get("b").unwrap();
        assert_eq!(list.index(0).and_then(Value::as_bool), Some(true));
        assert_eq!(list.index(1), Some(&Value::Null));
        assert_eq!(list.index(2), Some(&Value::Float(1.5)));
        assert_eq!(list.index(3).and_then(Value::as_str), Some("Привіт"));
    }
}

#[test]
fn encrypt_round_trip() {
    for c in vectors().encrypter {
        let cipher = Cipher::parse(&c.cipher).unwrap();
        let e = Encrypter::new(&c.app_key, &[], cipher).unwrap();
        let iv: Vec<u8> = if c.cipher.ends_with("gcm") {
            vec![7; 12]
        } else {
            vec![7; 16]
        };
        let out = e.encrypt_with_iv(b"hello", &iv).unwrap();
        assert_eq!(e.decrypt(&out).unwrap(), b"hello");
    }
}

#[test]
fn tampered_payload_rejected() {
    let c = &vectors().encrypter[1];
    let e = Encrypter::new(&c.app_key, &[], Cipher::parse(&c.cipher).unwrap()).unwrap();
    let raw = percent_encoding::percent_decode_str(&c.cookie)
        .decode_utf8()
        .unwrap()
        .into_owned();
    let mut b = raw.into_bytes();
    b[20] ^= 1;
    assert!(e.decrypt(&String::from_utf8_lossy(&b)).is_err());
}

#[test]
fn session_payload() {
    let v = vectors();
    let data = unserialize(v.session_payload.as_bytes()).unwrap();
    assert_eq!(
        data.get(&login_key("doctor")).and_then(Value::as_i64),
        Some(148)
    );
    assert_eq!(data.get("schedule_branch_id"), Some(&Value::Null));
    assert_eq!(
        data.get("schedule_show_empty_columns")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        data.get("name").and_then(Value::as_str),
        Some("Ольга \"O\"")
    );
    assert_eq!(data.get("price"), Some(&Value::Float(12.5)));
    // Redis values are serialize(payload): one more layer.
    assert_eq!(
        unserialize(v.redis_value.as_bytes()).unwrap().as_str(),
        Some(v.session_payload.as_str())
    );
}

#[test]
fn login_key_hashes_the_guard_class() {
    assert_eq!(
        login_key("web"),
        "login_web_59ba36addc2b2f9401580f014c7f58ea4e30989d"
    );
}

#[test]
fn unserialize_refuses_objects_and_garbage() {
    assert!(unserialize(br#"O:8:"stdClass":0:{}"#).is_err());
    for bad in [
        &br#"s:5:"abc";"#[..],
        b"a:1:{i:0;}",
        b"i:x;",
        br#"s:3:"abc""#,
        b"a:1:{d:1.5;i:1;}",
    ] {
        assert!(
            unserialize(bad).is_err(),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
    let deep = "a:1:{i:0;".repeat(100) + "N;" + &"}".repeat(100);
    assert!(unserialize(deep.as_bytes()).is_err(), "nesting limit");
}

#[tokio::test]
async fn sessions_load_from_file_store() {
    let v = vectors();
    let c = &v.encrypter[1];
    let e = Encrypter::new(&c.app_key, &[], Cipher::parse(&c.cipher).unwrap()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(&c.session_id), &v.session_payload).unwrap();
    let sessions = Sessions {
        encrypter: e,
        cookie_name: c.cookie_name.clone(),
        store: FileStore {
            dir: dir.path().to_path_buf(),
            lifetime: Some(Duration::from_secs(3600)),
        },
        encrypted: false,
    };
    let header = format!("XSRF-TOKEN=abc; {}={}", c.cookie_name, c.cookie);
    let s = sessions.load_from_cookie_header(&header).await.unwrap();
    assert_eq!(s.user_id("doctor").and_then(Value::as_i64), Some(148));
    assert!(s.user_id("web").is_none());
    assert!(sessions.load_from_cookie_header("other=1").await.is_err());
}
