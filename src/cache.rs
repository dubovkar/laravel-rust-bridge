//! Invalidating Laravel PHP's redis cache after the Rust side writes.

use sha1::{Digest, Sha1};

/// The stored key of `Cache::tags($tags)->...($key)`, without the
/// redis/cache prefix: `sha1("tag:a:entries|tag:b:entries") . ":" . key`.
pub fn tagged_key(tags: &[&str], key: &str) -> String {
    let ns = tags
        .iter()
        .map(|t| format!("tag:{t}:entries"))
        .collect::<Vec<_>>()
        .join("|");
    format!("{}:{key}", hex::encode(Sha1::digest(ns.as_bytes())))
}

/// Deletes entries in Laravel PHP's redis cache store so PHP pages do not
/// serve stale data after a Rust write. It never writes PHP cache values.
#[cfg(feature = "redis")]
#[derive(Clone)]
pub struct PhpCache {
    /// Must point at the connection and database the PHP cache store uses
    /// (often the "cache" connection, database 1).
    pub client: redis::Client,
    /// `config('database.redis.options.prefix') . config('cache.prefix')`.
    pub prefix: String,
}

#[cfg(feature = "redis")]
impl PhpCache {
    /// `Cache::forget($key)` for each key.
    pub async fn forget(&self, keys: &[&str]) -> redis::RedisResult<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut c = self.client.get_multiplexed_async_connection().await?;
        let full: Vec<String> = keys.iter().map(|k| format!("{}{k}", self.prefix)).collect();
        redis::cmd("DEL").arg(full).query_async::<()>(&mut c).await
    }

    /// `Cache::tags($tags)->forget($key)`.
    pub async fn forget_tagged(&self, tags: &[&str], key: &str) -> redis::RedisResult<()> {
        self.forget(&[&tagged_key(tags, key)]).await
    }

    /// `Cache::tags($tags)->flush()`: deletes every entry listed under the
    /// tags and the tag sets themselves.
    pub async fn flush_tags(&self, tags: &[&str]) -> redis::RedisResult<()> {
        let mut c = self.client.get_multiplexed_async_connection().await?;
        for t in tags {
            let set = format!("{}tag:{t}:entries", self.prefix);
            let mut cursor: u64 = 0;
            loop {
                let (next, items): (u64, Vec<String>) = redis::cmd("ZSCAN")
                    .arg(&set)
                    .arg(cursor)
                    .arg("COUNT")
                    .arg(1000)
                    .query_async(&mut c)
                    .await?;
                let keys: Vec<String> = items
                    .chunks(2)
                    .map(|pair| format!("{}{}", self.prefix, pair[0]))
                    .collect();
                if !keys.is_empty() {
                    redis::cmd("DEL")
                        .arg(keys)
                        .query_async::<()>(&mut c)
                        .await?;
                }
                cursor = next;
                if cursor == 0 {
                    break;
                }
            }
            redis::cmd("DEL")
                .arg(&set)
                .query_async::<()>(&mut c)
                .await?;
        }
        Ok(())
    }
}
