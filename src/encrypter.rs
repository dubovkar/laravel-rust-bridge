//! Byte-compatible port of Laravel PHP's `Illuminate\Encryption\Encrypter`.

use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::Error;

/// Ciphers supported by Laravel PHP (`config('app.cipher')`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    Aes128Cbc,
    Aes256Cbc,
    Aes128Gcm,
    Aes256Gcm,
}

impl Cipher {
    /// Parses `aes-256-cbc` style names (case-insensitive).
    pub fn parse(name: &str) -> Result<Self, Error> {
        match name.to_ascii_lowercase().as_str() {
            "aes-128-cbc" => Ok(Self::Aes128Cbc),
            "aes-256-cbc" | "" => Ok(Self::Aes256Cbc),
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            other => Err(Error::Config(format!("unsupported cipher {other:?}"))),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Cbc | Self::Aes128Gcm => 16,
            Self::Aes256Cbc | Self::Aes256Gcm => 32,
        }
    }

    fn aead(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::Aes256Gcm)
    }
}

#[derive(Serialize, Deserialize)]
struct EncPayload {
    iv: String,
    value: String,
    #[serde(default)]
    mac: String,
    #[serde(default)]
    tag: String,
}

/// Decrypts (and encrypts) values exactly like Laravel PHP, including key
/// rotation through `APP_PREVIOUS_KEYS`. It never unserializes PHP objects.
#[derive(Clone)]
pub struct Encrypter {
    cipher: Cipher,
    keys: Vec<Vec<u8>>, // current key first, then previous keys
}

impl std::fmt::Debug for Encrypter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Encrypter")
            .field("cipher", &self.cipher)
            .field("keys", &self.keys.len())
            .finish()
    }
}

fn parse_key(k: &str, len: usize, i: usize) -> Result<Vec<u8>, Error> {
    let raw = match k.strip_prefix("base64:") {
        Some(b) => B64
            .decode(b)
            .map_err(|e| Error::Config(format!("key {i} is not valid base64: {e}")))?,
        None => k.as_bytes().to_vec(),
    };
    if raw.len() != len {
        return Err(Error::Config(format!(
            "key {i} has {} bytes, cipher needs {len}",
            raw.len()
        )));
    }
    Ok(raw)
}

impl Encrypter {
    /// Builds an Encrypter from `APP_KEY`, `APP_PREVIOUS_KEYS` and the cipher.
    /// Keys may carry the `base64:` prefix.
    pub fn new(app_key: &str, previous_keys: &[&str], cipher: Cipher) -> Result<Self, Error> {
        let mut keys = vec![parse_key(app_key.trim(), cipher.key_len(), 0)?];
        for (i, k) in previous_keys.iter().enumerate() {
            if !k.trim().is_empty() {
                keys.push(parse_key(k.trim(), cipher.key_len(), i + 1)?);
            }
        }
        Ok(Self { cipher, keys })
    }

    /// Returns the plaintext of a Laravel payload (`encrypt($v, false)`).
    /// For values encrypted with serialization, pass the result to
    /// [`crate::unserialize`].
    pub fn decrypt(&self, value: &str) -> Result<Vec<u8>, Error> {
        let json = B64
            .decode(value.trim())
            .map_err(|_| Error::InvalidPayload)?;
        let p: EncPayload = serde_json::from_slice(&json).map_err(|_| Error::InvalidPayload)?;
        let iv = B64.decode(&p.iv).map_err(|_| Error::InvalidPayload)?;
        let ct = B64.decode(&p.value).map_err(|_| Error::InvalidPayload)?;
        if ct.is_empty() {
            return Err(Error::InvalidPayload);
        }
        for key in &self.keys {
            if self.cipher.aead() {
                let tag = B64.decode(&p.tag).map_err(|_| Error::InvalidPayload)?;
                if tag.len() != 16 || iv.len() != 12 {
                    return Err(Error::InvalidPayload);
                }
                let mut msg = ct.clone();
                msg.extend_from_slice(&tag);
                let nonce = Nonce::from_slice(&iv);
                let opened = match self.cipher {
                    Cipher::Aes128Gcm => Aes128Gcm::new_from_slice(key).ok().and_then(|c| {
                        c.decrypt(
                            nonce,
                            Payload {
                                msg: &msg,
                                aad: b"",
                            },
                        )
                        .ok()
                    }),
                    _ => Aes256Gcm::new_from_slice(key).ok().and_then(|c| {
                        c.decrypt(
                            nonce,
                            Payload {
                                msg: &msg,
                                aad: b"",
                            },
                        )
                        .ok()
                    }),
                };
                if let Some(plain) = opened {
                    return Ok(plain);
                }
                continue;
            }
            let want = hex::decode(&p.mac).map_err(|_| Error::InvalidPayload)?;
            if mac(key, &p.iv, &p.value).ct_eq(&want).unwrap_u8() != 1 {
                continue;
            }
            if iv.len() != 16 || ct.len() % 16 != 0 {
                return Err(Error::InvalidPayload);
            }
            let mut buf = ct.clone();
            let plain = match self.cipher {
                Cipher::Aes128Cbc => cbc::Decryptor::<aes::Aes128>::new_from_slices(key, &iv)
                    .map_err(|_| Error::InvalidPayload)?
                    .decrypt_padded_mut::<Pkcs7>(&mut buf)
                    .map(|p| p.to_vec()),
                _ => cbc::Decryptor::<aes::Aes256>::new_from_slices(key, &iv)
                    .map_err(|_| Error::InvalidPayload)?
                    .decrypt_padded_mut::<Pkcs7>(&mut buf)
                    .map(|p| p.to_vec()),
            };
            return plain.map_err(|_| Error::InvalidPayload);
        }
        Err(Error::InvalidMac)
    }

    /// Produces a payload Laravel PHP can decrypt with `decrypt($v, false)`.
    /// The bridge only needs [`Encrypter::decrypt`]; this exists for tests
    /// and tools. `iv` must be random: 16 bytes for CBC, 12 for GCM.
    pub fn encrypt_with_iv(&self, plain: &[u8], iv: &[u8]) -> Result<String, Error> {
        let key = &self.keys[0];
        let p = if self.cipher.aead() {
            let nonce = Nonce::from_slice(iv);
            let sealed = match self.cipher {
                Cipher::Aes128Gcm => Aes128Gcm::new_from_slice(key)
                    .map_err(|_| Error::InvalidPayload)?
                    .encrypt(nonce, plain),
                _ => Aes256Gcm::new_from_slice(key)
                    .map_err(|_| Error::InvalidPayload)?
                    .encrypt(nonce, plain),
            }
            .map_err(|_| Error::InvalidPayload)?;
            let (ct, tag) = sealed.split_at(sealed.len() - 16);
            EncPayload {
                iv: B64.encode(iv),
                value: B64.encode(ct),
                mac: String::new(),
                tag: B64.encode(tag),
            }
        } else {
            let ct = match self.cipher {
                Cipher::Aes128Cbc => cbc::Encryptor::<aes::Aes128>::new_from_slices(key, iv)
                    .map_err(|_| Error::InvalidPayload)?
                    .encrypt_padded_vec_mut::<Pkcs7>(plain),
                _ => cbc::Encryptor::<aes::Aes256>::new_from_slices(key, iv)
                    .map_err(|_| Error::InvalidPayload)?
                    .encrypt_padded_vec_mut::<Pkcs7>(plain),
            };
            let (iv_b64, value) = (B64.encode(iv), B64.encode(ct));
            let m = hex::encode(mac(key, &iv_b64, &value));
            EncPayload {
                iv: iv_b64,
                value,
                mac: m,
                tag: String::new(),
            }
        };
        Ok(B64.encode(serde_json::to_vec(&p).map_err(|_| Error::InvalidPayload)?))
    }

    /// Decrypts a cookie set by Laravel PHP's `EncryptCookies` middleware and
    /// verifies its value prefix (`CookieValuePrefix`: hmac-sha1 of
    /// `name . "v2"`), so a value encrypted for another cookie is rejected —
    /// the same check Laravel PHP performs.
    pub fn cookie_value(&self, name: &str, raw: &str) -> Result<String, Error> {
        let raw = percent_encoding::percent_decode_str(raw)
            .decode_utf8()
            .map_err(|_| Error::InvalidCookie)?;
        let plain = self.decrypt(&raw).map_err(|_| Error::InvalidCookie)?;
        for key in &self.keys {
            let prefix = cookie_prefix(name, key);
            if plain.len() > prefix.len()
                && plain[..prefix.len()].ct_eq(prefix.as_bytes()).unwrap_u8() == 1
            {
                return String::from_utf8(plain[prefix.len()..].to_vec())
                    .map_err(|_| Error::InvalidCookie);
            }
        }
        Err(Error::InvalidCookie)
    }
}

fn mac(key: &[u8], iv: &str, value: &str) -> Vec<u8> {
    let mut h = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    h.update(iv.as_bytes());
    h.update(value.as_bytes());
    h.finalize().into_bytes().to_vec()
}

pub(crate) fn cookie_prefix(name: &str, key: &[u8]) -> String {
    let mut h = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    h.update(name.as_bytes());
    h.update(b"v2");
    format!("{}|", hex::encode(h.finalize().into_bytes()))
}
