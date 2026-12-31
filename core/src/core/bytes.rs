//! Ids, hashes, base64 and the clock, the same on desktop and in the browser.

use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// 6 bits per character.
pub fn to_id(bytes: &[u8]) -> String {
    bytes.iter().map(|b| ALPHABET[(b & 63) as usize] as char).collect()
}

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    getrandom::getrandom(&mut bytes).expect("no source of randomness");
    bytes
}

pub fn random_id(len: usize) -> String {
    to_id(&random_bytes(len))
}

pub fn sha256(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}

/// Short text id for some content: 22 characters = 132 bits of SHA-256.
pub fn hash_id(text: &str, len: usize) -> String {
    to_id(&sha256(text)[..len])
}

pub fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn unb64(text: &str) -> anyhow::Result<Vec<u8>> {
    Ok(STANDARD.decode(text)?)
}

/// Milliseconds since 1970, like `Date.now()`.
pub fn now_ms() -> i64 {
    web_time::SystemTime::now().duration_since(web_time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

pub fn is_id(value: &str) -> bool {
    value.len() == 22 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_22_url_safe_characters() {
        let id = hash_id("hello", 22);
        assert!(is_id(&id));
        assert_eq!(id, hash_id("hello", 22));
        assert!(is_id(&random_id(22)));
    }
}
