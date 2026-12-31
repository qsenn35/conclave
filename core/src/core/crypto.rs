//! The few cryptographic building blocks everything else uses, each with its own label, so a key
//! or a signature made for one purpose can never be taken for another.
//!
//!   - `derive`: HKDF-SHA256 from some secret and a label, for every symmetric key.
//!   - `Signer` / `verify`: P-256 ECDSA over "conclave/<purpose>|<text>".
//!   - `seal` / `open`: AES-256-GCM, with a context bound in as associated data.
//!   - `BoxKey` / `seal_to`: sealing a secret to one device's P-256 key (ECDH with a fresh key, then
//!     HKDF and AES-GCM), so only that device can open it.

use super::bytes::{b64, random_bytes, unb64};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use p256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer as _, Verifier},
};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use sha2::Sha256;

/// A 32-byte key for `label`, from `secret`.
pub fn derive(secret: &[u8], label: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"conclave"), secret).expand(label.as_bytes(), &mut out).expect("32 bytes is a valid length");
    out
}

/// The text a signature for `purpose` covers.
fn signed_text(purpose: &str, text: &str) -> String {
    format!("conclave/{purpose}|{text}")
}

/// A signing key: a device's, a recovery key, or an invite's.
pub struct Signer {
    key: SigningKey,
    /// SEC1 public key, base64.
    pub public_key: String,
}

impl Signer {
    pub fn random() -> Self {
        Self::from_key(SigningKey::random(&mut rand_core::OsRng))
    }

    /// The same key every time for the same secret and label.
    pub fn derived(secret: &[u8], label: &str) -> Self {
        // A derived 32-byte value is a valid P-256 scalar but for a vanishingly small chance; then
        // derive again from it.
        let mut seed = derive(secret, label);
        loop {
            if let Ok(key) = SigningKey::from_slice(&seed) {
                return Self::from_key(key);
            }
            seed = derive(&seed, label);
        }
    }

    pub fn load(private_key: &str) -> anyhow::Result<Self> {
        Ok(Self::from_key(SigningKey::from_slice(&unb64(private_key)?)?))
    }

    fn from_key(key: SigningKey) -> Self {
        let public_key = b64(VerifyingKey::from(&key).to_encoded_point(false).as_bytes());
        Self { key, public_key }
    }

    pub fn private_key(&self) -> String {
        b64(&self.key.to_bytes())
    }

    pub fn sign(&self, purpose: &str, text: &str) -> String {
        let signature: Signature = self.key.sign(signed_text(purpose, text).as_bytes());
        b64(&signature.to_bytes())
    }
}

pub fn verify(public_key: &str, purpose: &str, signature: &str, text: &str) -> bool {
    let check = || -> anyhow::Result<bool> {
        let key = VerifyingKey::from_sec1_bytes(&unb64(public_key)?)?;
        let signature = Signature::from_slice(&unb64(signature)?)?;
        Ok(key.verify(signed_text(purpose, text).as_bytes(), &signature).is_ok())
    };
    check().unwrap_or(false)
}

/// Base64 of nonce + ciphertext. `context` must be the same to open it.
pub fn seal(key: &[u8; 32], text: &[u8], context: &str) -> String {
    seal_with(&cipher(key), text, context)
}

pub fn open(key: &[u8; 32], sealed: &str, context: &str) -> Option<Vec<u8>> {
    open_with(&cipher(key), sealed, context)
}

/// A key ready to seal and open with. Setting one up costs more than sealing a short text, so
/// a key used for every message keeps its own.
pub fn cipher(key: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(key).expect("32-byte key")
}

pub fn seal_with(cipher: &Aes256Gcm, text: &[u8], context: &str) -> String {
    let nonce = random_bytes(12);
    let sealed = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg: text, aad: context.as_bytes() }).unwrap_or_default();
    let mut out = nonce;
    out.extend_from_slice(&sealed);
    b64(&out)
}

pub fn open_with(cipher: &Aes256Gcm, sealed: &str, context: &str) -> Option<Vec<u8>> {
    let bytes = unb64(sealed).ok()?;
    if bytes.len() < 12 {
        return None;
    }
    let (nonce, data) = bytes.split_at(12);
    cipher.decrypt(Nonce::from_slice(nonce), Payload { msg: data, aad: context.as_bytes() }).ok()
}

/// A device's key for receiving sealed secrets. Separate from its signing key.
pub struct BoxKey {
    key: SecretKey,
    pub public_key: String,
}

impl BoxKey {
    pub fn random() -> Self {
        Self::from_key(SecretKey::random(&mut rand_core::OsRng))
    }

    pub fn load(private_key: &str) -> anyhow::Result<Self> {
        Ok(Self::from_key(SecretKey::from_slice(&unb64(private_key)?)?))
    }

    fn from_key(key: SecretKey) -> Self {
        let public_key = b64(key.public_key().to_encoded_point(false).as_bytes());
        Self { key, public_key }
    }

    pub fn private_key(&self) -> String {
        b64(&self.key.to_bytes())
    }

    /// Opens what `seal_to` sealed to this key under the same context.
    pub fn open(&self, sealed: &str, context: &str) -> Option<Vec<u8>> {
        let (ephemeral, rest) = sealed.split_once('.')?;
        let ephemeral = PublicKey::from_sec1_bytes(&unb64(ephemeral).ok()?).ok()?;
        let shared = p256::ecdh::diffie_hellman(self.key.to_nonzero_scalar(), ephemeral.as_affine());
        let key = derive(shared.raw_secret_bytes(), &format!("box|{}|{}", self.public_key, context));
        open(&key, rest, context)
    }
}

/// Seals `secret` so only the holder of the box key `to` can open it.
pub fn seal_to(to: &str, secret: &[u8], context: &str) -> Option<String> {
    let recipient = PublicKey::from_sec1_bytes(&unb64(to).ok()?).ok()?;
    let ephemeral = p256::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
    let shared = ephemeral.diffie_hellman(&recipient);
    let key = derive(shared.raw_secret_bytes(), &format!("box|{to}|{context}"));
    let ephemeral_public = b64(ephemeral.public_key().to_encoded_point(false).as_bytes());
    Some(format!("{ephemeral_public}.{}", seal(&key, secret, context)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_are_bound_to_their_purpose() {
        let key = Signer::random();
        let sig = key.sign("event", "hi");
        assert!(verify(&key.public_key, "event", &sig, "hi"));
        assert!(!verify(&key.public_key, "hello", &sig, "hi"));
        assert!(!verify(&key.public_key, "event", &sig, "ho"));
        let again = Signer::load(&key.private_key()).unwrap();
        assert_eq!(again.public_key, key.public_key);
        assert_eq!(Signer::derived(b"s", "x").public_key, Signer::derived(b"s", "x").public_key);
        assert_ne!(Signer::derived(b"s", "x").public_key, Signer::derived(b"s", "y").public_key);
    }

    #[test]
    fn boxes_open_only_for_their_key_and_context() {
        let device = BoxKey::random();
        let other = BoxKey::random();
        let sealed = seal_to(&device.public_key, b"secret", "server|1").unwrap();
        assert_eq!(device.open(&sealed, "server|1").as_deref(), Some(&b"secret"[..]));
        assert!(device.open(&sealed, "server|2").is_none());
        assert!(other.open(&sealed, "server|1").is_none());
        let reloaded = BoxKey::load(&device.private_key()).unwrap();
        assert_eq!(reloaded.open(&sealed, "server|1").as_deref(), Some(&b"secret"[..]));
    }

    #[test]
    fn derived_keys_differ_by_label() {
        assert_ne!(derive(b"secret", "a"), derive(b"secret", "b"));
        let key = derive(b"secret", "a");
        let sealed = seal(&key, b"hi", "ctx");
        assert_eq!(open(&key, &sealed, "ctx").as_deref(), Some(&b"hi"[..]));
        assert!(open(&key, &sealed, "other").is_none());
    }
}
