//! An invite is "<secret>.<server id>". The server id says which server, and where its members
//! meet. The secret makes a key pair whose public half an 'invite' event names, so someone asking
//! to join can prove they hold a live invite without showing it, and members can revoke one,
//! give it an expiry, or limit how many people it lets in, without changing the server.

use super::bytes::{is_id, random_id};
use super::crypto::{Signer, verify};
use serde::{Deserialize, Serialize};

pub fn create_invite(server_id: &str) -> String {
    format!("{}.{server_id}", random_id(22))
}

pub fn server_of(invite: &str) -> &str {
    invite.split('.').nth(1).unwrap_or("")
}

fn secret_of(invite: &str) -> &str {
    invite.split('.').next().unwrap_or("")
}

/// The key an invite's secret makes.
pub fn invite_key(invite: &str) -> Signer {
    Signer::derived(secret_of(invite).as_bytes(), "invite")
}

/// Proof that someone asking to join holds an invite: its public key, and its signature over the
/// server and their user id, so it can't be used for anyone else.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InviteProof {
    pub key: String,
    pub sig: String,
}

impl InviteProof {
    pub fn new(invite: &str, user: &str) -> Self {
        let key = invite_key(invite);
        let sig = key.sign("invite", &format!("{}|{user}", server_of(invite)));
        Self { key: key.public_key, sig }
    }

    pub fn holds(&self, server: &str, user: &str) -> bool {
        verify(&self.key, "invite", &self.sig, &format!("{server}|{user}"))
    }
}

/// Accepts a bare code or a whole link.
pub fn parse_invite(text: &str) -> Option<String> {
    let code = text.trim().rsplit("#join=").next()?.trim();
    let (secret, server) = code.split_once('.')?;
    (is_id(secret) && is_id(server)).then(|| code.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_codes_and_links() {
        let invite = create_invite(&random_id(22));
        assert_eq!(parse_invite(&invite).as_deref(), Some(invite.as_str()));
        assert_eq!(parse_invite(&format!("https://x.test/#join={invite}")).as_deref(), Some(invite.as_str()));
        assert_eq!(parse_invite("nope"), None);
    }

    #[test]
    fn proofs_are_bound_to_the_person() {
        let invite = create_invite(&random_id(22));
        let proof = InviteProof::new(&invite, "alice");
        assert!(proof.holds(server_of(&invite), "alice"));
        assert!(!proof.holds(server_of(&invite), "mallory"));
        assert_eq!(proof.key, invite_key(&invite).public_key);
    }
}
