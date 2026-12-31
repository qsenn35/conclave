//! Everything that happens in a server is a signed event. Members pass events on to each
//! other, and the signature shows who wrote one no matter who delivered it.
//!
//! An event is signed by one of its author's devices. It names the author's account (`user`),
//! and numbers itself among that device's events in this server (`seq`), so a removal or a ban
//! can say exactly which of a device's events still count. `clock` is a Lamport clock: one more
//! than the largest the author had seen, so "the latest change wins" follows what people had
//! seen rather than whose computer clock runs fast.

use super::account::{Device, device_id};
use super::bytes::{hash_id, is_id, now_ms};
use super::crypto::verify;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::rc::Rc;

pub const NAME_MAX: usize = 40;
pub const BIO_MAX: usize = 200;
pub const TEXT_MAX: usize = 4000;
/// Sealed text is base64 of the nonce, up to 4 bytes per character, and the tag.
const SEALED_MAX: usize = 22_000;
const PAYLOAD_MAX: usize = 40_000;
/// Boxes in one 'key' or 'share' event. More go in further 'share' events.
pub const BOXES_MAX: usize = 150;
/// How far ahead of our clock an event may be dated. Also the slack allowed around someone joining.
pub const MAX_CLOCK_SKEW: i64 = 5 * 60_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    Approve,
    Ban,
    Channels,
    Messages,
}

impl Permission {
    pub const ALL: [Permission; 4] = [Permission::Approve, Permission::Ban, Permission::Channels, Permission::Messages];

    pub fn describe(self) -> &'static str {
        match self {
            Permission::Approve => "Accept new members",
            Permission::Ban => "Ban members",
            Permission::Channels => "Manage channels",
            Permission::Messages => "Delete messages",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChannelKind {
    Text,
    Voice,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Channel {
    pub id: String,
    pub name: String,
    pub kind: ChannelKind,
    pub deleted: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    #[serde(default)]
    pub bio: String,
}

/// device id -> the last of its events (by `seq`) that still counts.
pub type Upto = BTreeMap<String, u64>;

/// What an event says. The JSON is `{"type": ..., "body": {...}}`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "body", rename_all = "lowercase")]
pub enum Body {
    /// The server's first event, by its founder. Its id is the server's id.
    Create {
        name: String,
        nonce: String,
    },
    Server {
        name: String,
    },
    /// Founder only: makes someone a co-owner, or stops them being one.
    Owner {
        user: String,
        owner: bool,
    },
    Role {
        user: String,
        permissions: Vec<Permission>,
    },
    /// `invite`: the invite they asked with, so its uses can be counted. `upto`: on a removal, how
    /// far their messages still count.
    Admit {
        user: String,
        approved: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        invite: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        upto: Upto,
    },
    Ban {
        user: String,
        hide: bool,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        upto: Upto,
    },
    Unban {
        ban: String,
    },
    /// An invite's public key: the invite's secret makes the private one. `expires` is a time,
    /// `uses` how many people it can let in.
    Invite {
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uses: Option<u32>,
    },
    Revoke {
        invite: String,
    },
    /// A new content key, sealed to each member device: device id -> sealed key. `check` is a
    /// hash of the key, so a key someone shares later can be told apart from a fake one.
    Key {
        epoch: u32,
        check: String,
        boxes: BTreeMap<String, String>,
    },
    /// More boxes for existing content keys `keys`: device id -> those keys, sealed.
    Share {
        keys: Vec<String>,
        boxes: BTreeMap<String, String>,
    },
    Channel(Channel),
    Profile(Profile),
    /// `text` is sealed under the content key of 'key' event `key`.
    Message {
        channel: String,
        key: String,
        text: String,
    },
    /// `hide` is only for owners: it hides a message like a moderator would, rather than erasing it.
    Delete {
        target: String,
        #[serde(default)]
        hide: bool,
    },
}

/// An order in which each event's prerequisites come before it. Used for storage and sending.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Create,
    Owner,
    Role,
    Server,
    Admit,
    Ban,
    Unban,
    Invite,
    Revoke,
    Key,
    Share,
    Channel,
    Profile,
    Message,
    Delete,
}

impl Body {
    pub fn kind(&self) -> Kind {
        match self {
            Body::Create { .. } => Kind::Create,
            Body::Owner { .. } => Kind::Owner,
            Body::Role { .. } => Kind::Role,
            Body::Server { .. } => Kind::Server,
            Body::Admit { .. } => Kind::Admit,
            Body::Ban { .. } => Kind::Ban,
            Body::Unban { .. } => Kind::Unban,
            Body::Invite { .. } => Kind::Invite,
            Body::Revoke { .. } => Kind::Revoke,
            Body::Key { .. } => Kind::Key,
            Body::Share { .. } => Kind::Share,
            Body::Channel(_) => Kind::Channel,
            Body::Profile(_) => Kind::Profile,
            Body::Message { .. } => Kind::Message,
            Body::Delete { .. } => Kind::Delete,
        }
    }

    /// What each type of event may contain. Anything else is refused.
    fn is_valid(&self) -> bool {
        let boxes_ok = |boxes: &BTreeMap<String, String>| {
            boxes.len() <= BOXES_MAX && boxes.iter().all(|(device, sealed)| is_id(device) && sealed.len() <= 4000)
        };
        let upto_ok = |upto: &Upto| upto.len() <= 64 && upto.keys().all(|d| is_id(d));
        match self {
            Body::Create { name, nonce } => is_text(name, NAME_MAX, 1) && is_id(nonce),
            Body::Server { name } => is_text(name, NAME_MAX, 1),
            Body::Owner { user, .. } => is_id(user),
            Body::Role { user, permissions } => {
                is_id(user) && (1..=permissions.len()).all(|i| !permissions[..i - 1].contains(&permissions[i - 1]))
            }
            Body::Admit { user, invite, upto, .. } => is_id(user) && invite.as_ref().is_none_or(|i| is_id(i)) && upto_ok(upto),
            Body::Ban { user, upto, .. } => is_id(user) && upto_ok(upto),
            Body::Unban { ban } => is_id(ban),
            Body::Invite { key, expires, uses } => {
                !key.is_empty() && key.len() <= 200 && expires.is_none_or(|e| e > 0) && uses.is_none_or(|u| u > 0)
            }
            Body::Revoke { invite } => is_id(invite),
            Body::Key { check, boxes, .. } => is_id(check) && boxes_ok(boxes),
            Body::Share { keys, boxes } => {
                !keys.is_empty() && keys.len() <= 1000 && keys.iter().all(|k| is_id(k)) && !boxes.is_empty() && boxes_ok(boxes)
            }
            Body::Channel(c) => is_id(&c.id) && is_text(&c.name, NAME_MAX, 1),
            Body::Profile(p) => is_profile(p),
            Body::Message { channel, key, text } => is_id(channel) && is_id(key) && !text.is_empty() && text.len() <= SEALED_MAX,
            Body::Delete { target, .. } => is_id(target),
        }
    }
}

pub fn is_text(text: &str, max: usize, min: usize) -> bool {
    text.chars().count() <= max && text.trim().chars().count() >= min
}

pub fn is_profile(p: &Profile) -> bool {
    is_text(&p.name, NAME_MAX, 1) && is_text(&p.bio, BIO_MAX, 0)
}

/// An event as it travels: the signing device's public key, the signed text, and the signature.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Wire {
    pub key: String,
    pub payload: String,
    pub sig: String,
}

#[derive(Debug)]
pub struct Event {
    pub id: String,
    pub ts: i64,
    pub clock: u64,
    pub seq: u64,
    pub body: Body,
    /// The author's user id.
    pub author: String,
    /// The id of the device that signed it.
    pub device: String,
    pub wire: Wire,
}

pub type Ev = Rc<Event>;

impl Event {
    pub fn kind(&self) -> Kind {
        self.body.kind()
    }
}

/// Each event's prerequisites first, then in the order people saw them.
pub fn by_rank(a: &Ev, b: &Ev) -> std::cmp::Ordering {
    a.kind().cmp(&b.kind()).then(a.clock.cmp(&b.clock)).then(a.ts.cmp(&b.ts))
}

/// Whether `a` is later than `b`: by Lamport clock, then time, then id, so everyone agrees.
pub fn is_newer(a: &Event, b: Option<&Ev>) -> bool {
    match b {
        None => true,
        Some(b) => (a.clock, a.ts, &a.id) > (b.clock, b.ts, &b.id),
    }
}

/// What a device needs to sign an event: who it's for, and its counters there.
pub struct Signing<'a> {
    pub device: &'a Device,
    pub user: &'a str,
    pub server: &'a str,
    pub seq: u64,
    pub clock: u64,
}

pub fn create_event(signing: &Signing, body: Body, ts: i64) -> anyhow::Result<Ev> {
    let mut value = serde_json::to_value(&body)?;
    let object = value.as_object_mut().expect("a body is an object");
    // The first event can't name the server: the server's id is its id.
    let server = if body.kind() == Kind::Create { "" } else { signing.server };
    object.insert("server".into(), json!(server));
    object.insert("user".into(), json!(signing.user));
    object.insert("ts".into(), json!(ts));
    object.insert("seq".into(), json!(signing.seq));
    object.insert("clock".into(), json!(signing.clock));
    let payload = serde_json::to_string(&value)?;
    let wire = Wire { key: signing.device.sign.public_key.clone(), sig: signing.device.sign.sign("event", &payload), payload };
    let id = event_id(&wire);
    // Signed just now, so there is no need to check the signature.
    read_event(&wire, if body.kind() == Kind::Create { &id } else { signing.server }, false)
}

pub fn event_id(wire: &Wire) -> String {
    hash_id(&format!("{}{}", wire.key, wire.payload), 22)
}

/// Checks an event from anywhere. Returns it unpacked, or an error. Whether its device belongs to
/// its author is for the server's state to check, from the author's account.
pub fn open_event(wire: &Wire, server_id: &str) -> anyhow::Result<Ev> {
    read_event(wire, server_id, true)
}

/// The same for events this device saved itself, which it checked when they arrived. Their
/// signatures aren't checked again: whoever could change what is saved could as well take the
/// device's own keys, which are saved alongside. Checking every signature again made opening a
/// big server take seconds.
pub fn open_saved_event(wire: &Wire, server_id: &str) -> anyhow::Result<Ev> {
    read_event(wire, server_id, false)
}

fn read_event(wire: &Wire, server_id: &str, check_signature: bool) -> anyhow::Result<Ev> {
    anyhow::ensure!(wire.payload.len() <= PAYLOAD_MAX, "Malformed event");
    let value: Value = serde_json::from_str(&wire.payload)?;
    let id = event_id(wire);
    let body: Body = serde_json::from_value(json!({ "type": value["type"], "body": value["body"] }))?;
    if body.kind() == Kind::Create {
        anyhow::ensure!(value["server"].as_str() == Some("") && id == server_id, "Event is for another server");
    } else {
        anyhow::ensure!(value["server"].as_str() == Some(server_id), "Event is for another server");
    }
    let ts = value["ts"].as_i64().filter(|ts| *ts >= 0 && *ts <= now_ms() + MAX_CLOCK_SKEW);
    let ts = ts.ok_or_else(|| anyhow::anyhow!("Bad timestamp"))?;
    let seq = value["seq"].as_u64().ok_or_else(|| anyhow::anyhow!("Malformed event"))?;
    let clock = value["clock"].as_u64().filter(|c| *c < u64::MAX / 2).ok_or_else(|| anyhow::anyhow!("Malformed event"))?;
    let author = value["user"].as_str().filter(|u| is_id(u)).ok_or_else(|| anyhow::anyhow!("Malformed event"))?.to_string();
    anyhow::ensure!(body.is_valid(), "Bad event content");
    anyhow::ensure!(!check_signature || verify(&wire.key, "event", &wire.sig, &wire.payload), "Bad signature");
    Ok(Rc::new(Event { id, ts, clock, seq, body, author, device: device_id(&wire.key), wire: wire.clone() }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::bytes::random_id;

    #[test]
    fn round_trips_and_refuses_tampering() {
        let device = Device::create();
        let user = random_id(22);
        let genesis = create_event(
            &Signing { device: &device, user: &user, server: "", seq: 1, clock: 1 },
            Body::Create { name: "Club".into(), nonce: random_id(22) },
            now_ms(),
        )
        .unwrap();
        let server = genesis.id.clone();
        assert!(open_event(&genesis.wire, &server).is_ok());
        let signing = Signing { device: &device, user: &user, server: &server, seq: 2, clock: 2 };
        let event = create_event(&signing, Body::Server { name: "Club".into() }, now_ms()).unwrap();
        assert_eq!(event.author, user);
        assert_eq!(event.device, device.id);
        let again = open_event(&event.wire, &server).unwrap();
        assert_eq!(again.id, event.id);

        let mut forged = event.wire.clone();
        forged.payload = forged.payload.replace("Club", "Clob");
        assert!(open_event(&forged, &server).is_err());
        assert!(open_event(&event.wire, &"t".repeat(22)).is_err());
        // A first event is only ever the first event of its own server.
        assert!(open_event(&genesis.wire, &"t".repeat(22)).is_err());
    }
}
