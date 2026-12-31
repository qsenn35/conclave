//! Direct links between the apps in one server, with nothing hosted.
//!
//! Apps find each other through public WebTorrent trackers: everyone in a room (the members of a
//! server, who all know its id) announces a fake torrent id derived from the room's secret, and
//! trackers pass WebRTC offers and answers between them. The offers and answers are sealed with
//! another key derived from it, so trackers can't read or forge them, and can't tell what the
//! room is. After the introduction, apps talk over direct data channels, sealed the same way.
//! Each link reports the DTLS fingerprints of both its ends, so whoever is on it can prove who
//! they are on that very link and no other.
//!
//! This runs in a worker. The page makes each link's RTCPeerConnection, since workers can't, and
//! hands its data channel over to the worker, so messages go straight here without touching the
//! page's thread. Voice and screens are the browser's own media tracks on the same connection,
//! which the page routes as `Room::link_of` says.

pub mod check;
mod room;
#[cfg(target_family = "wasm")]
pub(crate) mod worker;
#[cfg(target_family = "wasm")]
pub(crate) use worker as sys;
#[cfg(not(target_family = "wasm"))]
pub(crate) mod offline;
#[cfg(not(target_family = "wasm"))]
pub(crate) use offline as sys;

#[cfg(target_family = "wasm")]
pub use worker::link_closed;

use crate::core::bytes::{b64, hash_id};
use crate::core::crypto::{cipher, derive, open_with, seal_with};
use crate::core::server::{Binding, Msg};
use crate::core::settings::Settings;
use futures::channel::mpsc::{UnboundedReceiver, UnboundedSender, unbounded};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::marker::PhantomData;

pub enum NetEvent<M = Msg> {
    /// A peer's link opened, with both ends of it, for proving who is on it.
    Joined(String, Binding),
    Left(String),
    Message(String, M),
}

/// One STUN or TURN server.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct IceServer {
    pub urls: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub credential: String,
}

/// Everything the room's own task reacts to, from any source.
#[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
pub(crate) enum Input {
    Command(Command),
    Tracker(usize, TrackerEvent),
    Link(u64, LinkEvent),
    /// An offer we made is ready to announce, or couldn't be made.
    Offered {
        tracker: usize,
        offer_id: String,
        key: u64,
        made: Option<(sys::Link, String)>,
    },
    /// Our answer to someone's offer is ready, or couldn't be made.
    Answered {
        tracker: usize,
        offer_id: String,
        key: u64,
        made: Option<(sys::Link, String)>,
    },
    /// Applying the other side's answer to our offer failed.
    Refused(u64),
    Tick,
}

pub(crate) enum Command {
    Send(String, String),
    Close,
}

pub(crate) enum TrackerEvent {
    Online(UnboundedSender<String>),
    Message(String),
    Offline,
}

#[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
pub(crate) enum LinkEvent {
    Open,
    Message(String),
    Closed,
}

/// What the room's task reports.
pub(crate) enum Output {
    Trackers(usize),
    /// A peer's link opened, the page's id for that link, and both ends of it.
    Joined(String, u64, Binding),
    Left(String),
    Message(String, String),
}

/// AES-256-GCM under a key from the room's secret. A sealed text is base64 of nonce + ciphertext.
#[derive(Clone)]
pub(crate) struct Sealer(aes_gcm::Aes256Gcm);

impl Sealer {
    pub fn new(secret: &str) -> Self {
        Self(cipher(&derive(secret.as_bytes(), "room/seal")))
    }

    /// `context` binds the text to where it is used, so it can't be replayed elsewhere.
    pub fn seal(&self, text: &[u8], context: &str) -> String {
        seal_with(&self.0, text, context)
    }

    pub fn open(&self, sealed: &str, context: &str) -> Option<Vec<u8>> {
        open_with(&self.0, sealed, context)
    }
}

/// The fake torrent id a room announces, from its secret, so trackers can't tell what it is.
fn info_hash(secret: &str) -> String {
    hash_id(&b64(&derive(secret.as_bytes(), "room/announce")), 20)
}

/// The DTLS certificate fingerprints an SDP names, in one line. The browser checks that the other
/// end of the link holds the certificate its SDP names, so these identify the link's two ends.
pub(crate) fn fingerprints(sdp: &str) -> String {
    let mut found: Vec<String> =
        sdp.lines().filter_map(|l| l.trim().strip_prefix("a=fingerprint:")).map(|f| f.trim().to_lowercase()).collect();
    found.sort();
    found.dedup();
    found.join(",")
}

/// The links of one server, or of any group that shares a secret, carrying messages of type `M`.
/// Dropping it leaves the room.
pub struct Room<M = Msg> {
    tx: UnboundedSender<Input>,
    rx: UnboundedReceiver<Output>,
    sealer: Sealer,
    trackers_online: usize,
    /// Who we have links with now, and the page's id for each link.
    peers: Vec<(String, u64)>,
    _messages: PhantomData<fn(M) -> M>,
}

impl<M: Serialize + DeserializeOwned> Room<M> {
    /// `secret` is what everyone in the room knows: a server's id, or a secret a few devices share.
    pub fn open(secret: &str, settings: &Settings) -> Self {
        let mut ice: Vec<IceServer> = vec![];
        if !settings.stun.is_empty() {
            ice.push(IceServer { urls: settings.stun.clone(), username: String::new(), credential: String::new() });
        }
        if let Some(relay) = &settings.relay {
            ice.push(IceServer { urls: vec![relay.url.clone()], username: relay.username.clone(), credential: relay.password.clone() });
        }
        let (tx, inputs) = unbounded();
        let (outputs, rx) = unbounded();
        let sealer = Sealer::new(secret);
        let room = room::RoomTask::new(
            info_hash(secret),
            sealer.clone(),
            ice,
            settings.trackers.clone(),
            tx.clone(),
            outputs,
        );
        sys::spawn(room.run(inputs));
        Self { tx, rx, sealer, trackers_online: 0, peers: vec![], _messages: PhantomData }
    }

    /// Whether at least one tracker can introduce us to others.
    pub fn is_connected(&self) -> bool {
        self.trackers_online > 0
    }

    /// The page's id for our link to this peer, which carries their voice and screen.
    pub fn link_of(&self, peer: &str) -> Option<u64> {
        self.peers.iter().find(|(p, _)| p == peer).map(|(_, id)| *id)
    }

    /// What happened since the last call.
    pub fn poll(&mut self) -> Vec<NetEvent<M>> {
        let mut events = vec![];
        while let Ok(output) = self.rx.try_recv() {
            match output {
                Output::Trackers(n) => self.trackers_online = n,
                Output::Joined(peer, id, binding) => {
                    self.peers.push((peer.clone(), id));
                    events.push(NetEvent::Joined(peer, binding));
                }
                Output::Left(peer) => {
                    self.peers.retain(|(p, _)| *p != peer);
                    events.push(NetEvent::Left(peer));
                }
                Output::Message(peer, sealed) => {
                    match self.sealer.open(&sealed, "app").and_then(|json| serde_json::from_slice(&json).ok()) {
                        Some(msg) => events.push(NetEvent::Message(peer, msg)),
                        None => log::debug!("[net] dropped a message from {peer} that wasn't sealed with our key"),
                    }
                }
            }
        }
        events
    }

    pub fn send(&mut self, peer: &str, msg: &M) {
        let Ok(json) = serde_json::to_vec(msg) else {
            return;
        };
        let sealed = self.sealer.seal(&json, "app");
        let _ = self.tx.unbounded_send(Input::Command(Command::Send(peer.to_string(), sealed)));
    }

    /// Sends to everyone we have a link with.
    pub fn broadcast(&mut self, msg: &M) {
        for (peer, _) in self.peers.clone() {
            self.send(&peer, msg);
        }
    }
}

impl<M> Drop for Room<M> {
    fn drop(&mut self) {
        let _ = self.tx.unbounded_send(Input::Command(Command::Close));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_text_opens_only_in_its_context() {
        let sealer = Sealer::new("invite");
        let sealed = sealer.seal(b"hello", "offer|1|a");
        assert_eq!(sealer.open(&sealed, "offer|1|a").as_deref(), Some(&b"hello"[..]));
        assert!(sealer.open(&sealed, "offer|1|b").is_none());
        assert!(Sealer::new("other").open(&sealed, "offer|1|a").is_none());
    }

    #[test]
    fn reads_fingerprints_from_sdp() {
        let sdp = "v=0\r\na=fingerprint:sha-256 AB:CD\r\nm=audio\r\na=fingerprint:sha-256 AB:CD\r\n";
        assert_eq!(fingerprints(sdp), "sha-256 ab:cd");
        assert_eq!(fingerprints("v=0"), "");
    }
}
