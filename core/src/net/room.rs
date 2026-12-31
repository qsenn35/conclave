//! One room's task: announces to every tracker, makes and answers offers, and keeps the links.
//! `sys` is the worker's WebSockets, and its bridge to the page for each link's connection.
//!
//! For any pair, only an offer made by the peer with the larger id is answered. Both sides apply
//! the same rule, so several trackers introducing the same pair can't make duplicate links.

use super::sys::{self, Link};
use super::{Command, IceServer, Input, LinkEvent, Output, Sealer, TrackerEvent, fingerprints};
use crate::core::server::Binding;
use futures::StreamExt;
use futures::channel::mpsc::{UnboundedReceiver, UnboundedSender};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;
use web_time::Instant;

const MAX_PEERS: usize = 20;
const OFFERS: usize = 3;
const ANNOUNCE_EVERY: Duration = Duration::from_secs(45);
const MIN_ANNOUNCE_GAP: Duration = Duration::from_secs(4);
const OFFER_TTL: Duration = Duration::from_secs(75);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(25);
const TICK: Duration = Duration::from_millis(500);
/// A tracker connection that lasts this long counts as working.
const STABLE_TRACKER: Duration = Duration::from_secs(30);

fn is_peer_id(id: &str) -> bool {
    id.len() == 20 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

struct Offer {
    key: u64,
    /// The sealed SDP, once it has been made.
    sealed: Option<String>,
    expires: Instant,
}

/// Our presence on one tracker.
struct Session {
    out: Option<UnboundedSender<String>>,
    offers: HashMap<String, Offer>,
    last_announce: Option<Instant>,
    next_announce: Option<Instant>,
    /// An announce waiting for offers still being made.
    waiting: Option<Option<&'static str>>,
}

struct Slot {
    link: Option<Link>,
    peer: Option<String>,
    open: bool,
    deadline: Option<Instant>,
    /// The DTLS fingerprints in our SDP and in theirs.
    local_fingerprint: String,
    remote_fingerprint: String,
}

impl Slot {
    fn new(peer: Option<String>, deadline: Option<Instant>) -> Self {
        Slot { link: None, peer, open: false, deadline, local_fingerprint: String::new(), remote_fingerprint: String::new() }
    }
}

pub(crate) struct RoomTask {
    id: String,
    info_hash: String,
    sealer: Sealer,
    ice: Vec<IceServer>,
    urls: Vec<String>,
    sessions: Vec<Session>,
    slots: HashMap<u64, Slot>,
    peers: HashMap<String, u64>,
    next_key: u64,
    tx: UnboundedSender<Input>,
    out: UnboundedSender<Output>,
}

impl RoomTask {
    pub fn new(
        info_hash: String,
        sealer: Sealer,
        ice: Vec<IceServer>,
        urls: Vec<String>,
        tx: UnboundedSender<Input>,
        out: UnboundedSender<Output>,
    ) -> Self {
        let sessions = urls
            .iter()
            .map(|_| Session { out: None, offers: HashMap::new(), last_announce: None, next_announce: None, waiting: None })
            .collect();
        Self {
            // Each room gets its own id, so trackers can't tell two rooms are the same app.
            id: crate::core::bytes::random_id(20),
            info_hash,
            sealer,
            ice,
            urls,
            sessions,
            slots: HashMap::new(),
            peers: HashMap::new(),
            next_key: 0,
            tx,
            out,
        }
    }

    pub async fn run(mut self, mut inputs: UnboundedReceiver<Input>) {
        for (index, url) in self.urls.clone().into_iter().enumerate() {
            sys::spawn(tracker_loop(index, url, self.tx.clone()));
        }
        let tx = self.tx.clone();
        sys::spawn(async move {
            loop {
                futures_timer::Delay::new(TICK).await;
                if tx.unbounded_send(Input::Tick).is_err() {
                    return;
                }
            }
        });
        while let Some(input) = inputs.next().await {
            match input {
                Input::Command(Command::Send(peer, text)) => {
                    if let Some(link) = self.peers.get(&peer).and_then(|k| self.slots.get(k)).and_then(|s| s.link.as_ref()) {
                        link.send(&text);
                    }
                }
                Input::Command(Command::Close) => break,
                Input::Tracker(index, event) => self.on_tracker(index, event),
                Input::Link(key, event) => self.on_link(key, event),
                Input::Offered { tracker, offer_id, key, made } => self.on_offered(tracker, offer_id, key, made),
                Input::Answered { tracker, offer_id, key, made } => self.on_answered(tracker, offer_id, key, made),
                Input::Refused(key) => self.close_slot(key),
                Input::Tick => self.on_tick(),
            }
        }
        self.leave().await;
    }

    async fn leave(&mut self) {
        for index in 0..self.sessions.len() {
            self.send(index, json!({ "event": "stopped", "numwant": 0, "offers": [] }));
        }
        for slot in self.slots.values() {
            if let Some(link) = &slot.link {
                if slot.open {
                    link.send("bye");
                }
            }
        }
        // Lets the goodbyes go out before the links and tracker sockets close.
        futures_timer::Delay::new(Duration::from_millis(300)).await;
        for slot in self.slots.values() {
            if let Some(link) = &slot.link {
                link.close();
            }
        }
        self.slots.clear();
        for session in &mut self.sessions {
            session.out = None;
        }
    }

    fn key(&mut self) -> u64 {
        self.next_key += 1;
        self.next_key
    }

    fn is_full(&self) -> bool {
        self.peers.len() >= MAX_PEERS - 1
    }

    /// Whether we have, or are making, a link to this peer.
    fn knows(&self, peer: &str) -> bool {
        self.peers.contains_key(peer) || self.slots.values().any(|s| s.peer.as_deref() == Some(peer))
    }

    fn report_trackers(&self) {
        let online = self.sessions.iter().filter(|s| s.out.is_some()).count();
        self.report(Output::Trackers(online));
    }

    /// Tells the app, and wakes it to take it in.
    fn report(&self, output: Output) {
        let _ = self.out.unbounded_send(output);
        sys::wake();
    }

    fn send(&self, index: usize, mut fields: Value) {
        let Some(out) = &self.sessions[index].out else {
            return;
        };
        let message = fields.as_object_mut().expect("an object");
        message.insert("action".into(), json!("announce"));
        message.insert("info_hash".into(), json!(self.info_hash));
        message.insert("peer_id".into(), json!(self.id));
        message.insert("uploaded".into(), json!(0));
        message.insert("downloaded".into(), json!(0));
        // "Still downloading", so trackers keep matching us with others.
        message.insert("left".into(), json!(1));
        let _ = out.unbounded_send(fields.to_string());
    }

    /* ---------- Trackers ---------- */

    fn on_tracker(&mut self, index: usize, event: TrackerEvent) {
        match event {
            TrackerEvent::Online(out) => {
                self.sessions[index].out = Some(out);
                self.report_trackers();
                self.announce(index, Some("started"));
            }
            TrackerEvent::Offline => {
                let session = &mut self.sessions[index];
                session.out = None;
                session.next_announce = None;
                session.waiting = None;
                let keys: Vec<u64> = session.offers.drain().map(|(_, o)| o.key).collect();
                for key in keys {
                    self.close_slot(key);
                }
                self.report_trackers();
            }
            TrackerEvent::Message(text) => {
                let Ok(msg) = serde_json::from_str::<Value>(&text) else {
                    return;
                };
                if let Some(reason) = msg.get("failure reason").and_then(Value::as_str) {
                    log::warn!("[net] tracker {} says: {reason}", self.urls[index]);
                }
                if msg.get("info_hash").and_then(Value::as_str) != Some(&self.info_hash) {
                    return;
                }
                let from = msg.get("peer_id").and_then(Value::as_str).unwrap_or_default().to_string();
                let offer_id = msg.get("offer_id").and_then(Value::as_str).unwrap_or_default().to_string();
                if !is_peer_id(&from) || from == self.id || offer_id.is_empty() {
                    return;
                }
                if let Some(sdp) = msg.pointer("/offer/sdp").and_then(Value::as_str) {
                    self.on_offer(index, from, offer_id, sdp);
                } else if let Some(sdp) = msg.pointer("/answer/sdp").and_then(Value::as_str) {
                    self.on_answer(index, from, offer_id, sdp);
                }
            }
        }
    }

    /// Announces now, or as soon as the offers to send with it are made.
    fn announce(&mut self, index: usize, event: Option<&'static str>) {
        let now = Instant::now();
        if self.sessions[index].out.is_none() {
            return;
        }
        let full = self.is_full();
        let session = &mut self.sessions[index];
        session.last_announce = Some(now);
        session.next_announce = Some(now + ANNOUNCE_EVERY);
        if full {
            let mut fields = json!({ "numwant": 0, "offers": [] });
            if let Some(event) = event {
                fields["event"] = json!(event);
            }
            return self.send(index, fields);
        }
        // Offers nobody answered in time give way to fresh ones.
        let expired: Vec<String> = session.offers.iter().filter(|(_, o)| o.expires <= now).map(|(id, _)| id.clone()).collect();
        let mut closing = vec![];
        for id in expired {
            if let Some(offer) = session.offers.remove(&id) {
                closing.push(offer.key);
            }
        }
        for key in closing {
            self.close_slot(key);
        }
        let missing = OFFERS.saturating_sub(self.sessions[index].offers.len());
        for _ in 0..missing {
            let key = self.key();
            let offer_id = crate::core::bytes::random_id(20);
            self.slots.insert(key, Slot::new(None, None));
            self.sessions[index].offers.insert(offer_id.clone(), Offer { key, sealed: None, expires: now + OFFER_TTL });
            let (tx, ice) = (self.tx.clone(), self.ice.clone());
            sys::spawn(async move {
                let made = match Link::offer(&ice, key, tx.clone()).await {
                    Ok(made) => Some(made),
                    Err(err) => {
                        log::debug!("[net] couldn't make an offer: {err:#}");
                        None
                    }
                };
                let _ = tx.unbounded_send(Input::Offered { tracker: index, offer_id, key, made });
            });
        }
        self.sessions[index].waiting = Some(event);
        self.send_waiting(index);
    }

    /// Sends a waiting announce once no offer is still being made.
    fn send_waiting(&mut self, index: usize) {
        let session = &self.sessions[index];
        let Some(event) = session.waiting else { return };
        if session.offers.values().any(|o| o.sealed.is_none()) {
            return;
        }
        let offers: Vec<Value> = session
            .offers
            .iter()
            .filter_map(|(id, o)| Some(json!({ "offer_id": id, "offer": { "type": "offer", "sdp": o.sealed.as_ref()? } })))
            .collect();
        self.sessions[index].waiting = None;
        let mut fields = json!({ "numwant": offers.len(), "offers": offers });
        if let Some(event) = event {
            fields["event"] = json!(event);
        }
        self.send(index, fields);
    }

    fn announce_soon(&mut self, index: usize) {
        let session = &mut self.sessions[index];
        let soon = session.last_announce.map_or_else(Instant::now, |at| at + MIN_ANNOUNCE_GAP);
        if session.next_announce.is_none_or(|next| next > soon) {
            session.next_announce = Some(soon);
        }
    }

    fn on_offered(&mut self, index: usize, offer_id: String, key: u64, made: Option<(Link, String)>) {
        let session = &mut self.sessions[index];
        match (made, session.offers.get_mut(&offer_id)) {
            (Some((link, sdp)), Some(offer)) if self.slots.contains_key(&key) => {
                offer.sealed = Some(self.sealer.seal(sdp.as_bytes(), &format!("offer|{offer_id}|{}", self.id)));
                if let Some(slot) = self.slots.get_mut(&key) {
                    slot.local_fingerprint = fingerprints(&sdp);
                    slot.link = Some(link);
                }
            }
            (made, _) => {
                // Not usable, or no longer wanted (the tracker went offline meanwhile).
                if let Some((link, _)) = made {
                    link.close();
                }
                session.offers.remove(&offer_id);
                self.slots.remove(&key);
            }
        }
        self.send_waiting(index);
    }

    fn on_offer(&mut self, index: usize, from: String, offer_id: String, sealed: &str) {
        // Opening it proves the sender has the invite.
        let Some(sdp) = self.sealer.open(sealed, &format!("offer|{offer_id}|{from}")) else {
            return;
        };
        let Ok(sdp) = String::from_utf8(sdp) else {
            return;
        };
        log::debug!("[net] offer from {from} via tracker {index} (we are {})", self.id);
        if self.knows(&from) || self.is_full() {
            return;
        }
        if from < self.id {
            // Only the larger id's offers are answered, and that's us: they need to see ours.
            return self.announce_soon(index);
        }
        let key = self.key();
        let mut slot = Slot::new(Some(from), Some(Instant::now() + CONNECT_TIMEOUT));
        slot.remote_fingerprint = fingerprints(&sdp);
        self.slots.insert(key, slot);
        let (tx, ice) = (self.tx.clone(), self.ice.clone());
        sys::spawn(async move {
            let made = match Link::answer(&ice, key, tx.clone(), &sdp).await {
                Ok(made) => Some(made),
                Err(err) => {
                    log::debug!("[net] couldn't answer an offer: {err:#}");
                    None
                }
            };
            let _ = tx.unbounded_send(Input::Answered { tracker: index, offer_id, key, made });
        });
    }

    fn on_answered(&mut self, index: usize, offer_id: String, key: u64, made: Option<(Link, String)>) {
        let Some(slot) = self.slots.get_mut(&key) else {
            if let Some((link, _)) = made {
                link.close();
            }
            return;
        };
        let Some((link, sdp)) = made else {
            self.slots.remove(&key);
            return;
        };
        slot.link = Some(link);
        slot.local_fingerprint = fingerprints(&sdp);
        let to = slot.peer.clone().unwrap_or_default();
        log::debug!("[net] answering {to} via tracker {index}");
        let sealed = self.sealer.seal(sdp.as_bytes(), &format!("answer|{offer_id}|{}", self.id));
        self.send(index, json!({ "to_peer_id": to, "offer_id": offer_id, "answer": { "type": "answer", "sdp": sealed } }));
    }

    fn on_answer(&mut self, index: usize, from: String, offer_id: String, sealed: &str) {
        let Some(sdp) = self.sealer.open(sealed, &format!("answer|{offer_id}|{from}")) else {
            return log::debug!("[net] an answer from {from} didn't open with our key");
        };
        log::debug!("[net] answer from {from} via tracker {index}");
        let Ok(sdp) = String::from_utf8(sdp) else {
            return;
        };
        let Some(offer) = self.sessions[index].offers.remove(&offer_id) else {
            return log::debug!("[net] the answer from {from} is for an offer we no longer have");
        };
        let key = offer.key;
        // A working link is never given up for an answer, which anyone with the invite could send.
        if self.knows(&from) || self.is_full() {
            return self.close_slot(key);
        }
        let Some(slot) = self.slots.get_mut(&key) else {
            return;
        };
        let Some(link) = slot.link.clone() else {
            return;
        };
        slot.peer = Some(from);
        slot.remote_fingerprint = fingerprints(&sdp);
        slot.deadline = Some(Instant::now() + CONNECT_TIMEOUT);
        let tx = self.tx.clone();
        sys::spawn(async move {
            if let Err(err) = link.accept(&sdp).await {
                log::debug!("[net] couldn't use an answer: {err:#}");
                let _ = tx.unbounded_send(Input::Refused(key));
            }
        });
        // A fresh offer takes its place.
        self.announce_soon(index);
    }

    /* ---------- Links ---------- */

    fn on_link(&mut self, key: u64, event: LinkEvent) {
        match event {
            LinkEvent::Open => {
                let Some(slot) = self.slots.get_mut(&key) else {
                    return;
                };
                let Some(peer) = slot.peer.clone() else {
                    return self.close_slot(key);
                };
                if self.peers.contains_key(&peer) {
                    return self.close_slot(key);
                }
                log::debug!("[net] link to {peer} is open");
                slot.open = true;
                slot.deadline = None;
                self.peers.insert(peer.clone(), key);
                let id = slot.link.as_ref().map_or(0, |l| l.id());
                let binding = Binding {
                    local_fingerprint: slot.local_fingerprint.clone(),
                    remote_fingerprint: slot.remote_fingerprint.clone(),
                    local_id: self.id.clone(),
                    remote_id: peer.clone(),
                };
                self.report(Output::Joined(peer, id, binding));
            }
            LinkEvent::Message(text) => {
                let Some(slot) = self.slots.get(&key) else {
                    return;
                };
                let (true, Some(peer)) = (slot.open, slot.peer.clone()) else {
                    return;
                };
                if text == "bye" {
                    self.close_slot(key);
                } else {
                    self.report(Output::Message(peer, text));
                }
            }
            LinkEvent::Closed => self.close_slot(key),
        }
    }

    fn close_slot(&mut self, key: u64) {
        let Some(slot) = self.slots.remove(&key) else {
            return;
        };
        if let Some(link) = &slot.link {
            link.close();
        }
        if let Some(peer) = slot.peer {
            if slot.open && self.peers.get(&peer) == Some(&key) {
                self.peers.remove(&peer);
                self.report(Output::Left(peer));
            }
        }
    }

    fn on_tick(&mut self) {
        let now = Instant::now();
        let late: Vec<u64> = self.slots.iter().filter(|(_, s)| s.deadline.is_some_and(|d| d <= now)).map(|(k, _)| *k).collect();
        for key in late {
            log::debug!("[net] gave up on a link that didn't open in time");
            self.close_slot(key);
        }
        for index in 0..self.sessions.len() {
            let session = &self.sessions[index];
            if session.out.is_some() && session.waiting.is_none() && session.next_announce.is_some_and(|at| at <= now) {
                self.announce(index, None);
            }
        }
    }
}

/// Keeps one tracker connected, reconnecting with backoff, until the room ends.
async fn tracker_loop(index: usize, url: String, tx: UnboundedSender<Input>) {
    let mut retries = 0u32;
    loop {
        if tx.is_closed() {
            return;
        }
        match sys::websocket(&url).await {
            Ok((out, mut incoming)) => {
                let connected = Instant::now();
                if tx.unbounded_send(Input::Tracker(index, TrackerEvent::Online(out))).is_err() {
                    return;
                }
                while let Some(text) = incoming.next().await {
                    if tx.unbounded_send(Input::Tracker(index, TrackerEvent::Message(text))).is_err() {
                        return;
                    }
                }
                if tx.unbounded_send(Input::Tracker(index, TrackerEvent::Offline)).is_err() {
                    return;
                }
                log::debug!("[net] lost tracker {url}");
                // Only a tracker that stayed up a while starts the backoff over. One that drops
                // at once would otherwise be reconnected, and sent fresh offers, every 2 seconds.
                if connected.elapsed() >= STABLE_TRACKER {
                    retries = 0;
                }
            }
            Err(err) => log::debug!("[net] couldn't reach tracker {url}: {err:#}"),
        }
        let jitter = 0.75 + (crate::core::bytes::random_bytes(1)[0] as f64 / 255.) / 2.;
        let wait = (2_000. * 2f64.powi(retries.min(5) as i32)).min(60_000.) * jitter;
        retries += 1;
        futures_timer::Delay::new(Duration::from_millis(wait as u64)).await;
    }
}
