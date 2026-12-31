//! Signing in on another device, and keeping the devices of one account in step.
//!
//! **Signing in.** The QR code holds a one-time secret, never a key. Both devices use the secret to
//! find each other, as members of a tiny room of their own, sealed with a key from it. The new
//! device makes its own keys first. Each device then shows a number, made from both devices'
//! random values, the new device's public keys, and the DTLS fingerprints of both ends of the link
//! between them. Once the person has compared the numbers and agreed, the signed-in device signs
//! the new device's key into the account and sends the account's log and data. No private key is
//! ever sent. The new device uses the account only once the person has seen whose it is and agreed
//! again, because a sign-in link can come from a stranger.
//!
//! Someone who saw the code could get there first, or sit in between the two devices. To match the
//! numbers they would have to guess, because each device adds a random value, revealed in an order
//! that leaves an attacker one try in a million: the new device commits to its value and keys
//! before seeing the other's value. Sitting in between and passing everything on doesn't help
//! either: each device's link would then end at the attacker, whose fingerprints differ.
//!   new device -> commit: hash of its value and keys
//!   old device -> nonce: its value
//!   new device -> reveal: its value and keys
//!   old device -> welcome: the account, with the new device signed in
//!
//! **Keeping in step.** The devices of one account meet in a room whose secret is the account's
//! sync secret, sealed to each device in the account's log, so nobody else can find or enter it.
//! Removing a device seals a new secret to the others only. The room changes every day (UTC), so
//! trackers can't recognise the same person from one day to the next. Each device sends its
//! account log and data when another turns up and whenever they change; for the profile and for
//! each server, the latest change wins, by a counter rather than the clock.

use crate::core::account::{Account, AccountWire, Device, PublicDevice};
use crate::core::bytes::{b64, hash_id, now_ms, random_id, sha256};
use crate::core::crypto::derive;
use crate::core::events::{Profile, is_profile};
use crate::core::invite::parse_invite;
use crate::core::server::Binding;
use crate::core::settings::Settings;
use crate::net::{NetEvent, Room};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const SECRET_LEN: usize = 22;
/// A code works for this long.
pub const EXPIRES_AFTER: i64 = 5 * 60_000;
/// After finishing, the room stays open this long, so the last message gets out.
const LINGER: i64 = 1_000;
const DAY: i64 = 86_400_000;

/// A sign-in code as something to scan or paste.
/// The page puts its own address in front, where it has one others can open.
pub fn link_url(secret: &str) -> String {
    format!("#link={secret}")
}

/// Accepts a bare code or a whole link.
pub fn parse_link(text: &str) -> Option<String> {
    let code = text.trim().rsplit("#link=").next()?.trim();
    let ok = code.len() == SECRET_LEN && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok.then(|| code.to_string())
}

/// What the new device commits to: its random value and its public keys.
fn commitment(value: &str, device: &PublicDevice) -> String {
    digest(&format!("{value}|{}|{}", device.key, device.boxes))
}

/// The number both devices show, as "123 456". It covers both random values, the new device's
/// keys, and both ends of the link, so a device in between would show a different one.
fn check_number(secret: &str, sender: &str, receiver: &str, device: &PublicDevice, sender_end: &str, receiver_end: &str) -> String {
    let hash = sha256(&format!(
        "conclave/link|{secret}|{sender}|{receiver}|{}|{}|{sender_end}|{receiver_end}",
        device.key, device.boxes
    ));
    let number = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]) % 1_000_000;
    let text = format!("{number:06}");
    format!("{} {}", &text[..3], &text[3..])
}

fn digest(text: &str) -> String {
    b64(&sha256(text))
}

/// What the signed-in device sends once approved: the account's log, with the new device in it,
/// and the account's data.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Welcome {
    pub user: String,
    pub account: Vec<AccountWire>,
    pub data: AccountData,
    /// The key backups are sealed with, so this device can make them too.
    #[serde(default)]
    pub backup_key: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum LinkMsg {
    Commit { hash: String },
    Nonce { value: String },
    Reveal { value: String, device: PublicDevice },
    Welcome(Welcome),
    Received,
    Declined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Expired,
    Disconnected,
    Invalid,
    Declined,
}

impl Failure {
    pub fn text(self) -> &'static str {
        match self {
            Failure::Expired => "This code has expired.",
            Failure::Disconnected => "The other device disconnected before finishing.",
            Failure::Invalid => "The profile didn't arrive intact.",
            Failure::Declined => "The other device turned the profile down.",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum LinkState {
    /// Waiting for the other device.
    Waiting,
    /// Both devices show this number. On the signed-in device, waiting for `approve`; on the new
    /// one, for the account.
    Number(String),
    /// On the signed-in device: approved, sending the account.
    Sending(String),
    /// On the new device: this profile arrived, waiting for `accept` or `decline`.
    Offer(Profile),
    Done,
    Failed(Failure),
}

enum Role {
    /// The signed-in device, which shows the code.
    Sender { commit: Option<String>, device: Option<PublicDevice>, approved: bool },
    /// The new device, which scanned it, with the keys it made for itself.
    Receiver { device: Option<Device>, welcome: Option<Welcome>, number: Option<String> },
}

/// One attempt at signing in on another device, from either end.
pub struct Link {
    pub secret: String,
    pub state: LinkState,
    role: Role,
    room: Option<Room<LinkMsg>>,
    nonce: String,
    peer: Option<(String, Binding)>,
    /// On the new device: what to call it in the account's list of devices.
    device_name: String,
    started: i64,
    finished: Option<i64>,
}

impl Link {
    /// On the signed-in device: a new code to show.
    pub fn show(settings: &Settings) -> Self {
        Self::new(random_id(SECRET_LEN), Role::Sender { commit: None, device: None, approved: false }, String::new(), settings)
    }

    /// On the new device: answer a code.
    pub fn answer(secret: String, device_name: &str, settings: &Settings) -> Self {
        let role = Role::Receiver { device: Some(Device::create()), welcome: None, number: None };
        Self::new(secret, role, device_name.to_string(), settings)
    }

    fn new(secret: String, role: Role, device_name: String, settings: &Settings) -> Self {
        let room = Room::open(&format!("link/{secret}"), settings);
        Self {
            secret,
            state: LinkState::Waiting,
            role,
            room: Some(room),
            nonce: random_id(SECRET_LEN),
            peer: None,
            device_name,
            started: now_ms(),
            finished: None,
        }
    }

    pub fn is_sender(&self) -> bool {
        matches!(self.role, Role::Sender { .. })
    }

    fn send(&mut self, msg: LinkMsg) {
        if let (Some(room), Some((peer, _))) = (&mut self.room, &self.peer) {
            room.send(peer, &msg);
        }
    }

    fn end(&mut self, state: LinkState) {
        if matches!(self.state, LinkState::Done | LinkState::Failed(_)) {
            return;
        }
        self.state = state;
        self.finished = Some(now_ms());
    }

    fn fail(&mut self, failure: Failure) {
        self.end(LinkState::Failed(failure));
    }

    /// Handles what arrived. Returns whether anything changed.
    pub fn poll(&mut self) -> bool {
        let before = self.state.clone();
        if let Some(finished) = self.finished {
            if now_ms() - finished > LINGER {
                self.room = None;
            }
            return false;
        }
        if now_ms() - self.started > EXPIRES_AFTER && !matches!(self.state, LinkState::Offer(_)) {
            self.fail(Failure::Expired);
        }
        let events = self.room.as_mut().map(|r| r.poll()).unwrap_or_default();
        for event in events {
            self.on_event(event);
        }
        self.state != before
    }

    fn on_event(&mut self, event: NetEvent<LinkMsg>) {
        match event {
            // Only ever deal with the first device that turns up.
            NetEvent::Joined(peer, binding) if self.peer.is_none() => {
                self.peer = Some((peer, binding));
                if let Role::Receiver { device: Some(device), .. } = &self.role {
                    let hash = commitment(&self.nonce, &device.public(""));
                    self.send(LinkMsg::Commit { hash });
                }
            }
            NetEvent::Left(peer) if self.peer.as_ref().is_some_and(|(p, _)| *p == peer) => self.fail(Failure::Disconnected),
            NetEvent::Message(peer, msg) if self.peer.as_ref().is_some_and(|(p, _)| *p == peer) => self.receive(msg),
            _ => {}
        }
    }

    fn receive(&mut self, msg: LinkMsg) {
        if matches!(self.state, LinkState::Done | LinkState::Failed(_)) {
            return;
        }
        let nonce = self.nonce.clone();
        let binding = self.peer.as_ref().map(|(_, b)| b.clone()).unwrap_or_default();
        match (&mut self.role, msg) {
            (Role::Sender { commit: commit @ None, .. }, LinkMsg::Commit { hash }) => {
                *commit = Some(hash);
                self.send(LinkMsg::Nonce { value: nonce });
            }
            (Role::Sender { commit: Some(commit), device: device @ None, .. }, LinkMsg::Reveal { value, device: theirs })
                if self.state == LinkState::Waiting =>
            {
                if commitment(&value, &PublicDevice { name: String::new(), ..theirs.clone() }) != *commit {
                    return self.fail(Failure::Invalid);
                }
                let number =
                    check_number(&self.secret, &nonce, &value, &theirs, &binding.local_fingerprint, &binding.remote_fingerprint);
                *device = Some(theirs);
                self.state = LinkState::Number(number);
            }
            (Role::Sender { approved: true, .. }, LinkMsg::Received) => self.end(LinkState::Done),
            (Role::Sender { approved: true, .. }, LinkMsg::Declined) => self.fail(Failure::Declined),
            (Role::Receiver { number: number @ None, device: Some(device), .. }, LinkMsg::Nonce { value }) => {
                let mine = device.public(&self.device_name);
                let shown = check_number(
                    &self.secret,
                    &value,
                    &nonce,
                    &PublicDevice { name: String::new(), ..mine.clone() },
                    &binding.remote_fingerprint,
                    &binding.local_fingerprint,
                );
                *number = Some(shown.clone());
                self.state = LinkState::Number(shown);
                self.send(LinkMsg::Reveal { value: nonce, device: mine });
            }
            (Role::Receiver { number: Some(_), welcome: welcome @ None, device: Some(device) }, LinkMsg::Welcome(arrived)) => {
                let account = Account::from_wires(&arrived.user, &arrived.account);
                let ours = account.as_ref().is_some_and(|a| a.is_current(&device.id));
                match arrived.data.profile.clone().filter(is_profile) {
                    Some(profile) if ours && read_data(arrived.data.clone()).is_some() => {
                        *welcome = Some(arrived);
                        self.state = LinkState::Offer(profile);
                    }
                    _ => self.fail(Failure::Invalid),
                }
            }
            _ => {}
        }
    }

    /// On the signed-in device: the new device's public keys, once the numbers are showing.
    pub fn new_device(&self) -> Option<PublicDevice> {
        match (&self.role, &self.state) {
            (Role::Sender { device, .. }, LinkState::Number(_)) => device.clone(),
            _ => None,
        }
    }

    /// On the signed-in device, once the person has seen the numbers match and the new device is
    /// signed in to the account: send it the account.
    pub fn approve(&mut self, welcome: Welcome) {
        let LinkState::Number(number) = &self.state else {
            return;
        };
        let number = number.clone();
        if let Role::Sender { approved, .. } = &mut self.role {
            *approved = true;
            self.state = LinkState::Sending(number);
            self.send(LinkMsg::Welcome(welcome));
        }
    }

    /// On the new device: its keys and the account, once the person has agreed to use it. Call
    /// `received` after setting up.
    pub fn take_offer(&mut self) -> Option<(Device, Welcome)> {
        if !matches!(self.state, LinkState::Offer(_)) {
            return None;
        }
        match &mut self.role {
            Role::Receiver { device, welcome, .. } => Some((device.take()?, welcome.take()?)),
            _ => None,
        }
    }

    pub fn received(&mut self) {
        self.send(LinkMsg::Received);
        self.end(LinkState::Done);
    }

    pub fn decline(&mut self) {
        self.send(LinkMsg::Declined);
        self.end(LinkState::Failed(Failure::Declined));
    }
}

/* ---------- Keeping devices in step ---------- */

/// When a server was last joined or left, on any device. Servers left are kept, so leaving syncs.
/// `clock` counts changes: one more than the largest the device had seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerChange {
    pub joined: bool,
    pub clock: u64,
}

/// What the devices of an account share, besides its log.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountData {
    pub profile: Option<Profile>,
    /// The counter of the profile's last change.
    pub profile_clock: u64,
    /// Invites of the servers joined, in the order shown.
    pub servers: Vec<String>,
    /// When each server was last joined or left, by invite, so other devices can follow.
    pub changes: BTreeMap<String, ServerChange>,
}

impl AccountData {
    /// One more than any change seen, for the next change.
    pub fn next_clock(&self) -> u64 {
        self.changes.values().map(|c| c.clock).chain(std::iter::once(self.profile_clock)).max().unwrap_or(0) + 1
    }
}

/// At most this many servers in an account from another device.
const MAX_SERVERS: usize = 500;

/// Checks account data from another device. Returns it, or None if anything is wrong with it.
pub fn read_data(data: AccountData) -> Option<AccountData> {
    if data.profile.as_ref().is_some_and(|p| !is_profile(p)) || data.changes.len() > MAX_SERVERS || data.servers.len() > MAX_SERVERS {
        return None;
    }
    let valid = |invite: &String| parse_invite(invite).as_ref() == Some(invite);
    (data.servers.iter().all(valid) && data.changes.keys().all(valid)).then_some(data)
}

/// Merges another device's data into ours. For the profile and for each server, the latest
/// change wins, so it doesn't matter which device was offline or for how long. Servers keep our
/// order, with ones joined elsewhere added at the end.
pub fn merge_data(mine: &AccountData, theirs: &AccountData) -> AccountData {
    let mut merged = mine.clone();
    if theirs.profile.is_some() && theirs.profile_clock > mine.profile_clock {
        merged.profile = theirs.profile.clone();
        merged.profile_clock = theirs.profile_clock;
    }
    let mut changes: BTreeMap<String, ServerChange> = mine.changes.clone();
    for invite in &mine.servers {
        changes.entry(invite.clone()).or_insert(ServerChange { joined: true, clock: 0 });
    }
    let mut theirs_changes = theirs.changes.clone();
    for invite in &theirs.servers {
        theirs_changes.entry(invite.clone()).or_insert(ServerChange { joined: true, clock: 0 });
    }
    for (invite, change) in theirs_changes {
        if changes.get(&invite).is_none_or(|c| change.clock > c.clock) {
            changes.insert(invite, change);
        }
    }
    let joined = |invite: &String| changes.get(invite).is_some_and(|c| c.joined);
    let mut servers: Vec<String> = mine.servers.iter().filter(|i| joined(i)).cloned().collect();
    for invite in theirs.servers.iter().chain(changes.keys()) {
        if joined(invite) && !servers.contains(invite) {
            servers.push(invite.clone());
        }
    }
    merged.servers = servers;
    merged.changes = changes;
    merged
}

/// What devices of one account send each other.
#[derive(Clone, Serialize, Deserialize)]
pub struct SyncMsg {
    pub account: Vec<AccountWire>,
    pub data: AccountData,
}

/// The room where the devices of one account meet.
pub struct DeviceSync {
    room: Room<SyncMsg>,
    secret: Vec<u8>,
    day: i64,
    settings: Settings,
}

fn sync_room(secret: &[u8], day: i64, settings: &Settings) -> Room<SyncMsg> {
    let room = hash_id(&b64(&derive(secret, &format!("devices/{day}"))), 22);
    Room::open(&format!("devices/{room}"), settings)
}

/// Today, by UTC, a few seconds late, so devices whose clocks differ a little still meet.
fn today() -> i64 {
    (now_ms() - 5_000).div_euclid(DAY)
}

impl DeviceSync {
    pub fn start(secret: &[u8], settings: &Settings) -> Self {
        let day = today();
        Self { room: sync_room(secret, day, settings), secret: secret.to_vec(), day, settings: settings.clone() }
    }

    pub fn secret(&self) -> &[u8] {
        &self.secret
    }

    /// What arrived from other devices. Another device turning up gets `mine`.
    pub fn poll(&mut self, mine: &SyncMsg) -> Vec<SyncMsg> {
        if today() != self.day {
            self.day = today();
            self.room = sync_room(&self.secret, self.day, &self.settings);
        }
        let mut arrived = vec![];
        for event in self.room.poll() {
            match event {
                NetEvent::Joined(peer, _) => self.room.send(&peer, mine),
                NetEvent::Message(_, theirs) => match read_data(theirs.data.clone()) {
                    Some(_) if theirs.account.len() <= crate::core::account::MAX_EVENTS => arrived.push(theirs),
                    _ => log::warn!("[sync] ignored data from another device that didn't check out"),
                },
                NetEvent::Left(_) => {}
            }
        }
        arrived
    }

    /// Tells the other devices about a change made here.
    pub fn announce(&mut self, mine: &SyncMsg) {
        self.room.broadcast(mine);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::invite::create_invite;

    #[test]
    fn links_parse_from_codes_and_urls() {
        let code = random_id(SECRET_LEN);
        assert_eq!(parse_link(&code).as_deref(), Some(code.as_str()));
        assert_eq!(parse_link(&format!("https://x.test/app/#link={code}\n")).as_deref(), Some(code.as_str()));
        assert_eq!(parse_link(&link_url(&code)).as_deref(), Some(code.as_str()));
        assert_eq!(parse_link("#link=short"), None);
        assert_eq!(parse_link(&format!("{code}!")), None);
    }

    #[test]
    fn the_number_depends_on_the_keys_and_the_link() {
        let device = Device::create().public("");
        let a = check_number("s", "one", "two", &device, "fa", "fb");
        assert_eq!(a, check_number("s", "one", "two", &device, "fa", "fb"));
        assert_ne!(a, check_number("s", "one", "three", &device, "fa", "fb"));
        assert_ne!(a, check_number("s", "one", "two", &Device::create().public(""), "fa", "fb"));
        // A device in between has its own end of each link.
        assert_ne!(a, check_number("s", "one", "two", &device, "fm", "fb"));
        assert_eq!(a.len(), 7);
        assert_eq!(&a[3..4], " ");
    }

    fn data(servers: &[&str], changes: &[(&str, bool, u64)], name: &str, profile_clock: u64) -> AccountData {
        AccountData {
            profile: Some(Profile { name: name.into(), bio: String::new() }),
            profile_clock,
            servers: servers.iter().map(|s| s.to_string()).collect(),
            changes: changes.iter().map(|(i, joined, clock)| (i.to_string(), ServerChange { joined: *joined, clock: *clock })).collect(),
        }
    }

    #[test]
    fn the_latest_change_wins() {
        let (a, b, c) = (create_invite(&random_id(22)), create_invite(&random_id(22)), create_invite(&random_id(22)));
        // Here: in a and b; profile older. There: left b after we joined it, joined c.
        let mine = data(&[&a, &b], &[(&a, true, 1), (&b, true, 5)], "Old", 1);
        let theirs = data(&[&a, &c], &[(&a, true, 1), (&b, false, 9), (&c, true, 7)], "New", 2);
        let merged = merge_data(&mine, &theirs);
        assert_eq!(merged.servers, vec![a.clone(), c.clone()]);
        assert_eq!(merged.profile.as_ref().unwrap().name, "New");
        assert!(!merged.changes[&b].joined);
        let back = merge_data(&theirs, &mine);
        assert_eq!(back.servers, vec![a.clone(), c.clone()]);
        assert_eq!(back.profile.unwrap().name, "New");
        // A rejoin after leaving wins over the leave.
        let rejoined = data(&[&b], &[(&b, true, 10)], "New", 2);
        assert_eq!(merge_data(&merged, &rejoined).servers, vec![a, c, b]);
        assert_eq!(merged.next_clock(), 10);
    }

    #[test]
    fn data_from_other_devices_is_checked() {
        let good = data(&[&create_invite(&random_id(22))], &[], "Me", 1);
        assert!(read_data(good.clone()).is_some());
        let mut bad = good.clone();
        bad.servers.push("not an invite".into());
        assert!(read_data(bad).is_none());
        let mut nameless = good;
        nameless.profile = Some(Profile { name: String::new(), bio: String::new() });
        assert!(read_data(nameless).is_none());
    }
}
