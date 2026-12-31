//! A person is an account: a small signed log of their devices. Each device makes its own keys and
//! never sends its private keys anywhere, so a lost device is removed rather than the whole
//! identity being lost with it.
//!
//! The log's first event, `create`, names the first device and the account's recovery key. The
//! user id is that event's id, so it never changes, whatever happens to the devices. Later events:
//!   add     a device joins, signed by a current device or the recovery key
//!   remove  a device leaves, with how far its events in each server still count (`upto`)
//!   rekey   a fresh secret for the room where the account's devices meet
//!
//! Each event lists the ids of the events its signer had seen (`parents`). Nobody can be trusted
//! about when they signed something, so the rules depend only on which events exist and which
//! came before which, never on arrival order or clocks:
//!   - an event by a device counts only if that device's `add` is among its ancestors
//!   - once a device is removed, everything it signed that the removal didn't know about stops
//!     counting, so a stolen device can't add devices of its own afterwards
//!   - a removal signed by the recovery key also undoes the removed device's own removals, so a
//!     thief can't use a stolen device to lock out the others for good
//!
//! The recovery key is made from a code shown once when the account is made. It can add a new
//! device (restoring from a backup), remove any device, and decrypt backups.

use super::bytes::{hash_id, is_id, now_ms, random_bytes};
use super::crypto::{BoxKey, Signer, derive, seal_to, verify};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Most events in one account's log. Real ones have a handful.
pub const MAX_EVENTS: usize = 256;
const PAYLOAD_MAX: usize = 20_000;
pub const DEVICE_NAME_MAX: usize = 40;
/// Recovery codes are 20 random bytes: 160 bits.
const RECOVERY_BYTES: usize = 20;
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A device's id: a hash of its signing key.
pub fn device_id(public_key: &str) -> String {
    hash_id(&format!("conclave/device/{public_key}"), 22)
}

/// The key under which a removal says how far a device's events in one server still count.
pub fn upto_tag(server_id: &str, device: &str) -> String {
    hash_id(&format!("conclave/upto|{server_id}|{device}"), 16)
}

/* ---------- This device's own keys ---------- */

/// The keys of this device. They never leave it.
pub struct Device {
    pub sign: Signer,
    pub boxes: BoxKey,
    pub id: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SavedDevice {
    pub sign: String,
    pub boxes: String,
}

impl Device {
    pub fn create() -> Self {
        Self::from_keys(Signer::random(), BoxKey::random())
    }

    pub fn load(saved: &SavedDevice) -> anyhow::Result<Self> {
        Ok(Self::from_keys(Signer::load(&saved.sign)?, BoxKey::load(&saved.boxes)?))
    }

    fn from_keys(sign: Signer, boxes: BoxKey) -> Self {
        let id = device_id(&sign.public_key);
        Self { sign, boxes, id }
    }

    pub fn saved(&self) -> SavedDevice {
        SavedDevice { sign: self.sign.private_key(), boxes: self.boxes.private_key() }
    }

    pub fn public(&self, name: &str) -> PublicDevice {
        PublicDevice { key: self.sign.public_key.clone(), boxes: self.boxes.public_key.clone(), name: name.to_string() }
    }
}

/// What other devices learn about a device: its two public keys, and a name for people.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PublicDevice {
    pub key: String,
    pub boxes: String,
    pub name: String,
}

/* ---------- The recovery code ---------- */

pub struct Recovery {
    secret: Vec<u8>,
}

impl Recovery {
    pub fn create() -> Self {
        Self { secret: random_bytes(RECOVERY_BYTES) }
    }

    /// Reads a code as people type it: any case, with or without dashes and spaces, and the
    /// letters people confuse with digits (O, I, L) read as those digits.
    pub fn parse(code: &str) -> Option<Self> {
        let mut bits: u64 = 0;
        let mut count = 0;
        let mut secret = vec![];
        for c in code.chars().filter(|c| !c.is_whitespace() && *c != '-') {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            let value = CROCKFORD.iter().position(|d| *d as char == c)? as u64;
            bits = (bits << 5) | value;
            count += 5;
            if count >= 8 {
                count -= 8;
                secret.push((bits >> count) as u8);
                bits &= (1 << count) - 1;
            }
        }
        (secret.len() == RECOVERY_BYTES).then_some(Self { secret })
    }

    /// 32 characters in groups of four: "ABCD-EFGH-…".
    pub fn code(&self) -> String {
        let mut out = String::new();
        let mut bits: u64 = 0;
        let mut count = 0;
        for byte in &self.secret {
            bits = (bits << 8) | *byte as u64;
            count += 8;
            while count >= 5 {
                count -= 5;
                out.push(CROCKFORD[((bits >> count) & 31) as usize] as char);
            }
        }
        if count > 0 {
            out.push(CROCKFORD[((bits << (5 - count)) & 31) as usize] as char);
        }
        out.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).to_string()).collect::<Vec<_>>().join("-")
    }

    pub fn signer(&self) -> Signer {
        Signer::derived(&self.secret, "recovery/sign")
    }

    /// The key backups are sealed with.
    pub fn backup_key(&self) -> [u8; 32] {
        derive(&self.secret, "recovery/backup")
    }
}

/* ---------- The log ---------- */

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "body", rename_all = "lowercase")]
pub enum AccountBody {
    Create {
        recovery: String,
        device: PublicDevice,
        /// The first sync secret, sealed to the device.
        sync: String,
        nonce: String,
    },
    Add {
        device: PublicDevice,
        /// The sync secret of event `sync_of`, sealed to the new device.
        sync: String,
        sync_of: String,
    },
    Remove {
        device: String,
        /// upto_tag(server, device) -> the device's last event there that still counts.
        upto: BTreeMap<String, u64>,
        /// A new sync secret, sealed to each remaining device, by device id.
        sync: BTreeMap<String, String>,
    },
    Rekey {
        sync: BTreeMap<String, String>,
    },
}

/// An account event as it travels.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AccountWire {
    pub key: String,
    pub payload: String,
    pub sig: String,
}

#[derive(Clone, Debug)]
pub struct AccountEvent {
    pub id: String,
    pub body: AccountBody,
    pub parents: Vec<String>,
    pub ts: i64,
    pub wire: AccountWire,
}

fn account_event_id(wire: &AccountWire) -> String {
    hash_id(&format!("{}{}", wire.key, wire.payload), 22)
}

impl Account {
    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    /// Whether any of these events is new to this account.
    pub fn has_new(&self, wires: &[AccountWire]) -> bool {
        wires.iter().take(MAX_EVENTS).any(|w| !self.events.contains_key(&account_event_id(w)))
    }
}

fn open_account_event(wire: &AccountWire) -> anyhow::Result<AccountEvent> {
    anyhow::ensure!(wire.payload.len() <= PAYLOAD_MAX, "Malformed account event");
    let value: Value = serde_json::from_str(&wire.payload)?;
    let body: AccountBody = serde_json::from_value(json!({ "type": value["type"], "body": value["body"] }))?;
    let parents: Vec<String> = serde_json::from_value(value["parents"].clone())?;
    anyhow::ensure!(parents.len() <= 16 && parents.iter().all(|p| is_id(p)), "Malformed account event");
    anyhow::ensure!(matches!(body, AccountBody::Create { .. }) == parents.is_empty(), "Malformed account event");
    let valid = match &body {
        AccountBody::Create { device, .. } | AccountBody::Add { device, .. } => {
            device.name.chars().count() <= DEVICE_NAME_MAX && !device.key.is_empty() && !device.boxes.is_empty()
        }
        AccountBody::Remove { device, upto, sync } => is_id(device) && upto.len() <= 2000 && sync.len() <= 64,
        AccountBody::Rekey { sync } => sync.len() <= 64 && !sync.is_empty(),
    };
    anyhow::ensure!(valid, "Malformed account event");
    anyhow::ensure!(verify(&wire.key, "account", &wire.sig, &wire.payload), "Bad signature");
    Ok(AccountEvent {
        id: account_event_id(wire),
        body,
        parents,
        ts: value["ts"].as_i64().unwrap_or(0),
        wire: wire.clone(),
    })
}

fn sign_account_event(signer: &Signer, body: &AccountBody, parents: Vec<String>) -> anyhow::Result<AccountWire> {
    let mut value = serde_json::to_value(body)?;
    let object = value.as_object_mut().expect("a body is an object");
    object.insert("parents".into(), json!(parents));
    object.insert("ts".into(), json!(now_ms()));
    let payload = serde_json::to_string(&value)?;
    Ok(AccountWire { key: signer.public_key.clone(), sig: signer.sign("account", &payload), payload })
}

/// One of an account's devices, as its log says.
#[derive(Clone, Debug, PartialEq)]
pub struct DeviceInfo {
    pub id: String,
    pub public: PublicDevice,
    /// If removed: how far its events still count, by upto_tag.
    pub removed: Option<BTreeMap<String, u64>>,
}

impl DeviceInfo {
    /// Whether this device's event number `seq` in `server` still counts.
    pub fn counts(&self, server_id: &str, seq: u64) -> bool {
        match &self.removed {
            None => true,
            Some(upto) => upto.get(&upto_tag(server_id, &self.id)).is_some_and(|last| seq <= *last),
        }
    }
}

/// An account's log, and what it says now.
#[derive(Clone, Debug, Default)]
pub struct Account {
    pub user_id: String,
    pub recovery: String,
    events: IndexMap<String, AccountEvent>,
    /// device id -> device, for every device ever validly added.
    pub devices: BTreeMap<String, DeviceInfo>,
    /// Ids of the events that count.
    valid: HashSet<String>,
}

impl Account {
    /// Builds an account from its events, which may come in any order and from anyone. Events
    /// that don't belong are dropped. None if there's no valid `create` for this user id.
    pub fn from_wires(user_id: &str, wires: &[AccountWire]) -> Option<Self> {
        let mut account = Account { user_id: user_id.to_string(), ..Default::default() };
        account.merge(wires);
        (!account.recovery.is_empty()).then_some(account)
    }

    /// Takes in more events. Returns whether anything changed.
    pub fn merge(&mut self, wires: &[AccountWire]) -> bool {
        let mut added = false;
        for wire in wires.iter().take(MAX_EVENTS) {
            if self.events.len() >= MAX_EVENTS {
                break;
            }
            // Known ones are skipped before their signature is checked: every hello and every
            // 'accounts' message brings whole accounts, nearly always already known.
            if self.events.contains_key(&account_event_id(wire)) {
                continue;
            }
            let Ok(event) = open_account_event(wire) else {
                continue;
            };
            if matches!(event.body, AccountBody::Create { .. }) && event.id != self.user_id {
                continue;
            }
            self.events.insert(event.id.clone(), event);
            added = true;
        }
        if added {
            self.evaluate();
        }
        added
    }

    pub fn wires(&self) -> Vec<AccountWire> {
        self.events.values().map(|e| e.wire.clone()).collect()
    }

    /// Ids of the events no other event names as a parent: what a new event builds on.
    fn heads(&self) -> Vec<String> {
        let named: HashSet<&String> = self.events.values().flat_map(|e| e.parents.iter()).collect();
        let mut heads: Vec<String> = self.events.keys().filter(|id| !named.contains(id) && self.valid.contains(*id)).cloned().collect();
        heads.sort();
        heads.truncate(16);
        heads
    }

    /// Every event before each event, following parents.
    fn ancestors(&self) -> HashMap<String, HashSet<String>> {
        let mut out: HashMap<String, HashSet<String>> = HashMap::new();
        fn walk(
            id: &str,
            events: &IndexMap<String, AccountEvent>,
            out: &mut HashMap<String, HashSet<String>>,
            depth: usize,
        ) -> Option<HashSet<String>> {
            if let Some(known) = out.get(id) {
                return Some(known.clone());
            }
            let event = events.get(id)?;
            if depth > MAX_EVENTS {
                return None;
            }
            let mut all = HashSet::new();
            for parent in &event.parents {
                let above = walk(parent, events, out, depth + 1)?;
                all.extend(above);
                all.insert(parent.clone());
            }
            out.insert(id.to_string(), all.clone());
            Some(all)
        }
        for id in self.events.keys() {
            walk(id, &self.events, &mut out, 0);
        }
        out
    }

    fn signer_device(&self, event: &AccountEvent) -> Option<String> {
        (event.wire.key != self.recovery).then(|| device_id(&event.wire.key))
    }

    /// Works out which events count and what devices there are.
    fn evaluate(&mut self) {
        let Some(create) = self.events.get(&self.user_id).cloned() else {
            return;
        };
        let AccountBody::Create { recovery, device, .. } = &create.body else {
            return;
        };
        if create.wire.key != device.key {
            return; // the first device signs the account into being
        }
        self.recovery = recovery.clone();
        let ancestors = self.ancestors();
        // Only events whose every ancestor is here can be placed.
        let placed: Vec<String> = self.events.keys().filter(|id| ancestors.contains_key(*id)).cloned().collect();
        let adds_of = |event: &AccountEvent| -> Option<String> {
            match &event.body {
                AccountBody::Create { device, .. } | AccountBody::Add { device, .. } => Some(device_id(&device.key)),
                _ => None,
            }
        };
        let mut valid: HashSet<String> = placed.iter().cloned().collect();
        for _ in 0..12 {
            // device id -> ids of valid events that add it
            let mut added: HashMap<String, Vec<String>> = HashMap::new();
            for id in &valid {
                if let Some(device) = adds_of(&self.events[id]) {
                    added.entry(device).or_default().push(id.clone());
                }
            }
            // Removals that count, and whether each is by the recovery key.
            let removals: Vec<(&AccountEvent, String, bool)> = valid
                .iter()
                .map(|id| &self.events[id])
                .filter_map(|e| match &e.body {
                    AccountBody::Remove { device, .. } => Some((e, device.clone(), e.wire.key == self.recovery)),
                    _ => None,
                })
                .collect();
            let next: HashSet<String> = placed
                .iter()
                .filter(|id| {
                    let event = &self.events[*id];
                    let before = &ancestors[*id];
                    let Some(signer) = self.signer_device(event) else {
                        return true; // the recovery key
                    };
                    let is_create = **id == self.user_id;
                    let signed_by_added = is_create || added.get(&signer).is_some_and(|adds| adds.iter().any(|a| before.contains(a)));
                    if !signed_by_added {
                        return false;
                    }
                    let is_removal = matches!(event.body, AccountBody::Remove { .. });
                    !removals.iter().any(|(removal, device, by_recovery)| {
                        *device == signer && removal.id != **id && !ancestors[&removal.id].contains(*id) && (*by_recovery || !is_removal)
                    })
                })
                .cloned()
                .collect();
            if next == valid {
                break;
            }
            valid = next;
        }
        let mut devices: BTreeMap<String, DeviceInfo> = BTreeMap::new();
        for id in &placed {
            if !valid.contains(id) {
                continue;
            }
            if let AccountBody::Create { device, .. } | AccountBody::Add { device, .. } = &self.events[id].body {
                let id = device_id(&device.key);
                devices.entry(id.clone()).or_insert(DeviceInfo { id, public: device.clone(), removed: None });
            }
        }
        for id in &placed {
            if !valid.contains(id) {
                continue;
            }
            if let AccountBody::Remove { device, upto, .. } = &self.events[id].body {
                if let Some(info) = devices.get_mut(device) {
                    let removed = info.removed.get_or_insert_with(BTreeMap::new);
                    // Of several removals, the most generous: honest devices' events aren't lost.
                    for (tag, last) in upto {
                        let entry = removed.entry(tag.clone()).or_insert(*last);
                        *entry = (*entry).max(*last);
                    }
                }
            }
        }
        self.devices = devices;
        self.valid = valid;
    }

    pub fn device(&self, id: &str) -> Option<&DeviceInfo> {
        self.devices.get(id)
    }

    /// The device that signs with this key, if it was ever validly added.
    pub fn device_by_key(&self, key: &str) -> Option<&DeviceInfo> {
        self.devices.get(&device_id(key))
    }

    pub fn current_devices(&self) -> impl Iterator<Item = &DeviceInfo> {
        self.devices.values().filter(|d| d.removed.is_none())
    }

    pub fn is_current(&self, device: &str) -> bool {
        self.devices.get(device).is_some_and(|d| d.removed.is_none())
    }

    /* ---------- The secret of the room where this account's devices meet ---------- */

    /// The event whose sync secret is current: of the latest events that make one, the one with
    /// the smallest id, so every device picks the same.
    fn sync_source(&self) -> Option<&AccountEvent> {
        let ancestors = self.ancestors();
        let makers: Vec<&AccountEvent> = self
            .events
            .values()
            .filter(|e| self.valid.contains(&e.id))
            .filter(|e| matches!(e.body, AccountBody::Create { .. } | AccountBody::Remove { .. } | AccountBody::Rekey { .. }))
            .collect();
        makers
            .iter()
            .filter(|e| !makers.iter().any(|other| other.id != e.id && ancestors.get(&other.id).is_some_and(|a| a.contains(&e.id))))
            .min_by(|a, b| a.id.cmp(&b.id))
            .copied()
    }

    /// The sealed sync secret for one device, if it has one for the current source.
    fn sync_box(&self, device: &str) -> Option<String> {
        let source = self.sync_source()?;
        let own = match &source.body {
            AccountBody::Create { device: first, sync, .. } if device_id(&first.key) == device => Some(sync.clone()),
            AccountBody::Remove { sync, .. } | AccountBody::Rekey { sync } => sync.get(device).cloned(),
            _ => None,
        };
        own.or_else(|| {
            self.events.values().filter(|e| self.valid.contains(&e.id)).find_map(|e| match &e.body {
                AccountBody::Add { device: added, sync, sync_of } if *sync_of == source.id && device_id(&added.key) == device => {
                    Some(sync.clone())
                }
                _ => None,
            })
        })
    }

    /// The current sync secret, opened with this device's key.
    pub fn sync_secret(&self, me: &Device) -> Option<Vec<u8>> {
        let sealed = self.sync_box(&me.id)?;
        me.boxes.open(&sealed, &format!("sync|{}", self.user_id))
    }

    /// Whether a current device has no way to open the current sync secret, so it needs a rekey.
    pub fn needs_rekey(&self) -> bool {
        self.current_devices().any(|d| self.sync_box(&d.id).is_none())
    }

    /* ---------- Making events ---------- */

    fn sign(&mut self, signer: &Signer, body: AccountBody) -> anyhow::Result<AccountWire> {
        let wire = sign_account_event(signer, &body, self.heads())?;
        self.merge(std::slice::from_ref(&wire));
        let id = hash_id(&format!("{}{}", wire.key, wire.payload), 22);
        anyhow::ensure!(self.valid.contains(&id), "That change didn't count.");
        Ok(wire)
    }

    fn sync_boxes(&self, secret: &[u8], except: Option<&str>) -> BTreeMap<String, String> {
        let context = format!("sync|{}", self.user_id);
        self.current_devices()
            .filter(|d| Some(d.id.as_str()) != except)
            .filter_map(|d| Some((d.id.clone(), seal_to(&d.public.boxes, secret, &context)?)))
            .collect()
    }

    /// A new account with this device as its first, and its recovery code.
    pub fn create(device: &Device, name: &str) -> anyhow::Result<(Account, Recovery)> {
        let recovery = Recovery::create();
        let secret = random_bytes(32);
        let nonce = crate::core::bytes::random_id(22);
        // The user id is this event's id, unknown until it's signed, so the first sync secret is
        // sealed under a context naming the device instead (see `my_sync_secret`).
        let sealed = seal_to(&device.boxes.public_key, &secret, &format!("sync|first|{}", device.id))
            .ok_or_else(|| anyhow::anyhow!("Couldn't seal the sync secret"))?;
        let body =
            AccountBody::Create { recovery: recovery.signer().public_key, device: device.public(name), sync: sealed, nonce };
        let wire = sign_account_event(&device.sign, &body, vec![])?;
        let user_id = hash_id(&format!("{}{}", wire.key, wire.payload), 22);
        let account = Account::from_wires(&user_id, &[wire]).ok_or_else(|| anyhow::anyhow!("Couldn't make the account"))?;
        Ok((account, recovery))
    }

    /// Signs a new device in, from a current device or with the recovery key.
    pub fn add_device(&mut self, signer: &Signer, sync_secret: &[u8], device: PublicDevice) -> anyhow::Result<AccountWire> {
        let source = self.sync_source().map(|e| e.id.clone()).ok_or_else(|| anyhow::anyhow!("This account has no sync secret"))?;
        let sync = seal_to(&device.boxes, sync_secret, &format!("sync|{}", self.user_id))
            .ok_or_else(|| anyhow::anyhow!("That device's key isn't usable"))?;
        self.sign(signer, AccountBody::Add { device, sync, sync_of: source })
    }

    /// Removes a device. `upto` says how far its events in each server still count. The other
    /// devices get a new sync secret, so the removed one can't find them any more.
    pub fn remove_device(&mut self, signer: &Signer, device: &str, upto: BTreeMap<String, u64>) -> anyhow::Result<AccountWire> {
        let secret = random_bytes(32);
        let sync = self.sync_boxes(&secret, Some(device));
        self.sign(signer, AccountBody::Remove { device: device.to_string(), upto, sync })
    }

    /// A new sync secret for every current device.
    pub fn rekey(&mut self, signer: &Signer) -> anyhow::Result<AccountWire> {
        let secret = random_bytes(32);
        let sync = self.sync_boxes(&secret, None);
        self.sign(signer, AccountBody::Rekey { sync })
    }
}

/// Opens the first sync secret, which is sealed before the user id exists.
pub fn first_sync_secret(account: &Account, me: &Device) -> Option<Vec<u8>> {
    let create = account.events.get(&account.user_id)?;
    match &create.body {
        AccountBody::Create { device, sync, .. } if device_id(&device.key) == me.id => {
            me.boxes.open(sync, &format!("sync|first|{}", me.id))
        }
        _ => None,
    }
}

impl Account {
    /// This device's current sync secret, whichever way it was sealed.
    pub fn my_sync_secret(&self, me: &Device) -> Option<Vec<u8>> {
        let source = self.sync_source()?;
        if source.id == self.user_id {
            if let Some(secret) = first_sync_secret(self, me) {
                return Some(secret);
            }
        }
        self.sync_secret(me)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rebuilt(account: &Account) -> Account {
        let mut wires = account.wires();
        wires.reverse();
        Account::from_wires(&account.user_id, &wires).unwrap()
    }

    #[test]
    fn recovery_codes_round_trip() {
        let recovery = Recovery::create();
        let code = recovery.code();
        assert_eq!(code.len(), 39);
        let parsed = Recovery::parse(&code.to_lowercase().replace('-', " ")).unwrap();
        assert_eq!(parsed.signer().public_key, recovery.signer().public_key);
        assert!(Recovery::parse("ABCD").is_none());
    }

    #[test]
    fn devices_are_added_and_removed() {
        let first = Device::create();
        let (mut account, recovery) = Account::create(&first, "Laptop").unwrap();
        assert_eq!(account.current_devices().count(), 1);
        let secret = account.my_sync_secret(&first).unwrap();

        let second = Device::create();
        account.add_device(&first.sign, &secret, second.public("Phone")).unwrap();
        assert!(account.is_current(&second.id));
        assert_eq!(account.my_sync_secret(&second).as_deref(), Some(secret.as_slice()));

        // Arrival order doesn't matter.
        let again = rebuilt(&account);
        assert!(again.is_current(&second.id));

        let mut upto = BTreeMap::new();
        upto.insert(upto_tag("server", &second.id), 7);
        account.remove_device(&first.sign, &second.id, upto).unwrap();
        let removed = account.device(&second.id).unwrap();
        assert!(removed.removed.is_some());
        assert!(removed.counts("server", 7));
        assert!(!removed.counts("server", 8));
        assert!(!removed.counts("other", 1));
        // The removed device can't open the new sync secret; the first can.
        assert!(account.my_sync_secret(&second).is_none());
        assert!(account.my_sync_secret(&first).is_some());
        assert_ne!(account.my_sync_secret(&first).unwrap(), secret);

        // The recovery key adds a device after the first is lost.
        let third = Device::create();
        let mut upto = BTreeMap::new();
        upto.insert(upto_tag("server", &first.id), 3);
        account.remove_device(&recovery.signer(), &first.id, upto).unwrap();
        assert_eq!(account.current_devices().count(), 0);
        account.rekey(&recovery.signer()).ok();
        account.add_device(&recovery.signer(), &random_bytes(32), third.public("New")).unwrap();
        assert!(account.is_current(&third.id));
    }

    #[test]
    fn a_removed_device_cannot_add_devices_afterwards() {
        let first = Device::create();
        let (mut account, _) = Account::create(&first, "Laptop").unwrap();
        let secret = account.my_sync_secret(&first).unwrap();
        let stolen = Device::create();
        account.add_device(&first.sign, &secret, stolen.public("Stolen")).unwrap();
        // The thief's copy of the log, before the removal.
        let mut thiefs = rebuilt(&account);
        account.remove_device(&first.sign, &stolen.id, BTreeMap::new()).unwrap();
        // The thief adds a device of their own, not having seen the removal.
        let theirs = Device::create();
        let sneaky = thiefs.add_device(&stolen.sign, &secret, theirs.public("Mine")).unwrap();
        account.merge(&[sneaky]);
        assert!(account.device(&theirs.id).is_none());
        assert!(!account.is_current(&stolen.id));
    }

    #[test]
    fn the_recovery_key_undoes_a_thiefs_removals() {
        let first = Device::create();
        let (mut account, recovery) = Account::create(&first, "Laptop").unwrap();
        let secret = account.my_sync_secret(&first).unwrap();
        let stolen = Device::create();
        account.add_device(&first.sign, &secret, stolen.public("Stolen")).unwrap();
        let mut thiefs = rebuilt(&account);
        // The thief removes the real device; the owner removes the stolen one with the recovery key.
        let lockout = thiefs.remove_device(&stolen.sign, &first.id, BTreeMap::new()).unwrap();
        account.remove_device(&recovery.signer(), &stolen.id, BTreeMap::new()).unwrap();
        account.merge(&[lockout]);
        assert!(account.is_current(&first.id));
        assert!(!account.is_current(&stolen.id));
    }

    #[test]
    fn strangers_cannot_add_to_an_account() {
        let first = Device::create();
        let (mut account, _) = Account::create(&first, "Laptop").unwrap();
        let stranger = Device::create();
        let (mut other, _) = Account::create(&stranger, "Other").unwrap();
        let secret = other.my_sync_secret(&stranger).unwrap();
        // An event signed by a key the account never added doesn't count.
        let mut forged = rebuilt(&account);
        let wire = sign_account_event(
            &stranger.sign,
            &AccountBody::Add { device: Device::create().public("x"), sync: String::new(), sync_of: account.user_id.clone() },
            vec![account.user_id.clone()],
        )
        .unwrap();
        forged.merge(&[wire.clone()]);
        account.merge(&[wire]);
        assert_eq!(account.current_devices().count(), 1);
        let _ = other.add_device(&stranger.sign, &secret, Device::create().public("y"));
    }
}
