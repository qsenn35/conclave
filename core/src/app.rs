//! Everything the interface shows and does, without the interface: the account and this device,
//! the servers and their links, settings, and what has been read.
//!
//! Stored here: `device` (this device's keys), `account` (the account's log), `data` (profile and
//! servers, shared with the account's other devices), `backup-key`, `reads`, `settings`,
//! `verified`, and for each server: `server-<id>` (its details), `server-<id>-accounts`, and
//! `server-<id>-events-<n>`, its events `CHUNK` at a time in the order they were taken in, so
//! saving a new message rewrites only the last chunk.

use crate::core::account::{Account, AccountWire, Device, Recovery, SavedDevice};
use crate::core::bytes::{b64, now_ms, random_id, sha256, unb64};
use crate::core::crypto::{open, seal};
use crate::core::events::{Channel, ChannelKind, Ev, Profile, Wire, is_profile};
use crate::core::identity::Identity;
use crate::core::invite::server_of;
use crate::core::server::{News, SavedServer, Server, VoiceStatus};
use crate::core::settings::Settings;
use crate::core::storage::Storage;
use crate::devices::{AccountData, DeviceSync, Link, ServerChange, SyncMsg, Welcome, merge_data};
use crate::net::{NetEvent, Room};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

/// Servers are saved at most this often.
const SAVE_EVERY: i64 = 1_000;
/// Events per saved chunk.
const CHUNK: usize = 100;
/// Replaced and deleted events stay in what's saved until there are this many; then everything
/// is written afresh.
const COMPACT_AFTER: usize = 500;
/// How often each server's content keys are checked.
const MAINTAIN_EVERY: i64 = 3_000;
const BACKUP_APP: &str = "conclave";
const BACKUP_VERSION: u32 = 2;

/// What's in a backup: everything but this device's keys, sealed with a key from the recovery
/// code, so the file alone gives nothing away and restoring it needs the code.
#[derive(Serialize, Deserialize)]
struct Backup {
    app: String,
    version: u32,
    user: String,
    sealed: String,
}

#[derive(Serialize, Deserialize)]
struct BackupContents {
    account: Vec<AccountWire>,
    data: AccountData,
}

#[derive(Serialize, Deserialize)]
struct SavedAccount {
    user: String,
    events: Vec<AccountWire>,
}

pub struct Joined {
    pub server: Server,
    room: Option<Room>,
    saved_at: i64,
    maintained_at: i64,
    /// How the server's events are saved now; none until they're saved in chunks.
    saved: Option<SavedChunks>,
}

struct SavedChunks {
    chunks: usize,
    /// What the last chunk holds, to add to.
    last: Vec<Wire>,
    /// The server's `accounts_mark` when its accounts were last saved.
    accounts: usize,
}

fn details_key(id: &str) -> String {
    format!("server-{id}")
}

fn accounts_key(id: &str) -> String {
    format!("server-{id}-accounts")
}

/// Saved data as JSON. What is saved is plain data, which always converts.
fn json<T: Serialize + ?Sized>(value: &T) -> String {
    serde_json::to_string(value).expect("plain data")
}

fn chunk_key(id: &str, n: usize) -> String {
    format!("server-{id}-events-{n}")
}

impl Joined {
    pub fn online(&self) -> bool {
        self.room.as_ref().is_some_and(|r| r.is_connected())
    }
}

/// Something to show the person briefly.
pub enum Notice {
    Info(String),
    Message { server: String, author: String, text: String },
}

/// What the page does with the media tracks of each link, by the page's link id. Sound and
/// screens never pass through here: the browser sends and plays them itself.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Media {
    /// While we're in a voice channel: whether we're muted, and the links to everyone in it.
    pub call: Option<Call>,
    /// The links our shared screen goes to: the people in the channel watching it.
    pub watchers: Vec<u64>,
    /// The link whose screen we show.
    pub watching: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Call {
    pub muted: bool,
    pub peers: Vec<CallPeer>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CallPeer {
    pub link: u64,
    pub user: String,
}

/// The number two people compare to know they have each other's real accounts: from both user
/// ids, the same on both sides, as six groups of five digits.
pub fn safety_number(a: &str, b: &str) -> String {
    let (first, second) = if a < b { (a, b) } else { (b, a) };
    let hash = sha256(&format!("conclave/safety|{first}|{second}"));
    hash.chunks(5)
        .take(6)
        .map(|c| {
            let n = c.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64) % 100_000;
            format!("{n:05}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub struct AppModel {
    pub storage: Storage,
    pub settings: Settings,
    pub identity: Option<Rc<Identity>>,
    pub data: AccountData,
    /// The key backups are sealed with, from the recovery code.
    backup_key: Option<[u8; 32]>,
    /// A new account's recovery code, until the person says they've saved it.
    pub recovery_code: Option<String>,
    /// People this person has checked safety numbers with.
    pub verified: BTreeSet<String>,
    /// channel id -> time of the last message seen
    pub reads: HashMap<String, i64>,
    pub servers: Vec<Joined>,
    /// Index into `servers`.
    pub selected: Option<usize>,
    pub channel_id: Option<String>,
    /// Server index and channel id of the voice channel we're in.
    pub voice: Option<(usize, String)>,
    /// What the page should do with each link's sound and video.
    pub media: Media,
    pub notices: Vec<Notice>,
    reads_dirty: bool,
    /// Signing in on another device, from either end.
    pub link: Option<Link>,
    /// Keeps this account's other devices in step.
    sync: Option<DeviceSync>,
    rekeyed_at: i64,
    /// Goes up whenever something here may have changed, so views know when to look again.
    pub revision: u64,
}

impl AppModel {
    pub fn open(mut storage: Storage) -> Self {
        // Profiles from before accounts had devices can't carry over: start afresh.
        if storage.get("identity").is_some() {
            log::warn!("[app] this device's profile is from an older version, and is being replaced");
            storage.clear();
        }
        let settings = Settings::read(storage.get("settings").as_deref());
        let device = storage.get("device").and_then(|t| serde_json::from_str::<SavedDevice>(&t).ok()).and_then(|s| Device::load(&s).ok());
        let account = storage
            .get("account")
            .and_then(|t| serde_json::from_str::<SavedAccount>(&t).ok())
            .and_then(|s| Account::from_wires(&s.user, &s.events));
        let identity = device.zip(account).map(|(device, account)| Rc::new(Identity::new(device, account)));
        let data = storage.get("data").and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        let reads = storage.get("reads").and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        let verified = storage.get("verified").and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        let backup_key = storage.get("backup-key").and_then(|t| unb64(&t).ok()).and_then(|k| k.try_into().ok());
        let recovery_code = storage.get("recovery-pending");
        let mut app = Self {
            storage,
            settings,
            identity,
            data,
            backup_key,
            recovery_code,
            verified,
            reads,
            servers: vec![],
            selected: None,
            channel_id: None,
            voice: None,
            media: Media::default(),
            notices: vec![],
            reads_dirty: false,
            link: None,
            sync: None,
            rekeyed_at: 0,
            revision: 0,
        };
        if app.has_profile() {
            app.start();
        }
        app
    }

    pub fn has_profile(&self) -> bool {
        self.identity.is_some() && self.data.profile.is_some()
    }

    pub fn profile(&self) -> Profile {
        self.data.profile.clone().unwrap_or(Profile { name: "You".into(), bio: String::new() })
    }

    pub fn user_id(&self) -> String {
        self.identity.as_ref().map(|i| i.user_id.clone()).unwrap_or_default()
    }

    fn start(&mut self) {
        self.restart_sync();
        for invite in self.data.servers.clone() {
            self.open_server(invite);
        }
        if !self.servers.is_empty() {
            self.select(Some(0), None);
        }
    }

    /// (Re)joins the room of this account's devices, under the current sync secret.
    fn restart_sync(&mut self) {
        let Some(identity) = &self.identity else { return };
        let secret = identity.account.borrow().my_sync_secret(&identity.device);
        match secret {
            Some(secret) if self.sync.as_ref().is_none_or(|s| s.secret() != secret.as_slice()) => {
                self.sync = Some(DeviceSync::start(&secret, &self.settings));
            }
            Some(_) => {}
            None => self.sync = None,
        }
    }

    fn sync_msg(&self) -> SyncMsg {
        let account = self.identity.as_ref().map(|i| i.account.borrow().wires()).unwrap_or_default();
        SyncMsg { account, data: self.data.clone() }
    }

    fn save_identity(&mut self) {
        let Some(identity) = self.identity.clone() else { return };
        let saved = SavedAccount { user: identity.user_id.clone(), events: identity.account.borrow().wires() };
        if let Ok(json) = serde_json::to_string(&saved) {
            self.storage.set("account", &json);
        }
    }

    fn save_data(&mut self) {
        if let Ok(json) = serde_json::to_string(&self.data) {
            self.storage.set("data", &json);
        }
        let msg = self.sync_msg();
        if let Some(sync) = &mut self.sync {
            sync.announce(&msg);
        }
    }

    pub fn change_settings(&mut self, change: impl FnOnce(&mut Settings)) {
        let before = self.settings.clone();
        change(&mut self.settings);
        self.settings = Settings::read(serde_json::to_string(&self.settings).ok().as_deref());
        if let Ok(json) = serde_json::to_string(&self.settings) {
            self.storage.set("settings", &json);
        }
        // New connection settings apply to rooms from now on.
        if before.trackers != self.settings.trackers || before.stun != self.settings.stun || before.relay != self.settings.relay {
            for joined in &mut self.servers {
                joined.room = Some(Room::open(&joined.server.id, &self.settings));
            }
            self.sync = None;
            self.restart_sync();
        }
    }

    /* ---------- Account and profile ---------- */

    fn set_identity(&mut self, device: Device, account: Account) {
        if let Ok(json) = serde_json::to_string(&device.saved()) {
            self.storage.set("device", &json);
        }
        self.identity = Some(Rc::new(Identity::new(device, account)));
        self.save_identity();
    }

    fn set_backup_key(&mut self, key: [u8; 32]) {
        self.storage.set("backup-key", &b64(&key));
        self.backup_key = Some(key);
    }

    /// A new account, with this device as its first. Its recovery code is shown until the
    /// person confirms they've saved it.
    pub fn create_profile(&mut self, profile: Profile, device_name: &str) -> anyhow::Result<()> {
        anyhow::ensure!(is_profile(&profile), "That name doesn't work.");
        let device = Device::create();
        let (account, recovery) = Account::create(&device, device_name.trim())?;
        self.set_identity(device, account);
        self.set_backup_key(recovery.backup_key());
        let code = recovery.code();
        self.storage.set("recovery-pending", &code);
        self.recovery_code = Some(code);
        self.data.profile = Some(profile);
        self.data.profile_clock = self.data.next_clock();
        self.save_data();
        self.start();
        Ok(())
    }

    /// The person saved their recovery code: stop showing it, and forget it here.
    pub fn saved_recovery(&mut self) {
        self.recovery_code = None;
        self.storage.remove("recovery-pending");
    }

    pub fn update_profile(&mut self, profile: Profile) {
        self.data.profile = Some(profile.clone());
        self.data.profile_clock = self.data.next_clock();
        self.save_data();
        for joined in &mut self.servers {
            let _ = joined.server.set_profile(&profile);
        }
    }

    /// The account's log and data, sealed with the key from the recovery code.
    pub fn backup(&self) -> anyhow::Result<String> {
        let identity = self.identity.as_ref().ok_or_else(|| anyhow::anyhow!("There's no profile to back up."))?;
        let key = self.backup_key.ok_or_else(|| anyhow::anyhow!("This device can't make backups."))?;
        let contents = BackupContents { account: identity.account.borrow().wires(), data: self.data.clone() };
        let sealed = seal(&key, &serde_json::to_vec(&contents)?, &format!("backup|{}", identity.user_id));
        let backup = Backup { app: BACKUP_APP.into(), version: BACKUP_VERSION, user: identity.user_id.clone(), sealed };
        Ok(serde_json::to_string(&backup)?)
    }

    /// Restores a backup with its recovery code: this device is signed in to the account with
    /// the recovery key, so it works without any other device.
    pub fn restore(&mut self, text: &str, code: &str, device_name: &str) -> anyhow::Result<()> {
        let backup: Backup = serde_json::from_str(text.trim()).map_err(|_| anyhow::anyhow!("That isn't a Conclave backup."))?;
        anyhow::ensure!(backup.app == BACKUP_APP && backup.version == BACKUP_VERSION, "That isn't a Conclave backup.");
        let recovery = Recovery::parse(code).ok_or_else(|| anyhow::anyhow!("That isn't a recovery code."))?;
        let opened = open(&recovery.backup_key(), &backup.sealed, &format!("backup|{}", backup.user))
            .ok_or_else(|| anyhow::anyhow!("That recovery code doesn't open this backup."))?;
        let contents: BackupContents = serde_json::from_slice(&opened)?;
        let mut account =
            Account::from_wires(&backup.user, &contents.account).ok_or_else(|| anyhow::anyhow!("The backup's account doesn't check out."))?;
        anyhow::ensure!(account.recovery == recovery.signer().public_key, "That recovery code isn't this account's.");
        anyhow::ensure!(contents.data.profile.as_ref().is_some_and(is_profile), "That backup has no profile.");
        let device = Device::create();
        let signer = recovery.signer();
        account.add_device(&signer, &crate::core::bytes::random_bytes(32), device.public(device_name.trim()))?;
        // A new sync secret that this device can open too, so the account's devices meet again.
        account.rekey(&signer)?;
        self.set_identity(device, account);
        self.set_backup_key(recovery.backup_key());
        self.data = contents.data;
        self.save_data();
        self.start();
        Ok(())
    }

    /// Removes everything from this device and starts over.
    pub fn sign_out(&mut self) {
        self.servers.clear();
        self.storage.clear();
        let storage = std::mem::take(&mut self.storage);
        *self = AppModel::open(storage);
    }

    /* ---------- This account's devices ---------- */

    /// Signs another of this account's devices out. Its messages up to now still count; anything
    /// it signs from now on doesn't, and it can no longer find the other devices.
    pub fn remove_device(&mut self, device: &str) -> anyhow::Result<()> {
        let identity = self.identity.clone().ok_or_else(|| anyhow::anyhow!("There's no profile."))?;
        anyhow::ensure!(device != identity.device.id, "To remove this device, sign out.");
        let upto: BTreeMap<String, u64> = self.servers.iter().filter_map(|j| j.server.upto_for(device)).collect();
        identity.account.borrow_mut().remove_device(&identity.device.sign, device, upto)?;
        self.account_changed();
        Ok(())
    }

    /// Our account's log changed: save it, and tell every server and other device.
    fn account_changed(&mut self) {
        self.save_identity();
        for joined in &mut self.servers {
            joined.server.account_changed();
        }
        let msg = self.sync_msg();
        if let Some(sync) = &mut self.sync {
            sync.announce(&msg);
        }
        self.restart_sync();
        let msg = self.sync_msg();
        if let Some(sync) = &mut self.sync {
            sync.announce(&msg);
        }
    }

    /// Takes in our account's events from wherever they came: another device, or a server.
    /// Returns whether that changed anything.
    fn merge_own_account(&mut self, wires: &[AccountWire]) -> bool {
        let Some(identity) = self.identity.clone() else { return false };
        if !identity.account.borrow_mut().merge(wires) {
            return false;
        }
        if !identity.account.borrow().is_current(&identity.device.id) {
            self.notices.push(Notice::Info("This device was signed out from another of your devices.".into()));
            self.sign_out();
            return true;
        }
        self.account_changed();
        true
    }

    /* ---------- Other devices ---------- */

    /// On this signed-in device: a new code for another device to scan.
    pub fn show_link(&mut self) {
        self.link = Some(Link::show(&self.settings));
    }

    /// On a new device: answer a code from a signed-in one.
    pub fn answer_link(&mut self, secret: String, device_name: &str) {
        self.link = Some(Link::answer(secret, device_name.trim(), &self.settings));
    }

    /// The numbers matched: sign the new device in, and send it the account.
    pub fn approve_link(&mut self) -> anyhow::Result<()> {
        let identity = self.identity.clone().ok_or_else(|| anyhow::anyhow!("There's no profile."))?;
        let device = self.link.as_ref().and_then(|l| l.new_device()).ok_or_else(|| anyhow::anyhow!("No device is waiting."))?;
        let secret = identity.account.borrow().my_sync_secret(&identity.device).ok_or_else(|| anyhow::anyhow!("This device isn't in step with your others yet."))?;
        identity.account.borrow_mut().add_device(&identity.device.sign, &secret, device)?;
        self.account_changed();
        let welcome = Welcome {
            user: identity.user_id.clone(),
            account: identity.account.borrow().wires(),
            data: self.data.clone(),
            backup_key: self.backup_key.map(|k| b64(&k)),
        };
        if let Some(link) = &mut self.link {
            link.approve(welcome);
        }
        Ok(())
    }

    /// The person agreed to use the account that arrived.
    pub fn accept_link(&mut self) -> anyhow::Result<()> {
        let (device, welcome) = self.link.as_mut().and_then(|l| l.take_offer()).ok_or_else(|| anyhow::anyhow!("No profile has arrived."))?;
        let account = Account::from_wires(&welcome.user, &welcome.account).ok_or_else(|| anyhow::anyhow!("The account didn't check out."))?;
        self.set_identity(device, account);
        if let Some(key) = welcome.backup_key.as_deref().and_then(|k| unb64(k).ok()).and_then(|k| k.try_into().ok()) {
            self.set_backup_key(key);
        }
        self.data = welcome.data;
        self.save_data();
        self.start();
        if let Some(link) = &mut self.link {
            link.received();
        }
        Ok(())
    }

    pub fn decline_link(&mut self) {
        if let Some(link) = &mut self.link {
            link.decline();
        }
    }

    pub fn cancel_link(&mut self) {
        self.link = None;
    }

    /// Takes in what another device of this account sent.
    fn apply_sync(&mut self, theirs: &SyncMsg) {
        self.merge_own_account(&theirs.account);
        if self.identity.is_none() {
            return;
        }
        let merged = merge_data(&self.data, &theirs.data);
        if merged == self.data {
            return;
        }
        let profile_changed = merged.profile != self.data.profile;
        // Servers left on the other device.
        let mut i = 0;
        while i < self.servers.len() {
            let id = self.servers[i].server.id.clone();
            if merged.servers.iter().any(|s| server_of(s) == id) {
                i += 1;
            } else {
                self.remove_server(i);
            }
        }
        self.data = merged;
        for invite in self.data.servers.clone() {
            self.open_server(invite);
        }
        if profile_changed {
            let profile = self.profile();
            for joined in &mut self.servers {
                let _ = joined.server.set_profile(&profile);
            }
        }
        if let Ok(json) = serde_json::to_string(&self.data) {
            self.storage.set("data", &json);
        }
        if self.selected.is_none() && !self.servers.is_empty() {
            self.select(Some(0), None);
        }
    }

    /// Moves messages for signing in elsewhere and for keeping devices in step.
    fn tick_devices(&mut self) -> bool {
        let mut changed = self.link.as_mut().is_some_and(|l| l.poll());
        let msg = self.sync_msg();
        let arrived = match &mut self.sync {
            Some(sync) => sync.poll(&msg),
            None => vec![],
        };
        for theirs in arrived {
            self.apply_sync(&theirs);
            changed = true;
        }
        // Our account's events, as servers heard them from our other devices.
        let me = self.user_id();
        let heard: Vec<Vec<AccountWire>> =
            self.servers.iter().filter_map(|j| j.server.state.accounts.get(&me)).map(|a| a.wires()).collect();
        for wires in heard {
            changed |= self.merge_own_account(&wires);
        }
        // A device that can't open the current sync secret needs a new one.
        if let Some(identity) = self.identity.clone() {
            let needs = identity.account.borrow().needs_rekey() && identity.account.borrow().my_sync_secret(&identity.device).is_some();
            if needs && now_ms() - self.rekeyed_at > 60_000 {
                self.rekeyed_at = now_ms();
                if identity.account.borrow_mut().rekey(&identity.device.sign).is_ok() {
                    self.account_changed();
                    changed = true;
                }
            }
        }
        changed
    }

    /* ---------- Safety numbers ---------- */

    pub fn safety_number(&self, user: &str) -> String {
        safety_number(&self.user_id(), user)
    }

    pub fn set_verified(&mut self, user: &str, verified: bool) {
        if verified {
            self.verified.insert(user.to_string());
        } else {
            self.verified.remove(user);
        }
        if let Ok(json) = serde_json::to_string(&self.verified) {
            self.storage.set("verified", &json);
        }
    }

    /* ---------- Servers ---------- */

    fn open_server(&mut self, invite: String) -> usize {
        let id = server_of(&invite).to_string();
        if let Some(i) = self.servers.iter().position(|j| j.server.id == id) {
            return i;
        }
        let identity = self.identity.clone().expect("a profile");
        let (saved, last) = self.load_server(&id);
        let chunks = saved.chunks;
        let mut server = Server::open(invite, identity, saved);
        let saved = (chunks > 0).then(|| SavedChunks { chunks, last, accounts: server.accounts_mark() });
        let _ = server.set_profile(&self.profile());
        let room = Some(Room::open(&server.id, &self.settings));
        self.servers.push(Joined { server, room, saved_at: 0, maintained_at: 0, saved });
        self.servers.len() - 1
    }

    /// A server as saved, with what its last chunk of events holds.
    fn load_server(&self, id: &str) -> (SavedServer, Vec<Wire>) {
        let read = |key: &str| self.storage.get(key);
        let mut saved: SavedServer = read(&details_key(id)).and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        let mut last = vec![];
        if saved.chunks > 0 {
            saved.accounts = read(&accounts_key(id)).and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
            for n in 0..saved.chunks {
                let wires: Vec<Wire> = read(&chunk_key(id, n)).and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
                if n == saved.chunks - 1 {
                    last = wires.clone();
                }
                saved.events.extend(wires);
            }
        }
        (saved, last)
    }

    pub fn create_server(&mut self, name: &str) -> anyhow::Result<()> {
        let identity = self.identity.clone().ok_or_else(|| anyhow::anyhow!("There's no profile."))?;
        let mut server = Server::found(name, identity)?;
        server.set_channel(Channel { id: random_id(22), name: "general".into(), kind: ChannelKind::Text, deleted: false })?;
        server.set_channel(Channel { id: random_id(22), name: "Lounge".into(), kind: ChannelKind::Voice, deleted: false })?;
        server.set_profile(&self.profile())?;
        let invite = server.invite.clone();
        let room = Some(Room::open(&server.id, &self.settings));
        self.servers.push(Joined { server, room, saved_at: 0, maintained_at: 0, saved: None });
        let i = self.servers.len() - 1;
        self.save_server(i);
        self.record(&invite, true);
        self.data.servers.push(invite);
        self.save_data();
        self.select(Some(i), None);
        Ok(())
    }

    pub fn join_server(&mut self, invite: String) {
        let i = self.open_server(invite.clone());
        let id = server_of(&invite).to_string();
        if !self.data.servers.iter().any(|s| server_of(s) == id) {
            self.record(&invite, true);
            self.data.servers.push(invite);
            self.save_data();
        }
        self.select(Some(i), None);
    }

    pub fn leave_server(&mut self, index: usize) {
        if let Some(joined) = self.servers.get(index) {
            let invite = joined.server.invite.clone();
            self.record(&invite, false);
        }
        self.remove_server(index);
        self.save_data();
    }

    fn record(&mut self, invite: &str, joined: bool) {
        let clock = self.data.next_clock();
        self.data.changes.insert(invite.to_string(), ServerChange { joined, clock });
    }

    /// Closes a server and forgets what it held here.
    fn remove_server(&mut self, index: usize) {
        if self.voice.as_ref().is_some_and(|(i, _)| *i == index) {
            self.leave_voice();
        }
        let joined = self.servers.remove(index);
        let id = &joined.server.id;
        self.storage.remove(&details_key(id));
        self.storage.remove(&accounts_key(id));
        self.remove_chunks(id, 0);
        self.data.servers.retain(|i| server_of(i) != joined.server.id);
        if let Some((i, _)) = &mut self.voice {
            if *i > index {
                *i -= 1;
            }
        }
        let next = if self.servers.is_empty() { None } else { Some(index.min(self.servers.len() - 1)) };
        self.select(next, None);
    }

    /// Removes a server's saved chunks of events from `from` on.
    fn remove_chunks(&mut self, id: &str, from: usize) {
        let mut n = from;
        while self.storage.has(&chunk_key(id, n)) {
            self.storage.remove(&chunk_key(id, n));
            n += 1;
        }
    }

    /// Saves what changed in a server: usually only its last chunk of events, with what was
    /// taken in since the last save added. Everything is written afresh the first time, after
    /// the state was worked out again, and once enough saved events were replaced or deleted.
    fn save_server(&mut self, index: usize) {
        let joined = &mut self.servers[index];
        let server = &mut joined.server;
        server.dirty = false;
        joined.saved_at = now_ms();
        let id = server.id.clone();
        let mark = server.accounts_mark();

        let afresh = server.needs_full_save || server.removed_since_save > COMPACT_AFTER;
        let saved = match &mut joined.saved {
            Some(saved) if !afresh => saved,
            _ => {
                let mut all = server.saved();
                let events = std::mem::take(&mut all.events);
                let accounts = std::mem::take(&mut all.accounts);
                let chunks: Vec<&[Wire]> = events.chunks(CHUNK).collect();
                all.chunks = chunks.len();
                server.unsaved.clear();
                server.removed_since_save = 0;
                server.needs_full_save = false;
                joined.saved = Some(SavedChunks { chunks: chunks.len(), last: chunks.last().map(|c| c.to_vec()).unwrap_or_default(), accounts: mark });
                for (n, chunk) in chunks.iter().enumerate() {
                    self.storage.set(&chunk_key(&id, n), &json(chunk));
                }
                let count = chunks.len();
                self.remove_chunks(&id, count);
                self.storage.set(&accounts_key(&id), &json(&accounts));
                self.storage.set(&details_key(&id), &json(&all));
                return;
            }
        };

        // Only what still counts: something taken in and replaced since needn't be kept.
        let state = &server.state;
        saved.last.extend(server.unsaved.drain(..).filter(|e| state.events.contains_key(&e.id)).map(|e| e.wire.clone()));
        saved.chunks = saved.chunks.max(1);
        while saved.last.len() > CHUNK {
            let full: Vec<Wire> = saved.last.drain(..CHUNK).collect();
            self.storage.set(&chunk_key(&id, saved.chunks - 1), &json(&full));
            saved.chunks += 1;
        }
        self.storage.set(&chunk_key(&id, saved.chunks - 1), &json(&saved.last));
        if saved.accounts != mark {
            saved.accounts = mark;
            self.storage.set(&accounts_key(&id), &json(&server.saved_accounts()));
        }
        let details = SavedServer { chunks: saved.chunks, ..server.saved_details() };
        self.storage.set(&details_key(&id), &json(&details));
    }

    pub fn server(&self) -> Option<&Server> {
        self.selected.and_then(|i| self.servers.get(i)).map(|j| &j.server)
    }

    pub fn server_mut(&mut self) -> Option<&mut Server> {
        self.selected.and_then(|i| self.servers.get_mut(i)).map(|j| &mut j.server)
    }

    /* ---------- Selection and unread marks ---------- */

    pub fn select(&mut self, index: Option<usize>, channel_id: Option<String>) {
        self.selected = index.filter(|i| *i < self.servers.len());
        self.channel_id = channel_id;
    }

    /// The open channel, falling back to the first text channel.
    pub fn channel(&self) -> Option<Channel> {
        let channels = self.server()?.channels();
        let chosen = self.channel_id.as_ref().and_then(|id| channels.iter().find(|c| c.id == *id));
        chosen.or_else(|| channels.iter().find(|c| c.kind == ChannelKind::Text)).or_else(|| channels.first()).cloned()
    }

    pub fn mark_read(&mut self, channel_id: &str, ts: i64) {
        if ts <= self.reads.get(channel_id).copied().unwrap_or(0) {
            return;
        }
        self.reads.insert(channel_id.to_string(), ts);
        self.reads_dirty = true;
    }

    /* ---------- Voice and screens ---------- */

    pub fn join_voice(&mut self, index: usize, channel_id: String) {
        if self.voice.as_ref().is_some_and(|(i, c)| *i == index && *c == channel_id) {
            return;
        }
        self.leave_voice();
        if let Some(joined) = self.servers.get_mut(index) {
            joined.server.set_voice(VoiceStatus { channel: Some(channel_id.clone()), ..Default::default() });
            self.voice = Some((index, channel_id));
        }
    }

    pub fn leave_voice(&mut self) {
        if let Some((i, _)) = self.voice.take() {
            if let Some(joined) = self.servers.get_mut(i) {
                joined.server.set_voice(VoiceStatus::default());
            }
        }
    }

    pub fn set_muted(&mut self, muted: bool) {
        self.change_voice(|v| v.muted = muted);
    }

    /// The page started or stopped sending our screen.
    pub fn set_sharing(&mut self, sharing: bool) {
        self.change_voice(|v| v.sharing = sharing);
    }

    /// Watches someone's shared screen in our voice channel, or nobody's.
    pub fn watch(&mut self, user: Option<String>) {
        self.change_voice(|v| v.watching = user);
    }

    pub fn voice_status(&self) -> Option<&VoiceStatus> {
        let (i, _) = self.voice.as_ref()?;
        Some(&self.servers.get(*i)?.server.voice)
    }

    fn change_voice(&mut self, change: impl FnOnce(&mut VoiceStatus)) {
        let Some((i, _)) = &self.voice else { return };
        let Some(joined) = self.servers.get_mut(*i) else {
            return;
        };
        let mut voice = joined.server.voice.clone();
        change(&mut voice);
        if voice != joined.server.voice {
            joined.server.set_voice(voice);
        }
    }

    /// Works out which links carry our voice and screen, and whose screen we show, from who is in
    /// our voice channel. Returns whether that changed.
    fn tick_media(&mut self) -> bool {
        let media = self.route_media();
        // They stopped sharing, or left.
        if self.voice_status().is_some_and(|v| v.watching.is_some()) && media.watching.is_none() {
            self.watch(None);
        }
        let changed = media != self.media;
        self.media = media;
        changed
    }

    fn route_media(&self) -> Media {
        let Some((i, channel)) = &self.voice else {
            return Media::default();
        };
        let Some(joined) = self.servers.get(*i) else {
            return Media::default();
        };
        let Some(room) = &joined.room else {
            return Media::default();
        };
        let me = self.user_id();
        let own = &joined.server.voice;
        let in_channel = |link: &&crate::core::server::Link| link.voice.channel.as_deref() == Some(channel.as_str());
        // Our sound and screen only go to members we may share with.
        let members: Vec<(u64, &crate::core::server::Link)> = joined
            .server
            .sharing_members()
            .filter(|(_, l)| in_channel(l))
            .filter_map(|(p, l)| Some((room.link_of(p)?, l)))
            .collect();
        let peers = members.iter().map(|(link, l)| CallPeer { link: *link, user: l.user_id.clone() }).collect();
        let watchers = members
            .iter()
            .filter(|(_, l)| own.sharing && l.voice.watching.as_deref() == Some(me.as_str()))
            .map(|(link, _)| *link)
            .collect();
        // The screen we watch comes from one of that person's links: the first one sharing.
        let watching = own
            .watching
            .as_ref()
            .and_then(|user| members.iter().find(|(_, l)| l.user_id == *user && l.voice.sharing).map(|(link, _)| *link));
        Media { call: Some(Call { muted: own.muted, peers }), watchers, watching }
    }

    /* ---------- The network ---------- */

    /// Moves messages between servers and their links. Returns whether anything changed.
    pub fn tick(&mut self) -> bool {
        let now = now_ms();
        let mut changed = false;
        for index in 0..self.servers.len() {
            let joined = &mut self.servers[index];
            let Some(room) = &mut joined.room else {
                continue;
            };
            let was_online = room.is_connected();
            let events = room.poll();
            changed |= room.is_connected() != was_online;
            for event in events {
                changed = true;
                match event {
                    NetEvent::Joined(peer, binding) => joined.server.on_join(&peer, binding),
                    NetEvent::Left(peer) => joined.server.on_leave(&peer),
                    NetEvent::Message(peer, msg) => joined.server.receive(&peer, msg),
                }
            }
            if now - joined.maintained_at > MAINTAIN_EVERY {
                joined.maintained_at = now;
                joined.server.maintain();
            }
            if !joined.server.outbox.is_empty() {
                changed = true;
            }
            for (peer, msg) in joined.server.outbox.drain(..) {
                room.send(&peer, &msg);
            }
            let name = joined.server.name();
            let news: Vec<News> = joined.server.news.drain(..).collect();
            for news in news {
                let notice = match news {
                    News::Request { name: who, copycat } => {
                        let who = if copycat { format!("Someone new calling themselves {who}") } else { who };
                        Notice::Info(format!("{who} wants to join {name}."))
                    }
                    News::Message(event) => message_notice(&self.servers[index].server, &name, &event),
                };
                self.notices.push(notice);
            }
            if self.servers[index].server.dirty && now - self.servers[index].saved_at > SAVE_EVERY {
                self.save_server(index);
            }
        }
        // Leave a voice channel that's gone, or a server we're no longer in.
        if let Some((i, channel)) = &self.voice {
            let gone = self.servers.get(*i).is_none_or(|j| !j.server.is_member() || j.server.state.channel(channel).is_none());
            if gone {
                self.leave_voice();
                changed = true;
            }
        }
        changed |= self.tick_media();
        changed |= self.tick_devices();
        if self.reads_dirty {
            self.reads_dirty = false;
            if let Ok(json) = serde_json::to_string(&self.reads) {
                self.storage.set("reads", &json);
            }
        }
        if changed {
            self.revision += 1;
        }
        changed
    }

    /// Saves everything not yet saved, for example before quitting.
    pub fn flush(&mut self) {
        for index in 0..self.servers.len() {
            if self.servers[index].server.dirty {
                self.save_server(index);
            }
        }
    }
}

fn message_notice(server: &Server, name: &str, event: &Ev) -> Notice {
    let text = server.message_text(event).unwrap_or_else(|| "A message you can't read yet".into());
    Notice::Message { server: name.to_string(), author: server.state.name_of(&event.author), text }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(model: &AppModel) -> Vec<String> {
        let server = &model.servers[0].server;
        let channel = model.channel().unwrap().id;
        server.state.visible_messages(&channel).iter().filter_map(|m| server.message_text(m)).collect()
    }

    fn reopened(model: &AppModel) -> AppModel {
        let mut again = AppModel::open(Storage::new(model.storage.values().clone()));
        again.select(Some(0), None);
        again
    }

    #[test]
    fn servers_save_in_chunks_and_open_again() {
        let mut model = AppModel::open(Storage::default());
        model.create_profile(Profile { name: "Olive".into(), bio: String::new() }, "test").unwrap();
        model.create_server("Club").unwrap();
        let channel = model.channel().unwrap().id;
        // Across several chunks, saving now and then, with some deleted.
        for n in 0..(CHUNK * 3 + 17) {
            model.server_mut().unwrap().send_message(&channel, &format!("m{n}")).unwrap();
            if n % 7 == 0 {
                let server = model.server_mut().unwrap();
                let last = server.state.events.values().last().cloned().unwrap();
                server.delete_message(&last).unwrap();
            }
            if n % 40 == 0 {
                model.flush();
            }
        }
        model.flush();
        let expected = texts(&model);
        assert_eq!(expected.len(), CHUNK * 3 + 17 - (CHUNK * 3 + 17).div_ceil(7));
        assert!(model.storage.has(&chunk_key(&model.servers[0].server.id, 3)), "saved in chunks");
        assert_eq!(texts(&reopened(&model)), expected);

        // Enough deleted, and everything is written afresh, without what was deleted.
        for _ in 0..COMPACT_AFTER + 1 {
            model.server_mut().unwrap().send_message(&channel, "gone").unwrap();
            let server = model.server_mut().unwrap();
            let last = server.state.events.values().last().cloned().unwrap();
            server.delete_message(&last).unwrap();
        }
        model.flush();
        assert_eq!(texts(&reopened(&model)), expected);
    }

    #[test]
    fn servers_saved_whole_by_older_versions_still_open() {
        let mut model = AppModel::open(Storage::default());
        model.create_profile(Profile { name: "Olive".into(), bio: String::new() }, "test").unwrap();
        model.create_server("Club").unwrap();
        let channel = model.channel().unwrap().id;
        model.server_mut().unwrap().send_message(&channel, "old").unwrap();
        let id = model.servers[0].server.id.clone();
        // As older versions saved it: everything in one value.
        let whole = json(&model.servers[0].server.saved());
        let mut values = model.storage.values().clone();
        values.retain(|key, _| !key.starts_with(&format!("server-{id}")));
        values.insert(details_key(&id), whole);
        let mut old = AppModel::open(Storage::new(values));
        old.select(Some(0), None);
        assert_eq!(texts(&old), vec!["old".to_string()]);
        old.servers[0].server.dirty = true;
        old.flush();
        assert!(old.storage.has(&chunk_key(&id, 0)));
        assert_eq!(texts(&reopened(&old)), vec!["old".to_string()]);
    }

    #[test]
    fn safety_numbers_are_the_same_both_ways() {
        let n = safety_number("alice", "bob");
        assert_eq!(n, safety_number("bob", "alice"));
        assert_ne!(n, safety_number("alice", "mallory"));
        assert_eq!(n.split(' ').count(), 6);
        assert!(n.split(' ').all(|g| g.len() == 5 && g.bytes().all(|b| b.is_ascii_digit())));
    }

    #[test]
    fn backups_need_the_recovery_code() {
        let mut app = AppModel::open(Storage::default());
        app.create_profile(Profile { name: "Ada".into(), bio: String::new() }, "Laptop").unwrap();
        let code = app.recovery_code.clone().unwrap();
        app.create_server("Club").unwrap();
        let backup = app.backup().unwrap();
        assert!(!backup.contains("Club"), "a backup gives nothing away");
        let user = app.user_id();

        let mut other = AppModel::open(Storage::default());
        assert!(other.restore(&backup, "0000-0000-0000-0000-0000-0000-0000-0000", "Phone").is_err());
        other.restore(&backup, &code, "Phone").unwrap();
        assert_eq!(other.user_id(), user);
        assert_eq!(other.servers.len(), 1);
        let identity = other.identity.clone().unwrap();
        assert!(identity.account.borrow().is_current(&identity.device.id));
        assert_eq!(identity.account.borrow().current_devices().count(), 2);
    }
}
