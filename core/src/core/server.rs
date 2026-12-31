//! One server ("guild"): its history, plus live links to whoever is online.
//!
//! Having the server's id is enough to find its members, but each side then decides on its own,
//! from signed events, whether the other is a member. Only members are sent anything beyond a
//! refusal, and only people holding a live invite are shown to approvers.
//!
//! Everything here is synchronous: messages to peers go to `outbox`, and the network layer
//! sends them. Peer messages:
//!   challenge  a fresh random value, which the other side must sign
//!   hello      proves identity, always first: signs the challenge together with both ends of this
//!              very link (the DTLS fingerprints and peer ids), so it can't be passed on to another
//!   request    proof of membership, or the profile of someone asking to be let in with proof of
//!              an invite; `again` if they ask once more after being turned away
//!   admitted   "you're a member, tell me what you have"
//!   waiting    "you're not a member", with the signed decisions if there are any
//!   summary    what we hold of each device's events: how many, the highest `seq`, and a digest
//!              of their ids. Answered with what we hold beyond that, and with `want` for the
//!              devices where the rest differs
//!   want       "send me the ids you hold of these devices' events"
//!   have       ids of events held, answered with the missing ones
//!   events     signed events
//!   accounts   the account logs of the people who signed them
//!   voice      voice channel status
//!
//! Messages are sealed under content keys that change whenever someone is banned or removed, so
//! a member who hasn't heard of a ban yet can't pass on anything new that the banned person can
//! read. And a device that has just joined shares nothing of its own until it has synced with an
//! owner or with two members, so a single peer can't keep a ban from it and listen in.

use super::account::{AccountWire, upto_tag};
use super::bytes::{b64, hash_id, now_ms, random_bytes, random_id, unb64};
use super::crypto::{open, seal, seal_to, verify};
use super::events::{
    BOXES_MAX, Body, Channel, Ev, Kind, Permission, Profile, Signing, TEXT_MAX, Wire, create_event, is_text, open_event,
    open_saved_event,
};
use super::identity::Identity;
use super::invite::{InviteProof, create_invite, invite_key, server_of};
use super::membership::subject;
use super::state::{AccountChange, ServerState, Status};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

const IDS_PER_MESSAGE: usize = 2000;
/// Devices in one summary, or asked about in one 'want'.
const MAX_DEVICES: usize = 20_000;
/// Characters of payload per message. Browsers limit data channel messages to about 256 KB.
const MAX_BATCH: usize = 60_000;
/// Older messages arriving are history, not news.
const LIVE_WITHIN: i64 = 60_000;
/// Events in someone's proof of where they stand; real ones are a handful.
const MAX_PROOF: usize = 64;
/// Accounts in one message.
const MAX_ACCOUNTS: usize = 200;
/// Signature checks a link may cost us per minute before it proves membership.
const OUTSIDER_BUDGET: i64 = 2000;
/// How long a banned person's link is ignored.
const BANNED_BLOCK: i64 = 10 * 60_000;

/// Both ends of one link, as this side sees them. A hello signs them, so it only works on the
/// link it was made for.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Binding {
    pub local_fingerprint: String,
    pub remote_fingerprint: String,
    pub local_id: String,
    pub remote_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountEntry {
    pub user: String,
    pub events: Vec<AccountWire>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Msg {
    Challenge {
        nonce: String,
    },
    Hello {
        user: String,
        key: String,
        account: Vec<AccountWire>,
        sig: String,
    },
    Request {
        profile: Option<Wire>,
        again: bool,
        proof: Vec<Wire>,
        #[serde(default)]
        invite: Option<InviteProof>,
    },
    Admitted,
    Waiting {
        declined: bool,
        proof: Vec<Wire>,
    },
    Summary {
        devices: BTreeMap<String, Held>,
    },
    Want {
        devices: Vec<String>,
    },
    Have {
        ids: Vec<String>,
        done: bool,
    },
    Events {
        events: Vec<Wire>,
    },
    Accounts {
        accounts: Vec<AccountEntry>,
    },
    /// `sharing`: our screen, to whoever watches. `watching`: the user whose screen we watch.
    Voice {
        channel: Option<String>,
        muted: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        sharing: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        watching: Option<String>,
    },
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct VoiceStatus {
    pub channel: Option<String>,
    pub muted: bool,
    /// Whether our screen is shared with the channel.
    pub sharing: bool,
    /// The user whose shared screen we watch.
    pub watching: Option<String>,
}

impl VoiceStatus {
    fn msg(&self) -> Msg {
        Msg::Voice { channel: self.channel.clone(), muted: self.muted, sharing: self.sharing, watching: self.watching.clone() }
    }
}

/// What one side holds of one device's events.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Held {
    /// The highest `seq` among them.
    pub max: u64,
    pub count: usize,
    /// Of their ids, in any order: two sides holding the same events have the same digest.
    pub digest: String,
}

/// FNV-1a: the same everywhere, and plenty to tell apart sets of ids that both sides signed.
fn id_digest(id: &str) -> u64 {
    id.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ b as u64).wrapping_mul(0x0100_0000_01b3))
}

fn digest_text(digest: u64) -> String {
    format!("{digest:016x}")
}

/// Where we stand in a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Member,
    Banned,
    Removed,
    Declined,
    /// Someone online heard us and hasn't let us in yet.
    Waiting,
    /// Nobody online has answered yet.
    Searching,
}

/// Something the person should hear about.
pub enum News {
    Request { name: String, copycat: bool },
    Message(Ev),
}

/// A peer whose identity is proven.
pub struct Link {
    pub user_id: String,
    pub voice: VoiceStatus,
    /// event ids they said they hold
    have: HashSet<String>,
    /// whether we know all we need of what they hold
    have_done: bool,
    /// what they hold of each device's events, from their summary
    summary: Option<BTreeMap<String, Held>>,
    /// the devices whose events we hold differ from theirs, of which they send ids
    differing: HashSet<String>,
    /// 'profile' event sent with a request to join
    pub profile: Option<Ev>,
    /// the invite they asked with, if it's live
    pub invite: Option<String>,
    /// whether they asked once more after being turned away
    pub again: bool,
    /// whether we count them as a member; None until first decided
    pub admitted: Option<bool>,
    /// whether they count us as one
    admits_us: bool,
    /// whether they told us we're not a member
    refusal: bool,
    /// whether we sent them our list of events
    asked: bool,
    status: Option<Status>,
    /// accounts sent to them, with how many events each had
    accounts_sent: HashMap<String, usize>,
    budget_left: i64,
    budget_since: i64,
}

/// What a server keeps in storage.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedServer {
    pub events: Vec<Wire>,
    /// user id -> their account's events
    pub accounts: BTreeMap<String, Vec<AccountWire>>,
    /// 'key' event id -> the content key, base64
    pub keys: BTreeMap<String, String>,
    /// 'invite' event id -> the invite code, for invites made here
    pub invites: BTreeMap<String, String>,
    /// The last `seq` this device used here.
    pub seq: u64,
    pub settled: bool,
    /// How many chunks of events are saved apart from this (see `app.rs`). Without any, the
    /// events are in `events`, as older versions saved them.
    pub chunks: usize,
}

pub struct Server {
    /// The invite this device joined with, or the founder's first.
    pub invite: String,
    pub id: String,
    identity: Rc<Identity>,
    pub state: ServerState,
    /// peer id -> link, once identity is proven
    pub links: HashMap<String, Link>,
    /// peer id -> the challenge we sent them, until they answer it
    challenges: HashMap<String, String>,
    /// peer id -> both ends of our link to them
    bindings: HashMap<String, Binding>,
    /// peer id -> until when we ignore them, because of a ban
    blocked: HashMap<String, (String, i64)>,
    /// our own voice status
    pub voice: VoiceStatus,
    /// whether we asked to be let back in
    pub asked_again: bool,
    pub outbox: Vec<(String, Msg)>,
    pub news: Vec<News>,
    /// whether what's saved changed since the last save
    pub dirty: bool,
    /// Events taken in since the last save, in the order they were, to add to what's saved.
    pub unsaved: Vec<Ev>,
    /// Saved events that have since been replaced or deleted, still in what's saved.
    pub removed_since_save: usize,
    /// The state was worked out again, so what's saved should be written afresh.
    pub needs_full_save: bool,
    /// content keys we hold, by 'key' event id
    secrets: HashMap<String, [u8; 32]>,
    /// message id -> its text, once opened
    texts: RefCell<HashMap<String, Option<String>>>,
    /// invites made here: 'invite' event id -> code
    pub my_invites: BTreeMap<String, String>,
    seq: u64,
    /// Whether this device has synced with an owner or two members, so a single peer can't have
    /// kept anything from it. Until then it shares nothing of its own.
    pub settled: bool,
}

impl Server {
    pub fn open(invite: String, identity: Rc<Identity>, saved: SavedServer) -> Self {
        let id = server_of(&invite).to_string();
        let mut state = ServerState::new(id.clone(), identity.user_id.clone());
        state.add_account(&identity.user_id, &identity.account.borrow().wires());
        for (user, events) in &saved.accounts {
            state.add_account(user, events);
        }
        let mut events: Vec<Ev> = saved.events.iter().filter_map(|w| open_saved_event(w, &id).ok()).collect();
        // Each event's prerequisites first, so everything stored counts again. The sort is stable,
        // so messages keep the order they were saved in: the order they arrived.
        events.sort_by_key(|e| e.kind());
        for event in &events {
            state.apply(event, "");
        }
        let secrets = saved
            .keys
            .iter()
            .filter_map(|(id, key)| Some((id.clone(), unb64(key).ok()?.try_into().ok()?)))
            .collect();
        let mut server = Self {
            invite,
            id,
            identity,
            state,
            links: HashMap::new(),
            challenges: HashMap::new(),
            bindings: HashMap::new(),
            blocked: HashMap::new(),
            voice: VoiceStatus::default(),
            asked_again: false,
            outbox: vec![],
            news: vec![],
            dirty: false,
            unsaved: vec![],
            removed_since_save: 0,
            needs_full_save: false,
            secrets,
            texts: RefCell::new(HashMap::new()),
            my_invites: saved.invites,
            seq: saved.seq,
            settled: saved.settled,
        };
        let mine = server.state.last_seqs(&server.identity.user_id);
        server.seq = server.seq.max(mine.get(&server.identity.device.id).copied().unwrap_or(0));
        server.open_keys();
        server
    }

    /// Makes a new server, founded by us, with a first invite. Returns it ready to use.
    pub fn found(name: &str, identity: Rc<Identity>) -> anyhow::Result<Self> {
        let signing = Signing { device: &identity.device, user: &identity.user_id, server: "", seq: 1, clock: 1 };
        let genesis = create_event(&signing, Body::Create { name: name.trim().to_string(), nonce: random_id(22) }, now_ms())?;
        let invite = create_invite(&genesis.id);
        let mut server = Server::open(invite.clone(), identity, SavedServer { seq: 1, settled: true, ..Default::default() });
        anyhow::ensure!(server.accept(vec![genesis], None), "Couldn't make the server");
        server.rotate_keys(None)?;
        let key = invite_key(&invite).public_key;
        server.publish(Body::Invite { key, expires: None, uses: None }, None)?;
        if let Some(event) = server.state.invites.values().last() {
            server.my_invites.insert(event.id.clone(), invite);
        }
        Ok(server)
    }

    fn me(&self) -> &str {
        &self.identity.user_id
    }

    pub fn is_owner(&self) -> bool {
        self.state.is_owner(self.me())
    }

    pub fn is_founder(&self) -> bool {
        self.state.membership.is_founder(self.me())
    }

    pub fn name(&self) -> String {
        self.state.name().unwrap_or("Joining…").to_string()
    }

    pub fn saved(&self) -> SavedServer {
        let events = self.state.in_order(self.state.events.values().cloned().collect());
        SavedServer { events: events.iter().map(|e| e.wire.clone()).collect(), accounts: self.saved_accounts(), ..self.saved_details() }
    }

    /// The accounts worth keeping: of whoever signed what's here, and whoever is online.
    pub fn saved_accounts(&self) -> BTreeMap<String, Vec<AccountWire>> {
        let authors: HashSet<&String> = self.state.events.values().map(|e| &e.author).collect();
        self.state
            .accounts
            .iter()
            .filter(|(user, _)| authors.contains(user) || self.links.values().any(|l| l.user_id == **user))
            .map(|(user, account)| (user.clone(), account.wires()))
            .collect()
    }

    /// What's saved but the events and accounts.
    pub fn saved_details(&self) -> SavedServer {
        SavedServer {
            keys: self.secrets.iter().map(|(id, key)| (id.clone(), b64(key))).collect(),
            invites: self.my_invites.clone(),
            seq: self.seq,
            settled: self.settled,
            ..Default::default()
        }
    }

    /// Changes whenever the accounts held here gain events.
    pub fn accounts_mark(&self) -> usize {
        self.state.accounts.values().map(|a| a.event_count()).sum::<usize>() + self.state.accounts.len()
    }

    /// Live links to actual members: peer id -> link.
    pub fn members(&self) -> impl Iterator<Item = (&String, &Link)> {
        self.links.iter().filter(|(_, l)| l.admitted == Some(true))
    }

    /// Members we may share our own things with: everyone once settled, owners before.
    pub fn sharing_members(&self) -> impl Iterator<Item = (&String, &Link)> {
        self.members().filter(|(_, l)| self.settled || self.state.is_owner(&l.user_id))
    }

    fn may_share(&self, peer: &str) -> bool {
        self.links.get(peer).is_some_and(|l| l.admitted == Some(true) && (self.settled || self.state.is_owner(&l.user_id)))
    }

    pub fn access(&self) -> Access {
        // Without the server's first event, this device hasn't synced yet, even if it's the owner's.
        if self.state.synced() && self.state.is_member(self.me()) {
            return Access::Member;
        }
        // Only signed decisions say we were turned away: anyone with the invite could claim it.
        match self.state.status(self.me()) {
            Status::Banned => Access::Banned,
            Status::Removed => Access::Removed,
            Status::Declined => Access::Declined,
            _ if self.links.values().any(|l| l.refusal) => Access::Waiting,
            _ => Access::Searching,
        }
    }

    pub fn is_member(&self) -> bool {
        self.access() == Access::Member
    }

    pub fn channels(&self) -> Vec<Channel> {
        if self.is_member() { self.state.channels() } else { vec![] }
    }

    pub fn can(&self, permission: Permission) -> bool {
        self.is_member() && self.state.can(self.me(), permission)
    }

    pub fn can_ban(&self, user: &str) -> bool {
        user != self.me() && self.is_member() && self.state.membership.can_ban(self.me(), user)
    }

    pub fn can_unban(&self, user: &str) -> bool {
        let m = &self.state.membership;
        self.is_member() && m.active_bans(user).iter().all(|ban| m.can_lift(self.me(), ban))
    }

    /// Whether our approval would let in someone who was turned away.
    pub fn can_readmit(&self, user: &str) -> bool {
        self.is_owner() || (self.can(Permission::Approve) && self.state.status(user) == Status::Declined)
    }

    /// People online now who want to join. Empty unless we may decide.
    pub fn requests(&self) -> Vec<(String, Profile)> {
        if !self.can(Permission::Approve) {
            return vec![];
        }
        let mut seen = HashSet::new();
        self.links
            .values()
            .filter(|l| self.is_asking(l))
            .filter_map(|l| match &l.profile.as_ref()?.body {
                Body::Profile(p) if seen.insert(l.user_id.clone()) => Some((l.user_id.clone(), p.clone())),
                _ => None,
            })
            .collect()
    }

    /// Someone asks to join only with a live invite.
    fn is_asking(&self, link: &Link) -> bool {
        let status = self.state.status(&link.user_id);
        let has_invite = link.invite.as_ref().is_some_and(|id| self.state.invites.get(id).is_some_and(|i| self.state.invite_usable(i, now_ms())));
        has_invite
            && (status == Status::None
                || (link.again && matches!(status, Status::Removed | Status::Declined) && self.can_readmit(&link.user_id)))
    }

    pub fn online_users(&self) -> HashSet<String> {
        std::iter::once(self.me().to_string()).chain(self.members().map(|(_, l)| l.user_id.clone())).collect()
    }

    /// Who is in a voice channel, ourselves first.
    pub fn voice_users(&self, channel_id: &str) -> Vec<String> {
        let mut users = vec![];
        if self.voice.channel.as_deref() == Some(channel_id) {
            users.push(self.me().to_string());
        }
        for (_, link) in self.members() {
            if link.voice.channel.as_deref() == Some(channel_id) && !users.contains(&link.user_id) {
                users.push(link.user_id.clone());
            }
        }
        users
    }

    pub fn voice_of(&self, user: &str) -> Option<VoiceStatus> {
        if user == self.me() {
            return Some(self.voice.clone());
        }
        self.members().find(|(_, l)| l.user_id == user).map(|(_, l)| l.voice.clone())
    }

    fn send(&mut self, peer: &str, msg: Msg) {
        self.outbox.push((peer.to_string(), msg));
    }

    /* ---------- Changing the server ---------- */

    /// `ts` dates the event exactly, for example to take over a decision made earlier.
    fn publish(&mut self, body: Body, ts: Option<i64>) -> anyhow::Result<Ev> {
        let ts = ts.unwrap_or_else(now_ms);
        self.seq += 1;
        self.dirty = true;
        let signing =
            Signing { device: &self.identity.device, user: &self.identity.user_id, server: &self.id, seq: self.seq, clock: self.state.clock + 1 };
        let event = create_event(&signing, body, ts)?;
        anyhow::ensure!(self.accept(vec![event.clone()], None), "Not allowed");
        Ok(event)
    }

    fn check(allowed: bool) -> anyhow::Result<()> {
        anyhow::ensure!(allowed, "You don't have permission to do that.");
        Ok(())
    }

    pub fn rename(&mut self, name: &str) -> anyhow::Result<()> {
        Self::check(self.is_owner())?;
        self.publish(Body::Server { name: name.trim().to_string() }, None)?;
        Ok(())
    }

    /// Founder only: make someone a co-owner, or stop them being one.
    pub fn set_owner(&mut self, user: &str, owner: bool) -> anyhow::Result<()> {
        Self::check(self.is_founder() && user != self.me() && self.state.is_member(user))?;
        if !owner {
            // What they did as an owner stops counting: sign what should stay first.
            for permission in Permission::ALL {
                self.take_over(user, permission)?;
            }
        }
        self.publish(Body::Owner { user: user.to_string(), owner }, None)?;
        Ok(())
    }

    /// Keep the profile of someone asking to join, so members can see who a decision was about.
    fn keep_profile(&mut self, user: &str) {
        let asking = self.links.values().find(|l| l.user_id == user).and_then(|l| l.profile.clone());
        if let Some(profile) = asking {
            self.accept(vec![profile], None);
        }
    }

    /// Let someone in, or turn them away. From an owner, the latter also removes a member.
    pub fn decide(&mut self, user: &str, approved: bool) -> anyhow::Result<()> {
        self.decide_at(user, approved, None)
    }

    fn decide_at(&mut self, user: &str, approved: bool, ts: Option<i64>) -> anyhow::Result<()> {
        Self::check(self.can(Permission::Approve) || self.is_owner())?;
        Self::check(!self.state.is_owner(user))?;
        self.keep_profile(user);
        let removing = !approved && self.is_owner() && self.state.was_let_in(user);
        if removing {
            self.set_permissions(user, vec![])?;
        }
        let invite = if approved { self.links.values().find(|l| l.user_id == user).and_then(|l| l.invite.clone()) } else { None };
        // A removal lets what they said until now still count.
        let upto = if removing { self.state.last_seqs(user) } else { BTreeMap::new() };
        self.publish(Body::Admit { user: user.to_string(), approved, invite, upto }, ts)?;
        if removing {
            self.rotate_keys(Some(user))?;
        } else if approved {
            self.maintain();
        }
        Ok(())
    }

    /// Keep someone out, whoever let them in. `hide` also hides their messages.
    pub fn ban(&mut self, user: &str, hide: bool) -> anyhow::Result<()> {
        Self::check(self.can_ban(user))?;
        self.keep_profile(user);
        if self.is_owner() {
            self.set_permissions(user, vec![])?;
        }
        let upto = if hide { BTreeMap::new() } else { self.state.last_seqs(user) };
        self.publish(Body::Ban { user: user.to_string(), hide, upto }, None)?;
        self.rotate_keys(Some(user))?;
        Ok(())
    }

    pub fn unban(&mut self, user: &str) -> anyhow::Result<()> {
        Self::check(self.can_unban(user))?;
        for ban in self.state.membership.active_bans(user) {
            self.publish(Body::Unban { ban: ban.id.clone() }, None)?;
        }
        self.maintain();
        Ok(())
    }

    /// Owners only: choose what someone may do. What they did with a permission they lose stops
    /// counting, so an owner signs it first, and it stays. Messages they deleted stay hidden.
    pub fn set_permissions(&mut self, user: &str, mut permissions: Vec<Permission>) -> anyhow::Result<()> {
        Self::check(self.is_owner() && !self.state.is_owner(user))?;
        permissions.sort_by_key(|p| Permission::ALL.iter().position(|q| q == p));
        let held = self.state.membership.permissions(user);
        if held == permissions {
            return Ok(());
        }
        for lost in held.iter().filter(|p| !permissions.contains(p)) {
            self.take_over(user, *lost)?;
        }
        if permissions.is_empty() {
            // Moderators' bans don't count against someone with permissions. Don't let old ones spring to life.
            let mut bans = self.state.membership.all_bans(user);
            bans.extend(self.state.pooled_bans(user));
            for ban in bans {
                if self.state.membership.lifted_by(&ban).is_empty() {
                    self.publish(Body::Unban { ban: ban.id.clone() }, None)?;
                }
            }
        }
        self.publish(Body::Role { user: user.to_string(), permissions }, None)?;
        Ok(())
    }

    /// What someone did with a permission stops counting without it, so sign it ourselves first.
    fn take_over(&mut self, user: &str, permission: Permission) -> anyhow::Result<()> {
        match permission {
            Permission::Approve => {
                // Dated as their approval was, so the person's messages since then still count.
                for other in self.state.membership.admitted_only_by(user) {
                    let ts = self
                        .state
                        .membership
                        .valid_decisions(&other)
                        .into_iter()
                        .find(|e| e.author == user && matches!(e.body, Body::Admit { approved: true, .. }))
                        .map(|e| e.ts);
                    self.decide_at(&other, true, ts)?;
                }
                let invites: Vec<Ev> = self.state.invites.values().filter(|i| i.author == user).cloned().collect();
                for invite in invites {
                    self.publish(Body::Revoke { invite: invite.id.clone() }, None)?;
                }
            }
            Permission::Ban => {
                for ban in self.state.membership.bans_only_by(user) {
                    self.publish(ban.body.clone(), None)?;
                }
                for ban in self.state.membership.lifts_only_by(user) {
                    self.publish(Body::Unban { ban: ban.id.clone() }, None)?;
                }
            }
            Permission::Channels => {
                let ids: Vec<String> = self.state.channel_events.keys().cloned().collect();
                for id in ids {
                    if let Some(event) = self.state.channel_event(&id).filter(|e| e.author == user).cloned() {
                        self.publish(event.body.clone(), Some(event.ts))?;
                    }
                }
            }
            Permission::Messages => {
                let deleted: Vec<String> = self
                    .state
                    .all_messages()
                    .filter(|m| self.state.moderated_by(m).iter().any(|a| a == user))
                    .map(|m| m.id.clone())
                    .collect();
                for target in deleted {
                    self.publish(Body::Delete { target, hide: true }, None)?;
                }
            }
        }
        Ok(())
    }

    pub fn set_channel(&mut self, channel: Channel) -> anyhow::Result<()> {
        // While a server is being created it has no details yet, so its owner isn't a 'member'.
        Self::check(self.can(Permission::Channels) || self.is_owner())?;
        self.publish(Body::Channel(channel), None)?;
        Ok(())
    }

    pub fn set_profile(&mut self, profile: &Profile) -> anyhow::Result<()> {
        let current = self.state.profiles.get(self.me()).cloned();
        if current.as_ref().is_some_and(|e| e.body == Body::Profile(profile.clone())) {
            return Ok(());
        }
        self.publish(Body::Profile(profile.clone()), None)?;
        let peers: Vec<String> = self.links.keys().cloned().collect();
        for peer in peers {
            self.send_request(&peer);
        }
        Ok(())
    }

    pub fn send_message(&mut self, channel: &str, text: &str) -> anyhow::Result<()> {
        anyhow::ensure!(is_text(text, TEXT_MAX, 1), "That message is empty or too long.");
        let (key, secret) = self.sending_key().ok_or_else(|| anyhow::anyhow!("This device doesn't have the server's key yet."))?;
        let sealed = seal(&secret, text.as_bytes(), &self.message_context(channel, self.me()));
        let event = self.publish(Body::Message { channel: channel.to_string(), key, text: sealed }, None)?;
        self.texts.borrow_mut().insert(event.id.clone(), Some(text.to_string()));
        Ok(())
    }

    pub fn can_delete(&self, message: &Ev) -> bool {
        self.is_owner() || message.author == self.me() || (self.can(Permission::Messages) && !self.state.is_owner(&message.author))
    }

    pub fn delete_message(&mut self, message: &Ev) -> anyhow::Result<()> {
        Self::check(self.can_delete(message))?;
        self.publish(Body::Delete { target: message.id.clone(), hide: false }, None)?;
        Ok(())
    }

    /* ---------- Invites ---------- */

    /// A new invite, valid until `expires` (if given) and for `uses` people (if given).
    pub fn create_invite(&mut self, expires: Option<i64>, uses: Option<u32>) -> anyhow::Result<String> {
        Self::check(self.can(Permission::Approve))?;
        let invite = create_invite(&self.id);
        let event = self.publish(Body::Invite { key: invite_key(&invite).public_key, expires, uses }, None)?;
        self.my_invites.insert(event.id.clone(), invite.clone());
        Ok(invite)
    }

    pub fn revoke_invite(&mut self, id: &str) -> anyhow::Result<()> {
        let made_here = self.state.invites.get(id).is_some_and(|i| i.author == self.me());
        Self::check(made_here || self.can(Permission::Approve))?;
        self.publish(Body::Revoke { invite: id.to_string() }, None)?;
        Ok(())
    }

    /// An invite of ours that still works, to show.
    pub fn shareable_invite(&self) -> Option<String> {
        let now = now_ms();
        self.my_invites
            .iter()
            .rev()
            .find(|(id, _)| self.state.invites.get(*id).is_some_and(|i| self.state.invite_usable(i, now)))
            .map(|(_, code)| code.clone())
    }

    /* ---------- Content keys ---------- */

    fn key_context(&self, epoch: u32) -> String {
        format!("key|{}|{epoch}", self.id)
    }

    fn message_context(&self, channel: &str, author: &str) -> String {
        format!("message|{}|{channel}|{author}", self.id)
    }

    /// The key to seal with: the current one if we have it, else the newest we have.
    fn sending_key(&self) -> Option<(String, [u8; 32])> {
        if let Some(current) = self.state.current_key() {
            if let Some(secret) = self.secrets.get(&current.id) {
                return Some((current.id.clone(), *secret));
            }
        }
        self.state
            .keys
            .values()
            .filter(|k| self.secrets.contains_key(&k.id))
            .max_by_key(|k| match k.body {
                Body::Key { epoch, .. } => epoch,
                _ => 0,
            })
            .map(|k| (k.id.clone(), self.secrets[&k.id]))
    }

    /// Opens whatever keys have been sealed to this device.
    fn open_keys(&mut self) {
        let me = self.identity.device.id.clone();
        let mut found: Vec<(String, [u8; 32])> = vec![];
        for key in self.state.keys.values() {
            let Body::Key { epoch, check, boxes } = &key.body else { continue };
            if self.secrets.contains_key(&key.id) {
                continue;
            }
            if let Some(secret) = boxes.get(&me).and_then(|b| self.identity.device.boxes.open(b, &self.key_context(*epoch))) {
                if let Ok(secret) = <[u8; 32]>::try_from(secret.as_slice()) {
                    if key_check(&secret) == *check {
                        found.push((key.id.clone(), secret));
                    }
                }
            }
        }
        for share in self.state.shares.values() {
            let Body::Share { boxes, .. } = &share.body else { continue };
            let Some(opened) = boxes.get(&me).and_then(|b| self.identity.device.boxes.open(b, &format!("share|{}", self.id))) else {
                continue;
            };
            let Ok(keys) = serde_json::from_slice::<BTreeMap<String, String>>(&opened) else { continue };
            for (id, secret) in keys {
                let Some(Body::Key { check, .. }) = self.state.keys.get(&id).map(|k| &k.body) else { continue };
                let Some(secret) = unb64(&secret).ok().and_then(|s| <[u8; 32]>::try_from(s.as_slice()).ok()) else { continue };
                if key_check(&secret) == *check && !self.secrets.contains_key(&id) {
                    found.push((id, secret));
                }
            }
        }
        if !found.is_empty() {
            self.dirty = true;
            self.texts.borrow_mut().retain(|_, t| t.is_some());
            // Messages that were locked can be read now.
            self.state.rules += 1;
        }
        self.secrets.extend(found);
    }

    /// A message's text, if we hold its key.
    pub fn message_text(&self, message: &Ev) -> Option<String> {
        if let Some(text) = self.texts.borrow().get(&message.id) {
            return text.clone();
        }
        let Body::Message { channel, key, text } = &message.body else {
            return None;
        };
        let opened = self
            .secrets
            .get(key)
            .and_then(|secret| open(secret, text, &self.message_context(channel, &message.author)))
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .filter(|t| is_text(t, TEXT_MAX, 1));
        self.texts.borrow_mut().insert(message.id.clone(), opened.clone());
        opened
    }

    /// Whether we may make new content keys: owners, and people who can ban or let people in.
    fn may_rotate(&self) -> bool {
        self.is_member() && (self.is_owner() || self.can(Permission::Ban) || self.can(Permission::Approve))
    }

    /// Every member's current devices: device id -> (user, box key).
    fn member_devices(&self, except: Option<&str>) -> BTreeMap<String, (String, String)> {
        let mut out = BTreeMap::new();
        for (user, account) in &self.state.accounts {
            if Some(user.as_str()) == except || !self.state.is_member(user) {
                continue;
            }
            for device in account.current_devices() {
                out.insert(device.id.clone(), (user.clone(), device.public.boxes.clone()));
            }
        }
        out
    }

    /// Makes a new content key for every member's devices, leaving `except` out.
    pub fn rotate_keys(&mut self, except: Option<&str>) -> anyhow::Result<()> {
        if !(self.may_rotate() || (self.is_owner() && !self.state.synced()) || (self.is_founder() && self.state.keys.is_empty())) {
            return Ok(());
        }
        let secret: [u8; 32] = random_bytes(32).try_into().expect("32 bytes");
        let epoch = self.state.next_epoch();
        let context = self.key_context(epoch);
        let devices = self.member_devices(except);
        let mut sealed: Vec<(String, String)> =
            devices.iter().filter_map(|(id, (_, boxes))| Some((id.clone(), seal_to(boxes, &secret, &context)?))).collect();
        let rest = if sealed.len() > BOXES_MAX { sealed.split_off(BOXES_MAX) } else { vec![] };
        let event = self.publish(Body::Key { epoch, check: key_check(&secret), boxes: sealed.into_iter().collect() }, None)?;
        self.secrets.insert(event.id.clone(), secret);
        let later: Vec<String> = rest.into_iter().map(|(id, _)| id).collect();
        if !later.is_empty() {
            self.share_keys(&later, &[event.id.clone()])?;
        }
        Ok(())
    }

    /// Seals the keys `keys` (that we hold) to these devices.
    fn share_keys(&mut self, devices: &[String], keys: &[String]) -> anyhow::Result<()> {
        let held: BTreeMap<String, String> =
            keys.iter().filter_map(|id| Some((id.clone(), b64(self.secrets.get(id)?)))).collect();
        if held.is_empty() {
            return Ok(());
        }
        let text = serde_json::to_vec(&held)?;
        let context = format!("share|{}", self.id);
        let all = self.member_devices(None);
        let boxes: Vec<(String, String)> = devices
            .iter()
            .filter_map(|d| Some((d.clone(), seal_to(&all.get(d).map(|(_, b)| b.clone()).or_else(|| self.own_box_key(d))?, &text, &context)?)))
            .collect();
        for chunk in boxes.chunks(BOXES_MAX) {
            self.publish(Body::Share { keys: held.keys().cloned().collect(), boxes: chunk.iter().cloned().collect() }, None)?;
        }
        Ok(())
    }

    fn own_box_key(&self, device: &str) -> Option<String> {
        self.identity.account.borrow().device(device).filter(|d| d.removed.is_none()).map(|d| d.public.boxes.clone())
    }

    /// Whether a device has a box for this key, in the key itself or a share.
    fn covered(&self, device: &str, key: &Ev) -> bool {
        matches!(&key.body, Body::Key { boxes, .. } if boxes.contains_key(device))
            || self.state.shares.values().any(|s| matches!(&s.body, Body::Share { keys, boxes } if keys.contains(&key.id) && boxes.contains_key(device)))
    }

    /// Keeps content keys right: a new key if the current one reached someone who has since been
    /// banned or removed, and shares for member devices that don't have it yet. Owners and
    /// moderators do this for everyone; anyone does it for their own other devices.
    pub fn maintain(&mut self) {
        if !self.is_member() || !self.settled {
            return;
        }
        let Some(current) = self.state.current_key().cloned() else {
            if self.may_rotate() {
                let _ = self.rotate_keys(None);
            }
            return;
        };
        if !self.secrets.contains_key(&current.id) {
            return;
        }
        let members = self.member_devices(None);
        if self.may_rotate() {
            let Body::Key { boxes, .. } = &current.body else { return };
            let leaked = boxes.keys().any(|device| {
                !members.contains_key(device) && !self.own_box_key(device).is_some()
                    && self.state.accounts.values().any(|a| a.device(device).is_some())
            });
            if leaked {
                let _ = self.rotate_keys(None);
                return;
            }
        }
        let mine: HashSet<String> = self.identity.account.borrow().current_devices().map(|d| d.id.clone()).collect();
        let missing: Vec<String> = members
            .keys()
            .chain(mine.iter())
            .filter(|d| (self.may_rotate() || mine.contains(*d)) && !self.covered(d, &current))
            .cloned()
            .collect::<HashSet<String>>()
            .into_iter()
            .collect();
        if missing.is_empty() {
            return;
        }
        let keys: Vec<String> = self.state.keys.keys().filter(|id| self.secrets.contains_key(*id)).cloned().collect();
        let _ = self.share_keys(&missing, &keys);
    }

    /* ---------- Our own account ---------- */

    /// Takes in someone's account. A removed device can change what counts, so then what's
    /// saved is written afresh.
    fn add_account(&mut self, user: &str, wires: &[AccountWire]) -> AccountChange {
        let change = self.state.add_account(user, wires);
        if change == AccountChange::Rebuilt {
            self.needs_full_save = true;
        }
        change
    }

    /// Our account changed (a device added or removed): take it in, and tell whoever is online.
    pub fn account_changed(&mut self) {
        let wires = self.identity.account.borrow().wires();
        let me = self.identity.user_id.clone();
        if self.add_account(&me, &wires) != AccountChange::None {
            self.dirty = true;
        }
        let me = self.me().to_string();
        let peers: Vec<String> = self.links.keys().cloned().collect();
        for peer in peers {
            self.send_accounts(&peer, std::slice::from_ref(&me));
        }
    }

    /// For removing one of our devices: the last of its events here that should still count.
    pub fn upto_for(&self, device: &str) -> Option<(String, u64)> {
        let last = self.state.last_seqs(self.me()).get(device).copied()?;
        Some((upto_tag(&self.id, device), last))
    }

    /* ---------- Taking in events ---------- */

    /// Apply, store and pass on events that are new to us. Returns false if none were.
    pub fn accept(&mut self, events: Vec<Ev>, from: Option<&str>) -> bool {
        // Events that don't count yet wait in the state's pool: neither stored nor passed on.
        let Some(result) = self.state.apply_all(&events, from.unwrap_or("")) else {
            return false;
        };
        let mut added: indexmap::IndexMap<String, Ev> = result.added.into_iter().map(|e| (e.id.clone(), e)).collect();
        for id in &result.removed {
            added.shift_remove(id);
        }
        self.removed_since_save += result.removed.len();
        if added.is_empty() && result.removed.is_empty() {
            return false;
        }
        self.after_change(added.values().cloned().collect(), from);
        true
    }

    fn after_change(&mut self, added: Vec<Ev>, from: Option<&str>) {
        self.dirty = true;
        self.unsaved.extend(added.iter().cloned());
        if added.iter().any(|e| matches!(e.kind(), Kind::Key | Kind::Share)) {
            self.open_keys();
        }
        for event in &added {
            if event.kind() == Kind::Admit {
                self.answer(subject(event).to_string());
            }
        }
        // Someone unbanned may be heard again straight away.
        let state = &self.state;
        self.blocked.retain(|_, (user, _)| state.status(user) == Status::Banned);
        let peers: Vec<String> = self.links.keys().cloned().collect();
        for peer in &peers {
            self.evaluate(peer);
        }
        let members: Vec<String> = self.sharing_members().map(|(p, _)| p.clone()).filter(|p| Some(p.as_str()) != from).collect();
        for peer in members {
            self.send_events(&peer, &added);
        }
        for event in added {
            if self.is_news(&event) {
                self.news.push(News::Message(event));
            }
        }
    }

    /// Someone was decided about: if they had asked again, that is settled, and they should hear it.
    fn answer(&mut self, user: String) {
        for link in self.links.values_mut() {
            if link.user_id == user && link.again {
                link.again = false;
                link.status = None;
            }
        }
    }

    fn is_news(&self, event: &Ev) -> bool {
        let Body::Message { channel, .. } = &event.body else {
            return false;
        };
        event.author != self.me()
            && event.ts > now_ms() - LIVE_WITHIN
            && self.state.is_member(&event.author)
            && self.state.channel(channel).is_some()
    }

    /* ---------- Talking to peers ---------- */

    /// A peer connected: ask them to prove who they are, on this link.
    pub fn on_join(&mut self, peer: &str, binding: Binding) {
        let nonce = random_id(22);
        self.challenges.insert(peer.to_string(), nonce.clone());
        self.bindings.insert(peer.to_string(), binding);
        self.send(peer, Msg::Challenge { nonce });
    }

    pub fn on_leave(&mut self, peer: &str) {
        self.links.remove(peer);
        self.challenges.remove(peer);
        self.bindings.remove(peer);
    }

    /// What a hello signs, from the signer's side of the link.
    fn hello_text(&self, nonce: &str, signer_fingerprint: &str, other_fingerprint: &str, signer_id: &str, other_id: &str) -> String {
        format!("{}|{nonce}|{signer_fingerprint}|{other_fingerprint}|{signer_id}|{other_id}", self.id)
    }

    fn hello(&self, peer: &str, nonce: &str) -> Option<Msg> {
        let b = self.bindings.get(peer)?;
        let text = self.hello_text(nonce, &b.local_fingerprint, &b.remote_fingerprint, &b.local_id, &b.remote_id);
        Some(Msg::Hello {
            user: self.identity.user_id.clone(),
            key: self.identity.device.sign.public_key.clone(),
            account: self.identity.account.borrow().wires(),
            sig: self.identity.device.sign.sign("hello", &text),
        })
    }

    pub fn receive(&mut self, peer: &str, msg: Msg) {
        if self.blocked.get(peer).is_some_and(|(_, until)| *until > now_ms()) {
            return;
        }
        if !self.links.contains_key(peer) {
            match msg {
                Msg::Challenge { nonce } => {
                    if let Some(hello) = self.hello(peer, &nonce) {
                        self.send(peer, hello);
                    }
                }
                Msg::Hello { user, key, account, sig } => self.receive_hello(peer, user, key, account, sig),
                _ => {}
            }
            return;
        }
        // Someone new has no way yet to tell who the members are, so they listen to anyone.
        // Everything is signed, so nobody can invent decisions, channels or a server name.
        let link = &self.links[peer];
        let trusted = link.admitted == Some(true) || !self.state.synced();
        let admitted = link.admitted == Some(true);
        match msg {
            Msg::Challenge { nonce } => {
                if let Some(hello) = self.hello(peer, &nonce) {
                    self.send(peer, hello);
                }
            }
            Msg::Hello { .. } => {}
            Msg::Request { profile, again, proof, invite } => self.receive_request(peer, profile, again, proof, invite),
            Msg::Admitted => {
                let link = self.links.get_mut(peer).unwrap();
                link.refusal = false;
                link.admits_us = true;
                self.asked_again = false;
                self.ask_for_events(peer);
                self.update_settled();
            }
            Msg::Waiting { proof, .. } => {
                let link = self.links.get_mut(peer).unwrap();
                if link.refusal {
                    self.asked_again = false; // not their first word on us, so it is an answer
                }
                // Whether we were declined is worked out from the signed proof, not from what they say.
                link.refusal = true;
                link.admits_us = false;
                link.asked = false;
                let events = self.open_all(peer, proof.into_iter().take(MAX_PROOF).collect());
                self.accept_proof(events, peer);
            }
            Msg::Summary { devices } if admitted => {
                let devices: BTreeMap<String, Held> = devices.into_iter().take(MAX_DEVICES).collect();
                let differing = self.differing(&devices);
                let link = self.links.get_mut(peer).unwrap();
                link.summary = Some(devices);
                link.have.clear();
                if differing.is_empty() {
                    link.have_done = true;
                    self.send_missing(peer);
                } else {
                    link.have_done = false;
                    link.differing = differing.clone();
                    self.send(peer, Msg::Want { devices: differing.into_iter().collect() });
                }
            }
            Msg::Want { devices } if admitted => {
                let devices: HashSet<String> = devices.into_iter().take(MAX_DEVICES).collect();
                let ids: Vec<String> = self.state.events.values().filter(|e| devices.contains(&e.device)).map(|e| e.id.clone()).collect();
                self.send_ids(peer, ids);
            }
            Msg::Have { ids, done } if admitted => {
                let link = self.links.get_mut(peer).unwrap();
                link.have.extend(ids);
                link.have_done = done;
                if done {
                    self.send_missing(peer);
                }
            }
            Msg::Events { events } if trusted => {
                let events = self.open_all(peer, events);
                self.accept(events, Some(peer));
            }
            Msg::Accounts { accounts } => self.receive_accounts(peer, accounts),
            // Kept from anyone proven, since members tell us as they let us in, before we've synced
            // enough to count them. It only shows once they count: `members()` filters the rest.
            Msg::Voice { channel, muted, sharing, watching } => {
                let link = self.links.get_mut(peer).unwrap();
                link.voice = VoiceStatus { channel, muted, sharing, watching };
            }
            _ => {}
        }
    }

    fn receive_hello(&mut self, peer: &str, user: String, key: String, account: Vec<AccountWire>, sig: String) {
        let (Some(nonce), Some(b)) = (self.challenges.get(peer), self.bindings.get(peer)) else {
            return;
        };
        // From their side: their fingerprint is our remote one, and the other end is us.
        let text = self.hello_text(nonce, &b.remote_fingerprint, &b.local_fingerprint, &b.remote_id, &b.local_id);
        if !verify(&key, "hello", &sig, &text) {
            log::warn!("[server] {peer} didn't prove who they are on this link");
            return;
        }
        let Some(theirs) = super::account::Account::from_wires(&user, &account) else {
            log::warn!("[server] {peer} sent an account that doesn't check out");
            return;
        };
        if !theirs.device_by_key(&key).is_some_and(|d| d.removed.is_none()) {
            log::warn!("[server] {peer} signed with a device their account doesn't list");
            return;
        }
        self.challenges.remove(peer);
        if self.add_account(&user, &account) != AccountChange::None {
            self.dirty = true;
        }
        self.links.insert(
            peer.to_string(),
            Link {
                user_id: user,
                voice: VoiceStatus::default(),
                have: HashSet::new(),
                have_done: false,
                summary: None,
                differing: HashSet::new(),
                profile: None,
                invite: None,
                again: false,
                admitted: None,
                admits_us: false,
                refusal: false,
                asked: false,
                status: None,
                accounts_sent: HashMap::new(),
                budget_left: OUTSIDER_BUDGET,
                budget_since: now_ms(),
            },
        );
        self.send_request(peer);
        self.evaluate(peer);
    }

    fn send_request(&mut self, peer: &str) {
        let me = self.me().to_string();
        let member = self.is_member();
        let profile = if member { None } else { self.state.profiles.get(&me).map(|e| e.wire.clone()) };
        // Who let us in is for members, who may not have heard yet. Outsiders only need it while we're one too.
        let share = !member || self.links.get(peer).is_some_and(|l| self.state.is_member(&l.user_id));
        let proof: Vec<Ev> = if share { self.proof_of(&me) } else { vec![] };
        self.send_accounts_for(peer, &proof);
        let invite = (!member).then(|| InviteProof::new(&self.invite, &me));
        let again = self.asked_again;
        self.send(peer, Msg::Request { profile, again, proof: proof.iter().map(|e| e.wire.clone()).collect(), invite });
    }

    /// The membership proof for someone, with the server's first event so it can be checked.
    fn proof_of(&self, user: &str) -> Vec<Ev> {
        let mut proof: Vec<Ev> = self.state.genesis.iter().cloned().collect();
        proof.extend(self.state.membership.proof(user));
        proof
    }

    /// After being removed or declined: ask to be let in once more.
    pub fn ask_again(&mut self) {
        self.asked_again = true;
        let peers: Vec<String> = self.links.keys().cloned().collect();
        for peer in peers {
            self.send_request(&peer);
        }
    }

    fn receive_request(&mut self, peer: &str, profile: Option<Wire>, again: bool, proof: Vec<Wire>, invite: Option<InviteProof>) {
        let events = self.open_all(peer, proof.into_iter().take(MAX_PROOF).collect());
        self.accept_proof(events, peer);
        let profile = profile.map(|w| self.open_all(peer, vec![w])).and_then(|mut v| v.pop());
        let Some(link) = self.links.get(peer) else {
            return;
        };
        let user = link.user_id.clone();
        let invite = invite
            .filter(|p| p.holds(&self.id, &user))
            .and_then(|p| self.state.invite_by_key(&p.key, now_ms()).map(|e| e.id.clone()));
        if let Some(profile) = profile.filter(|p| p.kind() == Kind::Profile && p.author == user) {
            let was_asking = self.requests().iter().any(|(u, _)| *u == user);
            let link = self.links.get_mut(peer).unwrap();
            link.profile = Some(profile.clone());
            link.again = again;
            link.invite = invite;
            if link.admitted == Some(true) {
                self.accept(vec![profile], Some(peer));
            } else if !was_asking {
                if let Some((_, p)) = self.requests().into_iter().find(|(u, _)| *u == user) {
                    let copycat = self.state.namesakes(&user, &p.name) > 0;
                    self.news.push(News::Request { name: p.name, copycat });
                }
            }
        }
        // Answer each request with where they stand: a Waiting sent before they heard our hello
        // was dropped at their end.
        if let Some(link) = self.links.get_mut(peer).filter(|l| l.admitted != Some(true)) {
            link.status = None;
        }
        self.evaluate(peer);
    }

    /// Membership events from someone who may not be a member: take only those that count already.
    fn accept_proof(&mut self, events: Vec<Ev>, peer: &str) {
        let (first, rest): (Vec<Ev>, Vec<Ev>) = events.into_iter().partition(|e| matches!(e.kind(), Kind::Create | Kind::Owner | Kind::Role));
        self.accept(first, Some(peer));
        let counting: Vec<Ev> = rest.into_iter().filter(|e| self.state.membership.counts(e)).collect();
        self.accept(counting, Some(peer));
    }

    fn receive_accounts(&mut self, peer: &str, accounts: Vec<AccountEntry>) {
        let accounts: Vec<AccountEntry> = accounts.into_iter().take(MAX_ACCOUNTS).collect();
        let cost: usize = accounts.iter().map(|a| a.events.len()).sum();
        if !self.spend(peer, cost) {
            return;
        }
        let mut changed = false;
        for entry in accounts {
            changed |= self.add_account(&entry.user, &entry.events) != AccountChange::None;
        }
        if changed {
            self.dirty = true;
            self.open_keys();
            let peers: Vec<String> = self.links.keys().cloned().collect();
            for peer in &peers {
                self.evaluate(peer);
            }
        }
    }

    /// Decide whether a peer is a member, and tell them when the answer changes.
    fn evaluate(&mut self, peer: &str) {
        if !self.state.synced() {
            return; // we're new here ourselves
        }
        let Some(link) = self.links.get(peer) else {
            return;
        };
        let user = link.user_id.clone();
        let status = self.state.status(&user);
        let admitted = self.state.is_member(&user);
        if admitted && link.admitted != Some(true) {
            let link = self.links.get_mut(peer).unwrap();
            link.admitted = Some(true);
            let profile = link.profile.clone();
            self.send(peer, Msg::Admitted);
            if self.may_share(peer) {
                let voice = self.voice.clone();
                self.send(peer, voice.msg());
            }
            if let Some(profile) = profile {
                self.accept(vec![profile], Some(peer));
            }
        } else if !admitted && link.status != Some(status) {
            let link = self.links.get_mut(peer).unwrap();
            link.admitted = Some(false);
            link.asked = false;
            let proof = self.proof_of(&user);
            self.send_accounts_for(peer, &proof);
            self.send(peer, Msg::Waiting { declined: status != Status::None, proof: proof.iter().map(|e| e.wire.clone()).collect() });
            // Someone banned only needs to hear it once, and doesn't get to listen in.
            if status == Status::Banned {
                self.blocked.insert(peer.to_string(), (user.clone(), now_ms() + BANNED_BLOCK));
            }
        }
        if let Some(link) = self.links.get_mut(peer) {
            link.status = Some(status);
        }
        self.ask_for_events(peer);
        self.update_settled();
    }

    /// Settled once we've synced with an owner's device, or with two different members.
    fn update_settled(&mut self) {
        if self.settled || !self.state.synced() {
            return;
        }
        let confirmed: HashSet<&String> =
            self.links.values().filter(|l| l.admitted == Some(true) && l.admits_us && l.asked).map(|l| &l.user_id).collect();
        let me = self.me();
        // Another device of an owner's own account is an owner device too.
        let settled = confirmed.iter().any(|u| self.state.is_owner(u)) || confirmed.iter().filter(|u| **u != me).count() >= 2;
        if !settled {
            return;
        }
        log::info!("[server] {} settled: synced with an owner or two members", self.id);
        self.settled = true;
        self.dirty = true;
        // What we held back, now that nobody could have kept anything from us.
        let peers: Vec<String> = self.sharing_members().map(|(p, _)| p.clone()).collect();
        for peer in peers {
            let voice = self.voice.clone();
            self.send(&peer, voice.msg());
            self.send_missing(&peer);
        }
        self.maintain();
    }

    fn ask_for_events(&mut self, peer: &str) {
        let synced = self.state.synced();
        let Some(link) = self.links.get_mut(peer) else {
            return;
        };
        if link.asked || !link.admits_us || !(link.admitted == Some(true) || !synced) {
            return;
        }
        link.asked = true;
        let summary = Msg::Summary { devices: self.held() };
        self.send(peer, summary);
    }

    /// What we hold of each device's events.
    fn held(&self) -> BTreeMap<String, Held> {
        let mut held: BTreeMap<String, (Held, u64)> = BTreeMap::new();
        for e in self.state.events.values() {
            let (entry, digest) = held.entry(e.device.clone()).or_default();
            entry.max = entry.max.max(e.seq);
            entry.count += 1;
            *digest ^= id_digest(&e.id);
        }
        held.into_iter().map(|(device, (entry, digest))| (device, Held { digest: digest_text(digest), ..entry })).collect()
    }

    /// The devices of which we hold different events than they say they do, among those up to
    /// what they hold. Devices of which we have nothing up to there are left out: then there's
    /// nothing of theirs we could be missing to send.
    fn differing(&self, theirs: &BTreeMap<String, Held>) -> HashSet<String> {
        let mut ours: HashMap<&str, (usize, u64)> = HashMap::new();
        for e in self.state.events.values() {
            if theirs.get(&e.device).is_some_and(|h| e.seq <= h.max) {
                let (count, digest) = ours.entry(e.device.as_str()).or_default();
                *count += 1;
                *digest ^= id_digest(&e.id);
            }
        }
        ours.into_iter()
            .filter(|(device, (count, digest))| theirs.get(*device).is_some_and(|h| h.count != *count || h.digest != digest_text(*digest)))
            .map(|(device, _)| device.to_string())
            .collect()
    }

    /// Sends event ids, in as many messages as it takes, the last marked done.
    fn send_ids(&mut self, peer: &str, ids: Vec<String>) {
        let chunks: Vec<&[String]> = if ids.is_empty() { vec![&[]] } else { ids.chunks(IDS_PER_MESSAGE).collect() };
        let last = chunks.len() - 1;
        let msgs: Vec<Msg> = chunks.into_iter().enumerate().map(|(i, c)| Msg::Have { ids: c.to_vec(), done: i == last }).collect();
        for msg in msgs {
            self.send(peer, msg);
        }
    }

    /// Sends a member what they said they lack, once we may share with them.
    fn send_missing(&mut self, peer: &str) {
        if !self.may_share(peer) {
            return;
        }
        let Some(link) = self.links.get_mut(peer) else {
            return;
        };
        if !link.have_done {
            return;
        }
        // What we hold may have changed since their summary was compared: we may have been
        // holding back, and a device that lost what it saved can sign new events under old seqs.
        if let Some(summary) = link.summary.clone() {
            let differing = self.differing(&summary);
            let link = self.links.get_mut(peer).unwrap();
            let new: Vec<String> = differing.difference(&link.differing).cloned().collect();
            if !new.is_empty() {
                link.differing.extend(new);
                link.have_done = false;
                link.have.clear();
                let devices = link.differing.iter().cloned().collect();
                self.send(peer, Msg::Want { devices });
                return;
            }
        }
        let link = self.links.get_mut(peer).unwrap();
        link.have_done = false;
        let have = std::mem::take(&mut link.have);
        let summary = link.summary.take();
        let differing = std::mem::take(&mut link.differing);
        let lacks = |e: &Ev| match &summary {
            // From an older version, which sends all its ids.
            None => !have.contains(&e.id),
            Some(held) => match held.get(&e.device) {
                None => true,
                Some(h) => e.seq > h.max || (differing.contains(&e.device) && !have.contains(&e.id)),
            },
        };
        let missing = self.state.in_order(self.state.events.values().filter(|e| lacks(e)).cloned().collect());
        self.send_events(peer, &missing);
    }

    /// Takes from a link's budget of signature checks. Members' links have no limit.
    fn spend(&mut self, peer: &str, cost: usize) -> bool {
        let Some(link) = self.links.get_mut(peer) else {
            return true;
        };
        if link.admitted == Some(true) {
            return true;
        }
        let now = now_ms();
        if now - link.budget_since > 60_000 {
            link.budget_left = OUTSIDER_BUDGET;
            link.budget_since = now;
        }
        link.budget_left -= cost as i64;
        link.budget_left >= 0
    }

    /// Check signatures and contents, dropping whatever fails. A link that isn't a member has a
    /// budget of checks per minute, and is ignored beyond it, so nobody can keep us busy for free.
    fn open_all(&mut self, peer: &str, wires: Vec<Wire>) -> Vec<Ev> {
        let wires: Vec<Wire> = wires.into_iter().take(1000).collect();
        if !self.spend(peer, wires.len()) {
            return vec![];
        }
        wires.iter().filter_map(|w| open_event(w, &self.id).map_err(|e| log::warn!("[server] refused event: {e}")).ok()).collect()
    }

    /// Sends the accounts of these people that the peer doesn't have from us yet.
    fn send_accounts(&mut self, peer: &str, users: &[String]) {
        let Some(link) = self.links.get(peer) else {
            return;
        };
        let mut entries = vec![];
        for user in users {
            let Some(account) = self.state.accounts.get(user) else { continue };
            let wires = account.wires();
            if link.accounts_sent.get(user) == Some(&wires.len()) || *user == link.user_id {
                continue;
            }
            entries.push(AccountEntry { user: user.clone(), events: wires });
        }
        if entries.is_empty() {
            return;
        }
        if let Some(link) = self.links.get_mut(peer) {
            for entry in &entries {
                link.accounts_sent.insert(entry.user.clone(), entry.events.len());
            }
        }
        for chunk in entries.chunks(50) {
            self.send(peer, Msg::Accounts { accounts: chunk.to_vec() });
        }
    }

    fn send_accounts_for(&mut self, peer: &str, events: &[Ev]) {
        let mut users: Vec<String> = events.iter().map(|e| e.author.clone()).collect();
        users.sort();
        users.dedup();
        self.send_accounts(peer, &users);
    }

    fn send_events(&mut self, peer: &str, events: &[Ev]) {
        self.send_accounts_for(peer, events);
        let mut batch: Vec<Wire> = vec![];
        let mut size = 0;
        for event in events {
            if !batch.is_empty() && (size + event.wire.payload.len() > MAX_BATCH || batch.len() >= 200) {
                self.send(peer, Msg::Events { events: std::mem::take(&mut batch) });
                size = 0;
            }
            size += event.wire.payload.len();
            batch.push(event.wire.clone());
        }
        if !batch.is_empty() {
            self.send(peer, Msg::Events { events: batch });
        }
    }

    pub fn set_voice(&mut self, voice: VoiceStatus) {
        self.voice = voice;
        let peers: Vec<String> = self.sharing_members().map(|(p, _)| p.clone()).collect();
        for peer in peers {
            self.send(&peer, self.voice.msg());
        }
    }
}

/// A short public hash of a content key, to tell real keys from fakes.
fn key_check(secret: &[u8; 32]) -> String {
    hash_id(&format!("conclave/key-check/{}", b64(secret)), 22)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::account::{Account, Device};
    use crate::core::events::ChannelKind;

    fn person(name: &str) -> Rc<Identity> {
        let device = Device::create();
        let (account, _) = Account::create(&device, name).unwrap();
        Rc::new(Identity::new(device, account))
    }

    fn binding(a: &str, b: &str) -> Binding {
        Binding {
            local_fingerprint: format!("fp-{a}"),
            remote_fingerprint: format!("fp-{b}"),
            local_id: format!("id-{a}"),
            remote_id: format!("id-{b}"),
        }
    }

    /// Joins two servers by a link and delivers everything both ways until both are quiet.
    fn connect(a: &mut Server, an: &str, b: &mut Server, bn: &str) {
        a.on_join(bn, binding(an, bn));
        b.on_join(an, binding(bn, an));
        pump(a, an, b, bn);
    }

    fn pump(a: &mut Server, an: &str, b: &mut Server, bn: &str) {
        for _ in 0..60 {
            // Messages for other peers stay in the outbox for them.
            let (to_b, rest): (Vec<_>, Vec<_>) = a.outbox.drain(..).partition(|(p, _)| p == bn);
            a.outbox = rest;
            let (to_a, rest): (Vec<_>, Vec<_>) = b.outbox.drain(..).partition(|(p, _)| p == an);
            b.outbox = rest;
            if to_a.is_empty() && to_b.is_empty() {
                return;
            }
            for (_, msg) in to_b {
                let json = serde_json::to_string(&msg).unwrap();
                b.receive(an, serde_json::from_str(&json).unwrap());
            }
            for (_, msg) in to_a {
                a.receive(bn, msg);
            }
        }
        panic!("never settled");
    }

    fn founded(owner: &Rc<Identity>) -> (Server, String, String) {
        let mut a = Server::found("Club", owner.clone()).unwrap();
        let channel = random_id(22);
        a.set_channel(Channel { id: channel.clone(), name: "general".into(), kind: ChannelKind::Text, deleted: false }).unwrap();
        let lounge = random_id(22);
        a.set_channel(Channel { id: lounge.clone(), name: "Lounge".into(), kind: ChannelKind::Voice, deleted: false }).unwrap();
        a.set_profile(&Profile { name: "Olive".into(), bio: String::new() }).unwrap();
        (a, channel, lounge)
    }

    fn guest(invite: &str, name: &str) -> (Rc<Identity>, Server) {
        let identity = person(name);
        let mut server = Server::open(invite.to_string(), identity.clone(), SavedServer::default());
        server.set_profile(&Profile { name: name.into(), bio: String::new() }).ok();
        (identity, server)
    }

    fn texts(server: &Server, channel: &str) -> Vec<String> {
        server.state.visible_messages(channel).iter().filter_map(|m| server.message_text(m)).collect()
    }

    #[test]
    fn a_message_dated_into_the_past_stays_where_it_arrived() {
        let owner = person("Olive");
        let (mut a, channel, _) = founded(&owner);
        let invite = a.shareable_invite().unwrap();
        let (gus, mut b) = guest(&invite, "Gus");
        connect(&mut a, "a", &mut b, "b");
        a.decide(&gus.user_id, true).unwrap();
        pump(&mut a, "a", &mut b, "b");
        a.send_message(&channel, "one").unwrap();
        a.send_message(&channel, "two").unwrap();
        pump(&mut a, "a", &mut b, "b");

        // Gus signs a message with the smallest counter there is, to slip it in before "one".
        b.state.clock = 0;
        b.send_message(&channel, "backdated").unwrap();
        pump(&mut a, "a", &mut b, "b");
        let expected = vec!["one".to_string(), "two".to_string(), "backdated".to_string()];
        assert_eq!(texts(&a, &channel), expected, "where it reached the owner");

        // Someone new gets it where members saw it, not where its counter says.
        let (hal, mut c) = guest(&invite, "Hal");
        connect(&mut a, "a", &mut c, "c");
        a.decide(&hal.user_id, true).unwrap();
        pump(&mut a, "a", &mut c, "c");
        assert_eq!(texts(&c, &channel), expected, "where members saw it");

        // And so does the owner, after opening the server again.
        let reopened = Server::open(a.invite.clone(), owner.clone(), a.saved());
        assert_eq!(texts(&reopened, &channel), expected, "where it was saved");
    }

    #[test]
    fn a_guest_asks_is_accepted_and_syncs() {
        let owner = person("Olive");
        let (mut a, channel, lounge) = founded(&owner);
        a.send_message(&channel, "welcome").unwrap();
        let invite = a.shareable_invite().unwrap();
        let (gus, mut b) = guest(&invite, "Gus");
        connect(&mut a, "a", &mut b, "b");
        assert_eq!(a.requests().len(), 1);
        assert_eq!(b.access(), Access::Waiting);

        a.decide(&gus.user_id, true).unwrap();
        pump(&mut a, "a", &mut b, "b");
        assert_eq!(b.access(), Access::Member);
        assert!(b.settled, "synced with the owner");
        assert_eq!(b.state.name(), Some("Club"));
        assert_eq!(texts(&b, &channel), vec!["welcome".to_string()]);

        b.send_message(&channel, "thanks").unwrap();
        pump(&mut a, "a", &mut b, "b");
        assert_eq!(texts(&a, &channel), vec!["welcome".to_string(), "thanks".to_string()]);

        a.set_voice(VoiceStatus { channel: Some(lounge.clone()), ..Default::default() });
        pump(&mut a, "a", &mut b, "b");
        assert_eq!(b.voice_users(&lounge), vec![owner.user_id.clone()]);

        a.ban(&gus.user_id, true).unwrap();
        pump(&mut a, "a", &mut b, "b");
        assert_eq!(b.access(), Access::Banned);
        assert_eq!(texts(&a, &channel), vec!["welcome".to_string()]);
    }

    #[test]
    fn a_ban_changes_the_key_so_new_messages_stay_unreadable() {
        let owner = person("Olive");
        let (mut a, channel, _) = founded(&owner);
        let invite = a.shareable_invite().unwrap();
        let (gus, mut b) = guest(&invite, "Gus");
        connect(&mut a, "a", &mut b, "b");
        a.decide(&gus.user_id, true).unwrap();
        pump(&mut a, "a", &mut b, "b");
        a.send_message(&channel, "before").unwrap();
        pump(&mut a, "a", &mut b, "b");
        assert_eq!(texts(&b, &channel), vec!["before".to_string()]);

        a.ban(&gus.user_id, false).unwrap();
        a.send_message(&channel, "after").unwrap();
        // However the banned person gets the new events, they can't read them.
        let events: Vec<Ev> = a.state.events.values().cloned().collect();
        b.state.apply(&events[0], "");
        for e in &events {
            b.state.apply(e, "");
        }
        b.open_keys();
        let after = a.state.visible_messages(&channel).into_iter().find(|m| a.message_text(m).as_deref() == Some("after")).unwrap();
        assert!(b.message_text(&after).is_none());
    }

    #[test]
    fn reconnecting_sends_only_what_is_missing_even_from_the_middle() {
        let owner = person("Olive");
        let (mut a, channel, _) = founded(&owner);
        let invite = a.shareable_invite().unwrap();
        let (gus, mut b) = guest(&invite, "Gus");
        connect(&mut a, "a", &mut b, "b");
        a.decide(&gus.user_id, true).unwrap();
        pump(&mut a, "a", &mut b, "b");
        a.on_leave("b");
        b.on_leave("a");

        // Gus gets the later of two messages some other way, so what he lacks is in the middle.
        a.send_message(&channel, "first").unwrap();
        let first = a.state.events.values().last().cloned().unwrap();
        a.send_message(&channel, "second").unwrap();
        let second = a.state.events.values().last().cloned().unwrap();
        b.accept(vec![second], Some("elsewhere"));
        assert_eq!(texts(&b, &channel), vec!["second".to_string()]);

        connect(&mut a, "a", &mut b, "b");
        let mut shown = texts(&b, &channel);
        shown.sort();
        assert_eq!(shown, vec!["first".to_string(), "second".to_string()]);
        assert!(b.state.events.contains_key(&first.id));
        assert_eq!(a.state.events.len(), b.state.events.len());
    }

    #[test]
    fn a_hello_relayed_to_another_link_is_refused() {
        let owner = person("Olive");
        let (mut a, _, _) = founded(&owner);
        let invite = a.shareable_invite().unwrap();
        let (_, mut bob) = guest(&invite, "Bob");
        // Mallory has links to Alice (a) and Bob, and passes Alice's challenge to Bob.
        a.on_join("m", binding("a", "m1"));
        bob.on_join("m", binding("b", "m2"));
        let challenge = a.outbox.drain(..).find_map(|(_, m)| matches!(m, Msg::Challenge { .. }).then_some(m)).unwrap();
        bob.receive("m", challenge);
        let hello = bob.outbox.drain(..).find_map(|(_, m)| matches!(m, Msg::Hello { .. }).then_some(m)).unwrap();
        a.receive("m", hello);
        assert!(a.links.is_empty(), "Bob's hello was for his own link, not Mallory's link to Alice");
    }

    #[test]
    fn requests_need_a_live_invite() {
        let owner = person("Olive");
        let (mut a, _, _) = founded(&owner);
        let invite = a.shareable_invite().unwrap();
        let id = a.my_invites.keys().next().unwrap().clone();
        a.revoke_invite(&id).unwrap();
        assert!(a.shareable_invite().is_none());
        let (_, mut b) = guest(&invite, "Gus");
        connect(&mut a, "a", &mut b, "b");
        assert!(a.requests().is_empty(), "a revoked invite doesn't let anyone ask");

        let fresh = a.create_invite(None, Some(1)).unwrap();
        let (carl, mut c) = guest(&fresh, "Carl");
        connect(&mut a, "a", &mut c, "c");
        assert_eq!(a.requests().len(), 1);
        a.decide(&carl.user_id, true).unwrap();
        // Used once, it's used up.
        assert!(a.shareable_invite().is_none());
    }

    #[test]
    fn a_new_device_shares_nothing_until_settled() {
        let owner = person("Olive");
        let (mut a, channel, _) = founded(&owner);
        let invite = a.shareable_invite().unwrap();
        let (gus, mut b) = guest(&invite, "Gus");
        let (dee, mut d) = guest(&invite, "Dee");
        connect(&mut a, "a", &mut b, "b");
        connect(&mut a, "a", &mut d, "d");
        a.decide(&gus.user_id, true).unwrap();
        a.decide(&dee.user_id, true).unwrap();
        pump(&mut a, "a", &mut b, "b");
        pump(&mut a, "a", &mut d, "d");
        // A third member joins knowing only Gus.
        let (eve_id, mut e) = guest(&invite, "Eve");
        connect(&mut a, "a", &mut e, "e");
        a.decide(&eve_id.user_id, true).unwrap();
        pump(&mut a, "a", &mut b, "b");
        pump(&mut a, "a", &mut d, "d");
        // Eve's first sync on another device is from Gus alone.
        let mut e2 = Server::open(invite.clone(), eve_id.clone(), SavedServer::default());
        connect(&mut b, "b", &mut e2, "e");
        assert!(e2.state.synced());
        assert!(!e2.settled);
        e2.send_message(&channel, "hi").unwrap();
        pump(&mut b, "b", &mut e2, "e");
        assert!(b.state.visible_messages(&channel).iter().all(|m| m.author != eve_id.user_id));
        // Meeting a second member settles it, and what was held back goes out.
        connect(&mut d, "d", &mut e2, "e");
        assert!(e2.settled);
        pump(&mut b, "b", &mut e2, "e");
        assert!(b.state.visible_messages(&channel).iter().any(|m| m.author == eve_id.user_id));
        let _ = e;
    }

    #[test]
    fn co_owners_can_rename_and_ban() {
        let owner = person("Olive");
        let (mut a, _, _) = founded(&owner);
        let invite = a.shareable_invite().unwrap();
        let (cora, mut c) = guest(&invite, "Cora");
        let (gus, mut g) = guest(&invite, "Gus");
        connect(&mut a, "a", &mut c, "c");
        connect(&mut a, "a", &mut g, "g");
        a.decide(&cora.user_id, true).unwrap();
        a.decide(&gus.user_id, true).unwrap();
        a.set_owner(&cora.user_id, true).unwrap();
        pump(&mut a, "a", &mut c, "c");
        assert!(c.is_owner());
        c.rename("Cora's club").unwrap();
        c.ban(&gus.user_id, false).unwrap();
        pump(&mut a, "a", &mut c, "c");
        assert_eq!(a.state.name(), Some("Cora's club"));
        assert_eq!(a.state.status(&gus.user_id), Status::Banned);
        assert!(c.ban(&owner.user_id, false).is_err());
        let _ = g;
    }
}
