//! What a server looks like, worked out from its events. The order events arrive in doesn't
//! matter: members holding the same events always see the same server. So anything that depends
//! on a permission is decided when looking, not when the event arrives.
//!
//! Only events that count are kept and passed on. The rest, such as a message from someone not
//! let in, or a decision by someone whose permission hasn't arrived, wait in a pool in memory
//! until they count. That way nobody can make members store and spread things nobody sees.
//!
//! Every event must be signed by a device its author's account lists. The state keeps the
//! accounts of everyone it hears from. When an account removes a device, the events that device
//! signed beyond what the removal allows stop counting, so the state is worked out again.

use super::account::{Account, AccountWire};
use super::events::{Body, Channel, Ev, Kind, MAX_CLOCK_SKEW, Permission, Profile, is_newer};
use super::membership::{Admission, Heard, Membership, replace_latest};
use indexmap::IndexMap;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

/// Events that can't count yet wait here, in memory only, so nobody can fill storage with them.
const POOL_LIMIT: usize = 5000;
/// Of which any one link may fill this many, so one can't push out what others sent.
const POOL_PER_SOURCE: usize = 1000;
/// Accounts kept per server.
const ACCOUNTS_MAX: usize = 5000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Owner,
    Member,
    Banned,
    Removed,
    Declined,
    None,
}

#[derive(PartialEq, Eq)]
enum Verdict {
    Yes,
    Later,
    Never,
}

/// A channel's visible messages, kept up to date as messages arrive.
#[derive(Clone, Default)]
pub struct Visible {
    pub messages: Vec<Ev>,
    /// The time each one shows: the latest so far, so a time shown never goes back.
    pub shown: Vec<i64>,
    /// The `rules` this was worked out under.
    rules: u64,
    /// How many of the channel's messages have been looked at.
    looked: usize,
}

#[derive(Default)]
pub struct Applied {
    pub added: Vec<Ev>,
    pub removed: Vec<String>,
    enabled: bool,
}

/// What taking in an account changed.
#[derive(Debug, PartialEq, Eq)]
pub enum AccountChange {
    None,
    /// New, or more devices.
    Grown,
    /// A device was removed: the state was worked out again.
    Rebuilt,
}

/// Compares names the way people see them: by Unicode's confusable skeleton (UTS #39), so "Аlice"
/// with a Cyrillic А, or with a zero-width space, is the same as "Alice". Case and spacing aside.
pub fn name_skeleton(name: &str) -> String {
    let skeleton: String = unicode_security::skeleton(name).collect();
    skeleton.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

pub struct ServerState {
    pub server_id: String,
    self_id: String,
    /// id -> (event, the link it came from)
    pool: IndexMap<String, (Ev, String)>,
    pool_counts: HashMap<String, usize>,
    /// message id -> pooled 'delete' events for it
    pool_deletes: HashMap<String, IndexMap<String, Ev>>,
    /// Goes up with every change, so views can tell when to redraw.
    pub version: u64,
    /// Goes up with every change other than a new message: anything that can change which
    /// messages count, who wrote them, or what may be done with them.
    pub rules: u64,
    /// channel id -> its visible messages, valid while `rules` stays the same.
    visible: RefCell<HashMap<String, Rc<Visible>>>,
    /// user id -> (their profile event's id, the confusable skeleton of its name)
    skeletons: RefCell<HashMap<String, (String, String)>>,
    /// id -> event, only those still needed
    pub events: IndexMap<String, Ev>,
    /// The server's first event.
    pub genesis: Option<Ev>,
    /// latest 'server' event
    pub info: Option<Ev>,
    pub membership: Membership,
    /// user id -> their account
    pub accounts: HashMap<String, Account>,
    /// The largest Lamport clock seen.
    pub clock: u64,
    /// 'invite' events by id
    pub invites: IndexMap<String, Ev>,
    /// invite id -> 'revoke' events
    revokes: HashMap<String, Vec<Ev>>,
    /// 'key' events by id
    pub keys: IndexMap<String, Ev>,
    pub shares: IndexMap<String, Ev>,
    /// channel id -> author -> latest 'channel' event
    pub channel_events: IndexMap<String, HashMap<String, Ev>>,
    /// user id -> latest 'profile' event
    pub profiles: HashMap<String, Ev>,
    /// channel id -> 'message' events, in the order they reached this device. Not by the author's
    /// counter or clock: those are the author's to choose, so ordering by them would let anyone
    /// date a message into an old conversation.
    messages: HashMap<String, Vec<Ev>>,
    /// message id -> 'delete' events
    deletions: HashMap<String, Vec<Ev>>,
}

impl ServerState {
    pub fn new(server_id: String, self_id: String) -> Self {
        Self {
            server_id,
            self_id,
            pool: IndexMap::new(),
            pool_counts: HashMap::new(),
            pool_deletes: HashMap::new(),
            version: 0,
            rules: 0,
            visible: RefCell::new(HashMap::new()),
            skeletons: RefCell::new(HashMap::new()),
            events: IndexMap::new(),
            genesis: None,
            info: None,
            membership: Membership::default(),
            accounts: HashMap::new(),
            clock: 0,
            invites: IndexMap::new(),
            revokes: HashMap::new(),
            keys: IndexMap::new(),
            shares: IndexMap::new(),
            channel_events: IndexMap::new(),
            profiles: HashMap::new(),
            messages: HashMap::new(),
            deletions: HashMap::new(),
        }
    }

    /// Whether we have the server's first event, so we know who founded it.
    pub fn synced(&self) -> bool {
        self.genesis.is_some()
    }

    /// The user this state is kept for.
    pub fn self_id(&self) -> &str {
        &self.self_id
    }

    pub fn founder(&self) -> &str {
        &self.membership.founder
    }

    pub fn name(&self) -> Option<&str> {
        match self.info.as_ref().or(self.genesis.as_ref()).map(|e| &e.body) {
            Some(Body::Server { name } | Body::Create { name, .. }) => Some(name),
            _ => None,
        }
    }

    /* ---------- Accounts ---------- */

    /// Takes in someone's account events. Returns what that changed.
    pub fn add_account(&mut self, user: &str, wires: &[AccountWire]) -> AccountChange {
        if self.accounts.get(user).is_some_and(|a| !a.has_new(wires)) {
            return AccountChange::None;
        }
        let before = self.accounts.get(user).map(|a| a.devices.clone());
        match self.accounts.get_mut(user) {
            Some(account) => {
                if !account.merge(wires) {
                    return AccountChange::None;
                }
            }
            None => {
                if self.accounts.len() >= ACCOUNTS_MAX {
                    return AccountChange::None;
                }
                let Some(account) = Account::from_wires(user, wires) else {
                    return AccountChange::None;
                };
                self.accounts.insert(user.to_string(), account);
            }
        }
        let after = &self.accounts[user].devices;
        let shrank = before.as_ref().is_some_and(|before| {
            before.iter().any(|(id, old)| after.get(id).is_none_or(|new| new.removed != old.removed))
        });
        if shrank {
            self.rebuild();
            return AccountChange::Rebuilt;
        }
        if before.as_ref() == Some(after) {
            return AccountChange::None;
        }
        // Events signed by a device we didn't know may count now.
        let mut out = Applied { enabled: true, ..Default::default() };
        self.drain(&mut out);
        self.version += 1;
        self.rules += 1;
        AccountChange::Grown
    }

    /// Works everything out again from the events held.
    fn rebuild(&mut self) {
        let mut all: Vec<(Ev, String)> = self.events.values().map(|e| (e.clone(), String::new())).collect();
        all.extend(self.pool.values().cloned());
        all.sort_by(|a, b| super::events::by_rank(&a.0, &b.0));
        let accounts = std::mem::take(&mut self.accounts);
        let (version, rules) = (self.version, self.rules);
        *self = ServerState::new(self.server_id.clone(), self.self_id.clone());
        self.accounts = accounts;
        self.version = version + 1;
        self.rules = rules + 1;
        for (event, source) in all {
            self.apply(&event, &source);
        }
    }

    /// Whether an event's device belongs to its author, and still counts there.
    fn device_verdict(&self, event: &Ev) -> Verdict {
        let Some(account) = self.accounts.get(&event.author) else {
            return Verdict::Later;
        };
        let Some(device) = account.device(&event.device) else {
            return Verdict::Later;
        };
        if device.public.key != event.wire.key {
            return Verdict::Never;
        }
        if device.counts(&self.server_id, event.seq) { Verdict::Yes } else { Verdict::Never }
    }

    /* ---------- Reading the server ---------- */

    /// The newest event about a channel by someone allowed to manage channels.
    pub fn channel_event(&self, channel_id: &str) -> Option<&Ev> {
        let mut latest: Option<&Ev> = None;
        for event in self.channel_events.get(channel_id)?.values() {
            if self.can(&event.author, Permission::Channels) && is_newer(event, latest) {
                latest = Some(event);
            }
        }
        latest
    }

    pub fn channel(&self, channel_id: &str) -> Option<Channel> {
        match &self.channel_event(channel_id)?.body {
            Body::Channel(c) if !c.deleted => Some(c.clone()),
            _ => None,
        }
    }

    pub fn channels(&self) -> Vec<Channel> {
        let mut list: Vec<Channel> = self.channel_events.keys().filter_map(|id| self.channel(id)).collect();
        list.sort_by_key(|c| c.name.to_lowercase());
        list
    }

    pub fn profile(&self, user: &str) -> Option<&Profile> {
        match &self.profiles.get(user)?.body {
            Body::Profile(p) => Some(p),
            _ => None,
        }
    }

    pub fn name_of(&self, user: &str) -> String {
        self.profile(user).map(|p| p.name.clone()).unwrap_or_else(|| "Unknown".into())
    }

    /// Other people already known here by a name that looks the same: a sign of a copycat.
    pub fn namesakes(&self, user: &str, name: &str) -> usize {
        let wanted = name_skeleton(name);
        // Skeletons take a while to work out, so each profile's is kept until it changes.
        let mut skeletons = self.skeletons.borrow_mut();
        self.profiles
            .iter()
            .filter(|(id, event)| {
                if *id == user {
                    return false;
                }
                let Body::Profile(p) = &event.body else { return false };
                let (seen, skeleton) =
                    skeletons.entry((*id).clone()).or_insert_with(|| (event.id.clone(), name_skeleton(&p.name)));
                if *seen != event.id {
                    *seen = event.id.clone();
                    *skeleton = name_skeleton(&p.name);
                }
                *skeleton == wanted
            })
            .count()
    }

    pub fn admission(&self, user: &str) -> Admission {
        self.membership.admission(user)
    }

    pub fn status(&self, user: &str) -> Status {
        if self.membership.is_banned(user) {
            return Status::Banned;
        }
        match self.admission(user) {
            Admission::Owner => Status::Owner,
            Admission::Member => Status::Member,
            Admission::Removed => Status::Removed,
            Admission::Declined => Status::Declined,
            Admission::None => Status::None,
        }
    }

    pub fn is_member(&self, user: &str) -> bool {
        matches!(self.status(user), Status::Owner | Status::Member)
    }

    pub fn is_owner(&self, user: &str) -> bool {
        self.membership.is_owner(user)
    }

    pub fn can(&self, user: &str, permission: Permission) -> bool {
        self.membership.can(user, permission)
    }

    /// Whether someone was ever let in. Their messages up to a removal count.
    pub fn was_let_in(&self, user: &str) -> bool {
        matches!(self.admission(user), Admission::Owner | Admission::Member | Admission::Removed)
    }

    /// Whether this message counts: its author was let in, and no ban or removal cuts it off.
    fn is_heard(&self, message: &Ev, heard: &Heard) -> bool {
        heard.counts(&message.device, message.seq) && message.ts >= self.joined_at(&message.author)
    }

    /// People other than the author and owners whose deletion of a message counts.
    pub fn moderated_by(&self, message: &Ev) -> Vec<String> {
        if self.is_owner(&message.author) {
            return vec![];
        }
        self.deletions
            .get(&message.id)
            .into_iter()
            .flatten()
            .map(|d| d.author.clone())
            .filter(|id| self.can(id, Permission::Messages))
            .collect()
    }

    /// Whether someone allowed to delete others' messages hid this one.
    fn is_moderated(&self, message: &Ev) -> bool {
        !self.is_owner(&message.author)
            && self.deletions.get(&message.id).into_iter().flatten().any(|d| self.can(&d.author, Permission::Messages))
    }

    /// Messages dated before their author was let in don't count. A little slack allows for clocks.
    fn joined_at(&self, user: &str) -> i64 {
        self.membership.first_approval(user).saturating_sub(MAX_CLOCK_SKEW)
    }

    pub fn visible_messages(&self, channel_id: &str) -> Vec<Ev> {
        self.visible(channel_id).messages.clone()
    }

    /// A channel's visible messages. Only messages that arrived since the last call are looked
    /// at, unless something other than a message changed (`rules`), which can change them all.
    pub fn visible(&self, channel_id: &str) -> Rc<Visible> {
        let all = self.messages.get(channel_id).map_or(&[][..], Vec::as_slice);
        let mut cache = self.visible.borrow_mut();
        let entry = cache.entry(channel_id.to_string()).or_insert_with(|| Rc::new(Visible { rules: u64::MAX, ..Default::default() }));
        if entry.rules != self.rules || entry.looked > all.len() {
            *entry = Rc::new(Visible { rules: self.rules, ..Default::default() });
        }
        if entry.looked < all.len() {
            let visible = Rc::make_mut(entry);
            // A channel nobody allowed made shows nothing.
            if self.channel_event(channel_id).is_some() {
                let mut heard: HashMap<&str, Heard> = HashMap::new();
                let mut latest = visible.shown.last().copied().unwrap_or(0);
                for m in &all[visible.looked..] {
                    let rule = heard.entry(m.author.as_str()).or_insert_with(|| self.membership.heard(&m.author));
                    if self.is_heard(m, rule) && !self.is_moderated(m) {
                        latest = latest.max(m.ts);
                        visible.messages.push(m.clone());
                        visible.shown.push(latest);
                    }
                }
            }
            visible.looked = all.len();
        }
        entry.clone()
    }

    pub fn all_messages(&self) -> impl Iterator<Item = &Ev> {
        self.messages.values().flatten()
    }

    /// Events in an order that applies cleanly and keeps messages where they arrived: each kind's
    /// prerequisites first, messages in the order they reached us, the rest by rank. What we save
    /// and what we send others is in this order, so a new device sees what members saw.
    pub fn in_order(&self, mut events: Vec<Ev>) -> Vec<Ev> {
        let arrival: HashMap<&str, usize> =
            self.messages.values().flat_map(|list| list.iter().enumerate().map(|(i, m)| (m.id.as_str(), i))).collect();
        events.sort_by(|a, b| {
            if a.kind() == Kind::Message && b.kind() == Kind::Message {
                let at = |e: &Ev| arrival.get(e.id.as_str()).copied().unwrap_or(usize::MAX);
                at(a).cmp(&at(b)).then_with(|| super::events::by_rank(a, b))
            } else {
                super::events::by_rank(a, b)
            }
        });
        events
    }

    /// The highest `seq` of each of someone's devices among the events here: what a ban or
    /// removal by us lets count.
    pub fn last_seqs(&self, user: &str) -> BTreeMap<String, u64> {
        let mut out: BTreeMap<String, u64> = BTreeMap::new();
        for event in self.events.values().chain(self.pool.values().map(|(e, _)| e)) {
            if event.author == user {
                let last = out.entry(event.device.clone()).or_insert(0);
                *last = (*last).max(event.seq);
            }
        }
        out
    }

    /* ---------- Invites ---------- */

    /// Whether an invite counts now: made by someone who may let people in, not revoked, not
    /// expired, and not used up.
    pub fn invite_usable(&self, invite: &Ev, now: i64) -> bool {
        let Body::Invite { expires, uses, .. } = &invite.body else {
            return false;
        };
        let m = &self.membership;
        let made_ok = m.can(&invite.author, Permission::Approve);
        let revoked = self.revokes.get(&invite.id).into_iter().flatten().any(|r| {
            r.author == invite.author || m.is_owner(&r.author) || m.can(&r.author, Permission::Approve)
        });
        made_ok && !revoked && expires.is_none_or(|e| e > now) && uses.is_none_or(|u| m.uses_of(&invite.id) < u as usize)
    }

    /// The usable invite with this public key.
    pub fn invite_by_key(&self, key: &str, now: i64) -> Option<&Ev> {
        self.invites.values().find(|e| matches!(&e.body, Body::Invite { key: k, .. } if k == key) && self.invite_usable(e, now))
    }

    /* ---------- Content keys ---------- */

    /// The key to seal new messages with: the highest epoch, and of several, the smallest id.
    pub fn current_key(&self) -> Option<&Ev> {
        self.keys.values().filter(|e| self.key_counts(e)).max_by(|a, b| epoch_of(a).cmp(&epoch_of(b)).then(b.id.cmp(&a.id)))
    }

    fn key_counts(&self, key: &Ev) -> bool {
        let a = &key.author;
        self.is_owner(a) || self.can(a, Permission::Ban) || self.can(a, Permission::Approve)
    }

    pub fn next_epoch(&self) -> u32 {
        self.keys.values().map(epoch_of).max().map_or(0, |e| e + 1)
    }

    /* ---------- Taking in events ---------- */

    /// Whether an event counts now, may count once something else arrives, or never will.
    fn admissible(&self, event: &Ev) -> Verdict {
        if event.kind() == Kind::Create {
            return if self.genesis.is_some() { Verdict::Never } else { self.device_verdict(event) };
        }
        // Before the first event nothing can be checked, except our own profile, which we send
        // with a request to join.
        if self.genesis.is_none() {
            let own_profile = event.kind() == Kind::Profile && event.author == self.self_id;
            return if own_profile { self.device_verdict(event) } else { Verdict::Later };
        }
        match self.device_verdict(event) {
            Verdict::Yes => {}
            other => return other,
        }
        let author = &event.author;
        let owner = self.is_owner(author);
        let yes_or_later = |ok: bool| if ok { Verdict::Yes } else { Verdict::Later };
        match &event.body {
            Body::Create { .. } => Verdict::Never,
            Body::Owner { .. } => {
                if self.membership.is_founder(author) {
                    Verdict::Yes
                } else {
                    Verdict::Never
                }
            }
            // Someone may yet be made a co-owner.
            Body::Server { .. } | Body::Role { .. } => yes_or_later(owner),
            Body::Admit { user, .. } | Body::Ban { user, .. } if self.membership.is_founder(user) => Verdict::Never,
            Body::Admit { .. } | Body::Ban { .. } | Body::Unban { .. } => yes_or_later(self.membership.counts(event)),
            Body::Invite { .. } => yes_or_later(self.can(author, Permission::Approve)),
            Body::Revoke { invite } => {
                let by_maker = self.invites.get(invite).is_some_and(|i| i.author == *author);
                yes_or_later(by_maker || owner || self.can(author, Permission::Approve))
            }
            Body::Key { .. } => yes_or_later(self.key_counts(event)),
            Body::Share { .. } => yes_or_later(self.was_let_in(author)),
            Body::Channel(_) => yes_or_later(self.can(author, Permission::Channels)),
            Body::Profile(_) => yes_or_later(
                *author == self.self_id
                    || self.admission(author) != Admission::None
                    || self.membership.decisions.contains_key(author)
                    || self.membership.bans.contains_key(author),
            ),
            Body::Message { channel, key, .. } => yes_or_later(
                self.was_let_in(author)
                    && self.channel_event(channel).is_some()
                    && self.keys.contains_key(key)
                    && self.is_heard(event, &self.membership.heard(author)),
            ),
            Body::Delete { target, hide } => {
                // One for a message not here yet is kept from people who were let in, so it applies when the message comes.
                let Some(message) = self.events.get(target) else {
                    return yes_or_later(owner || self.was_let_in(author));
                };
                if message.kind() != Kind::Message {
                    return Verdict::Never;
                }
                let allowed = owner
                    || *author == message.author
                    || (self.can(author, Permission::Messages) && !self.is_owner(&message.author));
                yes_or_later(allowed && !(*hide && !owner))
            }
        }
    }

    /// Take in an event, and any pooled ones it lets count. `source` names the link it came from,
    /// so no one link can fill the pool. Returns None if nothing changed.
    pub fn apply(&mut self, event: &Ev, source: &str) -> Option<Applied> {
        if self.events.contains_key(&event.id) || self.pool.contains_key(&event.id) {
            return None;
        }
        match self.admissible(event) {
            Verdict::Yes => {}
            Verdict::Later => {
                self.add_to_pool(event, source);
                return None;
            }
            Verdict::Never => return None,
        }
        let mut out = Applied::default();
        if !self.apply_now(event, &mut out) {
            return None;
        }
        self.drain(&mut out);
        (!out.added.is_empty() || !out.removed.is_empty()).then_some(out)
    }

    /// Takes in a batch, as `apply` does each, but looks through the pool only once at the end:
    /// a batch of history full of decisions would otherwise go through it after each one.
    pub fn apply_all(&mut self, events: &[Ev], source: &str) -> Option<Applied> {
        let mut out = Applied::default();
        for event in events {
            if self.events.contains_key(&event.id) || self.pool.contains_key(&event.id) {
                continue;
            }
            match self.admissible(event) {
                Verdict::Yes => {
                    self.apply_now(event, &mut out);
                }
                Verdict::Later => self.add_to_pool(event, source),
                Verdict::Never => {}
            }
        }
        self.drain(&mut out);
        (!out.added.is_empty() || !out.removed.is_empty()).then_some(out)
    }

    fn apply_now(&mut self, event: &Ev, out: &mut Applied) -> bool {
        let Some(removed) = self.handle(event) else {
            return false;
        };
        self.clock = self.clock.max(event.clock);
        self.events.insert(event.id.clone(), event.clone());
        out.added.push(event.clone());
        for id in removed {
            self.events.shift_remove(&id);
            out.added.retain(|e| e.id != id);
            out.removed.push(id);
        }
        self.version += 1;
        if event.kind() != Kind::Message {
            self.rules += 1;
        }
        // A message lets deletions of it count.
        if event.kind() == Kind::Message {
            let waiting: Vec<Ev> = self.pool_deletes.get(&event.id).map(|m| m.values().cloned().collect()).unwrap_or_default();
            for deletion in waiting {
                self.try_pooled(&deletion, out);
            }
        }
        if matches!(
            event.kind(),
            Kind::Create | Kind::Owner | Kind::Role | Kind::Server | Kind::Admit | Kind::Unban | Kind::Channel | Kind::Key | Kind::Invite
        ) {
            out.enabled = true;
        }
        true
    }

    fn try_pooled(&mut self, event: &Ev, out: &mut Applied) -> bool {
        let verdict = self.admissible(event);
        if verdict == Verdict::Later {
            return false;
        }
        self.remove_from_pool(&event.id);
        verdict == Verdict::Yes && self.apply_now(event, out)
    }

    /// Apply pooled events that count now, until nothing more changes.
    fn drain(&mut self, out: &mut Applied) {
        while out.enabled && !self.pool.is_empty() {
            out.enabled = false;
            let mut pooled: Vec<Ev> = self.pool.values().map(|(e, _)| e.clone()).collect();
            pooled.sort_by(super::events::by_rank);
            for event in pooled {
                self.try_pooled(&event, out);
            }
        }
    }

    /// Pooled bans that may count later.
    pub fn pooled_bans(&self, user: &str) -> Vec<Ev> {
        self.pool.values().map(|(e, _)| e).filter(|e| matches!(&e.body, Body::Ban { user: u, .. } if u == user)).cloned().collect()
    }

    fn add_to_pool(&mut self, event: &Ev, source: &str) {
        // A full share for this link, or a full pool: make room from whoever holds the most.
        if self.pool_counts.get(source).copied().unwrap_or(0) >= POOL_PER_SOURCE {
            self.evict_from(source);
        } else if self.pool.len() >= POOL_LIMIT {
            let biggest = self.pool_counts.iter().max_by_key(|(_, n)| **n).map(|(s, _)| s.clone()).unwrap_or_default();
            self.evict_from(&biggest);
        }
        self.pool.insert(event.id.clone(), (event.clone(), source.to_string()));
        *self.pool_counts.entry(source.to_string()).or_default() += 1;
        if let Body::Delete { target, .. } = &event.body {
            self.pool_deletes.entry(target.clone()).or_default().insert(event.id.clone(), event.clone());
        }
    }

    fn evict_from(&mut self, source: &str) {
        let oldest = self.pool.iter().find(|(_, (_, s))| s == source).map(|(id, _)| id.clone());
        if let Some(id) = oldest {
            self.remove_from_pool(&id);
        }
    }

    fn remove_from_pool(&mut self, id: &str) {
        let Some((event, source)) = self.pool.shift_remove(id) else {
            return;
        };
        if let Some(n) = self.pool_counts.get_mut(&source) {
            *n -= 1;
            if *n == 0 {
                self.pool_counts.remove(&source);
            }
        }
        if let Body::Delete { target, .. } = &event.body {
            if let Some(waiting) = self.pool_deletes.get_mut(target) {
                waiting.shift_remove(&event.id);
                if waiting.is_empty() {
                    self.pool_deletes.remove(target);
                }
            }
        }
    }

    /// Returns the ids an event replaced, or None if it changes nothing.
    fn handle(&mut self, event: &Ev) -> Option<Vec<String>> {
        match &event.body {
            Body::Create { .. } => {
                self.genesis = Some(event.clone());
                self.membership.founder = event.author.clone();
                Some(vec![])
            }
            Body::Server { .. } => {
                if !self.is_owner(&event.author) || !is_newer(event, self.info.as_ref()) {
                    return None;
                }
                let removed = self.info.as_ref().map(|e| vec![e.id.clone()]).unwrap_or_default();
                self.info = Some(event.clone());
                Some(removed)
            }
            Body::Owner { .. } => self.membership.on_owner(event),
            Body::Role { .. } => self.membership.on_role(event),
            Body::Admit { .. } => self.membership.on_admit(event),
            Body::Ban { .. } => self.membership.on_ban(event),
            Body::Unban { .. } => self.membership.on_unban(event),
            Body::Invite { .. } => {
                self.invites.insert(event.id.clone(), event.clone());
                Some(vec![])
            }
            Body::Revoke { invite } => {
                self.revokes.entry(invite.clone()).or_default().push(event.clone());
                Some(vec![])
            }
            Body::Key { .. } => {
                self.keys.insert(event.id.clone(), event.clone());
                Some(vec![])
            }
            Body::Share { .. } => {
                self.shares.insert(event.id.clone(), event.clone());
                Some(vec![])
            }
            Body::Channel(c) => replace_latest(self.channel_events.entry(c.id.clone()).or_default(), event.author.clone(), event),
            Body::Profile(_) => replace_latest(&mut self.profiles, event.author.clone(), event),
            Body::Message { channel, .. } => {
                if self.deletions.get(&event.id).into_iter().flatten().any(|d| self.erases(d, event)) {
                    return None;
                }
                self.messages.entry(channel.clone()).or_default().push(event.clone());
                Some(vec![])
            }
            Body::Delete { target, .. } => {
                let message = self.events.get(target).cloned();
                if message.as_ref().is_some_and(|m| m.kind() != Kind::Message) {
                    return None;
                }
                // Kept even if the message hasn't arrived yet, so it stays deleted when it does.
                self.deletions.entry(target.clone()).or_default().push(event.clone());
                let Some(message) = message.filter(|m| self.erases(event, m)) else {
                    return Some(vec![]);
                };
                if let Body::Message { channel, .. } = &message.body {
                    if let Some(list) = self.messages.get_mut(channel) {
                        list.retain(|m| m.id != message.id);
                    }
                }
                Some(vec![target.clone()])
            }
        }
    }

    /// Authors and owners erase a message for good. Permissions can change, so a moderator's
    /// deletion only hides it (see moderated_by).
    fn erases(&self, deletion: &Ev, message: &Ev) -> bool {
        let Body::Delete { hide, .. } = deletion.body else {
            return false;
        };
        !hide && (deletion.author == message.author || self.is_owner(&deletion.author))
    }
}

fn epoch_of(key: &Ev) -> u32 {
    match key.body {
        Body::Key { epoch, .. } => epoch,
        _ => 0,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::core::account::Device;
    use crate::core::bytes::{now_ms, random_id};
    use crate::core::events::{ChannelKind, Signing, create_event};

    /// Someone with an account and one device, signing events in one server.
    pub struct Person {
        pub device: Device,
        pub account: Account,
        pub seq: u64,
    }

    impl Person {
        pub fn new(name: &str) -> Self {
            let device = Device::create();
            let (account, _) = Account::create(&device, name).unwrap();
            Self { device, account, seq: 0 }
        }

        pub fn id(&self) -> String {
            self.account.user_id.clone()
        }

        pub fn sign(&mut self, server: &str, body: Body, clock: u64) -> Ev {
            self.seq += 1;
            let user = self.id();
            create_event(&Signing { device: &self.device, user: &user, server, seq: self.seq, clock }, body, now_ms()).unwrap()
        }
    }

    fn channel(id: &str) -> Body {
        Body::Channel(Channel { id: id.to_string(), name: "general".into(), kind: ChannelKind::Text, deleted: false })
    }

    /// A server founded by `owner` with one channel and a key, and a guest let in.
    fn setup(owner: &mut Person, guest: &Person) -> (String, String, String, Vec<Ev>) {
        let genesis = owner.sign("", Body::Create { name: "Club".into(), nonce: random_id(22) }, 1);
        let server = genesis.id.clone();
        let channel_id = random_id(22);
        let key = owner.sign(&server, Body::Key { epoch: 0, check: random_id(22), boxes: BTreeMap::new() }, 2);
        let events = vec![
            genesis,
            owner.sign(&server, channel(&channel_id), 3),
            key.clone(),
            owner.sign(&server, Body::Admit { user: guest.id(), approved: true, invite: None, upto: BTreeMap::new() }, 4),
        ];
        (server, channel_id, key.id.clone(), events)
    }

    fn state_for(server: &str, people: &[&Person]) -> ServerState {
        let mut state = ServerState::new(server.to_string(), people[0].id());
        for p in people {
            state.add_account(&p.id(), &p.account.wires());
        }
        state
    }

    fn message(p: &mut Person, server: &str, channel: &str, key: &str, clock: u64) -> Ev {
        p.sign(server, Body::Message { channel: channel.into(), key: key.into(), text: "sealed".into() }, clock)
    }

    #[test]
    fn order_of_arrival_does_not_matter() {
        let mut owner = Person::new("Owner");
        let mut guest = Person::new("Guest");
        let (server, channel, key, mut events) = setup(&mut owner, &guest);
        events.push(message(&mut guest, &server, &channel, &key, 5));
        let mut forward = state_for(&server, &[&owner, &guest]);
        let mut backward = state_for(&server, &[&owner, &guest]);
        for e in &events {
            forward.apply(e, "a");
        }
        for e in events.iter().rev() {
            backward.apply(e, "a");
        }
        assert_eq!(forward.visible_messages(&channel).len(), 1);
        assert_eq!(backward.visible_messages(&channel).len(), 1);
        assert_eq!(backward.status(&guest.id()), Status::Member);
    }

    #[test]
    fn events_wait_for_their_authors_account() {
        let mut owner = Person::new("Owner");
        let guest = Person::new("Guest");
        let (server, _, _, events) = setup(&mut owner, &guest);
        let mut state = ServerState::new(server.clone(), owner.id());
        for e in &events {
            state.apply(e, "a");
        }
        assert!(!state.synced());
        state.add_account(&owner.id(), &owner.account.wires());
        assert!(state.synced());
        assert_eq!(state.status(&guest.id()), Status::Member);
    }

    #[test]
    fn bans_cut_off_later_messages_and_hiding_bans_all() {
        let mut owner = Person::new("Owner");
        let mut guest = Person::new("Guest");
        let (server, channel, key, events) = setup(&mut owner, &guest);
        let mut state = state_for(&server, &[&owner, &guest]);
        for e in &events {
            state.apply(e, "a");
        }
        let before = message(&mut guest, &server, &channel, &key, 5);
        state.apply(&before, "a");
        let upto = state.last_seqs(&guest.id());
        state.apply(&owner.sign(&server, Body::Ban { user: guest.id(), hide: false, upto }, 6), "a");
        // Posting after the ban, through someone who hadn't heard of it, doesn't count.
        let after = message(&mut guest, &server, &channel, &key, 7);
        state.apply(&after, "a");
        assert_eq!(state.status(&guest.id()), Status::Banned);
        let shown: Vec<String> = state.visible_messages(&channel).iter().map(|m| m.id.clone()).collect();
        assert_eq!(shown, vec![before.id.clone()]);
        state.apply(&owner.sign(&server, Body::Ban { user: guest.id(), hide: true, upto: BTreeMap::new() }, 8), "a");
        assert!(state.visible_messages(&channel).is_empty());
    }

    #[test]
    fn a_removed_device_stops_counting_beyond_its_limit() {
        let mut owner = Person::new("Owner");
        let mut guest = Person::new("Guest");
        let (server, channel, key, events) = setup(&mut owner, &guest);
        let mut state = state_for(&server, &[&owner, &guest]);
        for e in &events {
            state.apply(e, "a");
        }
        let kept = message(&mut guest, &server, &channel, &key, 5);
        let stolen = message(&mut guest, &server, &channel, &key, 6);
        state.apply(&kept, "a");
        state.apply(&stolen, "a");
        assert_eq!(state.visible_messages(&channel).len(), 2);
        // The guest removes this device from another, letting its first message here count.
        let other = Device::create();
        let secret = guest.account.my_sync_secret(&guest.device).unwrap();
        guest.account.add_device(&guest.device.sign, &secret, other.public("Other")).unwrap();
        let mut upto = BTreeMap::new();
        upto.insert(crate::core::account::upto_tag(&server, &guest.device.id), kept.seq);
        guest.account.remove_device(&other.sign, &guest.device.id, upto).unwrap();
        assert_eq!(state.add_account(&guest.id(), &guest.account.wires()), AccountChange::Rebuilt);
        let shown: Vec<String> = state.visible_messages(&channel).iter().map(|m| m.id.clone()).collect();
        assert_eq!(shown, vec![kept.id.clone()]);
    }

    #[test]
    fn one_link_cannot_push_others_out_of_the_pool() {
        let mut owner = Person::new("Owner");
        let mut stranger = Person::new("Stranger");
        let (server, channel, key, events) = setup(&mut owner, &Person::new("Guest"));
        let mut state = state_for(&server, &[&owner, &stranger]);
        for e in &events {
            state.apply(e, "a");
        }
        let waiting = message(&mut stranger, &server, &channel, &key, 5);
        state.apply(&waiting, "honest");
        for i in 0..(POOL_PER_SOURCE + 50) {
            let flood = message(&mut stranger, &server, &channel, &key, 10 + i as u64);
            state.apply(&flood, "flood");
        }
        assert!(state.pool.contains_key(&waiting.id));
        assert_eq!(state.pool_counts["flood"], POOL_PER_SOURCE);
    }

    #[test]
    fn lookalike_names_are_namesakes() {
        assert_eq!(name_skeleton("Alice"), name_skeleton("alice"));
        assert_eq!(name_skeleton("Alice"), name_skeleton("\u{0410}lice")); // Cyrillic А
        assert_eq!(name_skeleton("Alice"), name_skeleton("Al\u{200B}ice")); // zero-width space
        assert_eq!(name_skeleton("Bob  Smith"), name_skeleton("bob smith"));
        assert_ne!(name_skeleton("Alice"), name_skeleton("Alicia"));
    }

    #[test]
    fn co_owners_act_as_owners_but_founders_win() {
        let mut owner = Person::new("Owner");
        let mut co = Person::new("Co");
        let guest = Person::new("Guest");
        let (server, _, _, events) = setup(&mut owner, &guest);
        let mut state = state_for(&server, &[&owner, &co, &guest]);
        for e in &events {
            state.apply(e, "a");
        }
        state.apply(&owner.sign(&server, Body::Owner { user: co.id(), owner: true }, 5), "a");
        assert!(state.is_owner(&co.id()));
        state.apply(&co.sign(&server, Body::Server { name: "Renamed".into() }, 6), "a");
        assert_eq!(state.name(), Some("Renamed"));
        // A co-owner can't ban the founder, and the founder's decision beats theirs.
        let ban = co.sign(&server, Body::Ban { user: owner.id(), hide: false, upto: BTreeMap::new() }, 7);
        state.apply(&ban, "a");
        assert_eq!(state.status(&owner.id()), Status::Owner);
        state.apply(&co.sign(&server, Body::Admit { user: guest.id(), approved: false, invite: None, upto: BTreeMap::new() }, 8), "a");
        assert_eq!(state.status(&guest.id()), Status::Member);
    }
}
