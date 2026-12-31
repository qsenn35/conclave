//! Who belongs to a server and what they may do. The founder, who made the server, can make
//! others co-owners ('owner' events). Owners give permissions ('role' events). People are let in
//! by 'admit' events and kept out by 'ban' events, until an 'unban' names that ban.
//!
//! Nobody can be trusted about *when* they signed something, so the answer depends only on which
//! decisions exist, never on their order:
//!   - the founder's word on letting someone in wins, then the latest co-owner's; otherwise one
//!     approval is enough
//!   - a ban beats any approval
//!   - owners can't be banned, and only owners can ban someone who has a permission, so
//!     moderators can't ban each other
//!   - only the founder can lift the founder's bans, and only owners an owner's
//! Decisions by people without the permission are kept but don't count, because the event that
//! gives them the permission may still be on its way.

use super::events::{Body, Ev, Permission, Upto, is_newer};
use indexmap::IndexMap;
use std::collections::{BTreeMap, HashMap};

/// Keeps the newest event under a key. Returns None if this one is older, else the ids it replaced.
pub fn replace_latest<K: std::hash::Hash + Eq>(map: &mut HashMap<K, Ev>, key: K, event: &Ev) -> Option<Vec<String>> {
    let old = map.get(&key);
    if !is_newer(event, old) {
        return None;
    }
    let removed = old.map(|o| vec![o.id.clone()]).unwrap_or_default();
    map.insert(key, event.clone());
    Some(removed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Owner,
    Member,
    /// By an owner.
    Removed,
    /// By an approver.
    Declined,
    None,
}

/// Which of someone's messages count.
#[derive(Clone, Debug, PartialEq)]
pub enum Heard {
    All,
    /// Only those up to these, by device (see `Upto`). A device not named has none that count.
    Upto(Upto),
    Nothing,
}

impl Heard {
    pub fn counts(&self, device: &str, seq: u64) -> bool {
        match self {
            Heard::All => true,
            Heard::Upto(upto) => upto.get(device).is_some_and(|last| seq <= *last),
            Heard::Nothing => false,
        }
    }

    /// Both limits at once.
    fn and(self, other: &Upto) -> Heard {
        match self {
            Heard::All => Heard::Upto(other.clone()),
            Heard::Upto(mine) => {
                let both: Upto = mine.iter().filter_map(|(d, a)| Some((d.clone(), (*a).min(*other.get(d)?)))).collect();
                Heard::Upto(both)
            }
            Heard::Nothing => Heard::Nothing,
        }
    }
}

pub fn subject(event: &Ev) -> &str {
    match &event.body {
        Body::Role { user, .. } | Body::Admit { user, .. } | Body::Ban { user, .. } | Body::Owner { user, .. } => user,
        _ => "",
    }
}

fn approved(event: &Ev) -> bool {
    matches!(event.body, Body::Admit { approved: true, .. })
}

fn hides(ban: &Ev) -> bool {
    matches!(ban.body, Body::Ban { hide: true, .. })
}

fn upto_of(event: &Ev) -> Upto {
    match &event.body {
        Body::Admit { upto, .. } | Body::Ban { upto, .. } => upto.clone(),
        _ => BTreeMap::new(),
    }
}

#[derive(Default)]
pub struct Membership {
    /// Who made the server. Empty until its first event arrives.
    pub founder: String,
    /// user id -> latest 'owner' event about them by the founder
    owners: HashMap<String, Ev>,
    /// user id -> owner -> latest 'role' event
    pub roles: HashMap<String, HashMap<String, Ev>>,
    /// user id -> author -> latest 'admit' event
    pub decisions: HashMap<String, HashMap<String, Ev>>,
    /// user id -> every 'admit' event, to know when someone was first let in
    admits: HashMap<String, IndexMap<String, Ev>>,
    /// user id -> 'ban' events
    pub bans: HashMap<String, IndexMap<String, Ev>>,
    /// 'ban' event id -> author -> 'unban' event
    lifts: HashMap<String, HashMap<String, Ev>>,
}

impl Membership {
    pub fn new(founder: String) -> Self {
        Self { founder, ..Default::default() }
    }

    /* ---------- Owners ---------- */

    pub fn is_founder(&self, user: &str) -> bool {
        !self.founder.is_empty() && user == self.founder
    }

    pub fn is_owner(&self, user: &str) -> bool {
        self.is_founder(user) || self.owners.get(user).is_some_and(|e| matches!(e.body, Body::Owner { owner: true, .. }))
    }

    pub fn owners(&self) -> Vec<String> {
        let mut list: Vec<String> = std::iter::once(self.founder.clone())
            .chain(self.owners.keys().filter(|u| self.is_owner(u)).cloned())
            .filter(|u| !u.is_empty())
            .collect();
        list.sort();
        list.dedup();
        list
    }

    pub fn on_owner(&mut self, event: &Ev) -> Option<Vec<String>> {
        let user = subject(event).to_string();
        if !self.is_founder(&event.author) || self.is_founder(&user) {
            return None;
        }
        replace_latest(&mut self.owners, user, event)
    }

    /* ---------- Decisions ---------- */

    pub fn on_role(&mut self, event: &Ev) -> Option<Vec<String>> {
        if !self.is_owner(&event.author) {
            return None;
        }
        replace_latest(self.roles.entry(subject(event).to_string()).or_default(), event.author.clone(), event)
    }

    /// The latest role given by someone who is an owner now.
    pub fn role(&self, user: &str) -> Option<&Ev> {
        let mut latest: Option<&Ev> = None;
        for event in self.roles.get(user)?.values() {
            if self.is_owner(&event.author) && is_newer(event, latest) {
                latest = Some(event);
            }
        }
        latest
    }

    /// Every decision is kept, not only the latest, because the first approval dates someone's membership.
    pub fn on_admit(&mut self, event: &Ev) -> Option<Vec<String>> {
        let user = subject(event).to_string();
        if self.is_founder(&user) {
            return None;
        }
        self.admits.entry(user.clone()).or_default().insert(event.id.clone(), event.clone());
        replace_latest(self.decisions.entry(user).or_default(), event.author.clone(), event);
        Some(vec![])
    }

    /// When someone was first let in by a decision that counts: their messages can't be dated earlier.
    pub fn first_approval(&self, user: &str) -> i64 {
        if self.is_founder(user) {
            return 0;
        }
        self.admits
            .get(user)
            .into_iter()
            .flat_map(|m| m.values())
            .filter(|e| approved(e) && self.can(&e.author, Permission::Approve))
            .map(|e| e.ts)
            .min()
            .unwrap_or(if self.is_owner(user) { 0 } else { i64::MAX })
    }

    /// How many people an invite has let in.
    pub fn uses_of(&self, invite: &str) -> usize {
        self.admits
            .iter()
            .filter(|(_, events)| {
                events.values().any(|e| matches!(&e.body, Body::Admit { approved: true, invite: Some(i), .. } if i == invite))
            })
            .count()
    }

    pub fn on_ban(&mut self, event: &Ev) -> Option<Vec<String>> {
        let user = subject(event).to_string();
        if self.is_founder(&user) {
            return None;
        }
        self.bans.entry(user).or_default().insert(event.id.clone(), event.clone());
        Some(vec![])
    }

    pub fn on_unban(&mut self, event: &Ev) -> Option<Vec<String>> {
        let Body::Unban { ban } = &event.body else {
            return None;
        };
        replace_latest(self.lifts.entry(ban.clone()).or_default(), event.author.clone(), event)
    }

    /* ---------- Permissions ---------- */

    pub fn permissions(&self, user: &str) -> Vec<Permission> {
        if self.is_owner(user) {
            return Permission::ALL.to_vec();
        }
        self.given(user).to_vec()
    }

    /// What an owner gave someone who isn't one, if it still counts. Borrowed, so the checks
    /// below, which run for every member and message on every view, allocate nothing.
    fn given(&self, user: &str) -> &[Permission] {
        let Some(role) = self.role(user) else {
            return &[];
        };
        if self.owner_decision(user).is_some_and(|e| !approved(e)) || self.banned_by_owner(user) {
            return &[];
        }
        match &role.body {
            Body::Role { permissions, .. } => permissions,
            _ => &[],
        }
    }

    pub fn can(&self, user: &str, permission: Permission) -> bool {
        self.is_owner(user) || self.given(user).contains(&permission)
    }

    /// Whether someone holds any permission at all.
    pub fn has_permissions(&self, user: &str) -> bool {
        self.is_owner(user) || !self.given(user).is_empty()
    }

    /* ---------- Bans ---------- */

    pub fn can_ban(&self, author: &str, user: &str) -> bool {
        if self.is_owner(user) {
            return false;
        }
        self.is_owner(author) || (self.can(author, Permission::Ban) && !self.has_permissions(user))
    }

    pub fn can_lift(&self, author: &str, ban: &Ev) -> bool {
        if self.is_founder(&ban.author) {
            return self.is_founder(author);
        }
        if self.is_owner(&ban.author) {
            return self.is_owner(author);
        }
        self.is_owner(author) || self.can(author, Permission::Ban)
    }

    /// Whether someone's 'unban' of this ban counts.
    pub fn is_lifted(&self, ban: &Ev) -> bool {
        self.lifts.get(&ban.id).is_some_and(|by| by.keys().any(|author| self.can_lift(author, ban)))
    }

    /// People whose 'unban' of this ban counts.
    pub fn lifted_by(&self, ban: &Ev) -> Vec<String> {
        let mut by: Vec<String> =
            self.lifts.get(&ban.id).into_iter().flat_map(|m| m.keys()).filter(|author| self.can_lift(author, ban)).cloned().collect();
        by.sort();
        by
    }

    pub fn banned_by_owner(&self, user: &str) -> bool {
        self.bans.get(user).into_iter().flat_map(|m| m.values()).any(|ban| self.is_owner(&ban.author) && !self.is_lifted(ban))
    }

    /// Bans now keeping someone out.
    pub fn active_bans(&self, user: &str) -> Vec<Ev> {
        self.bans
            .get(user)
            .into_iter()
            .flat_map(|m| m.values())
            .filter(|ban| self.can_ban(&ban.author, user) && !self.is_lifted(ban))
            .cloned()
            .collect()
    }

    /// Whether a ban keeps someone out now.
    pub fn is_banned(&self, user: &str) -> bool {
        self.bans.get(user).into_iter().flat_map(|m| m.values()).any(|ban| self.can_ban(&ban.author, user) && !self.is_lifted(ban))
    }

    /* ---------- Letting people in ---------- */

    /// The owners' word on someone: the founder's, else the latest of a current co-owner's.
    pub fn owner_decision(&self, user: &str) -> Option<&Ev> {
        let decisions = self.decisions.get(user)?;
        if let Some(founder) = decisions.get(&self.founder) {
            return Some(founder);
        }
        let mut latest: Option<&Ev> = None;
        for event in decisions.values() {
            if self.is_owner(&event.author) && is_newer(event, latest) {
                latest = Some(event);
            }
        }
        latest
    }

    /// Decisions about someone that count, by people allowed to make them.
    pub fn valid_decisions(&self, user: &str) -> Vec<Ev> {
        self.decisions
            .get(user)
            .into_iter()
            .flat_map(|m| m.values())
            .filter(|e| self.can(&e.author, Permission::Approve))
            .cloned()
            .collect()
    }

    /// Whether someone was let in, leaving bans aside.
    pub fn admission(&self, user: &str) -> Admission {
        if self.is_owner(user) {
            return Admission::Owner;
        }
        if let Some(decision) = self.owner_decision(user) {
            return if approved(decision) { Admission::Member } else { Admission::Removed };
        }
        let mut valid = self.decisions.get(user).into_iter().flat_map(|m| m.values()).filter(|e| self.can(&e.author, Permission::Approve));
        match valid.next() {
            None => Admission::None,
            Some(first) if approved(first) || valid.any(approved) => Admission::Member,
            Some(_) => Admission::Declined,
        }
    }

    /// Which of someone's messages count: all of them, unless a ban or a removal says how far.
    pub fn heard(&self, user: &str) -> Heard {
        let mut heard = match self.admission(user) {
            Admission::Owner | Admission::Member => Heard::All,
            Admission::Removed => match self.owner_decision(user) {
                Some(decision) => Heard::Upto(upto_of(decision)),
                None => Heard::Nothing,
            },
            Admission::Declined | Admission::None => Heard::Nothing,
        };
        for ban in self.active_bans(user) {
            heard = if hides(&ban) { Heard::Nothing } else { heard.and(&upto_of(&ban)) };
        }
        heard
    }

    /// The signed events that show someone's status to a person who hasn't seen them.
    pub fn proof(&self, user: &str) -> Vec<Ev> {
        let bans: Vec<Ev> =
            self.bans.get(user).into_iter().flat_map(|m| m.values()).filter(|ban| self.can_ban(&ban.author, user)).cloned().collect();
        let lifts: Vec<Ev> =
            bans.iter().flat_map(|ban| self.lifted_by(ban).into_iter().filter_map(|a| self.lifts.get(&ban.id)?.get(&a).cloned())).collect();
        let mut decisions = bans;
        decisions.extend(lifts);
        decisions.extend(self.valid_decisions(user));
        let mut people: Vec<String> = std::iter::once(user.to_string()).chain(decisions.iter().map(|e| e.author.clone())).collect();
        people.sort();
        people.dedup();
        let mut out: Vec<Ev> = vec![];
        for person in &people {
            if let Some(owner) = self.owners.get(person) {
                out.push(owner.clone());
            }
            if let Some(role) = self.role(person) {
                out.push(role.clone());
            }
        }
        out.extend(decisions);
        let mut seen = std::collections::HashSet::new();
        out.retain(|e| seen.insert(e.id.clone()));
        out
    }

    /// Whether a membership event counts right now.
    pub fn counts(&self, event: &Ev) -> bool {
        match &event.body {
            Body::Owner { .. } => self.is_founder(&event.author),
            Body::Role { .. } => self.is_owner(&event.author),
            Body::Admit { .. } => self.can(&event.author, Permission::Approve),
            Body::Ban { user, .. } => self.can_ban(&event.author, user),
            Body::Unban { .. } => self.can(&event.author, Permission::Ban),
            _ => false,
        }
    }

    /* ---------- What would come undone if someone lost a permission ---------- */

    /// People who are in only because of this approver.
    pub fn admitted_only_by(&self, approver: &str) -> Vec<String> {
        self.decisions
            .keys()
            .filter(|user| {
                if self.owner_decision(user).is_some() {
                    return false;
                }
                let approvals: Vec<Ev> = self.valid_decisions(user).into_iter().filter(approved).collect();
                approvals.len() == 1 && approvals[0].author == approver
            })
            .cloned()
            .collect()
    }

    /// Bans that hold only because of this person.
    pub fn bans_only_by(&self, author: &str) -> Vec<Ev> {
        self.bans
            .keys()
            .filter_map(|user| {
                let active = self.active_bans(user);
                (!active.is_empty() && active.iter().all(|b| b.author == author)).then(|| active.into_iter().max_by_key(|b| b.ts)).flatten()
            })
            .collect()
    }

    /// Other people's bans that are lifted only because of this person.
    pub fn lifts_only_by(&self, author: &str) -> Vec<Ev> {
        self.bans
            .values()
            .flat_map(|m| m.values())
            .filter(|ban| ban.author != author && self.lifted_by(ban) == [author.to_string()])
            .cloned()
            .collect()
    }

    /// Every ban about someone, counting or not.
    pub fn all_bans(&self, user: &str) -> Vec<Ev> {
        self.bans.get(user).into_iter().flat_map(|m| m.values()).cloned().collect()
    }
}
