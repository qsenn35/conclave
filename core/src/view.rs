//! What the page shows, built from the model as plain data.
//!
//! The page holds the last copy of each section. `Views::changes` builds every section, compares
//! it with what the page has, and returns only the ones that differ, so a message arriving in one
//! channel sends that channel's new messages and nothing else.

use crate::app::{AppModel, Media};
use crate::core::events::{Body, ChannelKind, Ev, Permission};
use crate::core::server::{Access, Server};
use crate::core::settings::Settings;
use crate::core::state::Status;
use crate::devices::LinkState;
use crate::net::check::{Outcome, Report};
use serde::Serialize;
use std::collections::HashMap;

/// Messages shown at first in a channel; "Show earlier" adds this many more.
pub const PAGE: usize = 100;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Me {
    pub user_id: String,
    pub name: String,
    pub bio: String,
    /// A new account's recovery code, until the person says they've saved it.
    pub recovery_code: Option<String>,
    /// This account's devices, this one first.
    pub devices: Vec<DeviceView>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceView {
    pub id: String,
    pub name: String,
    /// Whether it's the device this is running on.
    pub this: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteView {
    pub id: String,
    /// The code, for invites made on this device.
    pub code: Option<String>,
    pub by: String,
    pub expires: Option<i64>,
    pub uses: Option<u32>,
    pub used: usize,
    pub usable: bool,
    pub can_revoke: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerItem {
    pub id: String,
    pub name: String,
    pub online: bool,
    pub unread: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerView {
    pub index: usize,
    pub id: String,
    pub name: String,
    pub invite: String,
    pub access: &'static str,
    pub owner: bool,
    pub founder: bool,
    /// Whether this device has synced with an owner or two members. Until then it holds back
    /// what it says, so nobody on their own can keep a ban from it and listen in.
    pub settled: bool,
    pub invites: Vec<InviteView>,
    /// What we may do here: "approve", "ban", "channels", "messages".
    pub can: Vec<Permission>,
    pub channels: Vec<ChannelItem>,
    pub requests: Vec<Request>,
    pub members: Vec<Member>,
    /// The open channel.
    pub channel: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelItem {
    pub id: String,
    pub name: String,
    pub kind: ChannelKind,
    pub unread: bool,
    /// For voice channels: who is in it.
    pub voice: Vec<VoiceUser>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoiceUser {
    pub user: String,
    pub name: String,
    pub muted: bool,
    pub sharing: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    pub user: String,
    pub name: String,
    /// Someone already here has this name: show that this is someone else.
    pub copycat: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Member {
    pub user: String,
    pub name: String,
    pub bio: String,
    pub online: bool,
    /// "owner", "member", "banned", "removed", "declined".
    pub status: &'static str,
    pub founder: bool,
    /// Whether this person has checked safety numbers with them.
    pub verified: bool,
    pub permissions: Vec<Permission>,
    pub can_make_owner: bool,
    pub can_ban: bool,
    pub can_unban: bool,
    pub can_readmit: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    pub id: String,
    pub author: String,
    pub name: String,
    pub ts: i64,
    pub text: String,
    /// Sealed under a key this device doesn't have.
    pub locked: bool,
    pub can_delete: bool,
}

/// The open text channel's latest messages. Sent whole when the channel or its earlier messages
/// change, and as `added` when only new ones came.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Chat {
    pub channel: String,
    /// Whether there are earlier ones than these.
    pub more: bool,
    pub messages: Vec<Message>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum ChatChange {
    Reset(Chat),
    Added { channel: String, messages: Vec<Message> },
    None,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Voice {
    pub server: usize,
    pub server_name: String,
    pub channel: String,
    pub channel_name: String,
    pub muted: bool,
    pub sharing: bool,
    pub watching: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", tag = "state")]
pub enum LinkView {
    Waiting { code: String, sender: bool },
    Number { code: String, sender: bool, number: String },
    Sending { number: String },
    Offer { name: String, bio: String },
    Done,
    Failed { reason: &'static str },
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckStep {
    pub title: String,
    pub outcome: &'static str,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckView {
    pub steps: Vec<CheckStep>,
    pub verdict: Option<(&'static str, String)>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum Notice {
    Info { text: String },
    Message { server: String, author: String, text: String },
}

/// The sections that changed since the last call. Absent ones are as they were; `null` ones
/// are gone.
#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Changes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub me: Option<Option<Me>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<Settings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub servers: Option<Vec<ServerItem>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<Option<ServerView>>,
    #[serde(skip_serializing_if = "is_none_change")]
    pub chat: ChatChange,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub voice: Option<Option<Voice>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media: Option<Media>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<Option<LinkView>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check: Option<Option<CheckView>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<Notice>,
}

impl Default for ChatChange {
    fn default() -> Self {
        ChatChange::None
    }
}

fn is_none_change(change: &ChatChange) -> bool {
    *change == ChatChange::None
}

impl Changes {
    pub fn is_empty(&self) -> bool {
        self.me.is_none()
            && self.settings.is_none()
            && self.servers.is_none()
            && self.server.is_none()
            && self.chat == ChatChange::None
            && self.voice.is_none()
            && self.media.is_none()
            && self.link.is_none()
            && self.check.is_none()
            && self.notices.is_empty()
    }
}

/// Whether someone's last message in a channel is newer than what we read, by state version, so
/// a channel's messages are only looked through again when something in the server changed.
type UnreadMemo = HashMap<String, (u64, i64, bool)>;

/// What the page has now, to compare against.
#[derive(Default)]
pub struct Views {
    me: Option<Option<Me>>,
    settings: Option<Settings>,
    servers: Option<Vec<ServerItem>>,
    server: Option<Option<ServerView>>,
    chat: Option<Chat>,
    voice: Option<Option<Voice>>,
    media: Option<Media>,
    link: Option<Option<LinkView>>,
    check: Option<Option<CheckView>>,
    unread: UnreadMemo,
    /// How many of the open channel's latest messages to show.
    pub limit: usize,
    /// What the views were last built from (see `Stamp`), and when.
    stamp: Option<Stamp>,
    built_at: i64,
    /// Message views already built, by event id, while the server's `rules` stay the same.
    messages: HashMap<String, Message>,
    messages_for: Option<(String, u64)>,
}

/// Everything the views are built from changes one of these: the model's revision (any action,
/// any tick that changed something), a server's state version, or how much chat is shown.
type Stamp = (u64, u64, usize);

/// Even when nothing seems to change, the views are built again this often, for what depends
/// on the clock alone, such as invites expiring.
const REFRESH_MS: i64 = 2_000;

/// Puts `new` in `old` and returns it, if it differs.
fn diff<T: Clone + PartialEq>(old: &mut Option<T>, new: T) -> Option<T> {
    if old.as_ref() == Some(&new) {
        return None;
    }
    *old = Some(new.clone());
    Some(new)
}

impl Views {
    pub fn new() -> Self {
        Self { limit: PAGE, ..Default::default() }
    }

    pub fn changes(&mut self, model: &mut AppModel, check: Option<&Report>) -> Changes {
        // Nothing to look at: building every section just to find it unchanged is most of
        // what an idle app would cost.
        let stamp = (model.revision, model.servers.iter().map(|j| j.server.state.version).sum(), self.limit);
        let now = crate::core::bytes::now_ms();
        let quiet = check.is_none() && model.notices.is_empty() && now - self.built_at < REFRESH_MS;
        if quiet && self.stamp == Some(stamp) {
            return Changes::default();
        }
        self.stamp = Some(stamp);
        self.built_at = now;
        let me = model.has_profile().then(|| {
            let profile = model.profile();
            Me {
                user_id: model.user_id(),
                name: profile.name,
                bio: profile.bio,
                recovery_code: model.recovery_code.clone(),
                devices: devices(model),
            }
        });
        let mut changes = Changes {
            me: diff(&mut self.me, me),
            settings: diff(&mut self.settings, model.settings.clone()),
            ..Default::default()
        };
        let servers = model
            .servers
            .iter()
            .map(|j| ServerItem {
                id: j.server.id.clone(),
                name: j.server.name(),
                online: j.online(),
                unread: server_unread(&mut self.unread, model, &j.server),
            })
            .collect();
        changes.servers = diff(&mut self.servers, servers);
        let server = model.selected.map(|index| self.server_view(model, index));
        changes.server = diff(&mut self.server, server);
        changes.chat = self.chat_change(model);
        changes.voice = diff(&mut self.voice, voice_view(model));
        changes.media = diff(&mut self.media, model.media.clone());
        changes.link = diff(&mut self.link, model.link.as_ref().map(link_view));
        changes.check = diff(&mut self.check, check.map(check_view));
        changes.notices = model.notices.drain(..).map(notice_view).collect();
        changes
    }

    fn server_view(&mut self, model: &AppModel, index: usize) -> ServerView {
        let joined = &model.servers[index];
        let server = &joined.server;
        let state = &server.state;
        let open = model.channel().map(|c| c.id);
        let channels = server
            .channels()
            .into_iter()
            .map(|c| {
                let voice = if c.kind == ChannelKind::Voice {
                    server
                        .voice_users(&c.id)
                        .into_iter()
                        .map(|user| {
                            let voice = server.voice_of(&user).unwrap_or_default();
                            VoiceUser { name: state.name_of(&user), muted: voice.muted, sharing: voice.sharing, user }
                        })
                        .collect()
                } else {
                    vec![]
                };
                let unread = c.kind == ChannelKind::Text && channel_unread(&mut self.unread, model, server, &c.id);
                ChannelItem { unread, voice, id: c.id, name: c.name, kind: c.kind }
            })
            .collect();
        let requests = server
            .requests()
            .into_iter()
            .map(|(user, profile)| Request {
                copycat: state.namesakes(&user, &profile.name) > 0 && !model.verified.contains(&user),
                name: profile.name,
                user,
            })
            .collect();
        ServerView {
            index,
            id: server.id.clone(),
            name: server.name(),
            invite: server.shareable_invite().unwrap_or_default(),
            access: access_name(server.access()),
            owner: server.is_owner(),
            founder: server.is_founder(),
            settled: server.settled,
            invites: invites(server),
            can: Permission::ALL.into_iter().filter(|p| server.can(*p)).collect(),
            channels,
            requests,
            members: members(server, &model.verified),
            channel: open,
        }
    }

    fn chat_change(&mut self, model: &AppModel) -> ChatChange {
        let open = model.server().zip(model.channel()).filter(|(_, c)| c.kind == ChannelKind::Text);
        let Some((server, channel)) = open else {
            return match self.chat.take() {
                Some(_) => ChatChange::Reset(Chat { channel: String::new(), more: false, messages: vec![] }),
                None => ChatChange::None,
            };
        };
        let visible = server.state.visible(&channel.id);
        let all = &visible.messages;
        let mut start = all.len().saturating_sub(self.limit);
        // While a channel stays open, what's shown starts where it did, so new messages are only
        // added at the end rather than sliding everything along.
        let old = self.chat.as_ref().filter(|old| old.channel == channel.id);
        if let Some(first) = old.and_then(|old| old.messages.first()) {
            if let Some(at) = all.iter().position(|m| m.id == first.id) {
                start = start.min(at);
            }
        }
        // Messages are in the order they reached this device, and a time shown never goes back,
        // so nobody can date a message into an old conversation (see `Visible::shown`).
        // A message's view only changes with the server's rules, so each is built once.
        let epoch = (server.id.clone(), server.state.rules);
        if self.messages_for.as_ref() != Some(&epoch) {
            self.messages.clear();
            self.messages_for = Some(epoch);
        }
        let cache = &mut self.messages;
        let messages: Vec<Message> = (start..all.len())
            .map(|i| cache.entry(all[i].id.clone()).or_insert_with(|| message_view(server, &all[i], visible.shown[i])).clone())
            .collect();
        if cache.len() > messages.len() * 2 {
            let shown: std::collections::HashSet<&str> = messages.iter().map(|m| m.id.as_str()).collect();
            cache.retain(|id, _| shown.contains(id.as_str()));
        }
        let chat = Chat { channel: channel.id, more: start > 0, messages };
        let change = match old {
            Some(old) if *old == chat => ChatChange::None,
            Some(old) if old.more == chat.more => match appended(&old.messages, &chat.messages) {
                Some(added) => ChatChange::Added { channel: chat.channel.clone(), messages: added.to_vec() },
                None => ChatChange::Reset(chat.clone()),
            },
            _ => ChatChange::Reset(chat.clone()),
        };
        self.chat = Some(chat);
        change
    }
}

/// The messages at the end of `new` after all of `old`, if `new` is just `old` with those added.
fn appended<'a>(old: &[Message], new: &'a [Message]) -> Option<&'a [Message]> {
    (new.len() > old.len() && new[..old.len()] == *old).then(|| &new[old.len()..])
}

fn channel_unread(memo: &mut UnreadMemo, model: &AppModel, server: &Server, channel: &str) -> bool {
    let read = model.reads.get(channel).copied().unwrap_or(0);
    let version = server.state.version;
    if let Some((v, r, unread)) = memo.get(channel) {
        if *v == version && *r == read {
            return *unread;
        }
    }
    let me = model.user_id();
    // By the time shown, which never goes back: a message dated into the past is still new.
    let visible = server.state.visible(channel);
    let last = visible.messages.iter().rposition(|m| m.author != me).map(|i| visible.shown[i]);
    let unread = last.is_some_and(|ts| ts > read);
    memo.insert(channel.to_string(), (version, read, unread));
    unread
}

fn server_unread(memo: &mut UnreadMemo, model: &AppModel, server: &Server) -> bool {
    server.channels().iter().any(|c| c.kind == ChannelKind::Text && channel_unread(memo, model, server, &c.id))
}

fn message_view(server: &Server, m: &Ev, shown_ts: i64) -> Message {
    let text = server.message_text(m);
    Message {
        id: m.id.clone(),
        author: m.author.clone(),
        name: server.state.name_of(&m.author),
        ts: shown_ts,
        locked: text.is_none(),
        text: text.unwrap_or_default(),
        can_delete: server.can_delete(m),
    }
}

fn devices(model: &AppModel) -> Vec<DeviceView> {
    let Some(identity) = &model.identity else { return vec![] };
    let account = identity.account.borrow();
    let mut list: Vec<DeviceView> = account
        .current_devices()
        .map(|d| DeviceView { id: d.id.clone(), name: d.public.name.clone(), this: d.id == identity.device.id })
        .collect();
    list.sort_by_key(|d| !d.this);
    list
}

fn invites(server: &Server) -> Vec<InviteView> {
    if !server.can(Permission::Approve) {
        return vec![];
    }
    let state = &server.state;
    let now = crate::core::bytes::now_ms();
    let mut list: Vec<InviteView> = state
        .invites
        .values()
        .filter_map(|e| {
            let Body::Invite { expires, uses, .. } = &e.body else { return None };
            if !state.invite_usable(e, now) {
                return None;
            }
            Some(InviteView {
                id: e.id.clone(),
                code: server.my_invites.get(&e.id).cloned(),
                by: state.name_of(&e.author),
                expires: *expires,
                uses: *uses,
                used: state.membership.uses_of(&e.id),
                usable: true,
                can_revoke: true,
            })
        })
        .collect();
    list.sort_by_key(|i| i.code.is_none());
    list
}

fn members(server: &Server, verified: &std::collections::BTreeSet<String>) -> Vec<Member> {
    let state = &server.state;
    let online = server.online_users();
    let mut known: Vec<&String> = state.profiles.keys().collect();
    let mut seen: std::collections::HashSet<&String> = known.iter().copied().collect();
    for id in state.membership.decisions.keys().chain(state.membership.bans.keys()) {
        if seen.insert(id) {
            known.push(id);
        }
    }
    let mut members: Vec<Member> = known
        .into_iter()
        .filter_map(|user| {
            let status = match state.status(user) {
                Status::Owner => "owner",
                Status::Member => "member",
                Status::Banned if server.can(Permission::Ban) => "banned",
                Status::Removed if server.can(Permission::Approve) => "removed",
                Status::Declined if server.can(Permission::Approve) => "declined",
                _ => return None,
            };
            let profile = state.profile(user);
            Some(Member {
                user: user.clone(),
                name: profile.map_or_else(|| "Unknown".to_string(), |p| p.name.clone()),
                bio: profile.map(|p| p.bio.clone()).unwrap_or_default(),
                online: online.contains(user),
                status,
                founder: state.membership.is_founder(user),
                verified: verified.contains(user),
                permissions: state.membership.permissions(user),
                can_make_owner: server.is_founder() && !state.membership.is_founder(user) && state.is_member(user),
                can_ban: server.can_ban(user),
                can_unban: status == "banned" && server.can_unban(user),
                can_readmit: server.can_readmit(user),
            })
        })
        .collect();
    members.sort_by_cached_key(|m| m.name.to_lowercase());
    members
}

fn voice_view(model: &AppModel) -> Option<Voice> {
    let (index, channel) = model.voice.as_ref()?;
    let server = &model.servers.get(*index)?.server;
    let status = &server.voice;
    Some(Voice {
        server: *index,
        server_name: server.name(),
        channel: channel.clone(),
        channel_name: server.state.channel(channel).map(|c| c.name).unwrap_or_default(),
        muted: status.muted,
        sharing: status.sharing,
        watching: status.watching.clone(),
    })
}

fn link_view(link: &crate::devices::Link) -> LinkView {
    let sender = link.is_sender();
    let code = crate::devices::link_url(&link.secret);
    match &link.state {
        LinkState::Waiting => LinkView::Waiting { code, sender },
        LinkState::Number(number) => LinkView::Number { code, sender, number: number.clone() },
        LinkState::Sending(number) => LinkView::Sending { number: number.clone() },
        LinkState::Offer(profile) => LinkView::Offer { name: profile.name.clone(), bio: profile.bio.clone() },
        LinkState::Done => LinkView::Done,
        LinkState::Failed(failure) => LinkView::Failed { reason: failure.text() },
    }
}

fn outcome_name(outcome: Outcome) -> &'static str {
    match outcome {
        Outcome::Running => "running",
        Outcome::Pass => "pass",
        Outcome::Warn => "warn",
        Outcome::Fail => "fail",
        Outcome::Skipped => "skipped",
    }
}

fn check_view(report: &Report) -> CheckView {
    CheckView {
        steps: report
            .steps
            .iter()
            .map(|s| CheckStep { title: s.title.clone(), outcome: outcome_name(s.outcome), detail: s.detail.clone() })
            .collect(),
        verdict: report.verdict.as_ref().map(|(o, text)| (outcome_name(*o), text.clone())),
    }
}

fn access_name(access: Access) -> &'static str {
    match access {
        Access::Member => "member",
        Access::Banned => "banned",
        Access::Removed => "removed",
        Access::Declined => "declined",
        Access::Waiting => "waiting",
        Access::Searching => "searching",
    }
}

fn notice_view(notice: crate::app::Notice) -> Notice {
    match notice {
        crate::app::Notice::Info(text) => Notice::Info { text },
        crate::app::Notice::Message { server, author, text } => Notice::Message { server, author, text },
    }
}
