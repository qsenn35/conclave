//! The worker's view of the core: one call for every action, one for what changed.

use crate::app::AppModel;
use crate::core::events::{Channel, ChannelKind, Permission, Profile};
use crate::core::invite::parse_invite;
use crate::core::settings::Settings;
use crate::core::storage::Storage;
use crate::devices::parse_link;
use crate::net::check::Check;
use crate::view::{PAGE, Views};
use serde::Deserialize;
use std::collections::HashMap;
use wasm_bindgen::prelude::*;

/// Everything the person can do, as the page sends it: `{ "type": "sendMessage", "text": "hi" }`.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
enum Action {
    CreateProfile { name: String, bio: String, device: String },
    UpdateProfile { name: String, bio: String },
    Restore { text: String, code: String, device: String },
    Backup,
    SavedRecovery,
    RemoveDevice { id: String },
    SignOut,
    CreateServer { name: String },
    JoinServer { invite: String },
    LeaveServer { index: usize },
    RenameServer { name: String },
    AskAgain,
    Select { index: Option<usize>, channel: Option<String> },
    MarkRead { channel: String, ts: i64 },
    ShowEarlier,
    SendMessage { text: String },
    DeleteMessage { id: String },
    SaveChannel { id: Option<String>, name: String, kind: ChannelKind, deleted: bool },
    Decide { user: String, approved: bool },
    Ban { user: String, hide: bool },
    Unban { user: String },
    SetPermissions { user: String, permissions: Vec<Permission> },
    SetOwner { user: String, owner: bool },
    CreateInvite { expires: Option<i64>, uses: Option<u32> },
    RevokeInvite { id: String },
    SafetyNumber { user: String },
    SetVerified { user: String, verified: bool },
    JoinVoice { index: usize, channel: String },
    LeaveVoice,
    SetMuted { muted: bool },
    SetSharing { sharing: bool },
    Watch { user: Option<String> },
    ChangeSettings { settings: Settings },
    StartCheck,
    StopCheck,
    ShowLink,
    AnswerLink { text: String, device: String },
    ApproveLink,
    AcceptLink,
    DeclineLink,
    CancelLink,
    Qr { text: String },
}

#[wasm_bindgen]
pub struct Core {
    model: AppModel,
    views: Views,
    check: Option<Check>,
}

fn fail(text: impl std::fmt::Display) -> JsError {
    JsError::new(&text.to_string())
}

fn server(model: &mut AppModel) -> Result<&mut crate::core::server::Server, JsError> {
    model.server_mut().ok_or_else(|| fail("No server is open."))
}

#[wasm_bindgen]
impl Core {
    /// `saved` is every stored value, by key. `debug` logs what the network does.
    #[wasm_bindgen(constructor)]
    pub fn new(saved: JsValue, debug: bool) -> Result<Core, JsError> {
        console_error_panic_hook::set_once();
        let _ = console_log::init_with_level(if debug { log::Level::Debug } else { log::Level::Info });
        let values: HashMap<String, String> = serde_wasm_bindgen::from_value(saved).map_err(fail)?;
        Ok(Core { model: AppModel::open(Storage::new(values)), views: Views::new(), check: None })
    }

    /// Takes in what the network brought and returns what the page should change, as JSON, or
    /// undefined. One string crosses into JavaScript and to the page much faster than an object
    /// built field by field, and JSON.parse makes it back into one quickly.
    pub fn tick(&mut self) -> Result<Option<String>, JsError> {
        self.model.tick();
        if let Some(check) = &mut self.check {
            check.poll();
        }
        let report = self.check.as_ref().map(|c| c.report());
        let changes = self.views.changes(&mut self.model, report.as_ref());
        if changes.is_empty() {
            return Ok(None);
        }
        serde_json::to_string(&changes).map(Some).map_err(fail)
    }

    /// Does one thing the person asked for. Returns a value for the few that have one.
    pub fn act(&mut self, action: JsValue) -> Result<JsValue, JsError> {
        let action: Action = serde_wasm_bindgen::from_value(action).map_err(fail)?;
        let model = &mut self.model;
        model.revision += 1;
        match action {
            Action::CreateProfile { name, bio, device } => model.create_profile(Profile { name, bio }, &device).map_err(fail)?,
            Action::UpdateProfile { name, bio } => model.update_profile(Profile { name, bio }),
            Action::Restore { text, code, device } => model.restore(&text, &code, &device).map_err(fail)?,
            Action::Backup => return Ok(model.backup().map_err(fail)?.into()),
            Action::SavedRecovery => model.saved_recovery(),
            Action::RemoveDevice { id } => model.remove_device(&id).map_err(fail)?,
            Action::SignOut => {
                self.check = None;
                model.sign_out();
            }
            Action::CreateServer { name } => model.create_server(&name).map_err(fail)?,
            Action::JoinServer { invite } => {
                let invite = parse_invite(&invite).ok_or_else(|| fail("That isn't an invite."))?;
                model.join_server(invite);
            }
            Action::LeaveServer { index } => model.leave_server(index),
            Action::RenameServer { name } => server(model)?.rename(&name).map_err(fail)?,
            Action::AskAgain => server(model)?.ask_again(),
            Action::Select { index, channel } => {
                if model.selected != index || model.channel_id != channel {
                    self.views.limit = PAGE;
                }
                model.select(index, channel);
            }
            Action::MarkRead { channel, ts } => model.mark_read(&channel, ts),
            Action::ShowEarlier => self.views.limit += PAGE,
            Action::SendMessage { text } => {
                let channel = model.channel().ok_or_else(|| fail("No channel is open."))?;
                server(model)?.send_message(&channel.id, text.trim()).map_err(fail)?;
            }
            Action::DeleteMessage { id } => {
                let server = server(model)?;
                let message = server.state.events.get(&id).cloned().ok_or_else(|| fail("That message is gone."))?;
                server.delete_message(&message).map_err(fail)?;
            }
            Action::SaveChannel { id, name, kind, deleted } => {
                let id = id.unwrap_or_else(|| crate::core::bytes::random_id(22));
                server(model)?.set_channel(Channel { id, name: name.trim().to_string(), kind, deleted }).map_err(fail)?;
            }
            Action::Decide { user, approved } => server(model)?.decide(&user, approved).map_err(fail)?,
            Action::Ban { user, hide } => server(model)?.ban(&user, hide).map_err(fail)?,
            Action::Unban { user } => server(model)?.unban(&user).map_err(fail)?,
            Action::SetPermissions { user, permissions } => server(model)?.set_permissions(&user, permissions).map_err(fail)?,
            Action::SetOwner { user, owner } => server(model)?.set_owner(&user, owner).map_err(fail)?,
            Action::CreateInvite { expires, uses } => return Ok(server(model)?.create_invite(expires, uses).map_err(fail)?.into()),
            Action::RevokeInvite { id } => server(model)?.revoke_invite(&id).map_err(fail)?,
            Action::SafetyNumber { user } => return Ok(model.safety_number(&user).into()),
            Action::SetVerified { user, verified } => model.set_verified(&user, verified),
            Action::JoinVoice { index, channel } => model.join_voice(index, channel),
            Action::LeaveVoice => model.leave_voice(),
            Action::SetMuted { muted } => model.set_muted(muted),
            Action::SetSharing { sharing } => model.set_sharing(sharing),
            Action::Watch { user } => model.watch(user),
            Action::ChangeSettings { settings } => model.change_settings(|s| *s = settings),
            Action::StartCheck => self.check = Some(Check::start(&model.settings)),
            Action::StopCheck => self.check = None,
            Action::ShowLink => model.show_link(),
            Action::AnswerLink { text, device } => {
                let secret = parse_link(&text).ok_or_else(|| fail("That isn't a sign-in code."))?;
                model.answer_link(secret, &device);
            }
            Action::ApproveLink => model.approve_link().map_err(fail)?,
            Action::AcceptLink => model.accept_link().map_err(fail)?,
            Action::DeclineLink => model.decline_link(),
            Action::CancelLink => model.cancel_link(),
            Action::Qr { text } => return Ok(qr_svg(&text).into()),
        }
        Ok(JsValue::UNDEFINED)
    }

    /// Saves anything not yet saved, before the page closes.
    pub fn flush(&mut self) {
        self.model.flush();
    }
}

/// The page saw a link's connection fail or close.
#[wasm_bindgen(js_name = linkClosed)]
pub fn link_closed(id: f64) {
    crate::net::link_closed(id as u64);
}

/// A QR code as a compact SVG path, one module per unit.
fn qr_svg(text: &str) -> String {
    let Ok(code) = qrcode::QrCode::new(text.as_bytes()) else {
        return String::new();
    };
    let width = code.width();
    let colors = code.to_colors();
    let mut path = String::with_capacity(colors.len() * 4);
    for (i, color) in colors.iter().enumerate() {
        if *color == qrcode::Color::Dark {
            path.push_str(&format!("M{} {}h1v1h-1z", i % width, i / width));
        }
    }
    let size = width + 8;
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="-4 -4 {size} {size}" shape-rendering="crispEdges"><rect x="-4" y="-4" width="{size}" height="{size}" fill="#fff"/><path d="{path}" fill="#000"/></svg>"##
    )
}
