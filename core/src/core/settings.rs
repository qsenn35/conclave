//! Preferences for this device only. They don't sync.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    Dark,
    Light,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TextSize {
    Small,
    Normal,
    Large,
}

impl TextSize {
    pub fn px(self) -> f32 {
        match self {
            TextSize::Small => 13.5,
            TextSize::Normal => 15.,
            TextSize::Large => 18.,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Relay {
    pub url: String,
    pub username: String,
    pub password: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub theme: Theme,
    pub text_size: TextSize,
    pub compact: bool,
    /// Public WebTorrent trackers that introduce apps to each other. They never see invites
    /// or messages, and nobody has to run them for Conclave.
    pub trackers: Vec<String>,
    pub stun: Vec<String>,
    /// A TURN server, for networks where direct links fail.
    pub relay: Option<Relay>,
}

pub const DEFAULT_TRACKERS: [&str; 3] = ["wss://tracker.openwebtorrent.com", "wss://tracker.webtorrent.dev", "wss://tracker.novage.com.ua"];

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: Theme::Dark,
            text_size: TextSize::Normal,
            compact: false,
            trackers: DEFAULT_TRACKERS.iter().map(|t| t.to_string()).collect(),
            stun: vec!["stun:stun.cloudflare.com:3478".into(), "stun:stun.l.google.com:19302".into()],
            relay: None,
        }
    }
}

pub fn is_tracker_url(url: &str) -> bool {
    (url.starts_with("ws://") || url.starts_with("wss://")) && url.len() > 6 && !url.contains(char::is_whitespace)
}

pub fn is_ice_url(url: &str) -> bool {
    (url.starts_with("stun:") || url.starts_with("turn:") || url.starts_with("turns:")) && !url.contains(char::is_whitespace)
}

impl Settings {
    /// Fill in defaults and drop anything unusable, so a bad value can't break the app.
    pub fn read(text: Option<&str>) -> Self {
        let mut settings: Settings = text.and_then(|t| serde_json::from_str(t).ok()).unwrap_or_default();
        let defaults = Settings::default();
        settings.trackers.retain(|u| is_tracker_url(u));
        if settings.trackers.is_empty() {
            settings.trackers = defaults.trackers;
        }
        settings.stun.retain(|u| is_ice_url(u));
        if settings.relay.as_ref().is_some_and(|r| !is_ice_url(&r.url) || r.username.is_empty() || r.password.is_empty()) {
            settings.relay = None;
        }
        settings
    }
}
