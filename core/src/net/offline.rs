//! Outside a browser there is no network: this is only so the rules can be tested natively
//! (`cargo test -p conclave-core`). Rooms open and simply never meet anyone.

use super::{IceServer, Input};
use anyhow::{Result, bail};
use futures::channel::mpsc::{UnboundedReceiver, UnboundedSender};
use std::future::Future;

pub fn spawn(task: impl Future<Output = ()> + 'static) {
    drop(task);
}

pub fn start_local(make: impl FnOnce() -> futures::future::LocalBoxFuture<'static, ()> + 'static) {
    drop(make);
}

pub fn wake() {}

pub async fn websocket(_url: &str) -> Result<(UnboundedSender<String>, UnboundedReceiver<String>)> {
    bail!("no network outside a browser")
}

#[derive(Clone)]
pub struct Link;

impl Link {
    pub fn id(&self) -> u64 {
        0
    }

    pub async fn offer(_ice: &[IceServer], _key: u64, _tx: UnboundedSender<Input>) -> Result<(Link, String)> {
        bail!("no network outside a browser")
    }

    pub async fn answer(_ice: &[IceServer], _key: u64, _tx: UnboundedSender<Input>, _offer: &str) -> Result<(Link, String)> {
        bail!("no network outside a browser")
    }

    pub async fn accept(&self, _answer: &str) -> Result<()> {
        bail!("no network outside a browser")
    }

    pub fn send(&self, _text: &str) {}

    pub fn close(&self) {}
}
