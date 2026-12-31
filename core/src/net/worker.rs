//! In the worker: WebSockets to the trackers, and the data channels the page hands over.
//!
//! Workers can't make an RTCPeerConnection, so `conclaveHost` (set up by the worker's script)
//! asks the page for one. The page makes it with a negotiated data channel, transfers that
//! channel here before anything can happen on it, and then sends the SDP. From then on every
//! message on the channel arrives in this worker directly.

use super::{IceServer, Input, LinkEvent};
use anyhow::{Result, anyhow};
use futures::StreamExt;
use futures::channel::mpsc::{UnboundedReceiver, UnboundedSender, unbounded};
use futures::channel::oneshot;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::Future;
use std::rc::Rc;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{MessageEvent, RtcDataChannel, RtcDataChannelState, WebSocket};

#[wasm_bindgen]
extern "C" {
    /// Resolves to `{ sdp, channel }`: our offer (or, given one, our answer), gathered.
    #[wasm_bindgen(js_namespace = conclaveHost, js_name = openLink)]
    fn host_open_link(id: f64, ice: &str, offer: Option<String>) -> js_sys::Promise;
    #[wasm_bindgen(js_namespace = conclaveHost, js_name = acceptLink)]
    fn host_accept_link(id: f64, answer: &str) -> js_sys::Promise;
    #[wasm_bindgen(js_namespace = conclaveHost, js_name = closeLink)]
    fn host_close_link(id: f64);
    /// Something changed: the worker should call `tick` soon.
    #[wasm_bindgen(js_namespace = conclaveHost, js_name = wake)]
    pub(crate) fn wake();
}

pub fn spawn(task: impl Future<Output = ()> + 'static) {
    wasm_bindgen_futures::spawn_local(task);
}

pub fn start_local(make: impl FnOnce() -> futures::future::LocalBoxFuture<'static, ()> + 'static) {
    wasm_bindgen_futures::spawn_local(make());
}

fn js_err(value: JsValue) -> anyhow::Error {
    anyhow!("{}", value.as_string().unwrap_or_else(|| format!("{value:?}")))
}

type Callback = Closure<dyn FnMut(JsValue)>;

/* ---------- Trackers ---------- */

pub async fn websocket(url: &str) -> Result<(UnboundedSender<String>, UnboundedReceiver<String>)> {
    let ws = WebSocket::new(url).map_err(js_err)?;
    let (in_tx, in_rx) = unbounded::<String>();
    let in_tx = Rc::new(RefCell::new(Some(in_tx)));
    let (open_tx, open_rx) = oneshot::channel::<bool>();
    let open_tx = Rc::new(RefCell::new(Some(open_tx)));

    let on_open = {
        let open_tx = open_tx.clone();
        Callback::new(move |_| {
            if let Some(tx) = open_tx.borrow_mut().take() {
                let _ = tx.send(true);
            }
        })
    };
    let on_close = {
        let (open_tx, in_tx) = (open_tx.clone(), in_tx.clone());
        Callback::new(move |_| {
            if let Some(tx) = open_tx.borrow_mut().take() {
                let _ = tx.send(false);
            }
            in_tx.borrow_mut().take();
        })
    };
    let on_message = {
        let in_tx = in_tx.clone();
        Callback::new(move |event: JsValue| {
            let Some(text) = event.unchecked_ref::<MessageEvent>().data().as_string() else {
                return;
            };
            if let Some(tx) = in_tx.borrow().as_ref() {
                let _ = tx.unbounded_send(text);
            }
        })
    };
    ws.set_onopen(Some(on_open.as_ref().unchecked_ref()));
    ws.set_onclose(Some(on_close.as_ref().unchecked_ref()));
    ws.set_onerror(Some(on_close.as_ref().unchecked_ref()));
    ws.set_onmessage(Some(on_message.as_ref().unchecked_ref()));

    let unhook = {
        let ws = ws.clone();
        move || {
            ws.set_onopen(None);
            ws.set_onclose(None);
            ws.set_onerror(None);
            ws.set_onmessage(None);
            let _ = ws.close();
        }
    };
    if !open_rx.await.unwrap_or(false) {
        unhook();
        return Err(anyhow!("the connection closed"));
    }

    let (out_tx, mut out_rx) = unbounded::<String>();
    spawn(async move {
        let _callbacks = (on_open, on_close, on_message);
        while let Some(text) = out_rx.next().await {
            if ws.ready_state() != WebSocket::OPEN {
                break;
            }
            let _ = ws.send_with_str(&text);
        }
        in_tx.borrow_mut().take();
        unhook();
    });
    Ok((out_tx, in_rx))
}

/* ---------- Links ---------- */

thread_local! {
    /// Every link's id, with whoever hears about it, so the page can say when a connection fails.
    static LINKS: RefCell<HashMap<u64, (u64, UnboundedSender<Input>)>> = RefCell::new(HashMap::new());
    static NEXT_ID: Cell<u64> = const { Cell::new(1) };
}

/// The page saw this link's connection fail or close.
pub fn link_closed(id: u64) {
    let target = LINKS.with(|l| l.borrow().get(&id).cloned());
    if let Some((key, tx)) = target {
        let _ = tx.unbounded_send(Input::Link(key, LinkEvent::Closed));
    }
}

/// One direct connection's data channel. Cheap to clone.
#[derive(Clone)]
pub struct Link {
    inner: Rc<Inner>,
}

struct Inner {
    /// The page's id for the connection.
    id: u64,
    channel: RtcDataChannel,
    closed: Cell<bool>,
    _callbacks: [Callback; 3],
}

impl Link {
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    async fn open(ice: &[IceServer], key: u64, tx: UnboundedSender<Input>, offer: Option<&str>) -> Result<(Link, String)> {
        let id = NEXT_ID.with(|n| n.replace(n.get() + 1));
        let ice = serde_json::to_string(ice)?;
        LINKS.with(|l| l.borrow_mut().insert(id, (key, tx.clone())));
        let made = match JsFuture::from(host_open_link(id as f64, &ice, offer.map(str::to_string))).await {
            Ok(made) => made,
            Err(err) => {
                LINKS.with(|l| l.borrow_mut().remove(&id));
                return Err(js_err(err));
            }
        };
        let get = |key: &str| js_sys::Reflect::get(&made, &JsValue::from_str(key)).unwrap_or(JsValue::UNDEFINED);
        let sdp = get("sdp").as_string().ok_or_else(|| anyhow!("no sdp"))?;
        let channel: RtcDataChannel = get("channel").unchecked_into();

        let report = move |event: LinkEvent| {
            let _ = tx.unbounded_send(Input::Link(key, event));
        };
        let on_open = {
            let report = report.clone();
            Callback::new(move |_| report(LinkEvent::Open))
        };
        let on_close = {
            let report = report.clone();
            Callback::new(move |_| report(LinkEvent::Closed))
        };
        let on_message = {
            let report = report.clone();
            Callback::new(move |event: JsValue| {
                if let Some(text) = event.unchecked_ref::<MessageEvent>().data().as_string() {
                    report(LinkEvent::Message(text));
                }
            })
        };
        channel.set_onopen(Some(on_open.as_ref().unchecked_ref()));
        channel.set_onclose(Some(on_close.as_ref().unchecked_ref()));
        channel.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
        if channel.ready_state() == RtcDataChannelState::Open {
            report(LinkEvent::Open);
        }
        let link = Link { inner: Rc::new(Inner { id, channel, closed: Cell::new(false), _callbacks: [on_open, on_close, on_message] }) };
        Ok((link, sdp))
    }

    pub async fn offer(ice: &[IceServer], key: u64, tx: UnboundedSender<Input>) -> Result<(Link, String)> {
        Self::open(ice, key, tx, None).await
    }

    pub async fn answer(ice: &[IceServer], key: u64, tx: UnboundedSender<Input>, offer: &str) -> Result<(Link, String)> {
        Self::open(ice, key, tx, Some(offer)).await
    }

    pub async fn accept(&self, answer: &str) -> Result<()> {
        JsFuture::from(host_accept_link(self.inner.id as f64, answer)).await.map_err(js_err)?;
        Ok(())
    }

    pub fn send(&self, text: &str) {
        if self.inner.channel.ready_state() == RtcDataChannelState::Open {
            let _ = self.inner.channel.send_with_str(text);
        }
    }

    pub fn close(&self) {
        let inner = &self.inner;
        if inner.closed.replace(true) {
            return;
        }
        inner.channel.set_onopen(None);
        inner.channel.set_onclose(None);
        inner.channel.set_onmessage(None);
        inner.channel.close();
        LINKS.with(|l| l.borrow_mut().remove(&inner.id));
        host_close_link(inner.id as f64);
    }
}
