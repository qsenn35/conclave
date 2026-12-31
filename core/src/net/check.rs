//! The connection test in settings: what this device can reach, and so whether it needs a relay.
//!
//! Each step runs at once and reports when it's done:
//! - every tracker: can we open its WebSocket, so others can find us;
//! - every STUN server: does it tell us our public address, so UDP gets out;
//! - all STUN servers together: does our router keep one public address for everyone (direct
//!   links work), or pick a new one per destination (a strict NAT, where they often fail);
//! - the relay: does it hand out an address, so the address and login are right;
//! - two test links that may only use the relay: does one open, so it carries data both ways.

use super::{IceServer, Input, LinkEvent, sys};
use crate::core::settings::Settings;
use futures::channel::mpsc::{UnboundedReceiver, unbounded};
use futures::future::{FutureExt, LocalBoxFuture, join_all};
use futures::{StreamExt, select};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::time::Duration;
use web_time::Instant;

const TRACKER_TIMEOUT: Duration = Duration::from_secs(8);
const LINK_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Running,
    Pass,
    /// Works, but not as well as it could.
    Warn,
    Fail,
    /// Nothing to test.
    Skipped,
}

#[derive(Clone, Debug)]
pub struct Step {
    pub title: String,
    pub outcome: Outcome,
    pub detail: String,
}

/// A test under way, or finished. Poll it to take in what its steps found.
pub struct Check {
    pub steps: Vec<Step>,
    /// What it all means, once every step is done.
    pub verdict: Option<(Outcome, String)>,
    rx: UnboundedReceiver<(usize, Outcome, String)>,
    kinds: Vec<Kind>,
}

/// Where a test stands: its steps, and what they mean once all are done.
#[derive(Clone, Debug)]
pub struct Report {
    pub steps: Vec<Step>,
    pub verdict: Option<(Outcome, String)>,
}

/// Makes one step's task, once on the thread it runs on.
type Job = Box<dyn FnOnce() -> LocalBoxFuture<'static, (Outcome, String)> + Send>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Tracker,
    Stun,
    Nat,
    Relay,
    RelayLink,
}

impl Check {
    pub fn start(settings: &Settings) -> Self {
        let stun: Vec<IceServer> =
            settings.stun.iter().map(|u| IceServer { urls: vec![u.clone()], username: String::new(), credential: String::new() }).collect();
        let relay = settings
            .relay
            .as_ref()
            .map(|r| IceServer { urls: vec![r.url.clone()], username: r.username.clone(), credential: r.password.clone() });

        let mut steps = vec![];
        let mut kinds = vec![];
        let mut jobs: Vec<Job> = vec![];
        let mut add = |kind: Kind, title: String, job: Job| {
            steps.push(Step { title, outcome: Outcome::Running, detail: "Testing…".into() });
            kinds.push(kind);
            jobs.push(job);
        };
        for url in &settings.trackers {
            let url = url.clone();
            add(Kind::Tracker, format!("Tracker {}", host_of(&url)), Box::new(move || tracker(url).boxed_local()));
        }
        for server in &stun {
            let server = server.clone();
            add(Kind::Stun, format!("STUN {}", host_of(&server.urls[0])), Box::new(move || stun_server(server).boxed_local()));
        }
        let all = stun.clone();
        add(Kind::Nat, "Direct links".into(), Box::new(move || nat(all).boxed_local()));
        match &relay {
            Some(r) => {
                let (r1, r2) = (r.clone(), r.clone());
                add(Kind::Relay, format!("Relay {}", host_of(&r.urls[0])), Box::new(move || relay_address(r1).boxed_local()));
                add(Kind::RelayLink, "A link through the relay".into(), Box::new(move || relay_link(r2).boxed_local()));
            }
            None => {
                let none = || async { (Outcome::Skipped, "No relay is set up on the Connection tab.".to_string()) }.boxed_local();
                add(Kind::Relay, "Relay".into(), Box::new(none));
            }
        }

        let (tx, rx) = unbounded();
        sys::start_local(move || {
            let runs = jobs.into_iter().enumerate().map(move |(i, job)| {
                let tx = tx.clone();
                async move {
                    let (outcome, detail) = job().await;
                    let _ = tx.unbounded_send((i, outcome, detail));
                    sys::wake();
                }
            });
            join_all(runs).map(|_| ()).boxed_local()
        });
        Self { steps, verdict: None, rx, kinds }
    }

    /// A copy of where it stands, to draw.
    pub fn report(&self) -> Report {
        Report { steps: self.steps.clone(), verdict: self.verdict.clone() }
    }

    /// Takes in what finished since the last call. Returns whether anything did.
    pub fn poll(&mut self) -> bool {
        let mut changed = false;
        while let Ok((i, outcome, detail)) = self.rx.try_recv() {
            if let Some(step) = self.steps.get_mut(i) {
                step.outcome = outcome;
                step.detail = detail;
                changed = true;
            }
        }
        if changed && self.verdict.is_none() && self.steps.iter().all(|s| s.outcome != Outcome::Running) {
            self.verdict = Some(self.conclude());
        }
        changed
    }

    fn outcomes(&self, kind: Kind) -> Vec<Outcome> {
        self.steps.iter().zip(&self.kinds).filter(|(_, k)| **k == kind).map(|(s, _)| s.outcome).collect()
    }

    fn conclude(&self) -> (Outcome, String) {
        let trackers = self.outcomes(Kind::Tracker);
        let stun = self.outcomes(Kind::Stun);
        let direct = self.outcomes(Kind::Nat).first().copied().unwrap_or(Outcome::Skipped);
        let relay = self.outcomes(Kind::Relay).first().copied().unwrap_or(Outcome::Skipped);
        let relay_link = self.outcomes(Kind::RelayLink).first().copied().unwrap_or(Outcome::Skipped);
        let relay_works = relay == Outcome::Pass && relay_link == Outcome::Pass;
        if !trackers.contains(&Outcome::Pass) {
            return (
                Outcome::Fail,
                "No tracker could be reached, so this device can't find anyone. A firewall or network filter may be blocking WebSocket connections."
                    .into(),
            );
        }
        if relay != Outcome::Skipped && !relay_works {
            return (Outcome::Fail, "The relay isn't working. Check its address, username and password, or remove it.".into());
        }
        let udp_blocked = !stun.is_empty() && !stun.contains(&Outcome::Pass);
        match (direct, relay_works) {
            (Outcome::Pass, true) => (Outcome::Pass, "All good. Direct links should work, and the relay covers anyone on a stricter network.".into()),
            (Outcome::Pass, false) => (
                Outcome::Pass,
                "Direct links should work from here. A relay is only needed if someone you talk to is on a stricter network.".into(),
            ),
            (_, true) => (Outcome::Pass, "Direct links may fail on this network, but your relay works, so you'll connect through it.".into()),
            _ if udp_blocked => (
                Outcome::Fail,
                "This network seems to block the traffic direct links need. Set up a relay, ideally a turns: one on port 443.".into(),
            ),
            _ => (Outcome::Warn, "Direct links will often fail on this network. Set up a relay (TURN) on the Connection tab.".into()),
        }
    }
}

fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or_else(|| url.split_once(':').map_or(url, |(_, r)| r), |(_, r)| r);
    rest.split(['/', '?']).next().unwrap_or(rest).to_string()
}

async fn within<T>(limit: Duration, task: impl Future<Output = T>) -> Option<T> {
    select! {
        result = task.fuse() => Some(result),
        _ = futures_timer::Delay::new(limit).fuse() => None,
    }
}

/* ---------- The steps ---------- */

async fn tracker(url: String) -> (Outcome, String) {
    let started = Instant::now();
    match within(TRACKER_TIMEOUT, sys::websocket(&url)).await {
        Some(Ok(socket)) => {
            drop(socket);
            (Outcome::Pass, format!("Reached in {} ms.", started.elapsed().as_millis()))
        }
        Some(Err(err)) => (Outcome::Fail, format!("Couldn't connect: {err:#}.")),
        None => (Outcome::Fail, "No answer in 8 seconds.".into()),
    }
}

/// Makes an offer with these servers, and returns the candidates it found.
async fn gather(ice: Vec<IceServer>) -> Result<Vec<Candidate>, String> {
    let (tx, _rx) = unbounded::<Input>();
    let (link, sdp) = sys::Link::offer(&ice, 0, tx).await.map_err(|e| format!("{e:#}"))?;
    link.close();
    Ok(candidates(&sdp))
}

async fn stun_server(server: IceServer) -> (Outcome, String) {
    match gather(vec![server]).await {
        Ok(found) => {
            // IPv4 first: that's where routers translate addresses, and so where links get stuck.
            let public: Vec<&Candidate> = found.iter().filter(|c| c.kind == "srflx").collect();
            let v4 = public.iter().find(|c| !c.ip.contains(':'));
            let v6 = public.iter().any(|c| c.ip.contains(':'));
            match (v4, v6) {
                (Some(c), true) => (Outcome::Pass, format!("Answered: your public address is {}, and IPv6 works too.", c.ip)),
                (Some(c), false) => (Outcome::Pass, format!("Answered: your public address is {}.", c.ip)),
                (None, true) => (Outcome::Pass, "Answered over IPv6 only. Anyone without IPv6 needs IPv4 or a relay to reach you.".into()),
                (None, false) => (Outcome::Fail, "No answer. UDP may be blocked on this network, or the server is down.".into()),
            }
        }
        Err(err) => (Outcome::Fail, format!("Couldn't test: {err}.")),
    }
}

async fn nat(stun: Vec<IceServer>) -> (Outcome, String) {
    if stun.is_empty() {
        return (Outcome::Warn, "No STUN servers are set up, so links only work on the same local network.".into());
    }
    let found = match gather(stun.clone()).await {
        Ok(found) => found,
        Err(err) => return (Outcome::Fail, format!("Couldn't test: {err}.")),
    };
    let public: Vec<&Candidate> = found.iter().filter(|c| c.kind == "srflx").collect();
    if public.is_empty() {
        return (Outcome::Fail, "No STUN server answered, so direct links over the internet won't work.".into());
    }
    match strict_nat(&public) {
        Some(true) => (
            Outcome::Warn,
            "Your router gives each destination a different public address (a strict, symmetric NAT). Direct links will often fail."
                .into(),
        ),
        Some(false) if stun.len() > 1 => {
            (Outcome::Pass, "Your router keeps one public address for everyone, so direct links should work.".into())
        }
        _ => (Outcome::Warn, "Only one STUN server, so how strict your router is can't be told. Add a second to find out.".into()),
    }
}

async fn relay_address(relay: IceServer) -> (Outcome, String) {
    match gather(vec![relay]).await {
        Ok(found) => match found.iter().find(|c| c.kind == "relay") {
            Some(c) => (Outcome::Pass, format!("Signed in, and it gave the address {}.", c.ip)),
            None => (
                Outcome::Fail,
                "No relay address. The username or password may be wrong, or the relay's port is blocked here.".into(),
            ),
        },
        Err(err) => (Outcome::Fail, format!("Couldn't test: {err}.")),
    }
}

/// Two links on this device that are only told each other's relay addresses, so the only way
/// they can meet is through the relay.
async fn relay_link(relay: IceServer) -> (Outcome, String) {
    let started = Instant::now();
    let (tx, mut rx) = unbounded::<Input>();
    let ice = vec![relay];
    let attempt = async {
        let (a, offer) = sys::Link::offer(&ice, 1, tx.clone()).await.map_err(|e| format!("{e:#}"))?;
        let links = async {
            let (b, answer) = sys::Link::answer(&ice, 2, tx.clone(), &only_relay(&offer)).await.map_err(|e| format!("{e:#}"))?;
            let result = async {
                if !answer.contains(" typ relay") || !offer.contains(" typ relay") {
                    return Err("the relay gave no address".to_string());
                }
                a.accept(&only_relay(&answer)).await.map_err(|e| format!("{e:#}"))?;
                wait_open(&mut rx).await
            }
            .await;
            b.close();
            result
        }
        .await;
        a.close();
        links
    };
    match within(LINK_TIMEOUT, attempt).await {
        Some(Ok(())) => (Outcome::Pass, format!("A test link opened through it in {} ms.", started.elapsed().as_millis())),
        Some(Err(err)) => (Outcome::Fail, format!("No link: {err}.")),
        None => (
            Outcome::Fail,
            "No link in 12 seconds. The relay hands out addresses but doesn't pass traffic between them.".into(),
        ),
    }
}

async fn wait_open(rx: &mut UnboundedReceiver<Input>) -> Result<(), String> {
    let mut open = HashSet::new();
    while let Some(input) = rx.next().await {
        match input {
            Input::Link(key, LinkEvent::Open) => {
                open.insert(key);
                if open.len() == 2 {
                    return Ok(());
                }
            }
            Input::Link(_, LinkEvent::Closed) => return Err("the link failed".into()),
            _ => {}
        }
    }
    Err("the link failed".into())
}

/* ---------- Reading candidates ---------- */

#[derive(Debug, PartialEq)]
struct Candidate {
    kind: String,
    ip: String,
    port: u16,
    /// The local address it stands for, where one is given.
    base: Option<(String, u16)>,
    /// Which media section (`m=` line) it's in: each may have sockets of its own.
    section: usize,
}

/// The candidates in an SDP: `a=candidate:foundation component protocol priority ip port typ kind ...`.
fn candidates(sdp: &str) -> Vec<Candidate> {
    let mut section = 0;
    let mut found = vec![];
    for line in sdp.lines().map(str::trim) {
        if line.starts_with("m=") {
            section += 1;
        }
        let Some(rest) = line.strip_prefix("a=candidate:") else {
            continue;
        };
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() < 8 || parts[6] != "typ" {
            continue;
        }
        let after = |name: &str| parts.iter().position(|p| *p == name).and_then(|i| parts.get(i + 1)).copied();
        let base = match (after("raddr"), after("rport").and_then(|p| p.parse::<u16>().ok())) {
            (Some(ip), Some(port)) if port != 0 => Some((ip.to_string(), port)),
            _ => None,
        };
        let Ok(port) = parts[5].parse() else {
            continue;
        };
        found.push(Candidate { kind: parts[7].to_string(), ip: parts[4].to_string(), port, base, section });
    }
    found
}

/// Whether one local address showed up as more than one public one, which only a strict NAT does.
/// None when that can't be told.
fn strict_nat(public: &[&Candidate]) -> Option<bool> {
    let mut seen: HashMap<String, HashSet<(String, u16)>> = HashMap::new();
    for c in public {
        let base = match &c.base {
            Some((ip, port)) => format!("{ip}:{port}"),
            // Browsers hide the local address. Then one media section's IPv4 stands in for one
            // socket: IPv6 has an address per socket and no NAT, so it can't be told apart.
            None if c.ip.contains(':') => continue,
            None => format!("section {}", c.section),
        };
        seen.entry(base).or_default().insert((c.ip.clone(), c.port));
    }
    if seen.is_empty() { None } else { Some(seen.values().any(|addresses| addresses.len() > 1)) }
}

/// The SDP with every candidate but relay ones taken out.
fn only_relay(sdp: &str) -> String {
    sdp.split_inclusive('\n').filter(|l| !l.starts_with("a=candidate:") || l.contains(" typ relay")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SDP: &str = "v=0\r\n\
a=candidate:1 1 udp 2130706431 192.168.1.5 50000 typ host\r\n\
a=candidate:2 1 udp 1694498815 203.0.113.7 61000 typ srflx raddr 192.168.1.5 rport 50000\r\n\
a=candidate:3 1 udp 1694498815 203.0.113.7 61000 typ srflx raddr 192.168.1.5 rport 50000\r\n\
a=candidate:4 1 udp 16777215 198.51.100.9 3478 typ relay raddr 203.0.113.7 rport 61000\r\n";

    #[test]
    fn reads_candidates() {
        let found = candidates(SDP);
        assert_eq!(found.len(), 4);
        assert_eq!(found[1].kind, "srflx");
        assert_eq!(found[1].ip, "203.0.113.7");
        assert_eq!(found[1].base, Some(("192.168.1.5".into(), 50000)));
        assert_eq!(found[3].kind, "relay");
    }

    #[test]
    fn tells_a_strict_nat() {
        let found = candidates(SDP);
        let public: Vec<&Candidate> = found.iter().filter(|c| c.kind == "srflx").collect();
        assert_eq!(strict_nat(&public), Some(false));
        let strict = candidates(&SDP.replacen("203.0.113.7 61000 typ srflx", "203.0.113.7 61001 typ srflx", 1));
        let public: Vec<&Candidate> = strict.iter().filter(|c| c.kind == "srflx").collect();
        assert_eq!(strict_nat(&public), Some(true));
    }

    /// What a browser gives: local addresses hidden, and a socket for each of data and video.
    #[test]
    fn a_browsers_sockets_are_not_a_strict_nat() {
        let sdp = "v=0\r\n\
m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n\
a=candidate:1 1 udp 1 70.120.135.153 57650 typ srflx raddr 0.0.0.0 rport 0\r\n\
a=candidate:2 1 udp 1 2603:8088::1 57651 typ srflx raddr :: rport 0\r\n\
a=candidate:3 1 udp 1 2603:8088::2 57653 typ srflx raddr :: rport 0\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 96\r\n\
a=candidate:4 1 udp 1 70.120.135.153 57652 typ srflx raddr 0.0.0.0 rport 0\r\n";
        let found = candidates(sdp);
        let public: Vec<&Candidate> = found.iter().collect();
        assert_eq!(strict_nat(&public), Some(false));
        let strict = sdp.replace("57652 typ srflx", "57652 typ srflx\r\na=candidate:5 1 udp 1 70.120.135.153 60000 typ srflx raddr 0.0.0.0 rport 0");
        let found = candidates(&strict);
        let public: Vec<&Candidate> = found.iter().collect();
        assert_eq!(strict_nat(&public), Some(true));
    }

    #[test]
    fn keeps_only_relay_candidates() {
        let sdp = only_relay(SDP);
        assert!(sdp.contains("typ relay"));
        assert!(!sdp.contains("typ host") && !sdp.contains("typ srflx"));
        assert!(sdp.starts_with("v=0\r\n"));
    }
}
