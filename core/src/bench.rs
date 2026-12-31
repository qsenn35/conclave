//! Benchmarks of the core's hot paths, run natively in release:
//!
//!   cargo test --release -p conclave-core bench -- --ignored --nocapture --test-threads=1
//!
//! `BENCH_OUT` names the report file (default `bench/report.md` at the repo root) and
//! `BENCH_LABEL` its title. The world it builds: a server founded by Olive, `MEMBERS` members, and
//! `MESSAGES` messages in one channel, seen from the app of an ordinary member (the viewer).

use crate::app::AppModel;
use crate::core::account::{Account, Device};
use crate::core::events::{Channel, ChannelKind, Ev, Profile};
use crate::core::identity::Identity;
use crate::core::invite::parse_invite;
use crate::core::server::{Binding, SavedServer, Server};
use crate::core::storage::Storage;
use crate::net::Sealer;
use crate::view::Views;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::rc::Rc;
use std::time::{Duration, Instant};

const MEMBERS: usize = 30;
const MESSAGES: usize = 6000;
const BATCH: usize = 200;

fn person(name: &str) -> Rc<Identity> {
    let device = Device::create();
    let (account, _) = Account::create(&device, name).unwrap();
    Rc::new(Identity::new(device, account))
}

fn profile(name: &str) -> Profile {
    Profile { name: name.into(), bio: String::new() }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn us(d: Duration) -> f64 {
    d.as_secs_f64() * 1_000_000.0
}

/// Report rows: what, value, unit.
struct Report {
    rows: Vec<(String, String, String)>,
}

impl Report {
    fn add(&mut self, what: &str, value: f64, unit: &str) {
        println!("{what:<60} {value:>12.3} {unit}");
        self.rows.push((what.to_string(), format!("{value:.3}"), unit.to_string()));
    }
}

/// Bytes sent per message type, as JSON.
#[derive(Default)]
struct Traffic {
    by_type: BTreeMap<String, (usize, usize)>,
}

impl Traffic {
    fn total(&self) -> usize {
        self.by_type.values().map(|(_, b)| b).sum()
    }
    fn of(&self, kind: &str) -> usize {
        self.by_type.get(kind).map_or(0, |(_, b)| *b)
    }

    /// Bytes spent telling the other side what is held, before any events go.
    fn bookkeeping(&self) -> usize {
        self.of("have") + self.of("summary") + self.of("want")
    }
}

fn binding(a: &str, b: &str) -> Binding {
    Binding {
        local_fingerprint: format!("fp-{a}"),
        remote_fingerprint: format!("fp-{b}"),
        local_id: format!("id-{a}"),
        remote_id: format!("id-{b}"),
    }
}

/// Delivers everything both ways, through JSON, until both sides are quiet.
fn pump(a: &mut Server, an: &str, b: &mut Server, bn: &str, traffic: &mut Traffic) {
    for _ in 0..10_000 {
        let (to_b, rest): (Vec<_>, Vec<_>) = a.outbox.drain(..).partition(|(p, _)| p == bn);
        a.outbox = rest;
        let (to_a, rest): (Vec<_>, Vec<_>) = b.outbox.drain(..).partition(|(p, _)| p == an);
        b.outbox = rest;
        if to_a.is_empty() && to_b.is_empty() {
            return;
        }
        for (to, from, msgs) in [(&mut *b, an, to_b), (&mut *a, bn, to_a)] {
            for (_, msg) in msgs {
                let json = serde_json::to_string(&msg).unwrap();
                let kind = serde_json::from_str::<serde_json::Value>(&json).unwrap()["type"].as_str().unwrap_or("?").to_string();
                let entry = traffic.by_type.entry(kind).or_default();
                entry.0 += 1;
                entry.1 += json.len();
                to.receive(from, serde_json::from_str(&json).unwrap());
            }
        }
    }
    panic!("never settled");
}

fn connect(a: &mut Server, an: &str, b: &mut Server, bn: &str, traffic: &mut Traffic) {
    a.on_join(bn, binding(an, bn));
    b.on_join(an, binding(bn, an));
    pump(a, an, b, bn, traffic);
}

/// The last event a server added: what it just published.
fn last_event(server: &Server) -> Ev {
    server.state.events.values().last().cloned().unwrap()
}

struct World {
    owner: Server,
    guests: Vec<Server>,
    model: AppModel,
    channel: String,
}

impl World {
    fn viewer(&mut self) -> &mut Server {
        &mut self.model.servers[0].server
    }

    fn seen(&self) -> &Server {
        &self.model.servers[0].server
    }

    /// Lets `server`'s user in at the owner, and hands them everything the owner has.
    fn admit(owner: &mut Server, server: &mut Server) {
        let user = server.state.self_id().to_string();
        let wires = server.state.accounts[&user].wires();
        owner.state.add_account(&user, &wires);
        let theirs: Vec<Ev> = server.state.events.values().cloned().collect();
        owner.accept(theirs, Some("guest"));
        owner.decide(&user, true).unwrap();
    }

    fn give_everything(owner: &Server, server: &mut Server) {
        for (user, account) in &owner.state.accounts {
            server.state.add_account(user, &account.wires());
        }
        let all = owner.state.in_order(owner.state.events.values().cloned().collect());
        server.accept(all, Some("owner"));
    }

    fn build() -> (World, Duration) {
        let olive = person("Olive");
        let mut owner = Server::found("Club", olive.clone()).unwrap();
        let channel = crate::core::bytes::random_id(22);
        owner.set_channel(Channel { id: channel.clone(), name: "general".into(), kind: ChannelKind::Text, deleted: false }).unwrap();
        let lounge = crate::core::bytes::random_id(22);
        owner.set_channel(Channel { id: lounge, name: "Lounge".into(), kind: ChannelKind::Voice, deleted: false }).unwrap();
        owner.set_profile(&profile("Olive")).unwrap();
        let invite = owner.shareable_invite().unwrap();

        let mut model = AppModel::open(Storage::default());
        model.create_profile(profile("Viewer"), "bench").unwrap();
        model.saved_recovery();
        model.join_server(parse_invite(&invite).unwrap());
        Self::admit(&mut owner, &mut model.servers[0].server);

        let mut guests = vec![];
        for i in 0..MEMBERS {
            let id = person(&format!("Member {i}"));
            let mut g = Server::open(invite.clone(), id, SavedServer::default());
            g.set_profile(&profile(&format!("Member {i}"))).ok();
            Self::admit(&mut owner, &mut g);
            guests.push(g);
        }
        owner.maintain();
        for g in &mut guests {
            Self::give_everything(&owner, g);
            assert!(g.is_member());
        }
        Self::give_everything(&owner, &mut model.servers[0].server);
        assert!(model.servers[0].server.is_member());
        model.select(Some(0), Some(channel.clone()));

        // Everyone talks, in turn; the viewer and the owner take the messages in batches.
        let mut batch: Vec<Ev> = vec![];
        let mut ingest = Duration::ZERO;
        for n in 0..MESSAGES {
            let text = format!("message {n}: the quick brown fox jumps over the lazy dog, see https://example.com/{n}");
            let ev = if n % 10 == 9 {
                owner.send_message(&channel, &text).unwrap();
                last_event(&owner)
            } else {
                let g = &mut guests[n % MEMBERS];
                g.send_message(&channel, &text).unwrap();
                let ev = last_event(g);
                if n % 300 == 7 {
                    g.delete_message(&ev).unwrap();
                    batch.push(ev);
                    last_event(g)
                } else {
                    ev
                }
            };
            batch.push(ev);
            if batch.len() >= BATCH || n == MESSAGES - 1 {
                let events = std::mem::take(&mut batch);
                owner.accept(events.clone(), Some("guests"));
                let start = Instant::now();
                model.servers[0].server.accept(events, Some("owner"));
                ingest += start.elapsed();
            }
        }
        for g in &mut guests {
            g.news.clear();
        }
        owner.news.clear();
        let mut world = World { owner, guests, model, channel };
        world.viewer().news.clear();
        (world, ingest)
    }
}

#[test]
#[ignore]
fn bench() {
    let label = std::env::var("BENCH_LABEL").unwrap_or_else(|_| "Conclave core benchmark".into());
    let out = std::env::var("BENCH_OUT")
        .unwrap_or_else(|_| format!("{}/../bench/report.md", env!("CARGO_MANIFEST_DIR")));
    let mut r = Report { rows: vec![] };

    let started = Instant::now();
    let (mut w, ingest) = World::build();
    println!("built the world in {:.1}s", started.elapsed().as_secs_f64());
    let shown = w.seen().state.visible_messages(&w.channel).len();
    r.add("Messages visible in the channel", shown as f64, "messages");
    r.add("Events held by the viewer", w.viewer().state.events.len() as f64, "events");
    r.add("Ingest: viewer takes in all messages (batches of 200)", ms(ingest), "ms total");

    // The frame the worker runs: exactly what `Core::tick` does.
    let mut views = Views::new();
    w.model.tick();
    let _ = views.changes(&mut w.model, None);
    let _ = views.changes(&mut w.model, None);

    // 1. Idle ticks: nothing happened.
    let n = 500;
    let start = Instant::now();
    for _ in 0..n {
        w.model.tick();
        let changes = views.changes(&mut w.model, None);
        assert!(changes.chat == crate::view::ChatChange::None);
    }
    r.add("Idle tick (nothing changed), per tick", us(start.elapsed()) / n as f64, "µs");

    // 2. A tick after one new message arrives.
    let n = 100;
    let mut frame = Duration::ZERO;
    for i in 0..n {
        let g = &mut w.guests[i % MEMBERS];
        g.send_message(&w.channel, "a new message").unwrap();
        let ev = last_event(g);
        w.viewer().accept(vec![ev], Some("owner"));
        let start = Instant::now();
        w.model.tick();
        let changes = views.changes(&mut w.model, None);
        frame += start.elapsed();
        assert!(matches!(changes.chat, crate::view::ChatChange::Added { .. }), "a new message shows");
    }
    r.add("Tick after one new message, per tick", us(frame) / n as f64, "µs");
    w.model.notices.clear();

    // 3. Saving after one new message.
    w.model.flush();
    let n = 20;
    let mut save = Duration::ZERO;
    let mut written = 0usize;
    for i in 0..n {
        let g = &mut w.guests[i % MEMBERS];
        g.send_message(&w.channel, "saved soon").unwrap();
        let ev = last_event(g);
        w.viewer().accept(vec![ev], Some("owner"));
        let before = w.model.storage.values().clone();
        let start = Instant::now();
        w.model.flush();
        save += start.elapsed();
        for (key, value) in w.model.storage.values() {
            if before.get(key) != Some(value) {
                written += key.len() + value.len();
            }
        }
    }
    r.add("Save after one new message, per save", ms(save) / n as f64, "ms");
    r.add("Bytes written per save", written as f64 / n as f64, "bytes");
    let stored: usize = w.model.storage.values().values().map(|v| v.len()).sum();
    r.add("Everything stored", stored as f64 / 1024.0, "KiB");

    // 4. Opening the app from storage, as at startup.
    let values = w.model.storage.values().clone();
    let mut open = Duration::MAX;
    for _ in 0..3 {
        let start = Instant::now();
        let reopened = AppModel::open(Storage::new(values.clone()));
        open = open.min(start.elapsed());
        let server = &reopened.servers[0].server;
        assert_eq!(server.state.visible_messages(&w.channel).len(), w.seen().state.visible_messages(&w.channel).len());
    }
    r.add("Startup: open the app from storage (best of 3)", ms(open), "ms");

    // 5. A new device syncs everything from the owner.
    let newcomer = person("Newcomer");
    let invite = w.owner.shareable_invite().unwrap();
    let mut fresh = Server::open(invite.clone(), newcomer.clone(), SavedServer::default());
    fresh.set_profile(&profile("Newcomer")).unwrap();
    let mut traffic = Traffic::default();
    let start = Instant::now();
    connect(&mut w.owner, "owner", &mut fresh, "fresh", &mut traffic);
    w.owner.decide(&newcomer.user_id, true).unwrap();
    pump(&mut w.owner, "owner", &mut fresh, "fresh", &mut traffic);
    let sync = start.elapsed();
    assert_eq!(fresh.state.visible_messages(&w.channel).len(), w.owner.state.visible_messages(&w.channel).len(), "fully synced");
    r.add("First sync of a new device from the owner", ms(sync), "ms");
    r.add("First sync: bytes sent, all", traffic.total() as f64 / 1024.0, "KiB");
    r.add("First sync: bytes saying what is held (have + summary + want)", traffic.bookkeeping() as f64 / 1024.0, "KiB");

    // 6. The same device reconnects, holding everything already.
    w.owner.on_leave("fresh");
    fresh.on_leave("owner");
    let mut traffic = Traffic::default();
    let start = Instant::now();
    connect(&mut w.owner, "owner", &mut fresh, "fresh", &mut traffic);
    let again = start.elapsed();
    r.add("Reconnect of an up-to-date device", ms(again), "ms");
    r.add("Reconnect: bytes sent, all", traffic.total() as f64 / 1024.0, "KiB");
    r.add("Reconnect: bytes saying what is held (have + summary + want)", traffic.bookkeeping() as f64 / 1024.0, "KiB");
    for (kind, (count, bytes)) in &traffic.by_type {
        println!("    reconnect {kind}: {count} messages, {bytes} bytes");
    }

    // 7. Sending a message.
    let n = 300;
    let channel = w.channel.clone();
    let start = Instant::now();
    for i in 0..n {
        w.viewer().send_message(&channel, &format!("from the viewer {i}")).unwrap();
    }
    r.add("Send a message (sign, check, apply), per message", us(start.elapsed()) / n as f64, "µs");

    // 8. Sealing and opening a 2 KB data-channel message.
    let sealer = Sealer::new("room secret");
    let text = vec![b'x'; 2048];
    let n = 20_000;
    let start = Instant::now();
    for _ in 0..n {
        let sealed = sealer.seal(&text, "app");
        assert!(sealer.open(&sealed, "app").is_some());
    }
    r.add("Seal + open a 2 KB link message", us(start.elapsed()) / n as f64, "µs");

    // 9. Taking in an account we already have (every hello and accounts message).
    let owner_user = w.owner.state.self_id().to_string();
    let wires = w.owner.state.accounts[&owner_user].wires();
    let n = 2000;
    let start = Instant::now();
    for _ in 0..n {
        w.viewer().state.add_account(&owner_user, &wires);
    }
    r.add("Take in an already-known account", us(start.elapsed()) / n as f64, "µs");

    // 10. Look-alike name checks (each pending request, on each view).
    let n = 2000;
    let start = Instant::now();
    for i in 0..n {
        let _ = w.viewer().state.namesakes("someone", &format!("Member {}", i % MEMBERS));
    }
    r.add("Look-alike name check against every profile", us(start.elapsed()) / n as f64, "µs");

    let mut md = String::new();
    let _ = writeln!(md, "# {label}\n");
    let _ = writeln!(md, "Native release build (`cargo test --release`), on this machine. One server, {MEMBERS} members plus the viewer and the owner, {MESSAGES} messages in one channel, seen from an ordinary member's app.\n");
    let _ = writeln!(md, "| Measure | Value | Unit |\n|---|---:|---|");
    for (what, value, unit) in &r.rows {
        let _ = writeln!(md, "| {what} | {value} | {unit} |");
    }
    if let Some(dir) = std::path::Path::new(&out).parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    std::fs::write(&out, md).unwrap();
    println!("wrote {out}");
}
