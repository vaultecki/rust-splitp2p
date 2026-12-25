//! The sync protocol (section 6) without a network: all messages pass
//! through a simulator that sees everything and never waits.
#![allow(clippy::unwrap_used)]

#[path = "../../splitp2p-core/tests/common/mod.rs"]
mod common;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use libp2p::PeerId;
use minicbor::bytes::ByteVec;
use proptest::prelude::*;
use splitp2p_core::crypto::{Direction, GroupKeys, KeyPair, MemberProof};
use splitp2p_core::ids::{GroupId, Hash, MemberKey, RecordId};
use splitp2p_core::message::{Request, Response};
use splitp2p_core::record::{Draft, DraftContent, Record};
use splitp2p_core::store::{MergeOutcome, NewRecord, Store};
use splitp2p_net::sync::{Action, Now, Sync, SyncEvent};

struct Node {
    dev: Device,
    sync: Sync,
    peer: PeerId,
    events: Vec<SyncEvent>,
}

/// What went over the wire, readable because the test knows the keys.
#[derive(Debug)]
struct Sent {
    from: usize,
    to: usize,
    group: GroupId,
    request: Request,
}

struct World {
    nodes: Vec<Node>,
    now: Now,
    queue: VecDeque<(usize, Action)>,
    sent: Vec<Sent>,
    keys: Vec<GroupKeys>,
    disconnected: Vec<(usize, PeerId)>,
    /// (asked node, token) to (asking node, tag)
    waiting: BTreeMap<(usize, u64), (usize, u64)>,
    next_token: u64,
    /// Nodes that swallow every request.
    silent: BTreeSet<usize>,
    /// (node, peer) where the node takes more than greetings from the peer.
    greeted: BTreeSet<(usize, PeerId)>,
}

fn new_signer(n: u8) -> KeyPair {
    KeyPair::from_seed([n; 32])
}

impl World {
    /// Nodes 1, 2, ... with these secrets as groups.
    fn new(groups: &[&[u8]]) -> Self {
        let mut world = Self {
            nodes: Vec::new(),
            now: Now {
                unix_ms: CREATED,
                mono: Instant::now(),
            },
            queue: VecDeque::new(),
            sent: Vec::new(),
            keys: Vec::new(),
            disconnected: Vec::new(),
            waiting: BTreeMap::new(),
            next_token: 0,
            silent: BTreeSet::new(),
            greeted: BTreeSet::new(),
        };
        for (i, secrets) in groups.iter().enumerate() {
            let seed = u8::try_from(i).unwrap() + 1;
            let mut dev = Device::new(new_signer(seed), &format!("N{seed}"));
            for secret in *secrets {
                dev.join(&invite_named(*secret, "G"));
                world.know(*secret);
            }
            world.add(dev, seed, true);
        }
        world
    }
    fn know(&mut self, secret: u8) {
        let invite = invite_named(secret, "G");
        self.keys
            .push(GroupKeys::derive(invite.secret(), invite.currency()));
    }
    fn add(&mut self, dev: Device, seed: u8, member: bool) -> usize {
        let peer = PeerId::random();
        let signer: Option<Arc<dyn splitp2p_core::crypto::Signer>> = if member {
            Some(Arc::new(new_signer(seed)))
        } else {
            None
        };
        let sync = Sync::new(peer, signer, &dev.store);
        self.nodes.push(Node {
            dev,
            sync,
            peer,
            events: Vec::new(),
        });
        self.nodes.len() - 1
    }
    fn index(&self, peer: PeerId) -> Option<usize> {
        self.nodes.iter().position(|n| n.peer == peer)
    }
    fn collect(&mut self, i: usize) {
        for action in self.nodes[i].sync.take_actions() {
            match action {
                Action::Greeted { peer } => assert!(self.greeted.insert((i, peer))),
                action => self.queue.push_back((i, action)),
            }
        }
    }
    fn on<R>(&mut self, i: usize, f: impl FnOnce(&mut Sync, &mut Store, Now) -> R) -> R {
        let now = self.now;
        let node = &mut self.nodes[i];
        let result = f(&mut node.sync, &mut node.dev.store, now);
        self.collect(i);
        result
    }
    fn connect(&mut self, a: usize, b: usize) {
        let (pa, pb) = (self.nodes[a].peer, self.nodes[b].peer);
        self.on(a, |s, store, now| s.connected(store, now, pb));
        self.on(b, |s, store, now| s.connected(store, now, pa));
    }
    fn disconnect(&mut self, a: usize, b: usize) {
        let (pa, pb) = (self.nodes[a].peer, self.nodes[b].peer);
        self.greeted.remove(&(a, pb));
        self.greeted.remove(&(b, pa));
        self.on(a, |s, _, now| s.disconnected(now, pb));
        self.on(b, |s, _, now| s.disconnected(now, pa));
    }
    fn tick(&mut self, seconds: u64) {
        self.now.mono += Duration::from_secs(seconds);
        self.now.unix_ms += i64::try_from(seconds).unwrap() * 1000;
        for i in 0..self.nodes.len() {
            self.on(i, |s, store, now| s.tick(store, now));
        }
    }
    fn log(&mut self, from: usize, to: usize, bytes: &[u8]) {
        let (a, b) = (
            self.nodes[from].peer.to_bytes(),
            self.nodes[to].peer.to_bytes(),
        );
        for keys in &self.keys {
            if let Ok(opened) = keys.open(&a, &b, Direction::Request, bytes) {
                let request = Request::decode(&opened.plaintext).unwrap();
                self.sent.push(Sent {
                    from,
                    to,
                    group: keys.scope().id,
                    request,
                });
                // Otherwise a real node would refuse the message.
                if !self.greeted.contains(&(to, self.nodes[from].peer)) {
                    let request = &self.sent.last().unwrap().request;
                    assert!(matches!(request, Request::Hello { .. }), "too early");
                    assert!(bytes.len() <= 64 * 1024);
                }
                return;
            }
        }
        panic!("sealed with an unknown key");
    }
    /// Delivers everything. Fails if the nodes never become quiet.
    fn run(&mut self) {
        for _ in 0..200_000 {
            let Some((i, action)) = self.queue.pop_front() else {
                return;
            };
            match action {
                Action::Request { peer, tag, bytes } => {
                    let Some(to) = self.index(peer) else {
                        self.on(i, |s, store, now| s.response(store, now, tag, None));
                        continue;
                    };
                    self.log(i, to, &bytes);
                    if self.silent.contains(&to) {
                        continue;
                    }
                    let (token, from) = (self.next_token, self.nodes[i].peer);
                    self.next_token += 1;
                    self.waiting.insert((to, token), (i, tag));
                    self.on(to, |s, store, now| {
                        s.request(store, now, from, token, &bytes)
                    });
                }
                Action::Respond { token, bytes } => {
                    // Requests made up by a test have no asking node.
                    if let Some((asker, tag)) = self.waiting.remove(&(i, token)) {
                        self.on(asker, |s, store, now| {
                            s.response(store, now, tag, bytes.as_deref())
                        });
                    }
                }
                Action::Disconnect { peer } => self.disconnected.push((i, peer)),
                Action::Greeted { peer } => drop(self.greeted.insert((i, peer))),
                Action::Event(event) => self.nodes[i].events.push(event),
            }
        }
        panic!("the nodes never become quiet");
    }
    /// Local change, handed to the connected devices.
    fn create(&mut self, i: usize, group: GroupId, new: NewRecord) -> Record {
        let record = self.nodes[i].dev.create(group, new);
        let copy = record.clone();
        self.on(i, |s, store, now| s.created(store, now, group, &copy));
        record
    }
    fn digest(&self, i: usize, group: GroupId) -> Hash {
        self.nodes[i].dev.digest(group)
    }
    fn assert_equal(&self, group: GroupId) {
        for i in 1..self.nodes.len() {
            assert_eq!(self.digest(i, group), self.digest(0, group), "node {i}");
        }
    }
    fn has(&self, i: usize, group: GroupId, record: &Record) -> bool {
        let state = self.nodes[i].dev.store.state(group).unwrap();
        state.get((record.author(), record.id())) == Some(record)
    }
    fn count(&self, matches: impl Fn(&Request) -> bool) -> usize {
        self.sent.iter().filter(|s| matches(&s.request)).count()
    }
    /// A sealed request from an invented peer. Returns the opened answer.
    fn ask(
        &mut self,
        to: usize,
        peer: PeerId,
        keys: &GroupKeys,
        request: &Request,
    ) -> Option<Response> {
        let (from, me) = (peer.to_bytes(), self.nodes[to].peer.to_bytes());
        let sealed = keys
            .seal(&from, &me, Direction::Request, &request.encode())
            .unwrap();
        let bytes = self.ask_raw(to, peer, &sealed.bytes)?;
        let direction = Direction::Response {
            request_nonce: &sealed.nonce,
        };
        let opened = keys.open(&me, &from, direction, &bytes).unwrap();
        Some(Response::decode(&opened.plaintext, request).unwrap())
    }
    fn ask_raw(&mut self, to: usize, peer: PeerId, bytes: &[u8]) -> Option<Vec<u8>> {
        let now = self.now;
        let node = &mut self.nodes[to];
        node.sync
            .request(&mut node.dev.store, now, peer, u64::MAX, bytes);
        let mut answer = None;
        for action in node.sync.take_actions() {
            match action {
                Action::Respond {
                    token: u64::MAX,
                    bytes,
                } => {
                    assert!(answer.is_none(), "two answers");
                    answer = Some(bytes);
                }
                other => self.queue.push_back((to, other)),
            }
        }
        answer.unwrap()
    }
}

fn group(secret: u8) -> GroupId {
    invite_named(secret, "G").group_id()
}
fn keys_of(secret: u8) -> GroupKeys {
    let invite = invite_named(secret, "G");
    GroupKeys::derive(invite.secret(), invite.currency())
}
fn new_expense(title: &str) -> NewRecord {
    let mut body = expense();
    body.title = title.into();
    NewRecord::Expense(body)
}
fn is_get_records(r: &Request) -> bool {
    matches!(r, Request::GetRecords { .. })
}
/// A record of the usual group 0x11 by `by`.
fn record_by(by: &KeyPair, id: u8, rev: u64) -> Record {
    signed(
        by,
        RecordId([id; 16]),
        rev,
        DraftContent::Settlement(settlement()),
    )
}
fn bytes_of(list: &[&[u8]]) -> Vec<ByteVec> {
    list.iter().map(|b| b.to_vec().into()).collect()
}

// --- Normal operation ---

#[test]
fn two_devices_exchange_everything() {
    let g = group(1);
    let mut w = World::new(&[&[1], &[1]]);
    let a = w.create(0, g, new_expense("a"));
    let b = w.create(1, g, new_expense("b"));
    w.connect(0, 1);
    w.run();
    w.assert_equal(g);
    assert!(w.has(1, g, &a) && w.has(0, g, &b));
    for node in &w.nodes {
        assert!(
            node.events
                .iter()
                .any(|e| matches!(e, SyncEvent::Synced { .. }))
        );
        let status = node.sync.status(g);
        assert_eq!(status.last_sync, Some(CREATED));
        assert_eq!(status.peers.len(), 1);
        assert!(status.peers[0].1.is_some(), "proven member");
    }

    // Changes are pushed at once, without any new summary.
    w.sent.clear();
    let key = (a.author(), a.id());
    let node = &mut w.nodes[0].dev;
    let gone = node.store.delete(g, &node.key, key, CREATED).unwrap();
    w.on(0, |s, store, now| s.created(store, now, g, &gone));
    w.run();
    assert!(w.has(1, g, &gone));
    assert_eq!(w.sent.len(), 1);
    assert!(matches!(w.sent[0].request, Request::PushRecords { .. }));
}

/// Acceptance: A and C never meet, B passes everything on.
#[test]
fn records_travel_over_a_third_device() {
    let g = group(1);
    let mut w = World::new(&[&[1], &[1], &[1]]);
    let old = w.create(0, g, new_expense("old"));
    w.connect(0, 1);
    w.connect(1, 2);
    w.run();
    w.assert_equal(g);
    assert!(w.has(2, g, &old));
    let new = w.create(2, g, new_expense("new"));
    w.run();
    assert!(w.has(0, g, &new));
    w.assert_equal(g);
    assert!(
        w.sent
            .iter()
            .all(|s| (s.from, s.to) != (0, 2) && (s.from, s.to) != (2, 0))
    );
}

/// In a circle every record is forwarded once and then stops. Nothing goes
/// back to the sender.
#[test]
fn forwarding_ends_by_itself() {
    let g = group(1);
    let mut w = World::new(&[&[1][..]; 4]);
    for (a, b) in [(0, 1), (1, 2), (2, 3), (3, 0), (0, 2)] {
        w.connect(a, b);
    }
    w.run();
    w.sent.clear();
    w.create(0, g, new_expense("x"));
    w.run();
    w.assert_equal(g);
    assert_eq!(
        w.sent.len(),
        w.count(|r| matches!(r, Request::PushRecords { .. }))
    );
    // Three pushes by the author, at most two by each of the others.
    assert!(w.sent.len() <= 9, "{}", w.sent.len());
    assert_eq!(w.sent.iter().filter(|s| s.from == 0).count(), 3);
}

/// Acceptance: a device in X and Y tells a device in Y nothing about X.
#[test]
fn groups_stay_separate() {
    let (x, y) = (group(1), group(2));
    let mut w = World::new(&[&[1, 2], &[2], &[1]]);
    w.connect(0, 1);
    w.connect(0, 2);
    w.run();
    let in_x = w.create(0, x, new_expense("secret of X"));
    let in_y = w.create(0, y, new_expense("known to Y"));
    let from_c = w.create(2, x, new_expense("X from C"));
    w.run();
    w.tick(61);
    w.run();
    assert!(w.has(1, y, &in_y) && w.has(2, x, &in_x) && w.has(0, x, &from_c));
    assert!(w.nodes[1].dev.store.state(x).is_err());
    // All that node 1 can open or even ask for belongs to Y. Greetings for
    // X are sealed, and it does not answer them.
    for s in w.sent.iter().filter(|s| s.to == 1) {
        assert!(
            s.group == y || matches!(s.request, Request::Hello { .. }),
            "{s:?}"
        );
    }
    assert!(
        w.nodes[0]
            .sync
            .status(x)
            .peers
            .iter()
            .all(|(p, _)| *p == w.nodes[2].peer)
    );
    // Even a direct question about X gets no records without the key of X.
    let peer = w.nodes[1].peer;
    let request = Request::GetRecords {
        keys: vec![(in_x.author(), vec![in_x.id()])],
    };
    let answer = w.ask(0, peer, &keys_of(2), &request);
    assert_eq!(answer, Some(Response::Records { envelopes: vec![] }));
}

#[test]
fn observer_passes_records_on() {
    let g = group(1);
    let mut w = World::new(&[&[1], &[1]]);
    let mut store = Store::open_in_memory().unwrap();
    store.join_as_observer(&invite_named(1, "G"), 0).unwrap();
    let o = w.add(
        Device {
            key: new_signer(9),
            store,
        },
        9,
        false,
    );
    let record = w.create(0, g, new_expense("x"));
    w.connect(0, o);
    w.run();
    w.disconnect(0, o);
    w.connect(1, o);
    w.run();
    assert!(w.has(1, g, &record));
    let status = w.nodes[1].sync.status(g);
    assert_eq!(status.peers, [(w.nodes[o].peer, None)]);
    let state = w.nodes[o].dev.store.state(g).unwrap();
    assert_eq!(state.members().count(), 2);
}

/// Lost pushes are healed by the greeting every 60 seconds.
#[test]
fn greeting_heals_lost_pushes() {
    let g = group(1);
    let mut w = World::new(&[&[1], &[1]]);
    w.connect(0, 1);
    w.run();
    let record = w.nodes[0].dev.create(g, new_expense("x"));
    let copy = record.clone();
    w.on(0, |s, store, now| s.created(store, now, g, &copy));
    w.queue.clear(); // the push is lost
    w.tick(30);
    w.run();
    assert!(!w.has(1, g, &record));
    w.tick(31);
    w.run();
    assert!(w.has(1, g, &record));
}

/// A device that stops answering does not block the group for ever, and its
/// missing answers free their place.
#[test]
fn silent_peers_time_out() {
    let g = group(1);
    let mut w = World::new(&[&[1], &[1]]);
    w.connect(0, 1);
    w.run();
    w.silent.insert(1);
    for i in 0..100 {
        w.create(0, g, new_expense(&format!("{i}")));
    }
    w.run();
    let sent = w.count(|r| matches!(r, Request::PushRecords { .. }));
    assert!(sent < 20, "only a few requests at once, but {sent}");
    w.silent.clear();
    for _ in 0..20 {
        w.tick(36);
        w.run();
    }
    w.assert_equal(g);
}

/// Many records need several summaries and responses, all within limits.
#[test]
fn catching_up_in_pages() {
    let g = scope().id;
    let mut w = World::new(&[&[0x11], &[0x11]]);
    let mut body = settlement();
    body.note = Some("n".repeat(1_900));
    let list: Vec<_> = (0..2_500u32)
        .map(|i| {
            let mut id = [7; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            let by = if i % 2 == 0 { bob() } else { carol() };
            signed(&by, RecordId(id), 1, DraftContent::Settlement(body.clone())).to_envelope()
        })
        .collect();
    w.nodes[0].dev.receive(g, &list);
    w.on(0, |s, store, now| s.recheck(store, now));
    w.connect(0, 1);
    w.run();
    w.assert_equal(g);
    let pages = w.count(|r| matches!(r, Request::GetSummary { .. }));
    assert!(pages >= 3, "{pages}");
    // About 5 MB of records in answers of at most 1 MiB.
    assert!(w.count(is_get_records) >= 5);

    let peer = PeerId::random();
    let request = Request::GetSummary { after: None };
    let answer = w.ask(0, peer, &keys_of(0x11), &request).unwrap();
    let Response::Summary { more, .. } = &answer else {
        panic!()
    };
    assert!(more);
    let size = answer.encode().len();
    assert!(size <= 32 * 1024 && size > 30 * 1024, "{size}");
    let all: BTreeMap<MemberKey, Vec<RecordId>> = w.nodes[0]
        .dev
        .store
        .state(g)
        .unwrap()
        .records()
        .fold(BTreeMap::new(), |mut m, r| {
            m.entry(r.author()).or_insert_with(Vec::new).push(r.id());
            m
        });
    let request = Request::GetRecords {
        keys: all.into_iter().collect(),
    };
    let Some(Response::Records { envelopes }) = w.ask(0, peer, &keys_of(0x11), &request) else {
        panic!()
    };
    let size: usize = envelopes.iter().map(|e| e.len()).sum();
    assert!(size <= 1024 * 1024 && size > 1000 * 1024, "{size}");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Any distribution of versions converges over any connected line.
    #[test]
    fn always_converges(parts in proptest::collection::vec((0usize..4, 1u8..12, 1u64..4, any::<bool>()), 0..40)) {
        let g = scope().id;
        let mut w = World::new(&[&[0x11][..]; 4]);
        for (at, id, rev, by_bob) in parts {
            let by = if by_bob { mallory() } else { new_signer(9) };
            w.nodes[at].dev.receive(g, &[record_by(&by, id, rev).to_envelope()]);
        }
        for i in 0..4 {
            w.on(i, |s, store, now| s.recheck(store, now));
        }
        for (a, b) in [(2, 1), (0, 1), (3, 2)] {
            w.connect(a, b);
        }
        w.run();
        w.tick(61);
        w.run();
        w.assert_equal(g);
    }
}

// --- Changes from outside ---

#[test]
fn changes_of_another_process_are_spread_at_once() {
    let g = group(1);
    let mut w = World::new(&[&[1], &[1]]);
    w.connect(0, 1);
    w.run();
    w.sent.clear();
    // Written without telling the sync, as another process would.
    let record = w.nodes[0].dev.create(g, new_expense("cli"));
    w.on(0, |s, store, now| s.recheck(store, now));
    w.run();
    assert!(w.has(1, g, &record));
    assert!(matches!(w.sent[0].request, Request::Hello { .. }));
    // Nothing changed: nothing is sent.
    w.sent.clear();
    w.on(0, |s, store, now| s.recheck(store, now));
    w.run();
    assert!(w.sent.is_empty());
}

#[test]
fn joining_while_connected_starts_the_sync() {
    let g = group(2);
    let mut w = World::new(&[&[1, 2], &[1]]);
    let record = w.create(0, g, new_expense("x"));
    w.connect(0, 1);
    w.run();
    w.nodes[1].dev.join(&invite_named(2, "G"));
    w.on(1, |s, store, now| s.recheck(store, now));
    w.run();
    assert!(w.has(1, g, &record));
}

#[test]
fn deleting_a_group_ends_its_sync() {
    let (g, other) = (group(1), group(2));
    let mut w = World::new(&[&[1, 2], &[1, 2]]);
    for i in 0..30 {
        w.create(1, g, new_expense(&i.to_string()));
    }
    w.connect(0, 1);
    // Stop in the middle of the catch-up.
    for _ in 0..6 {
        let (i, action) = w.queue.pop_front().unwrap();
        w.queue.push_front((i, action));
        let rest = w.queue.split_off(1);
        w.run_one();
        w.queue.extend(rest);
    }
    w.nodes[0].dev.store.delete_group(g).unwrap();
    w.on(0, |s, store, now| s.recheck(store, now));
    w.run();
    assert!(w.nodes[0].sync.status(g).peers.is_empty());
    let record = w.create(1, other, new_expense("still works"));
    w.run();
    assert!(w.has(0, other, &record));
    w.sent.clear();
    w.tick(61);
    w.run();
    assert!(w.sent.iter().all(|s| s.from != 0 || s.group == other));
}

/// The equal state must be reached without the next regular greeting,
/// whatever happens at the same time. Each message has its own stream, so
/// they arrive in any order.
fn races(steps: &[(u8, usize, prop::sample::Index)]) {
    let g = group(1);
    let mut w = World::new(&[&[1], &[1]]);
    w.connect(0, 1);
    w.run();
    for (step, node, index) in steps {
        match step {
            0 => {
                w.create(*node, g, new_expense("own"));
            }
            1 => {
                // By another process.
                w.nodes[*node].dev.create(g, new_expense("other"));
                w.on(*node, |s, store, now| s.recheck(store, now));
            }
            _ if w.queue.is_empty() => {}
            _ => {
                let chosen = index.index(w.queue.len());
                let action = w.queue.remove(chosen).unwrap();
                w.queue.push_front(action);
                w.step();
            }
        }
    }
    w.run();
    w.assert_equal(g);
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::with_cases(500) })]

    #[test]
    fn changes_during_a_sync_are_not_missed(
        steps in prop::collection::vec((0u8..10, 0usize..2, any::<prop::sample::Index>()), 0..40)
    ) {
        races(&steps);
    }
}

/// A peer takes only four requests at a time before it knows this device.
#[test]
fn many_groups_greet_a_few_at_a_time() {
    let secrets: Vec<u8> = (1..=12).collect();
    let mut w = World::new(&[&secrets, &secrets]);
    let records: Vec<_> = secrets
        .iter()
        .map(|s| {
            (
                group(*s),
                w.nodes[0].dev.create(group(*s), new_expense("x")),
            )
        })
        .collect();
    for (g, _) in &records {
        let g = *g;
        w.on(0, |s, store, now| {
            s.recheck(store, now);
            assert!(s.status(g).peers.is_empty());
        });
    }
    w.connect(0, 1);
    for node in 0..2 {
        let first = |(i, a): &&(usize, Action)| *i == node && matches!(a, Action::Request { .. });
        assert_eq!(w.queue.iter().filter(first).count(), 4);
    }
    w.run();
    for (g, record) in &records {
        assert!(w.has(1, *g, record));
    }
}

/// Own records wait until the peer has accepted a greeting.
#[test]
fn nothing_but_greetings_before_the_first_answer() {
    let g = group(1);
    let mut w = World::new(&[&[1], &[1]]);
    let (a, b) = (w.nodes[0].peer, w.nodes[1].peer);
    w.on(0, |s, store, now| s.connected(store, now, b));
    let own = std::mem::take(&mut w.queue);
    // Node 1 is known now, but it has not answered.
    w.on(1, |s, store, now| s.connected(store, now, a));
    w.step();
    w.step();
    assert_eq!(w.nodes[0].sync.status(g).peers.len(), 1);
    let record = w.create(0, g, new_expense("x"));
    let requests = |w: &World| {
        let request = |(i, a): &&(usize, Action)| *i == 0 && matches!(a, Action::Request { .. });
        w.queue.iter().filter(request).count()
    };
    assert_eq!(requests(&w), 0);
    w.queue.extend(own);
    w.run();
    assert!(w.has(1, g, &record));
}

#[test]
fn a_deleted_group_can_come_back() {
    let g = group(1);
    let mut w = World::new(&[&[1, 2], &[1, 2]]);
    w.connect(0, 1);
    w.run();
    w.nodes[0].dev.store.delete_group(g).unwrap();
    w.on(0, |s, store, now| s.recheck(store, now));
    // Meanwhile there is nothing to greet with.
    w.tick(61);
    w.run();
    let record = w.create(1, g, new_expense("x"));
    w.run();
    w.nodes[0].dev.join(&invite_named(1, "G"));
    w.on(0, |s, store, now| s.recheck(store, now));
    w.run();
    assert!(w.has(0, g, &record));
}

/// Requests that nobody answers free their place after 35 seconds, and what
/// did not fit into the queue follows at once instead of after a minute.
#[test]
fn a_silent_peer_catches_up_soon() {
    let g = group(1);
    let mut w = World::new(&[&[1], &[1]]);
    w.connect(0, 1);
    w.run();
    w.silent.insert(1);
    for i in 0..100 {
        w.create(0, g, new_expense(&format!("{i}")));
    }
    w.run();
    w.silent.clear();
    w.tick(34);
    w.run();
    assert_eq!(w.nodes[1].dev.store.state(g).unwrap().timeline().len(), 0);
    w.tick(2);
    w.run();
    w.assert_equal(g);
}

/// A peer may push more at once than this device passes on in one message.
#[test]
fn large_pushes_are_passed_on_in_parts() {
    let g = group(1);
    let mut w = World::new(&[&[1], &[1]]);
    w.connect(0, 1);
    w.run();
    w.sent.clear();
    let scope = w.keys[0].scope();
    let envelopes = (1..=1_000u32).map(|i| {
        let mut id = [7; 16];
        id[..4].copy_from_slice(&i.to_be_bytes());
        let mut body = settlement();
        body.note = Some("n".repeat(1_900));
        let draft = Draft {
            id: RecordId(id),
            rev: 1,
            created_at: CREATED,
            updated_at: CREATED,
            content: DraftContent::Settlement(body),
        };
        let record = Record::sign(&mallory(), &scope, draft).unwrap();
        record.to_envelope().into()
    });
    let request = Request::PushRecords {
        envelopes: envelopes.collect(),
    };
    w.ask(0, PeerId::random(), &keys_of(1), &request).unwrap();
    w.run();
    let mut pushes = 0;
    for sent in &w.sent {
        if let Request::PushRecords { envelopes } = &sent.request {
            let size: usize = envelopes.iter().map(|e| e.len()).sum();
            assert!(size <= 1024 * 1024, "{size}");
            pushes += 1;
        }
    }
    assert!(pushes >= 2);
    w.assert_equal(g);
}

impl World {
    /// Handles only the oldest action.
    fn step(&mut self) {
        let rest = self.queue.split_off(self.queue.len().min(1));
        self.run_one();
        // What it caused comes after everything older.
        let caused = std::mem::replace(&mut self.queue, rest);
        self.queue.extend(caused);
    }
    fn run_one(&mut self) {
        let Some((i, action)) = self.queue.pop_front() else {
            return;
        };
        let rest = std::mem::take(&mut self.queue);
        self.queue.push_back((i, action));
        // Everything this causes stays queued behind.
        let (i, action) = self.queue.pop_front().unwrap();
        match action {
            Action::Request { peer, tag, bytes } => {
                let to = self.index(peer).unwrap();
                let (token, from) = (self.next_token, self.nodes[i].peer);
                self.next_token += 1;
                self.waiting.insert((to, token), (i, tag));
                self.on(to, |s, store, now| {
                    s.request(store, now, from, token, &bytes)
                });
            }
            Action::Respond { token, bytes } => {
                if let Some((asker, tag)) = self.waiting.remove(&(i, token)) {
                    self.on(asker, |s, store, now| {
                        s.response(store, now, tag, bytes.as_deref())
                    });
                }
            }
            _ => {}
        }
        self.queue.extend(rest);
    }
}

// --- Attacks ---

/// Acceptance: foreign keys and changed messages have no effect and get no
/// answer.
#[test]
fn foreign_and_changed_messages_are_dropped() {
    let g = scope().id;
    let mut w = World::new(&[&[0x11]]);
    let digest = w.digest(0, g);
    let peer = PeerId::random();
    let push = Request::PushRecords {
        envelopes: bytes_of(&[&record_by(&bob(), 1, 1).to_envelope()]),
    };
    // Wrong group key.
    assert_eq!(w.ask(0, peer, &keys_of(0x12), &push), None);
    // Sealed for or by somebody else.
    let keys = keys_of(0x11);
    let me = w.nodes[0].peer.to_bytes();
    let other = PeerId::random().to_bytes();
    for (from, to) in [(&other, &me), (&peer.to_bytes(), &other)] {
        let sealed = keys
            .seal(from, to, Direction::Request, &push.encode())
            .unwrap();
        assert_eq!(w.ask_raw(0, peer, &sealed.bytes), None);
    }
    // Every changed byte, truncation and nonsense inside a good seal.
    let sealed = keys
        .seal(&peer.to_bytes(), &me, Direction::Request, &push.encode())
        .unwrap();
    for i in (0..sealed.bytes.len()).step_by(7) {
        let mut bytes = sealed.bytes.clone();
        bytes[i] ^= 0x10;
        assert_eq!(w.ask_raw(0, peer, &bytes), None);
        assert_eq!(w.ask_raw(0, peer, &sealed.bytes[..i]), None);
    }
    for inner in [&b""[..], b"\xff", b"\x82\x09\xa0", &[0x9b; 9]] {
        let sealed = keys
            .seal(&peer.to_bytes(), &me, Direction::Request, inner)
            .unwrap();
        assert_eq!(w.ask_raw(0, peer, &sealed.bytes), None);
    }
    assert_eq!(w.digest(0, g), digest);
    // The unchanged message works, so the test itself is sound.
    assert!(w.ask(0, peer, &keys, &push).is_some());
    assert_ne!(w.digest(0, g), digest);
}

/// Mallory delivers Alice's record with a broken signature. That must not
/// keep the good one from Bob away.
#[test]
fn bad_signature_only_counts_against_the_sender() {
    let g = scope().id;
    let mut w = World::new(&[&[0x11], &[0x11]]);
    let good = record_by(&carol(), 1, 1);
    let mut bad = envelope_of(&mallory(), good.payload().to_vec());
    bad.author = good.author();
    let bad = encode(&bad);

    // Mallory is no real node: the test answers in its name.
    let evil = PeerId::random();
    let keys = keys_of(0x11);
    let me = w.nodes[0].peer.to_bytes();
    let line = (good.id(), good.rev(), good.payload_hash().short());
    let mut asked = 0;
    let answer = |request: &Request, asked: &mut usize| match request {
        Request::Hello { .. } => Response::Hello {
            proof: None,
            digest: Hash([1; 32]),
        },
        Request::GetSummary { .. } => Response::Summary {
            authors: vec![(good.author(), vec![line])],
            more: false,
        },
        Request::GetRecords { .. } => {
            *asked += 1;
            Response::Records {
                envelopes: bytes_of(&[&bad]),
            }
        }
        _ => Response::PushAck {
            accepted: 0,
            known: 0,
            rejected: 0,
        },
    };
    w.on(0, |s, store, now| s.connected(store, now, evil));
    for round in 0..5 {
        while let Some((i, action)) = w.queue.pop_front() {
            let Action::Request { peer, tag, bytes } = action else {
                continue;
            };
            assert_eq!((i, peer), (0, evil));
            let opened = keys
                .open(&me, &evil.to_bytes(), Direction::Request, &bytes)
                .unwrap();
            let request = Request::decode(&opened.plaintext).unwrap();
            let reply = answer(&request, &mut asked).encode();
            let direction = Direction::Response {
                request_nonce: &opened.nonce,
            };
            let sealed = keys.seal(&evil.to_bytes(), &me, direction, &reply).unwrap();
            w.on(0, |s, store, now| {
                s.response(store, now, tag, Some(&sealed.bytes))
            });
        }
        assert_eq!(asked, 1, "asked again in round {round}");
        w.tick(61);
    }
    assert!(!w.has(0, g, &good));
    // Pushed as well, for good measure.
    let push = Request::PushRecords {
        envelopes: bytes_of(&[&bad]),
    };
    let ack = Some(Response::PushAck {
        accepted: 0,
        known: 0,
        rejected: 1,
    });
    assert_eq!(w.ask(0, evil, &keys, &push), ack);
    w.on(0, |s, _, now| s.disconnected(now, evil));
    w.queue.clear();

    assert_eq!(
        w.nodes[1].dev.receive_one(g, good.to_envelope()),
        MergeOutcome::New
    );
    w.on(1, |s, store, now| s.recheck(store, now));
    w.connect(0, 1);
    w.run();
    assert!(w.has(0, g, &good));
    w.assert_equal(g);
}

/// A correctly signed but invalid version is remembered for the group: it
/// is invalid no matter who delivers it.
#[test]
fn signed_invalid_versions_are_not_requested_again() {
    let mut w = World::new(&[&[0x11], &[0x11]]);
    let mut body = settlement();
    body.amount = 0;
    let p = payload(3, ID, encode(&body));
    let bad = sign_raw(&carol(), encode(&p));
    let hash = Hash::of(&encode(&p)).short();
    let keys = keys_of(0x11);
    let push = Request::PushRecords {
        envelopes: bytes_of(&[&bad]),
    };
    w.ask(0, PeerId::random(), &keys, &push);
    w.run();

    // Another peer announces the same version and a fine one.
    let good = record_by(&carol(), 1, 1);
    let peer = PeerId::random();
    let me = w.nodes[0].peer.to_bytes();
    w.on(0, |s, store, now| s.connected(store, now, peer));
    let mut requested = Vec::new();
    while let Some((_, action)) = w.queue.pop_front() {
        let Action::Request { tag, bytes, .. } = action else {
            continue;
        };
        let opened = keys
            .open(&me, &peer.to_bytes(), Direction::Request, &bytes)
            .unwrap();
        let reply = match Request::decode(&opened.plaintext).unwrap() {
            Request::Hello { .. } => Response::Hello {
                proof: None,
                digest: Hash([1; 32]),
            },
            Request::GetSummary { .. } => Response::Summary {
                authors: vec![(
                    good.author(),
                    vec![(good.id(), 1, good.payload_hash().short()), (ID, 1, hash)],
                )],
                more: false,
            },
            Request::GetRecords { keys } => {
                requested.extend(keys.into_iter().flat_map(|(_, ids)| ids));
                Response::Records {
                    envelopes: bytes_of(&[&good.to_envelope()]),
                }
            }
            other => panic!("{other:?}"),
        };
        let direction = Direction::Response {
            request_nonce: &opened.nonce,
        };
        let sealed = keys
            .seal(&peer.to_bytes(), &me, direction, &reply.encode())
            .unwrap();
        w.on(0, |s, store, now| {
            s.response(store, now, tag, Some(&sealed.bytes))
        });
    }
    assert_eq!(requested, [good.id()]);
}

/// A wrong proof ends the session for this group; a missing one is fine.
#[test]
fn wrong_proof_ends_the_session() {
    let mut w = World::new(&[&[0x11]]);
    let g = scope().id;
    let keys = keys_of(0x11);
    let hello = |proof| Request::Hello {
        proof,
        digest: Hash([1; 32]),
    };
    let peer = PeerId::random();
    let proof = |by: &KeyPair, p: PeerId| MemberProof::sign(by, g, &p.to_bytes()).unwrap();
    w.on(0, |s, store, now| s.connected(store, now, peer));
    assert!(w.ask(0, peer, &keys, &hello(None)).is_some());
    assert!(
        w.ask(0, peer, &keys, &hello(Some(proof(&bob(), peer))))
            .is_some()
    );
    assert_eq!(w.nodes[0].sync.status(g).peers, [(peer, Some(key(&bob())))]);
    // Copied from another device.
    let stolen = proof(&bob(), PeerId::random());
    assert!(w.ask(0, peer, &keys, &hello(Some(stolen))).is_none());
    assert!(w.nodes[0].sync.status(g).peers.is_empty());
    assert!(w.ask(0, peer, &keys, &hello(None)).is_none());
    assert!(
        w.ask(0, peer, &keys, &Request::GetSummary { after: None })
            .is_none()
    );
    // Only this connection is affected.
    let other = PeerId::random();
    w.on(0, |s, store, now| s.connected(store, now, other));
    assert!(w.ask(0, other, &keys, &hello(None)).is_some());
}

/// Endless, unsorted or repeating summaries end the catch-up.
#[test]
fn hostile_summaries_do_not_run_for_ever() {
    let keys = keys_of(0x11);
    let line = |n: u32| {
        let mut id = [1; 16];
        id[..4].copy_from_slice(&n.to_be_bytes());
        (RecordId(id), 1, splitp2p_core::ids::Hash8([0; 8]))
    };
    type Page =
        Box<dyn Fn(u32) -> Vec<(MemberKey, Vec<(RecordId, u64, splitp2p_core::ids::Hash8)>)>>;
    let pages: [(&str, Page, usize); 4] = [
        ("empty", Box::new(|_| vec![]), 1),
        (
            "repeating",
            Box::new(move |_| vec![(member(1), vec![line(1)])]),
            2,
        ),
        (
            "unsorted",
            Box::new(move |_| vec![(member(1), vec![line(2), line(1)])]),
            1,
        ),
        (
            "endless",
            Box::new(move |n| vec![(member(1), (n * 1000..(n + 1) * 1000).map(line).collect())]),
            51,
        ),
    ];
    for (name, page, expected) in pages {
        let mut w = World::new(&[&[0x11]]);
        let peer = PeerId::random();
        let me = w.nodes[0].peer.to_bytes();
        w.on(0, |s, store, now| s.connected(store, now, peer));
        let mut summaries = 0;
        while let Some((_, action)) = w.queue.pop_front() {
            let Action::Request { tag, bytes, .. } = action else {
                continue;
            };
            let opened = keys
                .open(&me, &peer.to_bytes(), Direction::Request, &bytes)
                .unwrap();
            let reply = match Request::decode(&opened.plaintext).unwrap() {
                Request::Hello { .. } => Response::Hello {
                    proof: None,
                    digest: Hash([1; 32]),
                },
                Request::GetSummary { .. } => {
                    summaries += 1;
                    assert!(summaries < 100, "{name}");
                    Response::Summary {
                        authors: page(summaries as u32 - 1),
                        more: true,
                    }
                }
                _ => Response::Records { envelopes: vec![] },
            };
            let direction = Direction::Response {
                request_nonce: &opened.nonce,
            };
            let sealed = keys
                .seal(&peer.to_bytes(), &me, direction, &reply.encode())
                .unwrap();
            w.on(0, |s, store, now| {
                s.response(store, now, tag, Some(&sealed.bytes))
            });
        }
        assert_eq!(summaries, expected, "{name}");
    }
}

#[test]
fn files_are_not_served_yet() {
    let mut w = World::new(&[&[0x11]]);
    let request = Request::GetBlob {
        hash: Hash([1; 32]),
        offset: 0,
    };
    let answer = w.ask(0, PeerId::random(), &keys_of(0x11), &request);
    assert_eq!(answer, Some(Response::NotFound));
}

/// Section 7.2: without a common group the connection is closed after 30
/// seconds.
#[test]
fn strangers_are_disconnected() {
    let mut w = World::new(&[&[1], &[2], &[1]]);
    w.connect(0, 1);
    w.connect(0, 2);
    w.run();
    w.tick(29);
    w.run();
    assert!(w.disconnected.is_empty());
    w.tick(2);
    w.run();
    let (a, b) = (w.nodes[0].peer, w.nodes[1].peer);
    assert_eq!(w.disconnected, [(0, b), (1, a)]);
}

/// The other side may close first. Then this one leaves it alone as well, but
/// not after a connection that only broke early.
#[test]
fn strangers_that_leave_are_left_alone() {
    for (age, expected) in [(3, 0), (28, 1)] {
        let mut w = World::new(&[&[1], &[2]]);
        w.connect(0, 1);
        w.run();
        w.tick(age);
        w.run();
        let b = w.nodes[1].peer;
        w.on(0, |s, _, now| s.disconnected(now, b));
        w.run();
        assert_eq!(w.disconnected.len(), expected);
    }
}
