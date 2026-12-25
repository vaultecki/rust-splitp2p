//! The sync protocol (section 6) as a state machine.
//!
//! It never waits and knows no sockets: every call changes the state and
//! leaves [`Action`]s behind. All message bytes here are sealed; whoever
//! cannot seal them does not hold the group secret.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::Hash as StdHash;
use std::sync::Arc;
use std::time::{Duration, Instant};

use libp2p::PeerId;
use splitp2p_core::crypto::{Direction, MemberProof, Signer};
use splitp2p_core::ids::{GroupId, Hash, Hash8, MemberKey, RecordId};
use splitp2p_core::message::{AuthorSummary, Request, Response};
use splitp2p_core::record::{Envelope, Record};
use splitp2p_core::state::{GroupState, RecordKey};
use splitp2p_core::store::{MergeOutcome, Store, StoreError};

const HELLO_INTERVAL: Duration = Duration::from_secs(60);
/// After a push that did not fit into the queue.
const HELLO_SOON: Duration = Duration::from_secs(5);
/// Without a common group the connection is closed (section 7.2).
const STRANGER_LIMIT: Duration = Duration::from_secs(30);
const STRANGER_MARGIN: Duration = Duration::from_secs(5);
/// Longer than the timeout of the network layer, which can also drop a
/// request without telling.
const REQUEST_LIMIT: Duration = Duration::from_secs(35);
const MAX_IN_FLIGHT: usize = 8;
/// Until the peer accepted a greeting; it takes no more from strangers.
const MAX_EARLY_IN_FLIGHT: usize = 4;
const MAX_QUEUED: usize = 64;
const MAX_SUMMARY: usize = 32 * 1024;
const MAX_ENVELOPES: usize = 1024 * 1024;
/// A group cannot hold more, so a longer summary is a lie.
const MAX_SUMMARY_ENTRIES: usize = 50_000;
const MAX_REMEMBERED: usize = 10_000;

#[derive(Debug, Clone, Copy)]
pub struct Now {
    /// For stored times.
    pub unix_ms: i64,
    /// For intervals.
    pub mono: Instant,
}

#[derive(Debug)]
pub enum Action {
    /// Send and later call [`Sync::response`] with the same tag.
    Request {
        peer: PeerId,
        tag: u64,
        bytes: Vec<u8>,
    },
    /// Answer an incoming request; `None` closes the stream without one.
    Respond {
        token: u64,
        bytes: Option<Vec<u8>>,
    },
    /// The first valid greeting of this peer arrived, in whatever group. From
    /// now on it may send more. Comes before anything the greeting causes.
    Greeted {
        peer: PeerId,
    },
    /// Close the connection to a device without a common group, if it is still
    /// open, and leave the device alone for a while.
    Disconnect {
        peer: PeerId,
    },
    Event(SyncEvent),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncEvent {
    /// Records of the group changed or the group was added or deleted.
    Changed { group: GroupId },
    /// Both devices hold the same records.
    Synced { group: GroupId, peer: PeerId },
    /// Devices of the group came or went.
    Peers { group: GroupId },
    /// There is no room for a received record.
    GroupFull { group: GroupId },
    /// A received version replaced own content (section 5.3).
    OwnReplaced { group: GroupId, key: RecordKey },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupStatus {
    /// Connected devices of the group and the member behind each.
    pub peers: Vec<(PeerId, Option<MemberKey>)>,
    /// Unix milliseconds of the last time two devices were equal.
    pub last_sync: Option<i64>,
}

/// A set that forgets its oldest entries.
#[derive(Debug)]
struct Recent<T> {
    set: HashSet<T>,
    order: VecDeque<T>,
}

impl<T> Default for Recent<T> {
    fn default() -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }
}

impl<T: Copy + Eq + StdHash> Recent<T> {
    fn insert(&mut self, value: T) {
        if self.set.insert(value) {
            self.order.push_back(value);
            if self.order.len() > MAX_REMEMBERED
                && let Some(oldest) = self.order.pop_front()
            {
                self.set.remove(&oldest);
            }
        }
    }

    fn contains(&self, value: &T) -> bool {
        self.set.contains(value)
    }
}

/// A version some peer claims to have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Claim {
    key: RecordKey,
    rev: u64,
    hash: Hash8,
}

/// One run through the summary of a peer.
#[derive(Debug)]
struct Pass {
    /// What the peer had when it last greeted.
    digest: Hash,
    /// The peer got something new in the meantime, perhaps on an earlier page.
    outdated: bool,
    after: Option<RecordKey>,
    more: bool,
    entries: usize,
    wanted: Vec<Claim>,
    got_new: bool,
}

#[derive(Debug)]
struct Session {
    /// A valid greeting arrived: the peer is a device of the group.
    active: bool,
    /// A wrong proof arrived. Holds until the connection ends.
    blocked: bool,
    member: Option<MemberKey>,
    next_hello: Instant,
    hello_pending: bool,
    /// Something changed after the pending greeting was sent.
    hello_again: bool,
    pass: Option<Pass>,
    /// Announced but not delivered in a valid form, by this peer only.
    failed: Recent<Claim>,
}

#[derive(Debug)]
struct Peer {
    since: Instant,
    /// It sent a valid greeting.
    greeted: bool,
    /// It answered an own greeting, so it accepts more than greetings.
    accepted: bool,
    sessions: BTreeMap<GroupId, Session>,
    in_flight: usize,
    queue: VecDeque<(GroupId, Request)>,
}

#[derive(Debug)]
struct Pending {
    peer: PeerId,
    group: GroupId,
    /// Without the envelopes of a push, which are no longer needed.
    request: Request,
    nonce: [u8; 24],
    deadline: Instant,
}

#[derive(Debug, Default)]
struct GroupSync {
    /// Digest of the stored records; `None` after a change.
    digest: Option<Hash>,
    last_sync: Option<i64>,
    /// Signed by the author, but invalid, whoever delivers it.
    rejected: Recent<(MemberKey, Hash8)>,
}

pub struct Sync {
    local: PeerId,
    signer: Option<Arc<dyn Signer>>,
    groups: BTreeMap<GroupId, GroupSync>,
    peers: BTreeMap<PeerId, Peer>,
    pending: HashMap<u64, Pending>,
    next_tag: u64,
    actions: Vec<Action>,
}

// --- Input from the network layer ---

impl Sync {
    /// Without a signer no proof of membership is sent (observers and
    /// read-only devices).
    pub fn new(local: PeerId, signer: Option<Arc<dyn Signer>>, store: &Store) -> Self {
        let mut sync = Self {
            local,
            signer,
            groups: BTreeMap::new(),
            peers: BTreeMap::new(),
            pending: HashMap::new(),
            next_tag: 0,
            actions: Vec::new(),
        };
        for info in store.groups() {
            sync.groups.insert(info.id(), GroupSync::default());
            // Known from the start, so `recheck` notices later changes.
            sync.digest(store, info.id());
        }
        sync
    }

    pub fn set_signer(&mut self, signer: Arc<dyn Signer>) {
        self.signer = Some(signer);
    }

    pub fn take_actions(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.actions)
    }

    /// The first connection to a peer was established.
    pub fn connected(&mut self, store: &Store, now: Now, peer: PeerId) {
        self.peers.entry(peer).or_insert_with(|| Peer {
            since: now.mono,
            greeted: false,
            accepted: false,
            sessions: BTreeMap::new(),
            in_flight: 0,
            queue: VecDeque::new(),
        });
        for group in self.group_ids() {
            self.hello(store, now, peer, group);
        }
    }

    /// The last connection to a peer is gone.
    pub fn disconnected(&mut self, now: Now, peer: PeerId) {
        self.pending.retain(|_, p| p.peer != peer);
        if let Some(state) = self.peers.remove(&peer) {
            // The other side also counts to 30 and may have been faster.
            let stranger = !state.sessions.values().any(|s| s.active);
            if stranger && now.mono + STRANGER_MARGIN >= state.since + STRANGER_LIMIT {
                self.actions.push(Action::Disconnect { peer });
            }
            for (group, session) in state.sessions {
                if session.active {
                    self.event(SyncEvent::Peers { group });
                }
            }
        }
    }

    /// An incoming request. Leaves exactly one [`Action::Respond`] behind.
    pub fn request(&mut self, store: &mut Store, now: Now, peer: PeerId, token: u64, bytes: &[u8]) {
        let bytes = self.answer(store, now, peer, bytes);
        self.actions.push(Action::Respond { token, bytes });
    }

    /// The response to an [`Action::Request`], or `None` if it failed.
    pub fn response(&mut self, store: &mut Store, now: Now, tag: u64, bytes: Option<&[u8]>) {
        // Unknown after a timeout or a lost connection.
        let Some(pending) = self.pending.remove(&tag) else {
            return;
        };
        let Pending {
            peer,
            group,
            request,
            nonce,
            ..
        } = pending;
        if let Some(peer) = self.peers.get_mut(&peer) {
            peer.in_flight -= 1;
        }
        let response = bytes.and_then(|bytes| {
            let keys = store.info(group).ok()?.keys();
            let direction = Direction::Response {
                request_nonce: &nonce,
            };
            let (from, to) = (peer.to_bytes(), self.local.to_bytes());
            let opened = keys.open(&from, &to, direction, bytes).ok()?;
            Response::decode(&opened.plaintext, &request).ok()
        });
        self.handle_response(store, now, peer, group, &request, response);
        self.pump(store, now, peer);
    }

    /// To be called about once per second.
    pub fn tick(&mut self, store: &mut Store, now: Now) {
        let expired = self.pending.iter().filter(|(_, p)| p.deadline <= now.mono);
        for tag in expired.map(|(tag, _)| *tag).collect::<Vec<_>>() {
            self.response(store, now, tag, None);
        }
        for peer in self.peers.keys().copied().collect::<Vec<_>>() {
            let state = &self.peers[&peer];
            let stranger = !state.sessions.values().any(|s| s.active);
            if stranger && now.mono >= state.since + STRANGER_LIMIT {
                self.actions.push(Action::Disconnect { peer });
                continue;
            }
            let due = state
                .sessions
                .iter()
                .filter(|(_, s)| s.next_hello <= now.mono);
            for group in due.map(|(group, _)| *group).collect::<Vec<_>>() {
                self.hello(store, now, peer, group);
            }
        }
    }
}

// --- Input from this device ---

impl Sync {
    /// An own record was stored. It goes to all devices of the group.
    pub fn created(&mut self, store: &Store, now: Now, group: GroupId, record: &Record) {
        if let Some(state) = self.groups.get_mut(&group) {
            state.digest = None;
            self.push(store, now, group, None, &[&record.to_envelope()]);
            self.digest(store, group);
            self.event(SyncEvent::Changed { group });
        }
    }

    /// Compares the store with what was last known. For everything that did
    /// not pass through here: other processes, groups joined or deleted.
    pub fn recheck(&mut self, store: &Store, now: Now) {
        let stored: HashSet<GroupId> = store.groups().map(|g| g.id()).collect();
        for group in self.group_ids() {
            if !stored.contains(&group) {
                self.groups.remove(&group);
                for peer in self.peers.values_mut() {
                    peer.sessions.remove(&group);
                    peer.queue.retain(|(g, _)| *g != group);
                }
                self.event(SyncEvent::Changed { group });
            }
        }
        for group in stored {
            let known = self.groups.entry(group).or_default().digest.take();
            if self.digest(store, group) != known {
                self.event(SyncEvent::Changed { group });
                for peer in self.peers.keys().copied().collect::<Vec<_>>() {
                    self.hello(store, now, peer, group);
                }
            }
        }
    }

    pub fn status(&self, group: GroupId) -> GroupStatus {
        let peers = self.peers.iter().filter_map(|(id, peer)| {
            let session = peer.sessions.get(&group)?;
            session.active.then_some((*id, session.member))
        });
        GroupStatus {
            peers: peers.collect(),
            last_sync: self.groups.get(&group).and_then(|g| g.last_sync),
        }
    }
}

// --- Sending ---

impl Sync {
    fn event(&mut self, event: SyncEvent) {
        self.actions.push(Action::Event(event));
    }

    fn group_ids(&self) -> Vec<GroupId> {
        self.groups.keys().copied().collect()
    }

    fn session(&mut self, peer: PeerId, group: GroupId) -> Option<&mut Session> {
        self.peers.get_mut(&peer)?.sessions.get_mut(&group)
    }

    fn digest(&mut self, store: &Store, group: GroupId) -> Option<Hash> {
        let state = self.groups.get_mut(&group)?;
        if state.digest.is_none() {
            state.digest = store.state(group).ok().map(GroupState::digest);
        }
        state.digest
    }

    /// The fields of an own greeting.
    fn greeting(&mut self, store: &Store, group: GroupId) -> Option<(Option<MemberProof>, Hash)> {
        let digest = self.digest(store, group)?;
        // A key that does not match the profile proves nothing.
        let signer = self.signer.as_deref().filter(|s| store.can_sign(*s));
        let proof = signer.and_then(|signer| {
            let proof = MemberProof::sign(signer, group, &self.local.to_bytes());
            proof
                .inspect_err(|e| tracing::warn!("no proof of membership: {e}"))
                .ok()
        });
        Some((proof, digest))
    }

    fn hello(&mut self, store: &Store, now: Now, peer: PeerId, group: GroupId) {
        let Some(state) = self.peers.get_mut(&peer) else {
            return;
        };
        let session = state.sessions.entry(group).or_insert_with(|| Session {
            active: false,
            blocked: false,
            member: None,
            next_hello: now.mono,
            hello_pending: false,
            hello_again: false,
            pass: None,
            failed: Recent::default(),
        });
        session.next_hello = now.mono + HELLO_INTERVAL;
        if session.blocked {
            return;
        }
        if session.hello_pending {
            session.hello_again = true;
            return;
        }
        session.hello_pending = true;
        // The digest is filled in when the request leaves the queue.
        let request = Request::Hello {
            proof: None,
            digest: Hash([0; 32]),
        };
        self.send(store, now, peer, group, request);
    }

    /// Sends envelopes to all devices of the group except `sender`.
    fn push(
        &mut self,
        store: &Store,
        now: Now,
        group: GroupId,
        sender: Option<PeerId>,
        envelopes: &[&[u8]],
    ) {
        let active = |(id, peer): (&PeerId, &Peer)| {
            let session = peer.sessions.get(&group)?;
            (session.active && Some(*id) != sender).then_some(*id)
        };
        let targets: Vec<_> = self.peers.iter().filter_map(active).collect();
        for part in split_by_size(envelopes) {
            for peer in &targets {
                let envelopes = part.iter().map(|e| e.to_vec().into()).collect();
                self.send(store, now, *peer, group, Request::PushRecords { envelopes });
            }
        }
    }

    fn send(&mut self, store: &Store, now: Now, peer: PeerId, group: GroupId, request: Request) {
        let Some(state) = self.peers.get_mut(&peer) else {
            return;
        };
        let is_push = matches!(request, Request::PushRecords { .. });
        if is_push && state.queue.len() >= MAX_QUEUED {
            // The peer is slow. It will fetch the record after a greeting.
            if let Some(session) = state.sessions.get_mut(&group) {
                session.next_hello = session.next_hello.min(now.mono + HELLO_SOON);
            }
            return;
        }
        state.queue.push_back((group, request));
        self.pump(store, now, peer);
    }

    /// Sends queued requests while there is room.
    fn pump(&mut self, store: &Store, now: Now, peer: PeerId) {
        while let Some(state) = self.peers.get_mut(&peer) {
            let limit = if state.accepted {
                MAX_IN_FLIGHT
            } else {
                MAX_EARLY_IN_FLIGHT
            };
            if state.in_flight >= limit {
                return;
            }
            // Until the peer accepted a greeting, everything else waits.
            let sendable =
                |(_, r): &(_, Request)| state.accepted || matches!(r, Request::Hello { .. });
            let next = state.queue.iter().position(sendable);
            let Some((group, mut request)) = next.and_then(|i| state.queue.remove(i)) else {
                return;
            };
            if let Request::Hello { proof, digest } = &mut request {
                let Some(current) = self.greeting(store, group) else {
                    continue;
                };
                (*proof, *digest) = current;
            }
            let Ok(info) = store.info(group) else {
                continue;
            };
            let (from, to) = (self.local.to_bytes(), peer.to_bytes());
            let sealed = info
                .keys()
                .seal(&from, &to, Direction::Request, &request.encode());
            let sealed = match sealed {
                Ok(sealed) => sealed,
                Err(error) => {
                    tracing::error!("cannot encrypt a message: {error}");
                    return;
                }
            };
            if let Request::PushRecords { envelopes } = &mut request {
                *envelopes = Vec::new();
            }
            let tag = self.next_tag;
            self.next_tag += 1;
            self.pending.insert(
                tag,
                Pending {
                    peer,
                    group,
                    request,
                    nonce: sealed.nonce,
                    deadline: now.mono + REQUEST_LIMIT,
                },
            );
            if let Some(state) = self.peers.get_mut(&peer) {
                state.in_flight += 1;
            }
            self.actions.push(Action::Request {
                peer,
                tag,
                bytes: sealed.bytes,
            });
        }
    }
}

/// Parts of at most [`MAX_ENVELOPES`] bytes; a larger envelope goes alone.
fn split_by_size<'a>(envelopes: &[&'a [u8]]) -> Vec<Vec<&'a [u8]>> {
    let mut parts: Vec<Vec<&[u8]>> = Vec::new();
    let mut size = 0;
    for envelope in envelopes {
        match parts.last_mut() {
            Some(part) if size + envelope.len() <= MAX_ENVELOPES => {
                size += envelope.len();
                part.push(envelope);
            }
            _ => {
                size = envelope.len();
                parts.push(vec![envelope]);
            }
        }
    }
    parts
}

// --- Answering ---

impl Sync {
    /// `None` if the request gets no answer. The reason is not revealed.
    fn answer(
        &mut self,
        store: &mut Store,
        now: Now,
        peer: PeerId,
        bytes: &[u8],
    ) -> Option<Vec<u8>> {
        let (from, to) = (peer.to_bytes(), self.local.to_bytes());
        // Nothing in a message names its group, so try all keys.
        let (group, opened) = store.groups().find_map(|info| {
            let opened = info.keys().open(&from, &to, Direction::Request, bytes);
            opened.ok().map(|opened| (info.id(), opened))
        })?;
        if self.session(peer, group).is_some_and(|s| s.blocked) {
            return None;
        }
        let request = Request::decode(&opened.plaintext)
            .inspect_err(|_| tracing::debug!(%peer, "malformed request"))
            .ok()?;
        let response = self.handle_request(store, now, peer, group, request)?;
        let direction = Direction::Response {
            request_nonce: &opened.nonce,
        };
        let keys = store.info(group).ok()?.keys();
        let sealed = keys.seal(&to, &from, direction, &response.encode());
        sealed.ok().map(|sealed| sealed.bytes)
    }

    fn handle_request(
        &mut self,
        store: &mut Store,
        now: Now,
        peer: PeerId,
        group: GroupId,
        request: Request,
    ) -> Option<Response> {
        Some(match request {
            Request::Hello { proof, digest } => {
                self.greeted(store, now, peer, group, proof, digest)?;
                let (proof, digest) = self.greeting(store, group)?;
                Response::Hello { proof, digest }
            }
            Request::GetSummary { after } => summary(store.state(group).ok()?, after),
            Request::GetRecords { keys } => {
                let state = store.state(group).ok()?;
                let keys = keys
                    .into_iter()
                    .flat_map(|(a, ids)| ids.into_iter().map(move |i| (a, i)));
                let mut envelopes = Vec::new();
                let mut size = 0;
                for record in keys.filter_map(|key| state.get(key)) {
                    let envelope = record.to_envelope();
                    size += envelope.len();
                    if size > MAX_ENVELOPES && !envelopes.is_empty() {
                        break;
                    }
                    envelopes.push(envelope.into());
                }
                Response::Records { envelopes }
            }
            Request::PushRecords { envelopes } => {
                let envelopes: Vec<&[u8]> = envelopes.iter().map(|e| e.as_slice()).collect();
                let outcomes = self.merge(store, now, group, peer, &envelopes)?;
                let count =
                    |f: fn(&MergeOutcome) -> bool| outcomes.iter().filter(|o| f(o)).count() as u32;
                Response::PushAck {
                    accepted: count(is_new),
                    known: count(|o| matches!(o, MergeOutcome::Known | MergeOutcome::Stale)),
                    rejected: count(|o| {
                        matches!(o, MergeOutcome::Rejected(_) | MergeOutcome::GroupFull)
                    }),
                }
            }
            // Files follow with milestone 6.
            Request::GetBlob { .. } => Response::NotFound,
        })
    }

    /// A greeting, as request or response. `None` if the proof is wrong.
    fn greeted(
        &mut self,
        store: &Store,
        now: Now,
        peer: PeerId,
        group: GroupId,
        proof: Option<MemberProof>,
        digest: Hash,
    ) -> Option<()> {
        // Sessions exist for all groups of all connected peers.
        let own = self.digest(store, group);
        let session = self.session(peer, group)?;
        let valid = proof
            .as_ref()
            .is_none_or(|p| p.verify(group, &peer.to_bytes()).is_ok());
        if !valid {
            tracing::warn!(%peer, %group, "wrong proof of membership");
            let was_active = std::mem::take(&mut session.active);
            session.blocked = true;
            session.pass = None;
            if was_active {
                self.event(SyncEvent::Peers { group });
            }
            return None;
        }
        if let Some(state) = self.peers.get_mut(&peer)
            && !std::mem::replace(&mut state.greeted, true)
        {
            self.actions.push(Action::Greeted { peer });
        }
        let session = self.session(peer, group)?;
        let member = proof.map(|p| p.member);
        let changed = !session.active || session.member != member;
        (session.active, session.member) = (true, member);
        let mut start = false;
        match &mut session.pass {
            // Only a new digest counts, so two devices that never become
            // equal do not greet endlessly.
            Some(pass) => {
                pass.outdated |= pass.digest != digest;
                pass.digest = digest;
            }
            None if own != Some(digest) => {
                start = true;
                session.pass = Some(Pass {
                    digest,
                    outdated: false,
                    after: None,
                    more: false,
                    entries: 0,
                    wanted: Vec::new(),
                    got_new: false,
                });
            }
            None => {}
        }
        if changed {
            self.event(SyncEvent::Peers { group });
        }
        if own == Some(digest) {
            if let Some(state) = self.groups.get_mut(&group) {
                state.last_sync = Some(now.unix_ms);
            }
            self.event(SyncEvent::Synced { group, peer });
        }
        if start {
            self.send(store, now, peer, group, Request::GetSummary { after: None });
        }
        Some(())
    }
}

fn is_new(outcome: &MergeOutcome) -> bool {
    matches!(outcome, MergeOutcome::New | MergeOutcome::Replaced { .. })
}

/// Size of an unsigned integer in CBOR.
fn uint_len(value: u64) -> usize {
    match value {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// One page of at most [`MAX_SUMMARY`] bytes.
fn summary(state: &GroupState, after: Option<RecordKey>) -> Response {
    // Upper limits of the encoded sizes: byte strings with their heads and
    // the arrays around them, without the revision.
    const ENTRY: usize = 1 + 17 + 9;
    const AUTHOR: usize = 1 + 34 + 5;
    const FRAME: usize = 32;
    let mut authors: Vec<AuthorSummary> = Vec::new();
    let mut size = FRAME;
    let mut more = false;
    for record in state.records_after(after) {
        let same = authors.last().is_some_and(|(a, _)| *a == record.author());
        size += ENTRY + uint_len(record.rev());
        if !same {
            size += AUTHOR;
        }
        if size > MAX_SUMMARY {
            more = true;
            break;
        }
        if !same {
            authors.push((record.author(), Vec::new()));
        }
        if let Some((_, entries)) = authors.last_mut() {
            entries.push((record.id(), record.rev(), record.payload_hash().short()));
        }
    }
    Response::Summary { authors, more }
}

// --- Catching up ---

impl Sync {
    fn handle_response(
        &mut self,
        store: &mut Store,
        now: Now,
        peer: PeerId,
        group: GroupId,
        request: &Request,
        response: Option<Response>,
    ) {
        let mut hello_again = false;
        if matches!(request, Request::Hello { .. })
            && let Some(session) = self.session(peer, group)
        {
            session.hello_pending = false;
            hello_again = std::mem::take(&mut session.hello_again);
        }
        match (request, response) {
            (_, Some(Response::Hello { proof, digest })) => {
                if self.session(peer, group).is_some_and(|s| !s.blocked)
                    && self
                        .greeted(store, now, peer, group, proof, digest)
                        .is_some()
                    && let Some(state) = self.peers.get_mut(&peer)
                {
                    state.accepted = true;
                }
            }
            (_, Some(Response::Summary { authors, more })) => {
                self.summary_arrived(store, now, peer, group, authors, more);
            }
            (_, Some(Response::Records { envelopes })) => {
                let envelopes: Vec<&[u8]> = envelopes.iter().map(|e| e.as_slice()).collect();
                let outcomes = self.merge(store, now, group, peer, &envelopes);
                self.records_arrived(store, now, peer, group, outcomes);
            }
            // The next greeting starts again.
            (Request::GetSummary { .. } | Request::GetRecords { .. }, None) => {
                if let Some(session) = self.session(peer, group) {
                    session.pass = None;
                }
            }
            _ => {}
        }
        if hello_again {
            self.hello(store, now, peer, group);
        }
    }

    fn summary_arrived(
        &mut self,
        store: &Store,
        now: Now,
        peer: PeerId,
        group: GroupId,
        authors: Vec<AuthorSummary>,
        more: bool,
    ) {
        let claims = authors.into_iter().flat_map(|(author, entries)| {
            entries.into_iter().map(move |(id, rev, hash)| Claim {
                key: (author, id),
                rev,
                hash,
            })
        });
        let claims: Vec<Claim> = claims.collect();
        let Some(state) = self.groups.get(&group) else {
            return;
        };
        let session = self
            .peers
            .get_mut(&peer)
            .and_then(|p| p.sessions.get_mut(&group));
        let Some(session) = session else {
            return;
        };
        let Some(pass) = &mut session.pass else {
            return;
        };
        pass.entries += claims.len();
        let ascending = claims.is_sorted_by(|a, b| a.key < b.key)
            && claims.first().is_none_or(|c| Some(c.key) > pass.after);
        let honest =
            ascending && pass.entries <= MAX_SUMMARY_ENTRIES && !(more && claims.is_empty());
        if !honest {
            tracing::warn!(%peer, %group, "impossible summary");
            session.pass = None;
            return;
        }
        pass.after = claims.last().map(|c| c.key).or(pass.after);
        pass.more = more;
        pass.wanted = claims;
        pass.wanted.retain(|c| {
            wants(store, group, c)
                && !state.rejected.contains(&(c.key.0, c.hash))
                && !session.failed.contains(c)
        });
        self.continue_pass(store, now, peer, group);
    }

    fn records_arrived(
        &mut self,
        store: &Store,
        now: Now,
        peer: PeerId,
        group: GroupId,
        outcomes: Option<Vec<MergeOutcome>>,
    ) {
        let Some(state) = self.groups.get(&group) else {
            return;
        };
        let session = self
            .peers
            .get_mut(&peer)
            .and_then(|p| p.sessions.get_mut(&group));
        let Some(session) = session else {
            return;
        };
        let (Some(pass), Some(outcomes)) = (&mut session.pass, outcomes) else {
            session.pass = None;
            return;
        };
        let progress = outcomes.iter().any(is_new);
        pass.got_new |= progress;
        let before = pass.wanted.len();
        pass.wanted
            .retain(|c| wants(store, group, c) && !state.rejected.contains(&(c.key.0, c.hash)));
        // The peer has more to say as long as each round brings something.
        if !progress && pass.wanted.len() == before {
            pass.wanted.drain(..).for_each(|c| session.failed.insert(c));
        }
        self.continue_pass(store, now, peer, group);
    }

    /// Missing records first, then the next page of the summary.
    fn continue_pass(&mut self, store: &Store, now: Now, peer: PeerId, group: GroupId) {
        let Some(session) = self.session(peer, group) else {
            return;
        };
        let Some(pass) = &session.pass else {
            return;
        };
        let request = if !pass.wanted.is_empty() {
            let mut keys: Vec<(MemberKey, Vec<RecordId>)> = Vec::new();
            for claim in &pass.wanted {
                match keys.last_mut() {
                    Some((author, ids)) if *author == claim.key.0 => ids.push(claim.key.1),
                    _ => keys.push((claim.key.0, vec![claim.key.1])),
                }
            }
            Request::GetRecords { keys }
        } else if pass.more {
            Request::GetSummary { after: pass.after }
        } else {
            let again = pass.got_new || pass.outdated;
            session.pass = None;
            // Shows whether both are equal now. Only after progress, so two
            // devices that never become equal do not greet endlessly.
            if again {
                self.hello(store, now, peer, group);
            }
            return;
        };
        self.send(store, now, peer, group, request);
    }

    /// Stores what arrived and passes on what was new.
    fn merge(
        &mut self,
        store: &mut Store,
        now: Now,
        group: GroupId,
        peer: PeerId,
        envelopes: &[&[u8]],
    ) -> Option<Vec<MergeOutcome>> {
        let outcomes = match store.receive(group, envelopes, now.unix_ms) {
            Ok(outcomes) => outcomes,
            Err(StoreError::UnknownGroup) => return None,
            Err(error) => {
                tracing::error!(%group, "cannot store records: {error}");
                return None;
            }
        };
        let mut new = Vec::new();
        let mut full = false;
        for (envelope, outcome) in envelopes.iter().zip(&outcomes) {
            match outcome {
                MergeOutcome::New | MergeOutcome::Replaced { .. } => new.push(*envelope),
                MergeOutcome::Rejected(error) if error.is_signed() => {
                    tracing::warn!(%peer, %group, "invalid record: {error}");
                    let version = Envelope::version_of(envelope);
                    if let (Some((author, hash)), Some(state)) =
                        (version, self.groups.get_mut(&group))
                    {
                        state.rejected.insert((author, hash.short()));
                    }
                }
                MergeOutcome::Rejected(error) => {
                    tracing::warn!(%peer, %group, "unusable record: {error}");
                }
                MergeOutcome::GroupFull => full = true,
                MergeOutcome::Known | MergeOutcome::Stale => {}
            }
            if matches!(
                outcome,
                MergeOutcome::Replaced {
                    displaced_own: true
                }
            ) {
                // Only the profile's own records are reported.
                self.own_replaced(store, group, envelope);
            }
        }
        if full {
            self.event(SyncEvent::GroupFull { group });
        }
        if !new.is_empty() {
            if let Some(state) = self.groups.get_mut(&group) {
                state.digest = None;
            }
            self.push(store, now, group, Some(peer), &new);
            self.event(SyncEvent::Changed { group });
        }
        Some(outcomes)
    }

    fn own_replaced(&mut self, store: &Store, group: GroupId, envelope: &[u8]) {
        let Some((author, hash)) = Envelope::version_of(envelope) else {
            return;
        };
        let state = store.state(group).ok();
        let record = state.and_then(|s| {
            s.records()
                .find(|r| r.author() == author && r.payload_hash() == hash)
        });
        if let Some(record) = record {
            let key = (author, record.id());
            self.event(SyncEvent::OwnReplaced { group, key });
        }
    }
}

fn wants(store: &Store, group: GroupId, claim: &Claim) -> bool {
    store
        .wants(group, claim.key, claim.rev, claim.hash)
        .unwrap_or(false)
}
