//! Connects the sync protocol to libp2p and to the database.
//!
//! One thread owns the store and the protocol state, so SQLite never blocks
//! the network. One tokio task owns the connections and passes bytes on.

use std::collections::{HashMap, HashSet};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::StreamExt;
use libp2p::connection_limits::{self, ConnectionLimits};
use libp2p::identity::Keypair;
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{self, OutboundRequestId, ProtocolSupport, ResponseChannel};
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder, mdns, noise, ping, tcp, yamux};
use splitp2p_core::crypto::Signer;
use splitp2p_core::ids::GroupId;
use splitp2p_core::record::Record;
use splitp2p_core::store::Store;
use thiserror::Error;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::codec::{Message, PROTOCOL};
use crate::gate::Gated;
use crate::sync::{Action, GroupStatus, Now, Sync, SyncEvent};

const TICK: Duration = Duration::from_secs(1);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Twice what this app sends at once, plus the other direction.
const MAX_STREAMS: usize = 24;
const MAX_PENDING_INCOMING: u32 = 32;
const MAX_INCOMING: u32 = 128;
/// Both sides may dial at the same time over two transports.
const MAX_PER_PEER: u32 = 4;
/// Greetings every minute keep a wanted connection busy.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const STRANGER_PAUSE: Duration = Duration::from_secs(600);
const RETRY: [u64; 4] = [2, 5, 15, 60];

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("the network cannot be started: {0}")]
    Network(String),
    #[error("the database thread cannot be started: {0}")]
    Thread(#[from] std::io::Error),
    #[error("the node has stopped")]
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum AddressError {
    #[error("the address is malformed")]
    Malformed,
    #[error("the address lacks the peer id at the end (/p2p/...)")]
    WithoutPeer,
}

/// Checks an address entered by a person. It must end with a peer id.
pub fn parse_address(text: &str) -> Result<(PeerId, Multiaddr), AddressError> {
    let address: Multiaddr = text.trim().parse().map_err(|_| AddressError::Malformed)?;
    let Some(Protocol::P2p(peer)) = address.iter().last() else {
        return Err(AddressError::WithoutPeer);
    };
    if address.iter().count() < 2 {
        return Err(AddressError::Malformed);
    }
    Ok((peer, address))
}

pub struct NetConfig {
    /// Seed of the lasting network key.
    pub network_seed: [u8; 32],
    /// 0 lets the system choose. If the port is taken, another one is used.
    pub port: u16,
    /// Listen only on this computer, for tests.
    pub local_only: bool,
    pub mdns: bool,
}

#[derive(Debug, Clone)]
pub enum NodeEvent {
    Sync(SyncEvent),
    /// Complete address including the peer id.
    Listening(Multiaddr),
    /// Another process changed the database.
    Refreshed,
}

/// What runs on the thread of the database.
pub struct Context {
    pub store: Store,
    sync: Option<Sync>,
}

impl Context {
    /// Must follow every change of own records.
    pub fn created(&mut self, group: GroupId, record: &Record) {
        if let Some(sync) = &mut self.sync {
            sync.created(&self.store, now(), group, record);
        }
    }

    /// Must follow every joined or deleted group.
    pub fn groups_changed(&mut self) {
        if let Some(sync) = &mut self.sync {
            sync.recheck(&self.store, now());
        }
    }

    /// For a profile that is created while the node runs.
    pub fn set_signer(&mut self, signer: Arc<dyn Signer>) {
        if let Some(sync) = &mut self.sync {
            sync.set_signer(signer);
        }
    }

    pub fn status(&self, group: GroupId) -> GroupStatus {
        self.sync
            .as_ref()
            .map(|s| s.status(group))
            .unwrap_or_default()
    }
}

fn now() -> Now {
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    Now {
        unix_ms: i64::try_from(unix.as_millis()).unwrap_or(0),
        mono: Instant::now(),
    }
}

type Job = Box<dyn FnOnce(&mut Context) + Send>;
type OnEvent = Box<dyn FnMut(NodeEvent) + Send>;

/// Input of the database thread.
enum Work {
    Job(Job),
    Connected(PeerId),
    Disconnected(PeerId),
    Request(PeerId, u64, Message),
    Response(u64, Option<Message>),
    Listening(Multiaddr),
    Stop,
}

/// Input of the network task.
enum Command {
    Act(Action),
    Dial(PeerId, Multiaddr),
    /// Devices turned away earlier may now share a group.
    ForgetStrangers,
}

/// A running node. Dropping it stops the thread and the network.
pub struct Node {
    work: Sender<Work>,
    commands: Option<UnboundedSender<Command>>,
    thread: Option<JoinHandle<()>>,
    peer_id: Option<PeerId>,
}

impl Node {
    /// Without `net` only the database runs. `on_event` is called on the
    /// thread of the database and must not wait for this node.
    pub fn start(
        store: Store,
        signer: Option<Arc<dyn Signer>>,
        net: Option<NetConfig>,
        runtime: &tokio::runtime::Handle,
        on_event: OnEvent,
    ) -> Result<Self, NodeError> {
        let (work, inbox) = channel();
        let mut commands = None;
        let mut sync = None;
        let mut peer_id = None;
        if let Some(config) = net {
            let _guard = runtime.enter();
            let swarm = build_swarm(&config)?;
            let local = *swarm.local_peer_id();
            let (tx, rx) = unbounded_channel();
            sync = Some(Sync::new(local, signer, &store));
            (commands, peer_id) = (Some(tx), Some(local));
            runtime.spawn(Network::new(swarm, work.clone()).run(rx));
        }
        let context = Context { store, sync };
        let to_network = commands.clone();
        let thread = std::thread::Builder::new()
            .name("splitp2p-store".into())
            .spawn(move || run_store(context, &inbox, to_network.as_ref(), on_event))?;
        Ok(Self {
            work,
            commands,
            thread: Some(thread),
            peer_id,
        })
    }

    pub fn peer_id(&self) -> Option<PeerId> {
        self.peer_id
    }

    /// Runs `f` on the thread of the database without waiting.
    pub fn post(&self, f: impl FnOnce(&mut Context) + Send + 'static) {
        // Fails only after the thread has ended, when nobody waits any more.
        let _ = self.work.send(Work::Job(Box::new(f)));
    }

    /// Runs `f` on the thread of the database and waits for the result.
    pub fn call<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Context) -> R + Send + 'static,
    ) -> Result<R, NodeError> {
        let (tx, rx) = channel();
        self.post(move |context| drop(tx.send(f(context))));
        rx.recv().map_err(|_| NodeError::Stopped)
    }

    /// Connects to a device and keeps trying. See [`parse_address`].
    pub fn dial(&self, address: Multiaddr) {
        if let (Some(commands), Some(Protocol::P2p(peer))) = (&self.commands, address.iter().last())
        {
            let _ = commands.send(Command::Dial(peer, address));
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.work.send(Work::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        // The thread held the other sender: now the network task ends too.
        self.commands = None;
    }
}

// --- Thread of the database ---

fn run_store(
    mut context: Context,
    inbox: &Receiver<Work>,
    network: Option<&UnboundedSender<Command>>,
    mut on_event: OnEvent,
) {
    let mut next_tick = Instant::now() + TICK;
    loop {
        let wait = next_tick.saturating_duration_since(Instant::now());
        let work = match inbox.recv_timeout(wait) {
            Ok(Work::Stop) | Err(RecvTimeoutError::Disconnected) => return,
            Ok(work) => Some(work),
            Err(RecvTimeoutError::Timeout) => None,
        };
        let groups = context.store.groups().count();
        // First, so everything below works with the current state. This only
        // takes a lock if there is something new.
        refresh(&mut context, &mut on_event);
        if let Some(work) = work {
            handle(&mut context, work, &mut on_event);
        }
        // Checked after each message, so a busy node still ticks.
        if Instant::now() >= next_tick {
            next_tick = Instant::now() + TICK;
            if let Some(sync) = &mut context.sync {
                sync.tick(&mut context.store, now());
            }
        }
        let Some(sync) = &mut context.sync else {
            continue;
        };
        if context.store.groups().count() > groups
            && let Some(network) = network
        {
            let _ = network.send(Command::ForgetStrangers);
        }
        for action in sync.take_actions() {
            match (action, network) {
                (Action::Event(event), _) => on_event(NodeEvent::Sync(event)),
                (action, Some(network)) => drop(network.send(Command::Act(action))),
                (_, None) => {}
            }
        }
    }
}

fn handle(context: &mut Context, work: Work, on_event: &mut OnEvent) {
    let work = match work {
        Work::Job(job) => return job(context),
        Work::Listening(address) => return on_event(NodeEvent::Listening(address)),
        work => work,
    };
    let Context {
        store,
        sync: Some(sync),
    } = context
    else {
        return;
    };
    match work {
        Work::Connected(peer) => sync.connected(store, now(), peer),
        Work::Disconnected(peer) => sync.disconnected(now(), peer),
        // The messages hold their share of the limits until here. The answer
        // leaves later, so the peer never sees a place that is still taken.
        Work::Request(peer, token, message) => {
            sync.request(store, now(), peer, token, &message.bytes);
        }
        Work::Response(tag, message) => {
            let bytes = message.as_ref().map(|m| m.bytes.as_slice());
            sync.response(store, now(), tag, bytes);
        }
        Work::Job(_) | Work::Listening(_) | Work::Stop => {}
    }
}

fn refresh(context: &mut Context, on_event: &mut OnEvent) {
    match context.store.refresh() {
        Ok(true) => {
            context.groups_changed();
            on_event(NodeEvent::Refreshed);
        }
        Ok(false) => {}
        Err(error) => tracing::error!("cannot read the database: {error}"),
    }
}

// --- Network task ---

use behaviour::{Behaviour, BehaviourEvent};

mod behaviour {
    // The derived code matches on the events of `limits`, which has none.
    #![allow(unreachable_code)]

    use super::*;

    #[derive(NetworkBehaviour)]
    pub(super) struct Behaviour {
        pub limits: connection_limits::Behaviour,
        pub ping: ping::Behaviour,
        pub mdns: Toggle<mdns::tokio::Behaviour>,
        pub sync: Gated,
    }
}

fn build_swarm(config: &NetConfig) -> Result<Swarm<Behaviour>, NodeError> {
    fn failed(error: impl std::fmt::Display) -> NodeError {
        NodeError::Network(error.to_string())
    }
    let keypair = Keypair::ed25519_from_bytes(config.network_seed).map_err(failed)?;
    let local = keypair.public().to_peer_id();
    let mdns = config
        .mdns
        .then(|| mdns::tokio::Behaviour::new(mdns::Config::default(), local))
        .transpose()
        // Everything else works without it, for example by address.
        .unwrap_or_else(|error| {
            tracing::warn!("no search in the local network: {error}");
            None
        });
    let limits = ConnectionLimits::default()
        .with_max_pending_incoming(Some(MAX_PENDING_INCOMING))
        .with_max_established_incoming(Some(MAX_INCOMING))
        .with_max_established_per_peer(Some(MAX_PER_PEER));
    let behaviour = Behaviour {
        limits: connection_limits::Behaviour::new(limits),
        ping: ping::Behaviour::default(),
        mdns: mdns.into(),
        sync: Gated::new(|codec| {
            request_response::Behaviour::with_codec(
                codec,
                [(PROTOCOL, ProtocolSupport::Full)],
                request_response::Config::default()
                    .with_request_timeout(REQUEST_TIMEOUT)
                    .with_max_concurrent_streams(MAX_STREAMS),
            )
        }),
    };
    let mut swarm = SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(failed)?
        .with_quic()
        .with_behaviour(|_| behaviour)
        .map_err(failed)?
        .with_swarm_config(|c| {
            c.with_idle_connection_timeout(IDLE_TIMEOUT)
                .with_dial_concurrency_factor(DIAL_FACTOR)
        })
        .build();

    let mut listening = false;
    for host in hosts(config.local_only, has_ipv6()) {
        for transport in [|p| format!("tcp/{p}"), |p| format!("udp/{p}/quic-v1")] {
            let listen = |swarm: &mut Swarm<Behaviour>, port: u16| {
                let address: Multiaddr = format!("{host}/{}", transport(port))
                    .parse()
                    .map_err(failed)?;
                swarm.listen_on(address).map_err(failed)
            };
            let result = listen(&mut swarm, config.port).or_else(|error| {
                tracing::warn!(
                    "cannot use port {} on {host}, trying another one: {error}",
                    config.port
                );
                listen(&mut swarm, 0)
            });
            match result {
                Ok(_) => listening = true,
                Err(error) => tracing::warn!("cannot listen on {host}: {error}"),
            }
        }
    }
    if listening {
        Ok(swarm)
    } else {
        Err(failed("no address to listen on"))
    }
}

/// Whether the system knows IPv6 at all, connected or not.
fn has_ipv6() -> bool {
    match std::net::UdpSocket::bind("[::]:0") {
        Ok(_) => true,
        Err(error) => {
            tracing::info!("no IPv6 on this device: {error}");
            false
        }
    }
}

/// Where to listen.
fn hosts(local_only: bool, ipv6: bool) -> &'static [&'static str] {
    match (local_only, ipv6) {
        (true, _) => &["/ip4/127.0.0.1"],
        (false, true) => &["/ip4/0.0.0.0", "/ip6/::"],
        (false, false) => &["/ip4/0.0.0.0"],
    }
}

const DIAL_FACTOR: std::num::NonZeroU8 = std::num::NonZeroU8::MIN.saturating_add(3);
/// A peer that misses this many pings in a row is gone.
const MAX_PING_FAILURES: NonZeroU32 = NonZeroU32::MIN.saturating_add(1);

/// A device to connect to, found by mDNS or entered by a person.
struct Target {
    addresses: HashSet<Multiaddr>,
    failures: usize,
    next: Instant,
}

struct Network {
    swarm: Swarm<Behaviour>,
    work: Sender<Work>,
    targets: HashMap<PeerId, Target>,
    tags: HashMap<OutboundRequestId, u64>,
    channels: HashMap<u64, ResponseChannel<Message>>,
    next_token: u64,
    ping_failures: HashMap<PeerId, u32>,
}

impl Network {
    fn new(swarm: Swarm<Behaviour>, work: Sender<Work>) -> Self {
        Self {
            swarm,
            work,
            targets: HashMap::new(),
            tags: HashMap::new(),
            channels: HashMap::new(),
            next_token: 0,
            ping_failures: HashMap::new(),
        }
    }

    async fn run(mut self, mut commands: UnboundedReceiver<Command>) {
        let mut timer = tokio::time::interval(TICK);
        loop {
            tokio::select! {
                event = self.swarm.select_next_some() => self.on_event(event),
                command = commands.recv() => match command {
                    Some(command) => self.on_command(command),
                    None => return,
                },
                _ = timer.tick() => {}
            }
            self.dial_due();
        }
    }

    fn tell(&self, work: Work) {
        // Fails only while the node is being dropped.
        let _ = self.work.send(work);
    }

    fn on_command(&mut self, command: Command) {
        match command {
            Command::Act(Action::Request { peer, tag, bytes }) => {
                // Without a connection this would dial on its own.
                if self.swarm.is_connected(&peer) {
                    let id = self.swarm.behaviour_mut().sync.send_request(&peer, bytes);
                    self.tags.insert(id, tag);
                } else {
                    self.tell(Work::Response(tag, None));
                }
            }
            Command::Act(Action::Respond { token, bytes }) => {
                // Dropping the channel closes the stream without an answer.
                if let (Some(channel), Some(bytes)) = (self.channels.remove(&token), bytes) {
                    self.swarm
                        .behaviour_mut()
                        .sync
                        .send_response(channel, bytes);
                }
            }
            Command::Act(Action::Greeted { peer }) => self.swarm.behaviour().sync.open(&peer),
            Command::Act(Action::Disconnect { peer }) => {
                if let Some(target) = self.targets.get_mut(&peer) {
                    target.next = Instant::now() + STRANGER_PAUSE;
                }
                let _ = self.swarm.disconnect_peer_id(peer);
            }
            Command::Act(Action::Event(_)) => {}
            Command::Dial(peer, address) => {
                self.add_target(peer, address);
                if let Some(target) = self.targets.get_mut(&peer) {
                    target.next = Instant::now();
                }
            }
            Command::ForgetStrangers => {
                let now = Instant::now();
                self.targets
                    .values_mut()
                    .for_each(|t| t.next = t.next.min(now));
            }
        }
    }

    fn add_target(&mut self, peer: PeerId, address: Multiaddr) {
        if peer != *self.swarm.local_peer_id() {
            let target = self.targets.entry(peer).or_insert_with(|| Target {
                addresses: HashSet::new(),
                failures: 0,
                next: Instant::now(),
            });
            target.addresses.insert(address);
        }
    }

    fn dial_due(&mut self) {
        let now = Instant::now();
        for (peer, target) in &mut self.targets {
            if target.next > now || self.swarm.is_connected(peer) {
                continue;
            }
            let pause = RETRY.get(target.failures).copied().unwrap_or(300);
            target.failures += 1;
            target.next = now + Duration::from_secs(pause);
            let options = DialOpts::peer_id(*peer)
                .condition(PeerCondition::DisconnectedAndNotDialing)
                .addresses(target.addresses.iter().cloned().collect())
                .build();
            if let Err(error) = self.swarm.dial(options) {
                tracing::debug!(%peer, "cannot dial: {error}");
            }
        }
    }

    fn on_event(&mut self, event: SwarmEvent<BehaviourEvent>) {
        match event {
            SwarmEvent::Behaviour(BehaviourEvent::Sync(event)) => self.on_sync(event),
            SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Discovered(found))) => {
                for (peer, address) in found {
                    self.add_target(peer, address);
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Expired(gone))) => {
                for (peer, address) in gone {
                    if let Some(target) = self.targets.get_mut(&peer) {
                        target.addresses.remove(&address);
                        if target.addresses.is_empty() {
                            self.targets.remove(&peer);
                        }
                    }
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Ping(event)) => {
                let failures = self.ping_failures.entry(event.peer).or_default();
                *failures = if event.result.is_ok() {
                    0
                } else {
                    *failures + 1
                };
                if *failures >= MAX_PING_FAILURES.get() {
                    let _ = self.swarm.disconnect_peer_id(event.peer);
                }
            }
            SwarmEvent::NewListenAddr { address, .. } => {
                let peer = *self.swarm.local_peer_id();
                self.tell(Work::Listening(address.with(Protocol::P2p(peer))));
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                num_established,
                ..
            } if num_established.get() == 1 => {
                if let Some(target) = self.targets.get_mut(&peer_id) {
                    target.failures = 0;
                }
                self.tell(Work::Connected(peer_id));
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                num_established: 0,
                ..
            } => {
                self.ping_failures.remove(&peer_id);
                self.tell(Work::Disconnected(peer_id));
            }
            SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                tracing::debug!(?peer_id, "connection failed: {error}");
            }
            _ => {}
        }
    }

    fn on_sync(&mut self, event: request_response::Event<Message, Message>) {
        use request_response::Event;
        match event {
            Event::Message { peer, message, .. } => match message {
                request_response::Message::Request {
                    request, channel, ..
                } => {
                    let token = self.next_token;
                    self.next_token += 1;
                    self.channels.insert(token, channel);
                    self.tell(Work::Request(peer, token, request));
                }
                request_response::Message::Response {
                    request_id,
                    response,
                } => self.finished(request_id, Some(response)),
            },
            Event::OutboundFailure {
                request_id, error, ..
            } => {
                tracing::debug!("request failed: {error}");
                self.finished(request_id, None);
            }
            Event::InboundFailure { .. } | Event::ResponseSent { .. } => {}
        }
    }

    fn finished(&mut self, id: OutboundRequestId, response: Option<Message>) {
        if let Some(tag) = self.tags.remove(&id) {
            self.tell(Work::Response(tag, response));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_ipv6_only_ipv4_is_tried() {
        assert_eq!(hosts(false, false), ["/ip4/0.0.0.0"]);
        assert_eq!(hosts(false, true), ["/ip4/0.0.0.0", "/ip6/::"]);
        assert_eq!(hosts(true, true), ["/ip4/127.0.0.1"]);
    }
}
