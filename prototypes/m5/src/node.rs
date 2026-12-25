//! One round: a fresh peer id, a fresh DHT client, section 7.3 step by step.

// The derive macro for `Behaviour` causes this warning.
#![allow(unreachable_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::error::Error;
use std::net::Ipv6Addr;
use std::num::NonZeroUsize;
use std::time::Duration;

use futures::StreamExt;
use libp2p::core::ConnectedPoint;
use libp2p::core::transport::ListenerId;
use libp2p::core::transport::global_only;
use libp2p::core::transport::timeout::TransportTimeout;
use libp2p::core::upgrade::Version;
use libp2p::kad::{self, QueryId, QueryResult, store::MemoryStore};
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{ConnectionId, DialError, NetworkBehaviour, SwarmEvent};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder, Transport as _, autonat, dcutr,
    identify, identity, noise, ping, quic, relay, tcp, yamux,
};
use prometheus_client::registry::Registry;
use sha2::{Digest, Sha256};
use tokio::time::{Instant, interval, sleep_until};

use crate::report::{Failure, FoundBy, HolePunch, Relay, RelayResult, Round, Route};
use crate::wire::{Codec, Kind, PROTOCOL, Packet, payload};

const BOOTSTRAP: [&str; 4] = [
    "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
    "QmQCU2EcMqAqQPR2i9bChDtGNJchTbq5TbXJJ16u19uLTa",
    "QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb",
    "QmcZf59bWwK5XFi76CZX8cbJ4BhTzzA3gU1ZjYZcYW3dwt",
];
const KAD: StreamProtocol = StreamProtocol::new("/ipfs/kad/1.0.0");
const HOP: StreamProtocol = StreamProtocol::new("/libp2p/circuit/relay/0.2.0/hop");

/// Many nodes in the DHT are dead, and each one holds up a slot of a query for
/// up to 10 seconds. With the defaults (3 slots) publishing took a minute.
const PARALLEL_QUERIES: NonZeroUsize = NonZeroUsize::new(20).unwrap();
const DIAL_TIMEOUT: Duration = Duration::from_secs(3);

const MAX_RESERVATIONS: usize = 8;
const KEEP_RELAYS: usize = 2;
const PARALLEL_RESERVATIONS: usize = 3;
const RESERVATION_TIMEOUT: f64 = 15.0;
const LOOKUP_EVERY: f64 = 15.0;
const SPEC_LOOKUPS: [f64; 4] = [0.0, 60.0, 120.0, 300.0];
const REDIAL_EVERY: f64 = 5.0;
const PUBLISH_PAUSE: f64 = 10.0;
const HOLE_PUNCH_WAIT: f64 = 30.0;
const TRANSFER_TRIES: u32 = 4;
/// Lets the other side finish.
const LINGER: f64 = 6.0;

#[derive(NetworkBehaviour)]
struct Behaviour {
    identify: identify::Behaviour,
    ping: ping::Behaviour,
    kad: kad::Behaviour<MemoryStore>,
    relay: relay::client::Behaviour,
    dcutr: dcutr::Behaviour,
    autonat: autonat::v2::client::Behaviour,
    data: request_response::Behaviour<Codec>,
}

/// Same on both devices and different in every round.
pub struct RoundKey([u8; 32]);

impl RoundKey {
    pub fn new(code: &str, start: i64) -> Self {
        Self(hash(&[
            b"splitp2p-m5",
            code.as_bytes(),
            &start.to_be_bytes(),
        ]))
    }
    /// A multihash like in section 7.3, step 4.
    fn dht(&self) -> kad::RecordKey {
        let digest = hash(&[&self.0, b"dht"]);
        kad::RecordKey::new(&[&[0x12, 0x20], &digest[..]].concat())
    }
    fn proof(&self, sender: PeerId) -> [u8; 32] {
        hash(&[&self.0, b"proof", &sender.to_bytes()])
    }
}

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in parts {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

/// Whether this device has a route to a public IPv6 address. Sends nothing.
pub fn has_ipv6() -> bool {
    std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))
        .and_then(|s| s.connect(("2001:4860:4860::8888", 53)))
        .is_ok()
}

fn build(registry: &mut Registry) -> Result<Swarm<Behaviour>, Box<dyn Error>> {
    let key = identity::Keypair::generate_ed25519();
    let me = key.public().to_peer_id();
    let tcp = tcp::tokio::Transport::new(tcp::Config::default().nodelay(true))
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key)?)
        .multiplex(yamux::Config::default());
    let quic = quic::tokio::Transport::new(quic::Config::new(&key));
    let both = quic.or_transport(tcp).map(|either, _| match either {
        futures::future::Either::Left((peer, muxer)) => {
            (peer, libp2p::core::muxing::StreamMuxerBox::new(muxer))
        }
        futures::future::Either::Right((peer, muxer)) => {
            (peer, libp2p::core::muxing::StreamMuxerBox::new(muxer))
        }
    });
    // Private addresses are never dialled: a common WLAN must not help, and
    // foreign nodes announce plenty of them.
    let transport = libp2p::dns::tokio::Transport::system(global_only::Transport::new(both))?;
    let transport = TransportTimeout::with_outgoing_timeout(transport, DIAL_TIMEOUT);

    let mut kad = kad::Config::new(KAD);
    kad.set_query_timeout(Duration::from_secs(60));
    kad.set_parallelism(PARALLEL_QUERIES);
    let mut kad = kad::Behaviour::with_config(me, MemoryStore::new(me), kad);
    kad.set_mode(Some(kad::Mode::Client));

    let mut swarm = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_other_transport(|_| transport)?
        .with_relay_client(noise::Config::new, yamux::Config::default)?
        .with_bandwidth_metrics(registry)
        .with_behaviour(|key, relay| Behaviour {
            identify: identify::Behaviour::new(
                identify::Config::new("/ipfs/id/1.0.0".into(), key.public())
                    .with_agent_version("m5-prototype".into()),
            ),
            ping: ping::Behaviour::default(),
            kad,
            relay,
            dcutr: dcutr::Behaviour::new(me),
            autonat: autonat::v2::client::Behaviour::default(),
            data: request_response::Behaviour::new(
                [(PROTOCOL, ProtocolSupport::Full)],
                request_response::Config::default().with_request_timeout(Duration::from_secs(30)),
            ),
        })?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(30)))
        .build();

    let mut listening = 0;
    let mut hosts = vec!["/ip4/0.0.0.0"];
    if has_ipv6() {
        hosts.push("/ip6/::");
    }
    for host in hosts {
        for rest in ["udp/0/quic-v1", "tcp/0"] {
            let address: Multiaddr = format!("{host}/{rest}").parse()?;
            listening += usize::from(swarm.listen_on(address).is_ok());
        }
    }
    if listening == 0 {
        return Err("no listener".into());
    }
    for id in BOOTSTRAP {
        let address = "/dnsaddr/bootstrap.libp2p.io".parse()?;
        swarm.behaviour_mut().kad.add_address(&id.parse()?, address);
    }
    Ok(swarm)
}

struct Connection {
    peer: PeerId,
    address: Multiaddr,
    dialed: bool,
    route: Route,
}

struct Attempt {
    peer: PeerId,
    index: usize,
    started: f64,
}

struct State {
    key: RoundKey,
    begin: Instant,
    out: Round,
    connections: HashMap<ConnectionId, Connection>,
    dht_peers: HashSet<PeerId>,

    candidates: VecDeque<(PeerId, Multiaddr)>,
    seen_relays: HashSet<PeerId>,
    attempts: HashMap<ListenerId, Attempt>,
    /// Relays with a reservation, and their listeners.
    kept: HashMap<PeerId, ListenerId>,
    random_walk: Option<QueryId>,

    external: HashSet<Multiaddr>,
    publish: bool,
    publishing: Option<QueryId>,
    last_publish: f64,

    lookups: HashMap<QueryId, f64>,
    next_lookup: f64,
    /// Everybody who announced the key. Only the code decides who is real.
    found: HashSet<PeerId>,
    closest: Option<QueryId>,
    last_dial: f64,
    no_address: bool,
    wrong_code: bool,

    partner: Option<PeerId>,
    greeted: HashSet<PeerId>,
    greeting_sent: i64,
    punch_failed: bool,
    sending: bool,
    tries: u32,
    next_try: f64,
    wrong_data: bool,
    /// From when on the round may end.
    done: Option<f64>,
}

impl State {
    fn now(&self) -> f64 {
        (self.begin.elapsed().as_secs_f64() * 100.0).round() / 100.0
    }

    fn say(&self, text: &str) {
        eprintln!(
            "  Runde {:>2}  {:>5.1} s  {text}",
            self.out.round,
            self.now()
        );
    }

    fn routes_to(&self, peer: PeerId) -> impl Iterator<Item = (ConnectionId, Route)> + '_ {
        let all = self.connections.iter().filter(move |(_, c)| c.peer == peer);
        all.map(|(id, c)| (*id, c.route))
    }

    fn dial(&mut self, swarm: &mut Swarm<Behaviour>, peer: PeerId, addresses: Vec<Multiaddr>) {
        if self.routes_to(peer).next().is_some() {
            return;
        }
        self.last_dial = self.now();
        let opts = DialOpts::peer_id(peer)
            .condition(PeerCondition::DisconnectedAndNotDialing)
            .addresses(addresses)
            .extend_addresses_through_behaviour()
            .build();
        if let Err(DialError::NoAddresses) = swarm.dial(opts) {
            self.no_address(swarm, peer);
        }
    }

    /// Section 7.3, step 5: the provider entry came without addresses.
    fn no_address(&mut self, swarm: &mut Swarm<Behaviour>, peer: PeerId) {
        self.no_address = true;
        if self.closest.is_none() {
            self.closest = Some(swarm.behaviour_mut().kad.get_closest_peers(peer));
        }
    }

    fn greet(&mut self, swarm: &mut Swarm<Behaviour>, peer: PeerId) {
        if self.greeted.insert(peer) {
            let hello = Packet::new(
                Kind::Hello,
                self.key.proof(*swarm.local_peer_id()),
                true,
                vec![],
            );
            self.greeting_sent = hello.clock;
            swarm.behaviour_mut().data.send_request(&peer, hello);
        }
    }

    /// The other side has shown that it knows the code.
    fn accept(&mut self, swarm: &mut Swarm<Behaviour>, peer: PeerId) {
        if self.partner.is_some() {
            return;
        }
        self.partner = Some(peer);
        let now = self.now();
        self.out.connected = Some(now);
        if self.out.found.is_none() {
            self.out.found = Some(now);
            self.out.found_by = Some(FoundBy::Partner);
        }
        let routes: Vec<_> = self.routes_to(peer).map(|(_, r)| r).collect();
        // If both exist already, the relayed one came first.
        let first = routes.iter().find(|r| r.relayed).or(routes.first());
        self.out.first_route = first.copied();
        if routes.iter().any(|r| !r.relayed) {
            self.out.direct = Some(now);
        }
        let way = first.map_or("?".into(), |r| r.text());
        self.say(&format!("verbunden: {way}"));
        self.greet(swarm, peer);
    }

    fn maintain(&mut self, swarm: &mut Swarm<Behaviour>) {
        let now = self.now();
        if self.done.is_some() {
            return;
        }
        self.reservations(swarm, now);

        // Announce as soon as somebody outside could reach this device.
        if self.publish
            && !self.external.is_empty()
            && self.publishing.is_none()
            && now >= self.last_publish + PUBLISH_PAUSE
        {
            self.publish = false;
            self.last_publish = now;
            self.publishing = swarm
                .behaviour_mut()
                .kad
                .start_providing(self.key.dht())
                .ok();
        }

        if self.partner.is_none()
            || self
                .partner
                .is_some_and(|p| self.routes_to(p).next().is_none())
        {
            if now >= self.next_lookup {
                self.next_lookup = now + LOOKUP_EVERY;
                let id = swarm.behaviour_mut().kad.get_providers(self.key.dht());
                self.lookups.insert(id, now);
            }
            if now >= self.last_dial + REDIAL_EVERY {
                for peer in self.found.clone() {
                    self.dial(swarm, peer, vec![]);
                }
            }
        }
        self.transfer(swarm, now);
    }

    fn reservations(&mut self, swarm: &mut Swarm<Behaviour>, now: f64) {
        let late = |a: &Attempt| now >= a.started + RESERVATION_TIMEOUT;
        let late: Vec<_> = self
            .attempts
            .iter()
            .filter(|(_, a)| late(a))
            .map(|(id, _)| *id)
            .collect();
        for id in late {
            swarm.remove_listener(id);
            self.finish_attempt(id, RelayResult::Timeout);
        }
        let wanted = self.kept.len() < KEEP_RELAYS && self.out.relays.len() < MAX_RESERVATIONS;
        while wanted
            && self.out.relays.len() < MAX_RESERVATIONS
            && self.attempts.len() + self.kept.len() < PARALLEL_RESERVATIONS
        {
            let Some((peer, address)) = self.candidates.pop_front() else {
                break;
            };
            let route = Route::of(&address);
            let base: Multiaddr = address
                .into_iter()
                .filter(|p| !matches!(p, Protocol::P2p(_)))
                .collect();
            let circuit = base.with(Protocol::P2p(peer)).with(Protocol::P2pCircuit);
            let Ok(id) = swarm.listen_on(circuit) else {
                continue;
            };
            let text = peer.to_string();
            let index = self.out.relays.len();
            self.out.relays.push(Relay {
                id: text[text.len() - 6..].to_owned(),
                net: route.net,
                transport: route.transport,
                result: RelayResult::Pending,
                seconds: 0.0,
                limit_bytes: None,
                limit_seconds: None,
            });
            self.attempts.insert(
                id,
                Attempt {
                    peer,
                    index,
                    started: now,
                },
            );
        }
        // Walk through the DHT to meet more nodes.
        if wanted && self.random_walk.is_none() && !self.dht_peers.is_empty() {
            let target = PeerId::random();
            self.random_walk = Some(swarm.behaviour_mut().kad.get_closest_peers(target));
        }
    }

    fn finish_attempt(&mut self, id: ListenerId, result: RelayResult) -> Option<Attempt> {
        let attempt = self.attempts.remove(&id)?;
        let seconds = ((self.now() - attempt.started) * 100.0).round() / 100.0;
        let relay = &mut self.out.relays[attempt.index];
        (relay.result, relay.seconds) = (result, seconds);
        Some(attempt)
    }

    /// Exactly one side starts: 50 KB there, 50 KB back, then a confirmation.
    fn transfer(&mut self, swarm: &mut Swarm<Behaviour>, now: f64) {
        let me = *swarm.local_peer_id();
        let (Some(partner), Some(connected)) = (self.partner, self.out.connected) else {
            return;
        };
        let routes: Vec<_> = self.routes_to(partner).collect();
        let direct = routes.iter().any(|(_, r)| !r.relayed);
        let settled = direct || self.punch_failed || now >= connected + HOLE_PUNCH_WAIT;
        let ready = !routes.is_empty() && settled && !self.sending && now >= self.next_try;
        if me > partner || !ready || self.tries >= TRANSFER_TRIES {
            return;
        }
        if direct {
            // Section 7.3: a direct connection replaces the relayed one.
            for (id, _) in routes.iter().filter(|(_, r)| r.relayed) {
                swarm.close_connection(*id);
            }
        }
        self.tries += 1;
        self.sending = true;
        let data = payload(&self.key.proof(me));
        let packet = Packet::new(Kind::Data, self.key.proof(me), true, data);
        swarm.behaviour_mut().data.send_request(&partner, packet);
    }

    fn finish(&mut self, route: Option<Route>) {
        if self.done.is_none() {
            let now = self.now();
            self.out.transfer_ok = true;
            self.out.transfer_seconds = Some(now);
            self.out.transfer_route = route;
            self.done = Some(now + LINGER);
            let way = route.map_or("?".into(), Route::text);
            self.say(&format!("2x 50 KB geprüft: {way}"));
        }
    }

    fn on_data(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        event: request_response::Event<Packet, Packet>,
    ) {
        let me = *swarm.local_peer_id();
        match event {
            request_response::Event::Message {
                peer,
                connection_id,
                message,
            } => {
                let route = self.connections.get(&connection_id).map(|c| c.route);
                match message {
                    request_response::Message::Request {
                        request, channel, ..
                    } => {
                        if request.proof != self.key.proof(peer) {
                            self.wrong_code |= self.found.contains(&peer);
                            return;
                        }
                        self.accept(swarm, peer);
                        let mine = self.key.proof(me);
                        let answer = match request.kind {
                            Kind::Hello => Packet::new(Kind::Hello, mine, true, vec![]),
                            Kind::Data => {
                                let ok = request.payload_is_right();
                                self.wrong_data |= !ok;
                                Packet::new(Kind::Data, mine, ok, payload(&mine))
                            }
                            Kind::Done => {
                                if request.ok {
                                    self.finish(route);
                                }
                                Packet::new(Kind::Done, mine, true, vec![])
                            }
                        };
                        let _ = swarm.behaviour_mut().data.send_response(channel, answer);
                    }
                    request_response::Message::Response { response, .. } => {
                        if response.proof != self.key.proof(peer) {
                            self.wrong_code = true;
                            return;
                        }
                        self.accept(swarm, peer);
                        match response.kind {
                            Kind::Hello => {
                                let middle = (self.greeting_sent + crate::unix_ms()) / 2;
                                self.out.clock_difference_ms = Some(response.clock - middle);
                            }
                            Kind::Data => {
                                self.sending = false;
                                let ok = response.ok && response.payload_is_right();
                                self.wrong_data |= !ok;
                                let mine = self.key.proof(me);
                                let done = Packet::new(Kind::Done, mine, ok, vec![]);
                                swarm.behaviour_mut().data.send_request(&peer, done);
                                if ok {
                                    self.finish(route);
                                } else {
                                    self.next_try = self.now() + 5.0;
                                }
                            }
                            Kind::Done => {}
                        }
                    }
                }
            }
            request_response::Event::OutboundFailure { peer, .. } => {
                self.greeted.remove(&peer);
                if self.partner == Some(peer) {
                    self.sending = false;
                    self.next_try = self.now() + 5.0;
                } else if self.routes_to(peer).next().is_some() {
                    self.greet(swarm, peer);
                }
            }
            _ => {}
        }
    }

    fn on_kad(&mut self, swarm: &mut Swarm<Behaviour>, event: kad::Event) {
        let kad::Event::OutboundQueryProgressed {
            id, result, step, ..
        } = event
        else {
            return;
        };
        match result {
            QueryResult::GetProviders(Ok(kad::GetProvidersOk::FoundProviders {
                providers,
                ..
            })) => {
                for peer in providers {
                    if peer == *swarm.local_peer_id() {
                        continue;
                    }
                    if self.found.insert(peer) && self.out.found.is_none() {
                        let (now, started) = (self.now(), self.lookups.get(&id).copied());
                        self.out.found = Some(now);
                        self.out.found_by = Some(FoundBy::Lookup);
                        self.out.found_with_spec_schedule = started.and_then(|started| {
                            let slot = SPEC_LOOKUPS.iter().find(|s| **s >= started)?;
                            Some(slot + now - started)
                        });
                        self.say("anderes Gerät im DHT gefunden");
                    }
                    // Now, because the addresses are gone after the query.
                    self.dial(swarm, peer, vec![]);
                }
            }
            QueryResult::StartProviding(result) if self.publishing == Some(id) => {
                self.publishing = None;
                if result.is_ok() && self.out.published.is_none() {
                    self.out.published = Some(self.now());
                    self.say("eigener Eintrag veröffentlicht");
                }
                self.publish |= result.is_err();
            }
            QueryResult::GetClosestPeers(Ok(found)) if self.closest == Some(id) => {
                for info in found.peers {
                    if self.found.contains(&info.peer_id) && !info.addrs.is_empty() {
                        self.dial(swarm, info.peer_id, info.addrs);
                    }
                }
            }
            _ => {}
        }
        if step.last {
            self.lookups.remove(&id);
            if self.random_walk == Some(id) {
                self.random_walk = None;
            }
            if self.closest == Some(id) {
                self.closest = None;
            }
        }
    }

    fn on_event(&mut self, swarm: &mut Swarm<Behaviour>, event: SwarmEvent<BehaviourEvent>) {
        match event {
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } => {
                let address = endpoint.get_remote_address().clone();
                let route = if endpoint.is_relayed() {
                    // The circuit address may name another way to the relay
                    // than the one in use, so look at the real connection.
                    let circuit = match &endpoint {
                        ConnectedPoint::Dialer { address, .. } => address,
                        ConnectedPoint::Listener { local_addr, .. } => local_addr,
                    };
                    let relay = circuit
                        .iter()
                        .take_while(|p| *p != Protocol::P2pCircuit)
                        .find_map(|p| match p {
                            Protocol::P2p(id) => Some(id),
                            _ => None,
                        });
                    let hop = relay.and_then(|id| {
                        let mut all = self.routes_to(id).map(|(_, r)| r);
                        all.find(|r| !r.relayed)
                    });
                    Route {
                        relayed: true,
                        ..hop.unwrap_or(Route::of(circuit))
                    }
                } else {
                    Route::of(&address)
                };
                let connection = Connection {
                    peer: peer_id,
                    address,
                    dialed: endpoint.is_dialer(),
                    route,
                };
                self.connections.insert(connection_id, connection);
                if self.partner == Some(peer_id) {
                    if !route.relayed && self.out.direct.is_none() {
                        self.out.direct = Some(self.now());
                        self.say(&format!("Direktverbindung: {}", route.text()));
                    }
                } else if self.found.contains(&peer_id) {
                    self.greet(swarm, peer_id);
                }
            }
            SwarmEvent::ConnectionClosed { connection_id, .. } => {
                self.connections.remove(&connection_id);
            }
            SwarmEvent::OutgoingConnectionError {
                peer_id: Some(peer),
                error,
                ..
            } if self.found.contains(&peer) => {
                self.out.failed_dials += 1;
                if matches!(error, DialError::NoAddresses) {
                    self.no_address(swarm, peer);
                } else {
                    self.no_address = false;
                }
            }
            SwarmEvent::ExternalAddrConfirmed { address } => {
                let relayed = address.iter().any(|p| p == Protocol::P2pCircuit);
                if !relayed && self.out.reachable_directly.is_none() {
                    self.out.reachable_directly = Some(self.now());
                    self.say("ohne Relay von außen erreichbar");
                }
                self.publish |= self.external.insert(address);
            }
            SwarmEvent::ExternalAddrExpired { address } => {
                self.publish |= self.external.remove(&address);
            }
            SwarmEvent::ListenerClosed {
                listener_id,
                reason,
                ..
            } => {
                let result = match reason {
                    Ok(()) => RelayResult::ConnectionFailed,
                    Err(error) => refusal(&error),
                };
                self.finish_attempt(listener_id, result);
                if let Some(peer) = self
                    .kept
                    .iter()
                    .find_map(|(p, l)| (*l == listener_id).then_some(*p))
                {
                    self.kept.remove(&peer);
                    self.mark(peer, RelayResult::Lost);
                }
            }
            SwarmEvent::Behaviour(event) => self.on_behaviour(swarm, event),
            _ => {}
        }
    }

    fn mark(&mut self, peer: PeerId, result: RelayResult) {
        let id = peer.to_string();
        if let Some(relay) = self.out.relays.iter_mut().find(|r| id.ends_with(&r.id)) {
            relay.result = result;
        }
    }

    fn on_behaviour(&mut self, swarm: &mut Swarm<Behaviour>, event: BehaviourEvent) {
        match event {
            BehaviourEvent::Identify(identify::Event::Received {
                connection_id,
                peer_id,
                info,
            }) => {
                if info.protocols.contains(&KAD) && self.dht_peers.insert(peer_id) {
                    self.out.dht_peers = self.dht_peers.len();
                    if self.out.dht.is_none() {
                        self.out.dht = Some(self.now());
                        self.say("mit dem DHT verbunden");
                    }
                }
                let Some(connection) = self.connections.get(&connection_id) else {
                    return;
                };
                if info.protocols.contains(&HOP)
                    && connection.dialed
                    && !connection.route.relayed
                    && !self.found.contains(&peer_id)
                    // Only the way into the DHT; they refuse reservations.
                    && !BOOTSTRAP.contains(&peer_id.to_string().as_str())
                    && self.seen_relays.insert(peer_id)
                {
                    self.out.relay_candidates = self.seen_relays.len();
                    let address = connection.address.clone();
                    self.candidates.push_back((peer_id, address));
                }
            }
            BehaviourEvent::Relay(relay::client::Event::ReservationReqAccepted {
                relay_peer_id,
                renewal: false,
                limit,
            }) => {
                let Some(id) = self
                    .attempts
                    .iter()
                    .find_map(|(id, a)| (a.peer == relay_peer_id).then_some(*id))
                else {
                    return;
                };
                let keep = self.kept.len() < KEEP_RELAYS;
                let result = if keep {
                    RelayResult::Accepted
                } else {
                    RelayResult::NotNeeded
                };
                let Some(attempt) = self.finish_attempt(id, result) else {
                    return;
                };
                let relay = &mut self.out.relays[attempt.index];
                relay.limit_bytes = limit.as_ref().and_then(|l| l.data_in_bytes());
                relay.limit_seconds = limit
                    .as_ref()
                    .and_then(|l| l.duration())
                    .map(|d| d.as_secs());
                if keep {
                    self.kept.insert(relay_peer_id, id);
                    if self.out.relay.is_none() {
                        self.out.relay = Some(self.now());
                    }
                    self.say(&format!("Relay reserviert ({} von 2)", self.kept.len()));
                } else {
                    swarm.remove_listener(id);
                }
            }
            BehaviourEvent::Dcutr(dcutr::Event {
                remote_peer_id,
                result: Err(_),
            }) if self.partner == Some(remote_peer_id) => {
                self.punch_failed = true;
                self.say("DCUtR gescheitert");
            }
            BehaviourEvent::Kad(event) => self.on_kad(swarm, event),
            BehaviourEvent::Data(event) => self.on_data(swarm, event),
            _ => {}
        }
    }

    fn conclude(mut self, metrics: &Registry) -> Round {
        self.out.hole_punch = self.out.first_route.map(|first| {
            if !first.relayed {
                HolePunch::NotNeeded
            } else if self.out.direct.is_some() {
                HolePunch::Succeeded
            } else if self.punch_failed {
                HolePunch::Failed
            } else {
                HolePunch::NoResult
            }
        });
        (self.out.bytes_in, self.out.bytes_out) = traffic(metrics);
        let out = &self.out;
        self.out.failure = if out.transfer_ok {
            None
        } else if self.wrong_data {
            Some(Failure::WrongData)
        } else if out.connected.is_some() {
            Some(Failure::TransferFailed)
        } else if self.wrong_code {
            Some(Failure::WrongCode)
        } else if out.found.is_some() && self.no_address {
            Some(Failure::NoAddressOfPartner)
        } else if out.found.is_some() {
            Some(Failure::ConnectionFailed)
        } else if out.dht.is_none() {
            Some(Failure::NoDht)
        } else if out.relay.is_none() && out.reachable_directly.is_none() {
            Some(Failure::NoRelay)
        } else if out.published.is_none() {
            Some(Failure::NotPublished)
        } else {
            Some(Failure::NotFound)
        };
        self.out
    }
}

/// The error is only available as text once it has passed the swarm.
fn refusal(error: &std::io::Error) -> RelayResult {
    let mut text = error.to_string();
    let mut source = error.get_ref().and_then(|e| e.source());
    while let Some(inner) = source {
        text.push_str(&inner.to_string());
        source = inner.source();
    }
    if text.contains("refused") {
        RelayResult::Refused
    } else if text.contains("limit exceeded") {
        RelayResult::Full
    } else if text.contains("does not support") {
        RelayResult::Unsupported
    } else {
        RelayResult::ConnectionFailed
    }
}

/// Bytes in and out over all connections, without the overhead of TCP, QUIC,
/// TLS and IP.
fn traffic(registry: &Registry) -> (u64, u64) {
    let mut text = String::new();
    if prometheus_client::encoding::text::encode(&mut text, registry).is_err() {
        return (0, 0);
    }
    let sum = |direction: &str| {
        text.lines()
            .filter(|l| l.contains("bandwidth_bytes_total") && l.contains(direction))
            .filter_map(|l| l.rsplit(' ').next()?.parse::<u64>().ok())
            .sum()
    };
    (sum("Inbound"), sum("Outbound"))
}

pub async fn run(round: u32, key: RoundKey, length: Duration) -> Round {
    let mut metrics = Registry::default();
    let mut swarm = match build(&mut metrics) {
        Ok(swarm) => swarm,
        Err(_) => return Round::missing(round, Failure::NoNetwork),
    };
    let begin = Instant::now();
    let mut state = State {
        key,
        begin,
        out: Round {
            round,
            ..Round::default()
        },
        connections: HashMap::new(),
        dht_peers: HashSet::new(),
        candidates: VecDeque::new(),
        seen_relays: HashSet::new(),
        attempts: HashMap::new(),
        kept: HashMap::new(),
        random_walk: None,
        external: HashSet::new(),
        publish: false,
        publishing: None,
        last_publish: -PUBLISH_PAUSE,
        lookups: HashMap::new(),
        next_lookup: 0.0,
        found: HashSet::new(),
        closest: None,
        last_dial: 0.0,
        no_address: false,
        wrong_code: false,
        partner: None,
        greeted: HashSet::new(),
        greeting_sent: 0,
        punch_failed: false,
        sending: false,
        tries: 0,
        next_try: 0.0,
        wrong_data: false,
        done: None,
    };
    let _ = swarm.behaviour_mut().kad.bootstrap();
    let mut tick = interval(Duration::from_millis(250));
    let end = begin + length;
    loop {
        tokio::select! {
            event = swarm.select_next_some() => state.on_event(&mut swarm, event),
            _ = tick.tick() => state.maintain(&mut swarm),
            () = sleep_until(end) => break,
        }
        if state.done.is_some_and(|t| state.now() >= t) {
            break;
        }
    }
    state.conclude(&metrics)
}
