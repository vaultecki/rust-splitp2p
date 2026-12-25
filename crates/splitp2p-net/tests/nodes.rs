//! Whole nodes over real local connections. Tests wait for events with a
//! time limit, never for a fixed time.
#![allow(clippy::unwrap_used)]

#[path = "../../splitp2p-core/tests/common/mod.rs"]
mod common;

use std::io;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use common::*;
use futures::{AsyncRead, AsyncWrite, AsyncWriteExt, StreamExt};
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, PeerId, request_response};
use splitp2p_core::ids::{GroupId, Hash, RecordId};
use splitp2p_core::record::DraftContent;
use splitp2p_core::store::{NewRecord, Store};
use splitp2p_net::node::{AddressError, NetConfig, Node, NodeEvent, parse_address};
use splitp2p_net::sync::SyncEvent;

const LIMIT: Duration = Duration::from_secs(60);

struct Running {
    node: Node,
    events: Receiver<NodeEvent>,
    addresses: Vec<Multiaddr>,
    /// Must outlive the node.
    _runtime: tokio::runtime::Runtime,
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}
fn config(seed: u8, mdns: bool) -> NetConfig {
    NetConfig {
        network_seed: [seed; 32],
        port: 0,
        local_only: !mdns,
        mdns,
    }
}
fn start(dev: Device, seed: u8) -> Running {
    start_with(dev, config(seed, false))
}
fn start_with(dev: Device, config: NetConfig) -> Running {
    let runtime = runtime();
    let (tx, events) = channel();
    let on_event = Box::new(move |e| drop(tx.send(e)));
    let signer = Some(Arc::new(dev.key) as Arc<dyn splitp2p_core::crypto::Signer>);
    let node = Node::start(dev.store, signer, Some(config), runtime.handle(), on_event).unwrap();
    let mut running = Running {
        node,
        events,
        addresses: Vec::new(),
        _runtime: runtime,
    };
    while running.addresses.len() < 2 {
        let event = running.events.recv_timeout(LIMIT).unwrap();
        if let NodeEvent::Listening(address) = event {
            running.addresses.push(address);
        }
    }
    running
}

impl Running {
    fn call<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut splitp2p_net::node::Context) -> R + Send + 'static,
    ) -> R {
        self.node.call(f).unwrap()
    }
    fn digest(&self, group: GroupId) -> Hash {
        self.call(move |c| c.store.state(group).unwrap().digest())
    }
    /// Looks again after every event.
    fn wait(&self, what: &str, done: impl Fn(&Self) -> bool) {
        let end = Instant::now() + LIMIT;
        while !done(self) {
            let left = end.checked_duration_since(Instant::now());
            let left = left.unwrap_or_else(|| panic!("timeout: {what}"));
            self.events
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("timeout: {what}"));
        }
    }
    fn wait_equal(&self, other: &Self, group: GroupId) {
        // Either side may be the one that still has to catch up.
        let end = Instant::now() + LIMIT;
        while self.digest(group) != other.digest(group) {
            assert!(Instant::now() < end, "timeout: equal");
            let _ = self.events.recv_timeout(Duration::from_millis(20));
        }
    }
    fn quic(&self) -> Multiaddr {
        self.with("quic")
    }
    fn with(&self, transport: &str) -> Multiaddr {
        self.addresses
            .iter()
            .find(|a| a.to_string().contains(transport))
            .unwrap()
            .clone()
    }
}

fn joined(n: u8) -> Device {
    let mut dev = Device::new(splitp2p_core::crypto::KeyPair::from_seed([n; 32]), "N");
    dev.join(&invite());
    dev
}

#[test]
fn both_transports_work() {
    let g = scope().id;
    for transport in ["quic", "tcp"] {
        let (a, b) = (start(joined(1), 1), start(joined(2), 2));
        b.node.dial(a.with(transport));
        a.wait_equal(&b, g);
        // Pushed over the open connection.
        a.call(move |c| {
            let key = alice();
            let record = c
                .store
                .create(g, &key, NewRecord::Expense(expense()), CREATED)
                .unwrap();
            c.created(g, &record);
        });
        b.wait("push", |b| {
            b.call(move |c| c.store.state(g).unwrap().timeline().len()) == 1
        });
        assert_eq!(a.digest(g), b.digest(g), "{transport}");
    }
}

/// Acceptance: 20,000 records are caught up completely.
#[test]
fn catches_up_20_000_records() {
    let g = scope().id;
    let mut dev = joined(1);
    let signer = mallory();
    let list: Vec<_> = (0..20_000u32)
        .map(|i| {
            let mut id = [1; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            signed(&signer, RecordId(id), 1, DraftContent::Expense(expense())).to_envelope()
        })
        .collect();
    dev.receive(g, &list);
    let (a, b) = (start(dev, 1), start(joined(2), 2));
    let begin = Instant::now();
    b.node.dial(a.quic());
    a.wait_equal(&b, g);
    println!("20,000 records in {:?}", begin.elapsed());
    assert_eq!(
        b.call(move |c| c.store.state(g).unwrap().records().count()),
        20_002
    );
}

/// Acceptance: A and C are never connected.
#[test]
fn third_device_mediates() {
    let g = scope().id;
    let mut dev = joined(1);
    dev.create(g, NewRecord::Expense(expense()));
    let (a, b, c) = (start(dev, 1), start(joined(2), 2), start(joined(3), 3));
    a.node.dial(b.quic());
    c.node.dial(b.quic());
    c.wait_equal(&a, g);
    b.wait_equal(&a, g);
    c.call(move |ctx| {
        let record = ctx
            .store
            .create(g, &carol(), NewRecord::Expense(expense()), CREATED)
            .unwrap();
        ctx.created(g, &record);
    });
    a.wait("record of C", |a| {
        a.call(move |x| x.store.state(g).unwrap().timeline().len()) == 2
    });
    let peers = |r: &Running| r.call(move |x| x.status(g).peers.len());
    assert_eq!((peers(&a), peers(&b), peers(&c)), (1, 2, 1));
}

/// After a restart under the same address the connection comes back.
#[test]
fn reconnects_after_a_restart() {
    let g = scope().id;
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("a.db");
    let mut dev = Device::with_store(alice(), "A", Store::open(&path).unwrap());
    dev.join(&invite());
    let a = start(dev, 1);
    let b = start(joined(2), 2);
    b.node.dial(a.with("tcp"));
    a.wait_equal(&b, g);
    let port: u16 = a
        .with("tcp")
        .iter()
        .find_map(|p| match p {
            libp2p::multiaddr::Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .unwrap();
    drop(a);
    b.wait("gone", |b| b.call(move |c| c.status(g).peers.is_empty()));

    let mut dev = Device {
        key: alice(),
        store: Store::open(&path).unwrap(),
    };
    dev.create(g, NewRecord::Expense(expense()));
    let a = start_with(
        dev,
        NetConfig {
            port,
            ..config(1, false)
        },
    );
    a.wait_equal(&b, g);
}

/// Another program writes into the database of a running node.
#[test]
fn notices_other_processes() {
    let g = scope().id;
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("a.db");
    let mut dev = Device::with_store(alice(), "A", Store::open(&path).unwrap());
    dev.join(&invite());
    let (a, b) = (start(dev, 1), start(joined(2), 2));
    b.node.dial(a.quic());
    a.wait_equal(&b, g);
    let mut other = Device {
        key: alice(),
        store: Store::open(&path).unwrap(),
    };
    other.create(g, NewRecord::Expense(expense()));
    b.wait("change", |b| {
        b.call(move |c| c.store.state(g).unwrap().timeline().len()) == 1
    });
    other.store.delete_group(g).unwrap();
    a.wait("group gone", |a| a.call(move |c| c.store.state(g).is_err()));
}

/// Takes 30 seconds, the time a device has to show a common group.
#[test]
fn strangers_are_disconnected() {
    let g = scope().id;
    let (a, b) = (start(joined(1), 1), start(joined(2), 2));
    b.node.dial(a.quic());
    a.wait_equal(&b, g);
    a.call(move |c| {
        c.store.delete_group(g).unwrap();
        c.groups_changed();
    });
    b.wait("connection closed", |b| {
        b.call(move |c| c.status(g).peers.is_empty())
    });
}

/// Announces a length and then sends single bytes, to hold a place.
#[derive(Clone, Default)]
struct Trickling;

impl libp2p::request_response::Codec for Trickling {
    type Protocol = libp2p::StreamProtocol;
    type Request = u32;
    type Response = ();

    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        _: &mut T,
    ) -> io::Result<u32> {
        Err(io::ErrorKind::Unsupported.into())
    }
    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        _: &mut T,
    ) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        len: u32,
    ) -> io::Result<()> {
        io.write_all(&len.to_be_bytes()).await?;
        // Fails as soon as the other side has closed the stream.
        for _ in 0..len {
            io.write_all(b"x").await?;
            io.flush().await?;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(())
    }
    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        _: &mut T,
        (): (),
    ) -> io::Result<()> {
        Ok(())
    }
}

type Stranger = libp2p::Swarm<request_response::Behaviour<Trickling>>;

fn stranger() -> Stranger {
    let protocol = libp2p::StreamProtocol::new("/splitp2p/sync/2");
    let protocols = [(protocol, request_response::ProtocolSupport::Full)];
    let behaviour = request_response::Behaviour::new(protocols, Default::default());
    libp2p::SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_quic()
        .with_behaviour(|_| behaviour)
        .unwrap()
        .build()
}

/// The next `count` requests that the node refuses.
async fn refused(swarm: &mut Stranger, count: usize) -> Vec<request_response::OutboundRequestId> {
    let mut ids = Vec::new();
    while ids.len() < count {
        let event = tokio::time::timeout(LIMIT, swarm.select_next_some());
        if let SwarmEvent::Behaviour(request_response::Event::OutboundFailure {
            request_id, ..
        }) = event.await.unwrap()
        {
            ids.push(request_id);
        }
    }
    ids
}

/// Section 7.5: before a greeting only small messages and four at a time.
#[test]
fn strangers_get_little_room() {
    let g = scope().id;
    let mut dev = joined(1);
    dev.create(g, NewRecord::Expense(expense()));
    let (a, b) = (start(dev, 1), start(joined(2), 2));
    let address = a.quic();
    let (peer, _) = parse_address(&address.to_string()).unwrap();
    let runtime = runtime();
    let _guard = runtime.enter();
    let mut swarm = stranger();
    swarm.add_peer_address(peer, address.clone());
    let send = |swarm: &mut Stranger, len| swarm.behaviour_mut().send_request(&peer, len);

    let largest = send(&mut swarm, 64 * 1024);
    let too_large = send(&mut swarm, 64 * 1024 + 1);
    let first = runtime.block_on(refused(&mut swarm, 1));
    assert_eq!(first, [too_large]);
    let more: Vec<_> = (0..5).map(|_| send(&mut swarm, 1_000)).collect();
    // Together with the first one, four of them are still being read.
    let two = runtime.block_on(refused(&mut swarm, 2));
    assert!(two.iter().all(|id| more.contains(id)));
    assert!(swarm.behaviour().is_pending_outbound(&peer, &largest));

    // Meanwhile a device of the group is not affected.
    b.node.dial(address);
    b.wait_equal(&a, g);
}

#[test]
fn addresses() {
    let peer = PeerId::random();
    let good = format!("/ip4/192.168.1.2/tcp/4001/p2p/{peer}");
    assert!(parse_address(&good).is_ok());
    assert!(parse_address(&format!(" {good}\n")).is_ok());
    let without = parse_address("/ip4/192.168.1.2/tcp/4001");
    assert!(matches!(without, Err(AddressError::WithoutPeer)));
    assert!(matches!(
        parse_address("192.168.1.2:4001"),
        Err(AddressError::Malformed)
    ));
    assert!(matches!(
        parse_address(&format!("/p2p/{peer}")),
        Err(AddressError::Malformed)
    ));
}

/// Needs a network with multicast, so it only runs by hand:
/// `cargo test -p splitp2p-net --test nodes -- --ignored`
#[test]
#[ignore = "needs multicast in the local network"]
fn finds_devices_by_mdns() {
    let g = scope().id;
    let a = start_with(joined(1), config(1, true));
    let b = start_with(joined(2), config(2, true));
    let synced = |e: &NodeEvent| matches!(e, NodeEvent::Sync(SyncEvent::Synced { .. }));
    let end = Instant::now() + LIMIT;
    while !synced(&a.events.recv_timeout(end - Instant::now()).unwrap()) {}
    a.wait_equal(&b, g);
}
