//! Limits for received messages (section 7.5).
//!
//! `request_response` does not tell its codec who sent a message. [`Gated`]
//! wraps the behaviour and gives the codec of each connection the [`Gate`]
//! of its peer.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll};

use libp2p::core::Endpoint;
use libp2p::core::transport::PortUse;
use libp2p::request_response::{Behaviour, OutboundRequestId, ResponseChannel};
use libp2p::swarm::{
    ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
    THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::codec::Framed;

pub(crate) const MAX_MESSAGE: usize = 4 * 1024 * 1024;
/// For peers without a valid greeting.
const MAX_EARLY_MESSAGE: usize = 64 * 1024;
const MAX_EARLY_REQUESTS: usize = 4;
/// All messages that are received but not processed. Strangers cannot use it
/// up: 128 connections with 4 messages of 64 KiB need half of it.
const MAX_UNPROCESSED: usize = 64 * 1024 * 1024;

/// What one peer may send, shared by all its connections. Closed at first.
#[derive(Debug, Default)]
pub(crate) struct Gate {
    greeted: AtomicBool,
    early: AtomicUsize,
}

impl Gate {
    fn is_open(&self) -> bool {
        self.greeted.load(Ordering::SeqCst)
    }

    pub(crate) fn open(&self) {
        self.greeted.store(true, Ordering::SeqCst);
    }

    /// Before reading a request. `None` means that nothing is counted.
    pub(crate) fn enter(self: &Arc<Self>) -> io::Result<Option<Place>> {
        if self.is_open() {
            return Ok(None);
        }
        // Counted first, so two requests cannot take the last place at once.
        let place = Place(self.clone());
        if self.early.fetch_add(1, Ordering::SeqCst) < MAX_EARLY_REQUESTS {
            Ok(Some(place))
        } else {
            Err(io::Error::other("too many requests before a greeting"))
        }
    }

    pub(crate) fn max_message(&self) -> usize {
        if self.is_open() {
            MAX_MESSAGE
        } else {
            MAX_EARLY_MESSAGE
        }
    }
}

/// One of the few requests at a time before a greeting.
#[derive(Debug)]
pub(crate) struct Place(Arc<Gate>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.early.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Memory for all unprocessed messages of the node.
#[derive(Debug, Clone)]
pub(crate) struct Budget(Arc<Semaphore>);

impl Budget {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Semaphore::new(MAX_UNPROCESSED)))
    }

    /// Waits until there is room. The stream has a time limit of its own.
    pub(crate) async fn reserve(&self, bytes: u32) -> io::Result<OwnedSemaphorePermit> {
        let permit = self.0.clone().acquire_many_owned(bytes).await;
        permit.map_err(io::Error::other)
    }
}

/// Hands the gate of a peer to the codec of a new connection.
#[derive(Debug, Clone, Default)]
pub(crate) struct Handover(Arc<Mutex<Option<Arc<Gate>>>>);

impl Handover {
    fn set(&self, gate: Option<Arc<Gate>>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = gate;
    }

    pub(crate) fn get(&self) -> Option<Arc<Gate>> {
        let gate = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        gate.clone()
    }
}

pub(crate) struct Gated {
    inner: Behaviour<Framed>,
    handover: Handover,
    /// Held by the connections, so a gate ends with the last one.
    gates: HashMap<PeerId, Weak<Gate>>,
}

impl Gated {
    pub(crate) fn new(new: impl FnOnce(Framed) -> Behaviour<Framed>) -> Self {
        let handover = Handover::default();
        Self {
            inner: new(Framed::new(handover.clone(), Budget::new())),
            handover,
            gates: HashMap::new(),
        }
    }

    /// The peer sent a valid greeting.
    pub(crate) fn open(&self, peer: &PeerId) {
        if let Some(gate) = self.gates.get(peer).and_then(Weak::upgrade) {
            gate.open();
        }
    }

    pub(crate) fn send_request(&mut self, peer: &PeerId, bytes: Vec<u8>) -> OutboundRequestId {
        self.inner.send_request(peer, bytes.into())
    }

    /// The connection may be gone already.
    pub(crate) fn send_response(
        &mut self,
        channel: ResponseChannel<crate::codec::Message>,
        bytes: Vec<u8>,
    ) {
        let _ = self.inner.send_response(channel, bytes.into());
    }

    /// Runs `connect`, which clones the codec, with the gate of `peer`.
    fn with_gate<R>(
        &mut self,
        peer: PeerId,
        connect: impl FnOnce(&mut Behaviour<Framed>) -> R,
    ) -> R {
        let known = self.gates.get(&peer).and_then(Weak::upgrade);
        let gate = known.unwrap_or_else(|| {
            self.gates.retain(|_, gate| gate.strong_count() > 0);
            let gate = Arc::default();
            self.gates.insert(peer, Arc::downgrade(&gate));
            gate
        });
        self.handover.set(Some(gate));
        let result = connect(&mut self.inner);
        self.handover.set(None);
        result
    }
}

impl NetworkBehaviour for Gated {
    type ConnectionHandler = <Behaviour<Framed> as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = <Behaviour<Framed> as NetworkBehaviour>::ToSwarm;

    fn handle_pending_inbound_connection(
        &mut self,
        id: ConnectionId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.inner
            .handle_pending_inbound_connection(id, local, remote)
    }

    fn handle_established_inbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.with_gate(peer, |inner| {
            inner.handle_established_inbound_connection(id, peer, local, remote)
        })
    }

    fn handle_pending_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: Option<PeerId>,
        addresses: &[Multiaddr],
        role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.inner
            .handle_pending_outbound_connection(id, peer, addresses, role)
    }

    fn handle_established_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        address: &Multiaddr,
        role: Endpoint,
        port: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.with_gate(peer, |inner| {
            inner.handle_established_outbound_connection(id, peer, address, role, port)
        })
    }

    fn on_swarm_event(&mut self, event: FromSwarm<'_>) {
        self.inner.on_swarm_event(event);
    }

    fn on_connection_handler_event(
        &mut self,
        peer: PeerId,
        id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.inner.on_connection_handler_event(peer, id, event);
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        self.inner.poll(cx)
    }
}
