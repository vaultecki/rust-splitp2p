//! What a user interface needs: commands in, events and snapshots out.
//!
//! All types here are simple and owned. Ids and keys are lowercase
//! hexadecimal strings, amounts are integers in the smallest unit of the
//! group currency. The database has its own thread; only [`Engine::run`] and
//! the snapshot functions wait for it, [`Engine::send`] never does.

mod commands;
mod error;
pub mod input;
mod keys;
mod snapshot;
mod types;

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use splitp2p_core::crypto::{KeyPair, Signer};
use splitp2p_core::invite::Invite;
use splitp2p_core::store::Store;
use splitp2p_net::node::{NetConfig, Node, NodeEvent, parse_address};
use splitp2p_net::sync::SyncEvent;

pub use error::Error;
pub use types::*;

const DATABASE: &str = "splitp2p.db";
const LOCK: &str = "serve.lock";
const PORT: &str = "port";

/// Called on a thread of the engine. It must return quickly and must not call
/// the engine.
pub type OnEvent = Box<dyn FnMut(Event) + Send>;

/// Shared with the thread of the database.
struct Shared {
    dir: PathBuf,
    /// Set once the profile has a usable key.
    signer: OnceLock<Arc<KeyPair>>,
    on_event: Mutex<OnEvent>,
}

impl Shared {
    fn emit(&self, event: Event) {
        let mut on_event = self.on_event.lock().unwrap_or_else(PoisonError::into_inner);
        on_event(event);
    }
}

/// One open data folder. Fields are dropped in this order.
pub struct Engine {
    node: Node,
    shared: Arc<Shared>,
    _runtime: tokio::runtime::Runtime,
    /// Held as long as the network runs.
    _lock: Option<File>,
}

impl Engine {
    /// Opens or creates the data folder. With `network` it also connects to
    /// other devices, which only one process per folder can do at a time.
    pub fn open(dir: &Path, network: Option<Network>, on_event: OnEvent) -> Result<Self, Error> {
        create_private_dir(dir)?;
        let lock = network.as_ref().map(|_| lock(dir)).transpose()?;
        let mut store = Store::open(&dir.join(DATABASE))?;
        let shared = Arc::new(Shared {
            dir: dir.to_owned(),
            signer: OnceLock::new(),
            on_event: Mutex::new(on_event),
        });
        if store.profile().is_some() {
            match keys::load(&dir.join(keys::IDENTITY)) {
                Ok(Some(key)) if store.can_sign(&key) => drop(shared.signer.set(Arc::new(key))),
                Ok(Some(_)) => tracing::warn!("the identity key belongs to another profile"),
                Ok(None) => tracing::warn!("the identity key is missing"),
                Err(error) => tracing::warn!("the identity key cannot be used: {error}"),
            }
        }
        let network = network
            .map(|network| {
                Ok::<_, Error>(NetConfig {
                    network_seed: *keys::load_or_create_seed(&dir.join(keys::NETWORK))?,
                    port: port(&mut store)?,
                    local_only: network.local_only,
                    mdns: network.mdns,
                })
            })
            .transpose()?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("splitp2p-net")
            .enable_all()
            .build()?;
        let signer = shared.signer.get().cloned().map(|s| s as Arc<dyn Signer>);
        let for_events = shared.clone();
        let node = Node::start(
            store,
            signer,
            network,
            runtime.handle(),
            Box::new(move |event| for_events.emit(event_of(event))),
        )?;
        Ok(Self {
            node,
            shared,
            _runtime: runtime,
            _lock: lock,
        })
    }

    /// Carries out a command and waits for the result.
    pub fn run(&self, command: Command) -> Result<Reply, Error> {
        let shared = self.shared.clone();
        self.node
            .call(move |context| commands::run(context, &shared, command))?
    }

    /// Carries out a command without waiting. [`Event::Finished`] with the
    /// same number brings the result.
    pub fn send(&self, request: u64, command: Command) {
        let shared = self.shared.clone();
        self.node.post(move |context| {
            let result = commands::run(context, &shared, command);
            shared.emit(Event::Finished { request, result });
        });
    }

    /// Connects to a device by its complete address and keeps trying.
    pub fn dial(&self, address: &str) -> Result<(), Error> {
        if self.node.peer_id().is_none() {
            return Err(Error::NoNetwork);
        }
        let (_, address) = parse_address(address)?;
        self.node.dial(address);
        Ok(())
    }

    pub fn overview(&self) -> Result<Overview, Error> {
        match self.run(Command::GetOverview)? {
            Reply::Overview(overview) => Ok(overview),
            _ => Err(Error::Internal),
        }
    }

    pub fn group(&self, id: &str) -> Result<GroupView, Error> {
        match self.run(Command::GetGroup { group: id.into() })? {
            Reply::View(view) => Ok(view),
            _ => Err(Error::Internal),
        }
    }

    /// Whoever gets this text can read everything in the group.
    pub fn invite(&self, group: &str) -> Result<Secret, Error> {
        let group = group.into();
        match self.run(Command::GetInvite { group })? {
            Reply::Invite(invite) => Ok(invite),
            _ => Err(Error::Internal),
        }
    }
}

/// What an invitation contains, to be shown before joining.
pub fn preview_invite(invite: &Secret) -> Result<InvitePreview, Error> {
    let invite = Invite::parse(&invite.0)?;
    Ok(InvitePreview {
        id: invite.group_id().to_string(),
        name: invite.name().to_owned(),
        currency: invite.currency().as_str().to_owned(),
        servers: invite.servers().to_vec(),
    })
}

/// The usual place for data on this system (section 9). `None` if the home
/// directory is unknown.
pub fn default_data_dir() -> Option<PathBuf> {
    use etcetera::BaseStrategy;
    let strategy = etcetera::base_strategy::choose_native_strategy().ok()?;
    Some(strategy.data_dir().join("splitp2p"))
}

fn event_of(event: NodeEvent) -> Event {
    match event {
        NodeEvent::Listening(address) => Event::Listening {
            address: address.to_string(),
        },
        NodeEvent::Refreshed => Event::Reloaded,
        NodeEvent::Sync(event) => match event {
            SyncEvent::Changed { group } => Event::GroupChanged {
                group: group.to_string(),
            },
            SyncEvent::Synced { group, .. } => Event::Synced {
                group: group.to_string(),
            },
            SyncEvent::Peers { group } => Event::PeersChanged {
                group: group.to_string(),
            },
            SyncEvent::GroupFull { group } => Event::GroupFull {
                group: group.to_string(),
            },
            SyncEvent::OwnReplaced { group, key } => Event::OwnReplaced {
                group: group.to_string(),
                record: key.into(),
            },
        },
    }
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

fn lock(dir: &Path) -> Result<File, Error> {
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).write(true);
    let file = options.open(dir.join(LOCK))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(Error::AlreadyRunning),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

/// Random at the first start, then always the same (section 7.1).
fn port(store: &mut Store) -> Result<u16, Error> {
    let saved = store.setting(PORT)?.and_then(|p| p.parse().ok());
    if let Some(port) = saved.filter(|p| *p != 0) {
        return Ok(port);
    }
    let mut bytes = [0; 2];
    getrandom::fill(&mut bytes).map_err(|_| Error::Internal)?;
    // Above the well-known ports and below those the system hands out.
    let port = 10_000 + u16::from_ne_bytes(bytes) % 22_000;
    store.set_setting(PORT, &port.to_string())?;
    Ok(port)
}
