//! Storage in SQLite (section 9) and merging (section 5.3).
//!
//! Every write compares and stores in one transaction. The state in memory
//! follows only after the commit, so a failure changes neither.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Row, Transaction, TransactionBehavior, params,
};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{Currency, GroupKeys, GroupSecret, Signer};
use crate::ids::{GroupId, Hash, Hash8, MemberKey, RecordId};
use crate::input::decimals;
use crate::invite::{Invite, InviteError};
use crate::record::{
    CommentBody, Content, Draft, DraftContent, Envelope, ExpenseBody, MemberBody, Record,
    SettlementBody, SignRecordError,
};
use crate::state::{GroupState, Member, RecordKey};
use crate::text::{clean, is_line};
use crate::validate::{MAX_MEMBER_NAME, MAX_REV, ValidationError, check_signed, validate};

const SCHEMA: &str = include_str!("schema.sql");
const SCHEMA_VERSION: i64 = 1;
/// Protects against overload; not part of validation (section 5.6).
const MAX_RECORDS: usize = 50_000;
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("cannot access the database file: {0}")]
    Io(#[from] std::io::Error),
    #[error("the database has version {found}, this app supports up to {supported}")]
    TooNew { found: i64, supported: i64 },
    #[error("the file is not a SplitP2P database")]
    ForeignDatabase,
    #[error("there is no profile yet")]
    NoProfile,
    #[error("there already is a profile")]
    ProfileExists,
    #[error("the database belongs to an observer and cannot have a profile")]
    ObserverDatabase,
    #[error("this version does not know the currency")]
    UnknownCurrency,
    #[error("the name must have 1 to {MAX_MEMBER_NAME} characters")]
    InvalidName,
    #[error("the signing key does not belong to the profile")]
    SignerMismatch,
    #[error("unknown group")]
    UnknownGroup,
    #[error("unknown record")]
    UnknownRecord,
    #[error("there already is a record with this id")]
    RecordExists,
    #[error("only the author can change a record")]
    NotAuthor,
    #[error("the record is deleted")]
    Deleted,
    #[error("a record cannot change its kind")]
    WrongKind,
    #[error("the group is full")]
    GroupFull,
    #[error("the record cannot be changed any more")]
    RevisionsExhausted,
    #[error(transparent)]
    Sign(#[from] SignRecordError),
    #[error(transparent)]
    Invite(#[from] InviteError),
    #[error("the operating system provides no random numbers")]
    Random(#[from] getrandom::Error),
}

type Result<T> = std::result::Result<T, StoreError>;

/// What became of a received record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeOutcome {
    New,
    Replaced {
        /// An own record with other content was replaced. The app tells the
        /// user and does not write the old version again.
        displaced_own: bool,
    },
    /// Exactly this version is already stored.
    Known,
    /// A version that wins is already stored.
    Stale,
    Rejected(ValidationError),
    /// The record is valid, but there is no room for it.
    GroupFull,
}

/// The person using this device. Never transmitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub key: MemberKey,
    pub name: String,
}

/// Local data of a group, from the invitation.
#[derive(Debug, Clone)]
pub struct GroupInfo {
    secret: GroupSecret,
    keys: GroupKeys,
    name: String,
    servers: Vec<String>,
    created_at: i64,
}

impl GroupInfo {
    pub fn id(&self) -> GroupId {
        self.keys.scope().id
    }
    pub fn currency(&self) -> Currency {
        self.keys.scope().currency
    }
    pub fn keys(&self) -> &GroupKeys {
        &self.keys
    }
    /// Only local; other members may use another name.
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn servers(&self) -> &[String] {
        &self.servers
    }
    pub fn created_at(&self) -> i64 {
        self.created_at
    }
    pub fn invite(&self) -> std::result::Result<Invite, InviteError> {
        let (secret, servers) = (self.secret.clone(), self.servers.clone());
        Invite::new(secret, self.currency(), &self.name, servers)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Joined {
    pub id: GroupId,
    /// `false` if the group was already there and is only opened.
    pub created: bool,
}

/// Content of a new own record.
#[derive(Debug, Clone)]
pub enum NewRecord {
    Expense(ExpenseBody),
    Settlement(SettlementBody),
    /// The position in the thread is assigned by the store.
    Comment {
        target: RecordKey,
        text: String,
    },
}

/// New content of an own record of the same kind.
#[derive(Debug, Clone)]
pub enum Change {
    Expense(ExpenseBody),
    Settlement(SettlementBody),
    Comment { text: String },
}

#[derive(Debug)]
struct Group {
    info: GroupInfo,
    state: GroupState,
}

/// Mirror of what is committed.
#[derive(Debug)]
struct Memory {
    /// Changes when another connection commits.
    data_version: i64,
    /// Loaded again since the last [`Store::refresh`].
    reloaded: bool,
    profile: Option<Profile>,
    groups: BTreeMap<GroupId, Group>,
}

pub struct Store {
    db: Connection,
    memory: Memory,
    max_records: usize,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("groups", &self.memory.groups.keys())
            .finish_non_exhaustive()
    }
}

// --- Opening ---

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        // The normal connection below may already write, for example when it
        // recovers the log. So look first without the right to change.
        if path.metadata().is_ok_and(|m| m.len() > 0) {
            let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            let db = Connection::open_with_flags(path, flags)?;
            db.busy_timeout(BUSY_TIMEOUT)?;
            check_version(&db)?;
        }
        make_private(path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        Self::init(Connection::open_with_flags(path, flags)?)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut db: Connection) -> Result<Self> {
        db.busy_timeout(BUSY_TIMEOUT)?;
        // Each of these answers with a row. Only the first one is permanent.
        for pragma in ["journal_mode = WAL", "secure_delete = ON"] {
            db.query_row(&format!("PRAGMA {pragma}"), [], |_| Ok(()))?;
        }
        db.pragma_update(None, "foreign_keys", true)?;

        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if check_version(&tx)? == 0 {
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        let memory = Memory::load(&tx)?;
        tx.commit()?;
        Ok(Self {
            db,
            memory,
            max_records: MAX_RECORDS,
        })
    }
}

/// Returns 0 for an empty database.
fn check_version(db: &Connection) -> Result<i64> {
    let found = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if !(0..=SCHEMA_VERSION).contains(&found) {
        return Err(StoreError::TooNew {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    let tables: i64 = db.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))?;
    if found == 0 && tables > 0 {
        return Err(StoreError::ForeignDatabase);
    }
    Ok(found)
}

/// Creates the file if needed and lets only its owner access it. SQLite
/// gives new log files the permissions of the database.
#[cfg(unix)]
fn make_private(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    for suffix in ["", "-wal", "-shm"] {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        let file = std::path::PathBuf::from(file);
        match file.metadata() {
            Ok(meta) if meta.permissions().mode() & 0o777 != 0o600 => {
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// On Windows the data directory in the user's profile is private.
#[cfg(not(unix))]
fn make_private(path: &Path) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true).open(path).map(|_| ())
}

// --- Loading ---

impl Memory {
    fn load(tx: &Transaction<'_>) -> Result<Self> {
        let profile = tx
            .query_row("SELECT public_key, name FROM profile", [], |r| {
                Ok(Profile {
                    key: MemberKey(r.get(0)?),
                    name: r.get(1)?,
                })
            })
            .optional()?;
        let ids: Vec<Vec<u8>> = tx
            .prepare("SELECT group_id FROM groups")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut groups = BTreeMap::new();
        for id in ids {
            let group = match <[u8; 16]>::try_from(id) {
                Ok(id) => Group::load(tx, GroupId(id))?,
                Err(_) => None,
            };
            match group {
                Some(group) => {
                    groups.insert(group.info.id(), group);
                }
                None => tracing::error!("a stored group is damaged; join it again to repair it"),
            }
        }
        Ok(Self {
            data_version: data_version(tx)?,
            reloaded: false,
            profile,
            groups,
        })
    }

    fn group(&self, id: GroupId) -> Result<&Group> {
        self.groups.get(&id).ok_or(StoreError::UnknownGroup)
    }

    /// Groups without a profile: this device only passes records on.
    fn is_observer(&self) -> bool {
        self.profile.is_none() && !self.groups.is_empty()
    }

    /// The own key, if `signer` may write in its name (section 4.1).
    fn own_key(&self, signer: &dyn Signer) -> Result<MemberKey> {
        let profile = self.profile.as_ref().ok_or(StoreError::NoProfile)?;
        if profile.key.0 != signer.public_key() {
            return Err(StoreError::SignerMismatch);
        }
        Ok(profile.key)
    }
}

fn data_version(db: &Connection) -> rusqlite::Result<i64> {
    db.pragma_query_value(None, "data_version", |r| r.get(0))
}

/// Starts a write. If another process changed the database, the state is
/// loaded again first, so revisions are compared with what is stored.
fn begin<'c>(db: &'c mut Connection, memory: &mut Memory) -> Result<Transaction<'c>> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if data_version(&tx)? != memory.data_version {
        check_version(&tx)?;
        *memory = Memory::load(&tx)?;
        memory.reloaded = true;
    }
    Ok(tx)
}

impl Group {
    /// `None` if the entry in `groups` is damaged.
    fn load(tx: &Transaction<'_>, id: GroupId) -> Result<Option<Self>> {
        let query = "SELECT secret, currency, name, servers, created_at
                     FROM groups WHERE group_id = ?1";
        let info = tx.query_row(query, [id.0], |r| {
            let secret = Zeroizing::new(r.get::<_, Vec<u8>>(0)?);
            let secret = <[u8; 32]>::try_from(secret.as_slice()).ok();
            let currency = Currency::parse(&r.get::<_, String>(1)?).ok();
            let (name, servers, created_at) = (r.get(2)?, r.get::<_, String>(3)?, r.get(4)?);
            Ok(secret.zip(currency).map(|(secret, currency)| {
                let secret = GroupSecret::from_bytes(secret);
                GroupInfo {
                    keys: GroupKeys::derive(&secret, currency),
                    secret,
                    name,
                    servers: servers.lines().map(str::to_owned).collect(),
                    created_at,
                }
            }))
        })?;
        let Some(info) = info.filter(|info| info.id() == id) else {
            return Ok(None);
        };

        let mut state = GroupState::default();
        let mut statement = tx.prepare(
            "SELECT author, id, kind, rev, deleted, row_hash, payload, sig
             FROM records WHERE group_id = ?1",
        )?;
        let mut rows = statement.query([id.0])?;
        while let Some(row) = rows.next()? {
            let stored = StoredRecord::read(row)?;
            let (key, rev) = (stored.key(), stored.rev);
            match stored.check(&info) {
                Some(record) => state.insert(record),
                None => {
                    tracing::warn!(group = %id, ?key, "a stored record is damaged");
                    state.insert_damaged(key, rev);
                }
            }
        }

        // Damage may have removed a member or hit the derived table itself.
        if !stored_members(tx, id)?.is_some_and(|stored| stored.into_iter().eq(state.members())) {
            tracing::warn!(group = %id, "rebuilding the member table");
            rebuild_members(tx, id, &state)?;
        }
        Ok(Some(Self { info, state }))
    }
}

/// A row of `records` that has not been checked.
struct StoredRecord {
    author: Vec<u8>,
    id: Vec<u8>,
    kind: i64,
    rev: i64,
    deleted: i64,
    row_hash: Vec<u8>,
    payload: Vec<u8>,
    sig: Vec<u8>,
}

impl StoredRecord {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            author: row.get(0)?,
            id: row.get(1)?,
            kind: row.get(2)?,
            rev: row.get(3)?,
            deleted: row.get(4)?,
            row_hash: row.get(5)?,
            payload: row.get(6)?,
            sig: row.get(7)?,
        })
    }

    fn key(&self) -> Option<RecordKey> {
        let author = self.author.as_slice().try_into().ok()?;
        let id = self.id.as_slice().try_into().ok()?;
        Some((MemberKey(author), RecordId(id)))
    }

    /// Everything but the signature, which was checked on receipt. The row
    /// hash shows whether author, signature and payload are still the same.
    fn check(self, info: &GroupInfo) -> Option<Record> {
        let (author, id) = self.key()?;
        if row_hash(&author, &id, &self.sig, &self.payload).0[..] != self.row_hash {
            return None;
        }
        let envelope = Envelope {
            author,
            sig: self.sig.try_into().ok()?,
            payload: self.payload,
        };
        let record = check_signed(envelope, &info.keys.scope()).ok()?;
        let columns_match = record.id() == id
            && i64::from(record.kind()) == self.kind
            && i64::try_from(record.rev()) == Ok(self.rev)
            && i64::from(record.is_deleted()) == self.deleted;
        columns_match.then_some(record)
    }
}

/// Notices damage to the columns that the payload does not cover.
fn row_hash(author: &MemberKey, id: &RecordId, sig: &[u8], payload: &[u8]) -> Hash {
    Hash::of_parts(&[&author.0, &id.0, sig, payload])
}

/// `None` if a key in the table is damaged.
fn stored_members(db: &Connection, id: GroupId) -> Result<Option<Vec<Member>>> {
    let mut statement = db.prepare(
        "SELECT public_key, name, joined_at FROM group_members
         WHERE group_id = ?1 ORDER BY public_key",
    )?;
    let rows = statement.query_map([id.0], |r| {
        Ok((r.get::<_, Vec<u8>>(0)?, r.get(1)?, r.get(2)?))
    })?;
    let mut members = Vec::new();
    for row in rows {
        let (key, name, joined_at) = row?;
        let Ok(key) = key.try_into() else {
            return Ok(None);
        };
        members.push(Member {
            key: MemberKey(key),
            name,
            joined_at,
        });
    }
    Ok(Some(members))
}

fn write_member(tx: &Transaction<'_>, id: GroupId, member: &Member) -> Result<()> {
    tx.prepare_cached(
        "INSERT INTO group_members (group_id, public_key, name, joined_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT DO UPDATE SET name = excluded.name, joined_at = excluded.joined_at",
    )?
    .execute(params![id.0, member.key.0, member.name, member.joined_at])?;
    Ok(())
}

fn rebuild_members(tx: &Transaction<'_>, id: GroupId, state: &GroupState) -> Result<()> {
    tx.execute("DELETE FROM group_members WHERE group_id = ?1", [id.0])?;
    state.members().try_for_each(|m| write_member(tx, id, &m))
}

// --- Merging ---

/// Records of one group that are written but not yet committed.
struct Batch<'a> {
    tx: &'a Transaction<'a>,
    group: &'a Group,
    own: Option<MemberKey>,
    max_records: usize,
    now: i64,
    staged: BTreeMap<RecordKey, Record>,
    new_rows: usize,
}

impl<'a> Batch<'a> {
    fn new(tx: &'a Transaction<'a>, group: &'a Group, own: Option<MemberKey>, now: i64) -> Self {
        Self {
            tx,
            group,
            own,
            max_records: MAX_RECORDS,
            now,
            staged: BTreeMap::new(),
            new_rows: 0,
        }
    }

    /// The larger pair of revision and payload hash wins. Clocks, the order
    /// of arrival and the sending peer do not matter.
    fn merge(&mut self, record: Record) -> Result<MergeOutcome> {
        let key = (record.author(), record.id());
        let current = self.staged.get(&key).or_else(|| self.group.state.get(key));
        let outcome = if let Some(current) = current {
            let version = |r: &Record| (r.rev(), r.payload_hash());
            if version(&record) == version(current) {
                return Ok(MergeOutcome::Known);
            }
            if record.rev() == current.rev() {
                tracing::warn!(author = %key.0, id = %key.1, rev = record.rev(),
                    "two versions with the same revision; is the identity used twice?");
            }
            if version(&record) < version(current) {
                return Ok(MergeOutcome::Stale);
            }
            MergeOutcome::Replaced {
                displaced_own: self.own == Some(key.0) && !record.same_content(current),
            }
        } else if self.group.state.damaged_rev(key).is_some() {
            // Any valid version is better than a damaged one.
            MergeOutcome::Replaced {
                displaced_own: false,
            }
        } else if self.group.state.rows() + self.new_rows >= self.max_records {
            return Ok(MergeOutcome::GroupFull);
        } else {
            self.new_rows += 1;
            MergeOutcome::New
        };
        self.write(&record)?;
        self.staged.insert(key, record);
        Ok(outcome)
    }

    fn write(&self, record: &Record) -> Result<()> {
        let group = record.group();
        self.tx
            .prepare_cached(
                "INSERT INTO records (group_id, author, id, kind, rev, deleted,
                                      row_hash, payload, sig, received_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT DO UPDATE SET kind = excluded.kind, rev = excluded.rev,
                     deleted = excluded.deleted, row_hash = excluded.row_hash,
                     payload = excluded.payload, sig = excluded.sig,
                     received_at = excluded.received_at",
            )?
            .execute(params![
                group.0,
                record.author().0,
                record.id().0,
                record.kind(),
                // Validation keeps revisions below 2^63.
                record.rev() as i64,
                record.is_deleted(),
                row_hash(
                    &record.author(),
                    &record.id(),
                    record.sig(),
                    record.payload()
                )
                .0,
                record.payload(),
                record.sig(),
                self.now,
            ])?;
        // A member record always stays one, because only it has the zero id.
        match Member::of(record) {
            Some(member) => write_member(self.tx, group, &member),
            None => Ok(()),
        }
    }
}

impl Store {
    /// Checks and merges encoded envelopes in one transaction. The result
    /// has one entry per envelope.
    pub fn receive<E: AsRef<[u8]>>(
        &mut self,
        id: GroupId,
        envelopes: &[E],
        now: i64,
    ) -> Result<Vec<MergeOutcome>> {
        let tx = begin(&mut self.db, &mut self.memory)?;
        let own = self.memory.profile.as_ref().map(|p| p.key);
        let group = self.memory.group(id)?;
        let mut batch = Batch::new(&tx, group, own, now);
        batch.max_records = self.max_records;
        let scope = group.info.keys.scope();
        let mut outcomes = Vec::with_capacity(envelopes.len());
        for envelope in envelopes {
            outcomes.push(match validate(envelope.as_ref(), &scope) {
                Ok(record) => batch.merge(record)?,
                Err(error) => MergeOutcome::Rejected(error),
            });
        }
        let staged = batch.staged;
        tx.commit()?;
        self.apply(id, staged);
        Ok(outcomes)
    }

    /// Called only after a successful commit.
    fn apply(&mut self, id: GroupId, staged: BTreeMap<RecordKey, Record>) {
        if let Some(group) = self.memory.groups.get_mut(&id) {
            staged.into_values().for_each(|r| group.state.insert(r));
        }
    }

    /// Signs and stores one own record. `draft` sees the current state.
    fn write_own(
        &mut self,
        id: GroupId,
        signer: &dyn Signer,
        now: i64,
        draft: impl FnOnce(&GroupState, MemberKey) -> Result<Draft>,
    ) -> Result<Record> {
        let tx = begin(&mut self.db, &mut self.memory)?;
        let own = self.memory.own_key(signer)?;
        let group = self.memory.group(id)?;
        let draft = draft(&group.state, own)?;
        let record = Record::sign(signer, &group.info.keys.scope(), draft)?;
        let mut batch = Batch::new(&tx, group, Some(own), now);
        batch.max_records = self.max_records;
        if batch.merge(record.clone())? == MergeOutcome::GroupFull {
            return Err(StoreError::GroupFull);
        }
        let staged = batch.staged;
        tx.commit()?;
        self.apply(id, staged);
        Ok(record)
    }
}

// --- Own records ---

/// The own, not deleted record behind `key`.
fn own_record(state: &GroupState, own: MemberKey, key: RecordKey) -> Result<&Record> {
    if key.0 != own {
        return Err(StoreError::NotAuthor);
    }
    let record = state.get(key).ok_or(StoreError::UnknownRecord)?;
    if record.is_deleted() {
        return Err(StoreError::Deleted);
    }
    Ok(record)
}

/// The next revision; the creation time stays.
fn revise(record: &Record, now: i64, content: DraftContent) -> Result<Draft> {
    if record.rev() >= MAX_REV {
        return Err(StoreError::RevisionsExhausted);
    }
    Ok(Draft {
        id: record.id(),
        rev: record.rev() + 1,
        created_at: record.created_at(),
        updated_at: now,
        content,
    })
}

/// The next revision of the own member record, or the first one.
fn member_draft(state: &GroupState, own: MemberKey, name: &str, now: i64) -> Result<Draft> {
    let content = DraftContent::Member(MemberBody { name: name.into() });
    let key = (own, RecordId::MEMBER);
    if let Some(record) = state.get(key) {
        return revise(record, now, content);
    }
    // A damaged record still hints at the revision others may know.
    let damaged = state.damaged_rev(key).and_then(|r| u64::try_from(r).ok());
    let rev = damaged.filter(|r| *r < MAX_REV).map_or(1, |r| r + 1);
    Ok(Draft {
        id: RecordId::MEMBER,
        rev,
        created_at: now,
        updated_at: now,
        content,
    })
}

impl Store {
    pub fn create(
        &mut self,
        id: GroupId,
        signer: &dyn Signer,
        new: NewRecord,
        now: i64,
    ) -> Result<Record> {
        self.create_with_id(id, signer, RecordId::random()?, new, now)
    }

    /// Like [`Self::create`] for an id that is already in use elsewhere:
    /// it decides who pays spare units of a split (section 8.1).
    pub fn create_with_id(
        &mut self,
        id: GroupId,
        signer: &dyn Signer,
        record_id: RecordId,
        new: NewRecord,
        now: i64,
    ) -> Result<Record> {
        self.write_own(id, signer, now, |state, own| {
            if state.get((own, record_id)).is_some() {
                return Err(StoreError::RecordExists);
            }
            let content = match new {
                NewRecord::Expense(body) => DraftContent::Expense(body),
                NewRecord::Settlement(body) => DraftContent::Settlement(body),
                NewRecord::Comment { target, text } => DraftContent::Comment(CommentBody {
                    target_author: target.0,
                    target_id: target.1,
                    text,
                    order: state.next_comment_order(target),
                }),
            };
            Ok(Draft {
                id: record_id,
                rev: 1,
                created_at: now,
                updated_at: now,
                content,
            })
        })
    }

    pub fn change(
        &mut self,
        id: GroupId,
        signer: &dyn Signer,
        key: RecordKey,
        change: Change,
        now: i64,
    ) -> Result<Record> {
        self.write_own(id, signer, now, |state, own| {
            let record = own_record(state, own, key)?;
            let content = match (change, record.content()) {
                (Change::Expense(body), Content::Expense(_)) => DraftContent::Expense(body),
                (Change::Settlement(body), Content::Settlement(_)) => {
                    DraftContent::Settlement(body)
                }
                (Change::Comment { text }, Content::Comment(old)) => {
                    DraftContent::Comment(CommentBody {
                        text,
                        ..old.clone()
                    })
                }
                _ => return Err(StoreError::WrongKind),
            };
            revise(record, now, content)
        })
    }

    pub fn delete(
        &mut self,
        id: GroupId,
        signer: &dyn Signer,
        key: RecordKey,
        now: i64,
    ) -> Result<Record> {
        self.write_own(id, signer, now, |state, own| {
            let record = own_record(state, own, key)?;
            let kind = record.kind();
            revise(record, now, DraftContent::Tombstone { kind })
        })
    }

    /// Changes the own name in this group only.
    pub fn rename_member(
        &mut self,
        id: GroupId,
        signer: &dyn Signer,
        name: &str,
        now: i64,
    ) -> Result<Record> {
        self.write_own(id, signer, now, |state, own| {
            member_draft(state, own, name, now)
        })
    }
}

// --- Profile and groups ---

fn insert_group(tx: &Transaction<'_>, id: GroupId, invite: &Invite, now: i64) -> Result<Group> {
    // Its amounts could be neither entered nor shown.
    if decimals(invite.currency()).is_none() {
        return Err(StoreError::UnknownCurrency);
    }
    // One address per line. An address with a line break is invalid.
    let servers = invite.servers().iter().map(String::as_str);
    let servers: Vec<_> = servers.filter(|s| !s.contains(['\r', '\n'])).collect();
    // A conflict means that the entry is damaged: repair it.
    tx.execute(
        "INSERT INTO groups (group_id, secret, currency, name, servers, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT DO UPDATE SET secret = excluded.secret, currency = excluded.currency",
        params![
            id.0,
            invite.secret().as_bytes(),
            invite.currency().as_str(),
            invite.name(),
            servers.join("\n"),
            now
        ],
    )?;
    Group::load(tx, id)?.ok_or(StoreError::UnknownGroup)
}

fn member_name(name: &str) -> Result<String> {
    let name = clean(name);
    if is_line(&name, MAX_MEMBER_NAME) {
        Ok(name)
    } else {
        Err(StoreError::InvalidName)
    }
}

impl Store {
    pub fn profile(&self) -> Option<&Profile> {
        self.memory.profile.as_ref()
    }

    pub fn create_profile(&mut self, signer: &dyn Signer, name: &str) -> Result<()> {
        let profile = Profile {
            key: MemberKey(signer.public_key()),
            name: member_name(name)?,
        };
        let tx = begin(&mut self.db, &mut self.memory)?;
        if self.memory.profile.is_some() {
            return Err(StoreError::ProfileExists);
        }
        if self.memory.is_observer() {
            return Err(StoreError::ObserverDatabase);
        }
        tx.execute(
            "INSERT INTO profile (id, public_key, name) VALUES (0, ?1, ?2)",
            params![profile.key.0, profile.name],
        )?;
        tx.commit()?;
        self.memory.profile = Some(profile);
        Ok(())
    }

    /// Used for groups joined later. Existing groups keep their name until
    /// [`Self::rename_member`] is called for them.
    pub fn set_profile_name(&mut self, name: &str) -> Result<()> {
        let name = member_name(name)?;
        let tx = begin(&mut self.db, &mut self.memory)?;
        let profile = self.memory.profile.as_mut().ok_or(StoreError::NoProfile)?;
        tx.execute("UPDATE profile SET name = ?1", [&name])?;
        tx.commit()?;
        profile.name = name;
        Ok(())
    }

    /// `false` means read-only: the key does not belong to the profile.
    pub fn can_sign(&self, signer: &dyn Signer) -> bool {
        self.memory.own_key(signer).is_ok()
    }

    /// The list of own groups, the one function on groups without a
    /// `GroupId` (section 6.4).
    pub fn groups(&self) -> impl Iterator<Item = &GroupInfo> {
        self.memory.groups.values().map(|g| &g.info)
    }

    pub fn info(&self, id: GroupId) -> Result<&GroupInfo> {
        Ok(&self.memory.group(id)?.info)
    }

    pub fn state(&self, id: GroupId) -> Result<&GroupState> {
        Ok(&self.memory.group(id)?.state)
    }

    /// Loads changes made by another process. Returns whether there were
    /// any since the last call. Needs no lock if there were none.
    pub fn refresh(&mut self) -> Result<bool> {
        if data_version(&self.db)? != self.memory.data_version {
            begin(&mut self.db, &mut self.memory)?.commit()?;
        }
        // Any write may have loaded them already.
        Ok(std::mem::take(&mut self.memory.reloaded))
    }

    /// Whether this version should be requested from another device. In a
    /// full group only changes to known records are.
    pub fn wants(&self, id: GroupId, key: RecordKey, rev: u64, hash: Hash8) -> Result<bool> {
        let state = &self.memory.group(id)?.state;
        Ok(match state.get(key) {
            Some(record) => (rev, hash) > (record.rev(), record.payload_hash().short()),
            None => state.damaged_rev(key).is_some() || state.rows() < self.max_records,
        })
    }

    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        let query = "SELECT value FROM settings WHERE key = ?1";
        Ok(self.db.query_row(query, [key], |r| r.get(0)).optional()?)
    }

    pub fn set_setting(&mut self, key: &str, value: &str) -> Result<()> {
        self.db.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT DO UPDATE SET value = excluded.value",
            [key, value],
        )?;
        Ok(())
    }

    /// The database holds groups, but no profile (section 11.2).
    pub fn is_observer(&self) -> bool {
        self.memory.is_observer()
    }

    /// Adds the group without becoming a member.
    pub fn join_as_observer(&mut self, invite: &Invite, now: i64) -> Result<Joined> {
        let id = invite.group_id();
        let tx = begin(&mut self.db, &mut self.memory)?;
        if self.memory.profile.is_some() {
            return Err(StoreError::ProfileExists);
        }
        if self.memory.groups.contains_key(&id) {
            return Ok(Joined { id, created: false });
        }
        let group = insert_group(&tx, id, invite, now)?;
        tx.commit()?;
        self.memory.groups.insert(id, group);
        Ok(Joined { id, created: true })
    }

    pub fn create_group(
        &mut self,
        signer: &dyn Signer,
        name: &str,
        currency: Currency,
        servers: Vec<String>,
        now: i64,
    ) -> Result<GroupId> {
        let invite = Invite::new(GroupSecret::generate()?, currency, name, servers)?;
        Ok(self.join(signer, &invite, now)?.id)
    }

    /// Adds the group and the own member record in one transaction.
    pub fn join(&mut self, signer: &dyn Signer, invite: &Invite, now: i64) -> Result<Joined> {
        let id = invite.group_id();
        let tx = begin(&mut self.db, &mut self.memory)?;
        let own = self.memory.own_key(signer)?;
        if self.memory.groups.contains_key(&id) {
            return Ok(Joined { id, created: false });
        }
        let mut group = insert_group(&tx, id, invite, now)?;
        if group.state.get((own, RecordId::MEMBER)).is_none() {
            let name = self.memory.profile.as_ref().map_or("", |p| &p.name);
            let draft = member_draft(&group.state, own, name, now)?;
            let record = Record::sign(signer, &group.info.keys.scope(), draft)?;
            let mut batch = Batch::new(&tx, &group, Some(own), now);
            batch.max_records = self.max_records;
            batch.merge(record)?;
            let staged = batch.staged;
            staged.into_values().for_each(|r| group.state.insert(r));
        }
        tx.commit()?;
        self.memory.groups.insert(id, group);
        Ok(Joined { id, created: true })
    }

    /// Only local, other members do not see this name.
    pub fn set_group_name(&mut self, id: GroupId, name: &str) -> Result<()> {
        let tx = begin(&mut self.db, &mut self.memory)?;
        let group = self.memory.groups.get_mut(&id);
        let info = &mut group.ok_or(StoreError::UnknownGroup)?.info;
        // Same rules as in an invitation, where the name ends up.
        let secret = info.secret.clone();
        let checked = Invite::new(secret, info.currency(), name, vec![])?;
        let name = checked.name().to_owned();
        let update = "UPDATE groups SET name = ?2 WHERE group_id = ?1";
        tx.execute(update, params![id.0, name])?;
        tx.commit()?;
        info.name = name;
        Ok(())
    }

    /// Forgets the group on this device. Others do not notice.
    pub fn delete_group(&mut self, id: GroupId) -> Result<()> {
        let tx = begin(&mut self.db, &mut self.memory)?;
        self.memory.group(id)?;
        // All other tables follow by `ON DELETE CASCADE`.
        tx.execute("DELETE FROM groups WHERE group_id = ?1", [id.0])?;
        tx.commit()?;
        self.memory.groups.remove(&id);
        // `secure_delete` has zeroed the pages; the log still has old ones.
        let query = "PRAGMA wal_checkpoint(TRUNCATE)";
        match self.db.query_row(query, [], |r| r.get::<_, i64>(0)) {
            Ok(0) => {}
            // The group is gone either way, so this is no error.
            result => tracing::warn!(?result, "the log could not be emptied yet"),
        }
        Ok(())
    }

    /// The derived table `group_members`, sorted by key.
    pub fn stored_members(&self, id: GroupId) -> Result<Vec<Member>> {
        self.memory.group(id)?;
        Ok(stored_members(&self.db, id)?.unwrap_or_default())
    }

    /// Fills `group_members` again from the records.
    pub fn rebuild_members(&mut self, id: GroupId) -> Result<()> {
        let tx = begin(&mut self.db, &mut self.memory)?;
        rebuild_members(&tx, id, &self.memory.group(id)?.state)?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KeyPair;

    fn settlement(amount: u64) -> SettlementBody {
        use crate::record::Participant::Member;
        SettlementBody {
            from: Member(MemberKey([1; 32])),
            to: Member(MemberKey([2; 32])),
            amount,
            date: 0,
            original: None,
            note: None,
        }
    }

    fn foreign_key() -> MemberKey {
        MemberKey(KeyPair::from_seed([2; 32]).public_key())
    }

    /// At the limit nothing new is added, but known records still change.
    /// A small limit stands in for the 50,000 of the specification.
    #[test]
    fn full_group() {
        assert_eq!(MAX_RECORDS, 50_000);
        let key = KeyPair::from_seed([1; 32]);
        let mut store = Store::open_in_memory().unwrap();
        store.create_profile(&key, "Alice").unwrap();
        let eur = Currency::parse("EUR").unwrap();
        let id = store.create_group(&key, "x", eur, vec![], 0).unwrap();
        store.max_records = 3;
        let new = |amount| NewRecord::Settlement(settlement(amount));
        let mut foreign = Vec::new();
        for (n, rev) in [(1, 1), (2, 1), (1, 2)] {
            let draft = Draft {
                id: RecordId([n; 16]),
                rev,
                created_at: 0,
                updated_at: 0,
                content: DraftContent::Settlement(settlement(rev)),
            };
            let scope = store.info(id).unwrap().keys().scope();
            let by = KeyPair::from_seed([2; 32]);
            let record = Record::sign(&by, &scope, draft).unwrap();
            foreign.push(record.to_envelope());
        }
        // The member record counts too, so one own record still fits.
        let own = store.create(id, &key, new(5), 0).unwrap();
        // The third envelope changes the first and needs no room.
        let outcomes = store.receive(id, &foreign, 0).unwrap();
        let replaced = MergeOutcome::Replaced {
            displaced_own: false,
        };
        assert_eq!(
            outcomes,
            [MergeOutcome::New, MergeOutcome::GroupFull, replaced]
        );
        let refused = store.create(id, &key, new(6), 0);
        assert!(matches!(refused, Err(StoreError::GroupFull)));
        assert_eq!(store.state(id).unwrap().rows(), 3);
        // Requesting unknown records again and again would be pointless.
        let bob = foreign_key();
        let wants = |n| store.wants(id, (bob, RecordId([n; 16])), 9, Hash8([0; 8]));
        assert!(wants(1).unwrap());
        assert!(!wants(2).unwrap());

        let own = (own.author(), own.id());
        let change = Change::Settlement(settlement(7));
        store.change(id, &key, own, change, 0).unwrap();
        store.rename_member(id, &key, "Al", 0).unwrap();
        store.delete(id, &key, own, 0).unwrap();
        // Deleted records are kept and still need their place.
        let refused = store.create(id, &key, new(8), 0);
        assert!(matches!(refused, Err(StoreError::GroupFull)));
    }

    #[test]
    fn connection_settings() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(&dir.path().join("x.db")).unwrap();
        let get = |name: &str| -> String {
            let read = |r: &Row<'_>| r.get::<_, rusqlite::types::Value>(0);
            let value = store.db.pragma_query_value(None, name, read).unwrap();
            format!("{value:?}")
        };
        assert_eq!(get("journal_mode"), "Text(\"wal\")");
        assert_eq!(get("foreign_keys"), "Integer(1)");
        assert_eq!(get("secure_delete"), "Integer(1)");
        assert_eq!(get("user_version"), "Integer(1)");
    }
}
