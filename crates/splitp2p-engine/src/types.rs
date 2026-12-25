//! Everything that crosses the border to a user interface.

use std::fmt;

/// How to reach other devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// Find devices in the local network.
    pub mdns: bool,
    /// Listen only on this computer, for tests.
    pub local_only: bool,
}

/// An invitation. It contains the group secret and never shows up in logs.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// Identifies a record within its group.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RecordRef {
    pub author: String,
    pub id: String,
}

// --- Input ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Creates the identity of this device.
    CreateProfile {
        name: String,
    },
    /// Also renames the own member in the given groups.
    SetProfileName {
        name: String,
        groups: Vec<String>,
    },
    CreateGroup {
        name: String,
        currency: String,
    },
    JoinGroup {
        invite: Secret,
    },
    /// Stores and spreads the group without becoming a member.
    ObserveGroup {
        invite: Secret,
    },
    /// The name on this device only.
    RenameGroup {
        group: String,
        name: String,
    },
    /// Removes the group from this device only.
    DeleteGroup {
        group: String,
    },
    /// The own name as all others in the group see it.
    RenameMember {
        group: String,
        name: String,
    },
    AddExpense {
        group: String,
        expense: ExpenseInput,
    },
    ChangeExpense {
        group: String,
        record: RecordRef,
        expense: ExpenseInput,
    },
    AddSettlement {
        group: String,
        settlement: SettlementInput,
    },
    ChangeSettlement {
        group: String,
        record: RecordRef,
        settlement: SettlementInput,
    },
    AddComment {
        group: String,
        target: RecordRef,
        text: String,
    },
    ChangeComment {
        group: String,
        record: RecordRef,
        text: String,
    },
    DeleteRecord {
        group: String,
        record: RecordRef,
    },
    GetOverview,
    GetGroup {
        group: String,
    },
    GetInvite {
        group: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpenseInput {
    pub title: String,
    pub amount: u64,
    pub payer: String,
    /// Days since 1970-01-01.
    pub date: i32,
    pub category: u8,
    pub split: Split,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementInput {
    pub from: String,
    pub to: String,
    pub amount: u64,
    pub date: i32,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitMode {
    Equal,
    Amounts,
    /// Basis points, 10,000 in total.
    Percent,
    Shares,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Split {
    pub mode: SplitMode,
    pub parts: Vec<Part>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub member: String,
    /// Depends on the mode; ignored for [`SplitMode::Equal`].
    pub value: u64,
}

impl Part {
    /// For an equal split.
    pub fn of(member: &str) -> Self {
        Self {
            member: member.to_owned(),
            value: 1,
        }
    }
}

// --- Output ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Done,
    Group {
        id: String,
        /// `false` if the group was already there.
        created: bool,
    },
    Record(RecordRef),
    Overview(Overview),
    View(GroupView),
    Invite(Secret),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Result of a command given to `Engine::send`.
    Finished {
        request: u64,
        result: Result<Reply, crate::Error>,
    },
    /// Complete address under which this device can be reached.
    Listening {
        address: String,
    },
    /// Another process changed something in this folder.
    Reloaded,
    /// The group was added, changed or deleted.
    GroupChanged {
        group: String,
    },
    /// Two devices found that they hold the same.
    Synced {
        group: String,
    },
    PeersChanged {
        group: String,
    },
    /// There is no room for more records: the group is incomplete.
    GroupFull {
        group: String,
    },
    /// An own record was replaced by a newer version from elsewhere.
    OwnReplaced {
        group: String,
        record: RecordRef,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overview {
    pub profile: Option<Profile>,
    /// The identity key fits the profile.
    pub writable: bool,
    pub observer: bool,
    pub groups: Vec<GroupSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub key: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSummary {
    pub id: String,
    pub name: String,
    pub currency: String,
    /// Balance of the profile. Positive means: gets money.
    pub own_balance: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvitePreview {
    pub id: String,
    pub name: String,
    pub currency: String,
    pub servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupView {
    pub id: String,
    pub name: String,
    pub currency: String,
    pub members: Vec<MemberView>,
    /// Expenses and settlements, newest first.
    pub entries: Vec<EntryView>,
    /// Also contains people whose member record is still missing.
    pub balances: Vec<BalanceView>,
    pub suggestions: Vec<Transfer>,
    /// Number of connected devices of the group.
    pub devices: u32,
    /// Unix milliseconds, in this session.
    pub last_sync: Option<i64>,
    /// Stored records that cannot be read.
    pub damaged: u32,
}

impl GroupView {
    /// The name to show for a key. Equal names get a piece of the key, unknown
    /// people consist of it.
    pub fn name_of(&self, key: &str) -> String {
        let short = key.get(..8).unwrap_or(key);
        let Some(member) = self.members.iter().find(|m| m.key == key) else {
            return short.to_owned();
        };
        let same = self.members.iter().filter(|m| m.name == member.name);
        if same.count() > 1 {
            format!("{} ({short})", member.name)
        } else {
            member.name.clone()
        }
    }

    pub fn own_balance(&self, key: &str) -> i64 {
        let balance = self.balances.iter().find(|b| b.member == key);
        balance.map_or(0, |b| b.amount)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberView {
    pub key: String,
    pub name: String,
    /// Unix milliseconds.
    pub joined_at: i64,
    pub online: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BalanceView {
    pub member: String,
    pub amount: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transfer {
    pub from: String,
    pub to: String,
    pub amount: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryView {
    pub record: RecordRef,
    /// Above 1 the record was edited, at `updated_at`.
    pub rev: u64,
    pub created_at: i64,
    pub updated_at: i64,
    /// Only own records can be changed.
    pub own: bool,
    pub content: EntryContent,
    pub comments: Vec<CommentView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryContent {
    Expense(ExpenseView),
    Settlement(SettlementInput),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpenseView {
    pub title: String,
    pub amount: u64,
    pub payer: String,
    pub date: i32,
    pub category: u8,
    /// As it was entered.
    pub split: Split,
    /// What everybody owes.
    pub shares: Vec<ShareView>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareView {
    pub member: String,
    pub amount: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommentView {
    pub record: RecordRef,
    pub rev: u64,
    pub created_at: i64,
    pub updated_at: i64,
    pub own: bool,
    pub text: String,
}
