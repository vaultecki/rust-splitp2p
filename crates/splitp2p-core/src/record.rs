//! Signed records (sections 5.1 to 5.5).

use minicbor::{Decode, Encode};
use thiserror::Error;

use crate::crypto::{SignError, Signer, sign_record};
use crate::ids::{GroupId, Hash, MemberKey, RecordId};
use crate::text::{clean, clean_file_name};
use crate::validate::{GroupScope, ValidationError, validate};
use crate::wire::{decode_exact, encode};

pub const FORMAT_VERSION: u8 = 2;

/// Values of [`RecordPayload::kind`]. Others are stored but not interpreted.
pub mod kind {
    pub const MEMBER: u16 = 1;
    pub const EXPENSE: u16 = 2;
    pub const SETTLEMENT: u16 = 3;
    pub const COMMENT: u16 = 4;
}

/// Wire format. Only [`validate`] turns it into a trusted [`Record`].
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Envelope {
    #[n(0)]
    pub author: MemberKey,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub sig: [u8; 64],
    /// An encoded [`RecordPayload`]. These signed bytes are never re-encoded.
    #[cbor(n(2), with = "minicbor::bytes")]
    pub payload: Vec<u8>,
}

impl Envelope {
    /// Author and payload hash of an encoded envelope, without any check.
    pub fn version_of(bytes: &[u8]) -> Option<(MemberKey, Hash)> {
        let envelope: Self = decode_exact(bytes).ok()?;
        Some((envelope.author, Hash::of(&envelope.payload)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct RecordPayload {
    #[n(0)]
    pub v: u8,
    #[n(1)]
    pub group: GroupId,
    #[n(2)]
    pub kind: u16,
    #[n(3)]
    pub id: RecordId,
    /// Starts at 1.
    #[n(4)]
    pub rev: u64,
    /// Unix milliseconds, for display only.
    #[n(5)]
    pub updated_at: i64,
    #[n(6)]
    pub deleted: bool,
    /// Depends on `kind`.
    #[cbor(n(7), with = "minicbor::bytes")]
    pub body: Vec<u8>,
    /// Unix milliseconds, unchanged by later revisions.
    #[n(8)]
    pub created_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
pub enum Participant {
    #[n(0)]
    Member(#[n(0)] MemberKey),
    // Index 1 is reserved for participants without the app.
}

impl Participant {
    pub fn key(&self) -> MemberKey {
        let Self::Member(key) = self;
        *key
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct MemberBody {
    #[n(0)]
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct ExpenseBody {
    #[n(0)]
    pub title: String,
    /// Smallest unit of the group currency.
    #[n(1)]
    pub amount: u64,
    #[n(2)]
    pub payer: Participant,
    /// Days since 1970-01-01 without a time zone.
    #[n(3)]
    pub date: i32,
    #[n(4)]
    pub category: u8,
    /// 0 equal, 1 amounts, 2 percent, 3 shares.
    #[n(5)]
    pub split_mode: u8,
    #[n(6)]
    pub shares: Vec<Share>,
    #[n(7)]
    pub original: Option<Original>,
    #[n(8)]
    pub attachments: Vec<Attachment>,
    #[n(9)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Share {
    #[n(0)]
    pub who: Participant,
    /// Decisive for the balance.
    #[n(1)]
    pub amount: u64,
    /// Basis points (mode 2) or shares (mode 3).
    #[n(2)]
    pub input: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Original {
    /// Smallest unit of the foreign currency.
    #[n(0)]
    pub amount: u64,
    #[n(1)]
    pub currency: String,
    /// Group currency per one unit of foreign currency, decimal.
    #[n(2)]
    pub rate: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Attachment {
    #[n(0)]
    pub hash: Hash,
    /// For display only, never used as a path.
    #[n(1)]
    pub name: String,
    #[n(2)]
    pub mime: String,
    #[n(3)]
    pub size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct SettlementBody {
    #[n(0)]
    pub from: Participant,
    #[n(1)]
    pub to: Participant,
    #[n(2)]
    pub amount: u64,
    #[n(3)]
    pub date: i32,
    #[n(4)]
    pub original: Option<Original>,
    #[n(5)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct CommentBody {
    #[n(0)]
    pub target_author: MemberKey,
    #[n(1)]
    pub target_id: RecordId,
    #[n(2)]
    pub text: String,
    /// Position in the thread (section 5.7).
    #[n(3)]
    pub order: u32,
}

/// Decoded and checked content of a [`Record`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Member(MemberBody),
    Expense(ExpenseBody),
    Settlement(SettlementBody),
    Comment(CommentBody),
    Deleted,
    /// From a newer version of the app. Kept and passed on.
    Unknown,
}

/// A record that passed [`validate`], now or before it was stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub(crate) envelope: Envelope,
    pub(crate) payload_hash: Hash,
    pub(crate) group: GroupId,
    pub(crate) kind: u16,
    pub(crate) id: RecordId,
    pub(crate) rev: u64,
    pub(crate) created_at: i64,
    pub(crate) updated_at: i64,
    pub(crate) content: Content,
}

impl Record {
    /// Cleans local input, signs it and applies the same checks as to
    /// received records.
    pub fn sign(
        signer: &dyn Signer,
        scope: &GroupScope,
        draft: Draft,
    ) -> Result<Self, SignRecordError> {
        let (kind, body) = draft.content.into_body();
        let payload = encode(&RecordPayload {
            v: FORMAT_VERSION,
            group: scope.id,
            kind,
            id: draft.id,
            rev: draft.rev,
            updated_at: draft.updated_at,
            deleted: body.is_none(),
            body: body.unwrap_or_default(),
            created_at: draft.created_at,
        });
        let envelope = Envelope {
            author: MemberKey(signer.public_key()),
            sig: sign_record(signer, &payload)?,
            payload,
        };
        Ok(validate(&encode(&envelope), scope)?)
    }

    /// The signer, who is not necessarily the payer.
    pub fn author(&self) -> MemberKey {
        self.envelope.author
    }
    /// The group it was checked against.
    pub fn group(&self) -> GroupId {
        self.group
    }
    pub fn id(&self) -> RecordId {
        self.id
    }
    pub fn kind(&self) -> u16 {
        self.kind
    }
    pub fn rev(&self) -> u64 {
        self.rev
    }
    pub fn created_at(&self) -> i64 {
        self.created_at
    }
    pub fn updated_at(&self) -> i64 {
        self.updated_at
    }
    pub fn content(&self) -> &Content {
        &self.content
    }
    pub fn is_deleted(&self) -> bool {
        self.content == Content::Deleted
    }
    /// The signed bytes exactly as received.
    pub fn payload(&self) -> &[u8] {
        &self.envelope.payload
    }
    pub fn payload_hash(&self) -> Hash {
        self.payload_hash
    }
    pub fn sig(&self) -> &[u8; 64] {
        &self.envelope.sig
    }
    pub fn to_envelope(&self) -> Vec<u8> {
        encode(&self.envelope)
    }
    /// Compares what the author wrote, without revision and times. Works on
    /// the stored bytes and thus also for unknown kinds.
    pub(crate) fn same_content(&self, other: &Self) -> bool {
        let body = |r: &Self| {
            decode_exact::<RecordPayload>(r.payload())
                .map(|p| p.body)
                .ok()
        };
        self.kind == other.kind
            && self.is_deleted() == other.is_deleted()
            && body(self) == body(other)
    }
}

/// A local record before cleaning and signing.
#[derive(Debug, Clone)]
pub struct Draft {
    pub id: RecordId,
    pub rev: u64,
    pub created_at: i64,
    pub updated_at: i64,
    pub content: DraftContent,
}

#[derive(Debug, Clone)]
pub enum DraftContent {
    Member(MemberBody),
    Expense(ExpenseBody),
    Settlement(SettlementBody),
    Comment(CommentBody),
    /// Deletes a record of this kind.
    Tombstone {
        kind: u16,
    },
}

/// An empty note is `None`.
fn clean_note(note: Option<String>) -> Option<String> {
    note.map(|n| clean(&n)).filter(|n| !n.is_empty())
}

impl DraftContent {
    /// Kind and encoded, cleaned body; no body means deleted.
    fn into_body(self) -> (u16, Option<Vec<u8>>) {
        match self {
            Self::Member(mut body) => {
                body.name = clean(&body.name);
                (kind::MEMBER, Some(encode(&body)))
            }
            Self::Expense(mut body) => {
                body.title = clean(&body.title);
                body.note = clean_note(body.note);
                for attachment in &mut body.attachments {
                    attachment.name = clean_file_name(&attachment.name);
                }
                (kind::EXPENSE, Some(encode(&body)))
            }
            Self::Settlement(mut body) => {
                body.note = clean_note(body.note);
                (kind::SETTLEMENT, Some(encode(&body)))
            }
            Self::Comment(mut body) => {
                body.text = clean(&body.text);
                (kind::COMMENT, Some(encode(&body)))
            }
            Self::Tombstone { kind } => (kind, None),
        }
    }
}

#[derive(Debug, Error)]
pub enum SignRecordError {
    #[error(transparent)]
    Sign(#[from] SignError),
    #[error(transparent)]
    Invalid(#[from] ValidationError),
}
