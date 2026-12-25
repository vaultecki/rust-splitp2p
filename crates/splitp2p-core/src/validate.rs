//! The one check for local and received records (section 5.6).
//!
//! The result depends only on the record and its group, never on the clock,
//! the order of arrival or other records. Otherwise devices would diverge.

use std::collections::BTreeSet;
use std::ops::RangeInclusive;

use minicbor::Decode;
use thiserror::Error;

use crate::crypto::{Currency, verify_record};
use crate::ids::{GroupId, Hash, RecordId};
use crate::record::{
    Attachment, CommentBody, Content, Envelope, ExpenseBody, FORMAT_VERSION, MemberBody, Original,
    Record, RecordPayload, SettlementBody, Share, kind,
};
use crate::text::{is_line, is_multiline};
use crate::wire::{decode_exact, map_entries};

pub const MAX_PAYLOAD: usize = 65_000;
pub const MAX_SHARES: usize = 100;
pub const PERCENT_TOTAL: u64 = 10_000;
pub(crate) const MAX_REV: u64 = (1 << 63) - 1;
const TIMESTAMPS: RangeInclusive<i64> = 0..=253_402_300_799_999;
pub(crate) const AMOUNTS: RangeInclusive<u64> = 1..=1_000_000_000_000;
pub(crate) const DATES: RangeInclusive<i32> = 0..=2_932_896;
pub(crate) const MAX_ORDER: u32 = 1_000_000;
const ORDERS: RangeInclusive<u32> = 1..=MAX_ORDER;
pub(crate) const MAX_MEMBER_NAME: usize = 40;
const ATTACHMENT_SIZES: RangeInclusive<u32> = 1..=10 * 1024 * 1024;
const MAX_ATTACHMENTS: usize = 5;
const MAX_RATE_LEN: usize = 20;
const MIME_TYPES: [&str; 4] = ["image/jpeg", "image/png", "image/webp", "application/pdf"];

/// What a record is checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupScope {
    pub id: GroupId,
    pub currency: Currency,
}

/// The part of a body that breaks a limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Amount,
    Name,
    Title,
    Note,
    Text,
    Date,
    Shares,
    ShareSum,
    SplitMode,
    SplitInput,
    Order,
    Parties,
    OriginalCurrency,
    OriginalRate,
    Attachments,
    AttachmentName,
    AttachmentMime,
    AttachmentSize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ValidationError {
    #[error("the payload is larger than {MAX_PAYLOAD} bytes")]
    PayloadTooLarge,
    #[error("the envelope is malformed")]
    EnvelopeMalformed,
    #[error("the signature does not match")]
    BadSignature,
    #[error("the payload is malformed")]
    PayloadMalformed,
    #[error("unsupported format version")]
    WrongVersion,
    #[error("the record belongs to another group")]
    WrongGroup,
    #[error("the revision is out of range")]
    Revision,
    #[error("a timestamp is out of range")]
    Timestamp,
    #[error("the id does not fit the kind of record")]
    RecordId,
    #[error("this kind of record cannot be deleted")]
    NotDeletable,
    #[error("a deleted record still has content")]
    DeletedWithBody,
    #[error("the content is malformed")]
    BodyMalformed,
    #[error("the content breaks a limit: {0:?}")]
    Limit(Field),
}

impl ValidationError {
    /// The author really signed this version. Such a version is invalid no
    /// matter who delivers it; all other errors may be the messenger's fault.
    pub fn is_signed(self) -> bool {
        !matches!(
            self,
            Self::PayloadTooLarge | Self::EnvelopeMalformed | Self::BadSignature
        )
    }
}

use ValidationError as E;

fn ensure(condition: bool, error: ValidationError) -> Result<(), ValidationError> {
    if condition { Ok(()) } else { Err(error) }
}

fn limit(condition: bool, field: Field) -> Result<(), ValidationError> {
    ensure(condition, E::Limit(field))
}

/// Checks an encoded [`Envelope`] in the order given by the specification.
pub fn validate(envelope: &[u8], scope: &GroupScope) -> Result<Record, ValidationError> {
    // 1. Size and envelope. Three entries plus three required fields also
    // rule out duplicates.
    let entries = map_entries(envelope).map_err(|_| E::EnvelopeMalformed)?;
    ensure(entries == 3, E::EnvelopeMalformed)?;
    let envelope: Envelope = decode_exact(envelope).map_err(|_| E::EnvelopeMalformed)?;
    ensure(envelope.payload.len() <= MAX_PAYLOAD, E::PayloadTooLarge)?;

    // 2. Signature, before anything inside is looked at.
    verify_record(&envelope.author, &envelope.payload, &envelope.sig)
        .map_err(|_| E::BadSignature)?;

    check_signed(envelope, scope)
}

/// Steps 3 to 5, for an envelope whose signature is known to be good:
/// checked just now or before the record was stored.
pub(crate) fn check_signed(
    envelope: Envelope,
    scope: &GroupScope,
) -> Result<Record, ValidationError> {
    // 3. Header.
    let payload: RecordPayload =
        decode_exact(&envelope.payload).map_err(|_| E::PayloadMalformed)?;
    ensure(payload.v == FORMAT_VERSION, E::WrongVersion)?;
    ensure(payload.group == scope.id, E::WrongGroup)?;
    ensure((1..=MAX_REV).contains(&payload.rev), E::Revision)?;
    ensure(TIMESTAMPS.contains(&payload.created_at), E::Timestamp)?;
    ensure(TIMESTAMPS.contains(&payload.updated_at), E::Timestamp)?;

    // 4. Id and deletion.
    let is_member = payload.kind == kind::MEMBER;
    ensure((payload.id == RecordId::MEMBER) == is_member, E::RecordId)?;
    if payload.deleted {
        ensure(!is_member, E::NotDeletable)?;
        ensure(payload.body.is_empty(), E::DeletedWithBody)?;
    }

    // 5. Content.
    let content = if payload.deleted {
        Content::Deleted
    } else {
        check_content(payload.kind, &payload.body, scope)?
    };

    Ok(Record {
        payload_hash: Hash::of(&envelope.payload),
        envelope,
        group: payload.group,
        kind: payload.kind,
        id: payload.id,
        rev: payload.rev,
        created_at: payload.created_at,
        updated_at: payload.updated_at,
        content,
    })
}

fn decode_body<'b, T: Decode<'b, ()>>(body: &'b [u8]) -> Result<T, ValidationError> {
    decode_exact(body).map_err(|_| E::BodyMalformed)
}

fn check_content(kind: u16, body: &[u8], scope: &GroupScope) -> Result<Content, ValidationError> {
    Ok(match kind {
        kind::MEMBER => {
            let body: MemberBody = decode_body(body)?;
            limit(is_line(&body.name, MAX_MEMBER_NAME), Field::Name)?;
            Content::Member(body)
        }
        kind::EXPENSE => {
            let body = decode_body(body)?;
            check_expense(&body, scope)?;
            Content::Expense(body)
        }
        kind::SETTLEMENT => {
            let body: SettlementBody = decode_body(body)?;
            limit(body.from != body.to, Field::Parties)?;
            limit(AMOUNTS.contains(&body.amount), Field::Amount)?;
            limit(DATES.contains(&body.date), Field::Date)?;
            check_original(body.original.as_ref(), scope)?;
            check_note(body.note.as_deref())?;
            Content::Settlement(body)
        }
        kind::COMMENT => {
            let body: CommentBody = decode_body(body)?;
            limit(is_multiline(&body.text, 2_000), Field::Text)?;
            limit(ORDERS.contains(&body.order), Field::Order)?;
            Content::Comment(body)
        }
        _ => Content::Unknown,
    })
}

fn check_expense(body: &ExpenseBody, scope: &GroupScope) -> Result<(), ValidationError> {
    limit(is_line(&body.title, 120), Field::Title)?;
    limit(AMOUNTS.contains(&body.amount), Field::Amount)?;
    limit(DATES.contains(&body.date), Field::Date)?;
    check_shares(body.amount, body.split_mode, &body.shares)?;
    check_original(body.original.as_ref(), scope)?;
    check_attachments(&body.attachments)?;
    check_note(body.note.as_deref())
}

/// Whether amounts match the inputs is deliberately not checked.
fn check_shares(amount: u64, mode: u8, shares: &[Share]) -> Result<(), ValidationError> {
    limit((1..=MAX_SHARES).contains(&shares.len()), Field::Shares)?;
    let people: BTreeSet<_> = shares.iter().map(|s| s.who).collect();
    limit(people.len() == shares.len(), Field::Shares)?;
    let sum: u128 = shares.iter().map(|s| u128::from(s.amount)).sum();
    limit(sum == u128::from(amount), Field::ShareSum)?;

    let all_inputs: Option<Vec<u32>> = shares.iter().map(|s| s.input).collect();
    let input_sum = all_inputs.map(|i| i.into_iter().map(u64::from).sum::<u64>());
    match mode {
        0 | 1 => limit(shares.iter().all(|s| s.input.is_none()), Field::SplitInput),
        2 => limit(input_sum == Some(PERCENT_TOTAL), Field::SplitInput),
        3 => limit(input_sum.is_some_and(|sum| sum > 0), Field::SplitInput),
        _ => Err(E::Limit(Field::SplitMode)),
    }
}

fn check_note(note: Option<&str>) -> Result<(), ValidationError> {
    limit(note.is_none_or(|n| is_multiline(n, 2_000)), Field::Note)
}

fn check_original(original: Option<&Original>, scope: &GroupScope) -> Result<(), ValidationError> {
    let Some(original) = original else {
        return Ok(());
    };
    limit(AMOUNTS.contains(&original.amount), Field::Amount)?;
    let foreign = Currency::parse(&original.currency).is_ok_and(|c| c != scope.currency);
    limit(foreign, Field::OriginalCurrency)?;
    limit(is_rate(&original.rate), Field::OriginalRate)
}

/// `[0-9]+(\.[0-9]+)?`, at most 20 characters and greater than zero.
fn is_rate(rate: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let well_formed = match rate.split_once('.') {
        Some((whole, fraction)) => digits(whole) && digits(fraction),
        None => digits(rate),
    };
    well_formed && rate.len() <= MAX_RATE_LEN && rate.bytes().any(|b| (b'1'..=b'9').contains(&b))
}

fn check_attachments(attachments: &[Attachment]) -> Result<(), ValidationError> {
    limit(attachments.len() <= MAX_ATTACHMENTS, Field::Attachments)?;
    let hashes: BTreeSet<_> = attachments.iter().map(|a| a.hash).collect();
    limit(hashes.len() == attachments.len(), Field::Attachments)?;
    for a in attachments {
        limit(ATTACHMENT_SIZES.contains(&a.size), Field::AttachmentSize)?;
        limit(is_line(&a.name, 255), Field::AttachmentName)?;
        limit(MIME_TYPES.contains(&a.mime.as_str()), Field::AttachmentMime)?;
    }
    Ok(())
}
