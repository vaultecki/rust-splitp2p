//! Runs on the thread of the database.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use splitp2p_core::crypto::{Currency, KeyPair};
use splitp2p_core::ids::{GroupId, MemberKey, RecordId};
use splitp2p_core::invite::Invite;
use splitp2p_core::record::{Content, ExpenseBody, Participant, Record, SettlementBody};
use splitp2p_core::split::{SplitInput, split};
use splitp2p_core::state::RecordKey;
use splitp2p_core::store::{Change, Joined, NewRecord, StoreError};
use splitp2p_net::node::Context;

use crate::{
    Command, Error, Event, ExpenseInput, RecordRef, Reply, Secret, SettlementInput, Shared, Split,
    SplitMode, keys, snapshot,
};

type Result<T> = std::result::Result<T, Error>;

pub(crate) fn run(context: &mut Context, shared: &Shared, command: Command) -> Result<Reply> {
    // Another process may have changed something a moment ago.
    if context.store.refresh()? {
        context.groups_changed();
        shared.emit(Event::Reloaded);
    }
    let now = now();
    match command {
        Command::CreateProfile { name } => {
            // Checked first, so no key is created in vain.
            if context.store.profile().is_some() {
                return Err(Error::ProfileExists);
            }
            if context.store.is_observer() {
                return Err(Error::ObserverFolder);
            }
            let key = Arc::new(keys::load_or_create(&shared.dir.join(keys::IDENTITY))?);
            context.store.create_profile(&*key, &name)?;
            context.set_signer(key.clone());
            let _ = shared.signer.set(key);
            Ok(Reply::Done)
        }
        Command::SetProfileName { name, groups } => {
            let groups = groups
                .iter()
                .map(|g| group_id(g))
                .collect::<Result<Vec<_>>>()?;
            context.store.set_profile_name(&name)?;
            for group in groups {
                rename_member(context, shared, group, &name, now)?;
            }
            Ok(Reply::Done)
        }
        Command::CreateGroup { name, currency } => {
            let key = signer(context, shared)?;
            let currency = Currency::parse(&currency)?;
            let store = &mut context.store;
            let id = match store.create_group(&*key, &name, currency, vec![], now) {
                // Only the name comes from the user.
                Err(StoreError::Invite(_)) => return Err(Error::InvalidName),
                result => result?,
            };
            context.groups_changed();
            Ok(Reply::Group {
                id: id.to_string(),
                created: true,
            })
        }
        Command::JoinGroup { invite } => {
            let invite = Invite::parse(&invite.0)?;
            let key = signer(context, shared)?;
            let joined = context.store.join(&*key, &invite, now)?;
            Ok(joined_reply(context, joined))
        }
        Command::ObserveGroup { invite } => {
            let invite = Invite::parse(&invite.0)?;
            if context.store.profile().is_some() {
                return Err(Error::MemberFolder);
            }
            let joined = context.store.join_as_observer(&invite, now)?;
            Ok(joined_reply(context, joined))
        }
        Command::RenameGroup { group, name } => {
            let result = context.store.set_group_name(group_id(&group)?, &name);
            match result {
                Err(StoreError::Invite(_)) => Err(Error::InvalidName),
                result => Ok(result.map(|()| Reply::Done)?),
            }
        }
        Command::DeleteGroup { group } => {
            context.store.delete_group(group_id(&group)?)?;
            context.groups_changed();
            Ok(Reply::Done)
        }
        Command::RenameMember { group, name } => {
            rename_member(context, shared, group_id(&group)?, &name, now)
        }
        Command::AddExpense { group, expense } => {
            let (group, key) = (group_id(&group)?, signer(context, shared)?);
            let id = RecordId::random().map_err(StoreError::from)?;
            let new = NewRecord::Expense(expense_body(expense, id, None)?);
            let record = context.store.create_with_id(group, &*key, id, new, now)?;
            Ok(stored(context, group, &record))
        }
        Command::ChangeExpense {
            group,
            record,
            expense,
        } => {
            let (group, key) = (group_id(&group)?, record_key(&record)?);
            let old = match context.store.state(group)?.get(key).map(Record::content) {
                Some(Content::Expense(old)) => Some(old),
                // The store has the right error for it.
                _ => None,
            };
            let body = expense_body(expense, key.1, old)?;
            change(context, shared, group, key, Change::Expense(body), now)
        }
        Command::AddSettlement { group, settlement } => {
            let new = NewRecord::Settlement(settlement_body(settlement, None)?);
            create(context, shared, group_id(&group)?, new, now)
        }
        Command::ChangeSettlement {
            group,
            record,
            settlement,
        } => {
            let (group, key) = (group_id(&group)?, record_key(&record)?);
            let old = match context.store.state(group)?.get(key).map(Record::content) {
                Some(Content::Settlement(old)) => Some(old),
                _ => None,
            };
            let body = settlement_body(settlement, old)?;
            change(context, shared, group, key, Change::Settlement(body), now)
        }
        Command::AddComment {
            group,
            target,
            text,
        } => {
            let (group, target) = (group_id(&group)?, record_key(&target)?);
            // Someone else's comment may refer to a missing record, but a
            // person only comments on what is visible.
            match context.store.state(group)?.get(target) {
                None => return Err(Error::UnknownRecord),
                Some(record) if record.is_deleted() => return Err(Error::Deleted),
                Some(_) => {}
            }
            let new = NewRecord::Comment { target, text };
            create(context, shared, group, new, now)
        }
        Command::ChangeComment {
            group,
            record,
            text,
        } => {
            let (group, key) = (group_id(&group)?, record_key(&record)?);
            change(context, shared, group, key, Change::Comment { text }, now)
        }
        Command::DeleteRecord { group, record } => {
            let (group, key) = (group_id(&group)?, signer(context, shared)?);
            let record = context
                .store
                .delete(group, &*key, record_key(&record)?, now)?;
            Ok(stored(context, group, &record))
        }
        Command::GetOverview => {
            let writable = signer(context, shared).is_ok();
            Ok(Reply::Overview(snapshot::overview(context, writable)?))
        }
        Command::GetGroup { group } => {
            Ok(Reply::View(snapshot::group(context, group_id(&group)?)?))
        }
        Command::GetInvite { group } => {
            let invite = context.store.info(group_id(&group)?)?.invite()?;
            Ok(Reply::Invite(Secret(invite.to_uri().as_str().to_owned())))
        }
    }
}

fn now() -> i64 {
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(unix.as_millis()).unwrap_or(0)
}

// --- Helpers for changes ---

/// The key of the profile, unless the folder is read-only.
fn signer(context: &Context, shared: &Shared) -> Result<Arc<KeyPair>> {
    if context.store.profile().is_none() {
        return Err(Error::NoProfile);
    }
    if let Some(key) = shared.signer.get() {
        return Ok(key.clone());
    }
    // The profile may have been created by another process.
    let key = keys::load(&shared.dir.join(keys::IDENTITY));
    let key = key.ok().flatten().filter(|k| context.store.can_sign(k));
    let key = Arc::new(key.ok_or(Error::ReadOnly)?);
    let _ = shared.signer.set(key.clone());
    Ok(key)
}

fn joined_reply(context: &mut Context, joined: Joined) -> Reply {
    context.groups_changed();
    Reply::Group {
        id: joined.id.to_string(),
        created: joined.created,
    }
}

fn stored(context: &mut Context, group: GroupId, record: &Record) -> Reply {
    context.created(group, record);
    Reply::Record((record.author(), record.id()).into())
}

fn create(
    context: &mut Context,
    shared: &Shared,
    group: GroupId,
    new: NewRecord,
    now: i64,
) -> Result<Reply> {
    let key = signer(context, shared)?;
    let record = context.store.create(group, &*key, new, now)?;
    Ok(stored(context, group, &record))
}

fn change(
    context: &mut Context,
    shared: &Shared,
    group: GroupId,
    record: RecordKey,
    change: Change,
    now: i64,
) -> Result<Reply> {
    let key = signer(context, shared)?;
    let record = context.store.change(group, &*key, record, change, now)?;
    Ok(stored(context, group, &record))
}

fn rename_member(
    context: &mut Context,
    shared: &Shared,
    group: GroupId,
    name: &str,
    now: i64,
) -> Result<Reply> {
    let key = signer(context, shared)?;
    let record = context.store.rename_member(group, &*key, name, now)?;
    Ok(stored(context, group, &record))
}

// --- From simple types to those of the core ---

fn bytes<const N: usize>(hex: &str) -> Result<[u8; N]> {
    let digits = hex.as_bytes();
    if digits.len() != 2 * N {
        return Err(Error::InvalidId);
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Error::InvalidId),
    };
    let mut bytes = [0; N];
    for (byte, pair) in bytes.iter_mut().zip(digits.as_chunks::<2>().0) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Ok(bytes)
}

fn group_id(hex: &str) -> Result<GroupId> {
    bytes(hex).map(GroupId)
}

fn member(hex: &str) -> Result<MemberKey> {
    bytes(hex).map(MemberKey)
}

fn record_key(record: &RecordRef) -> Result<RecordKey> {
    Ok((member(&record.author)?, RecordId(bytes(&record.id)?)))
}

fn split_input(split: Split) -> Result<SplitInput> {
    let parts = split.parts.into_iter();
    let parts = parts.map(|p| Ok((member(&p.member)?, p.value)));
    let parts = parts.collect::<Result<Vec<_>>>()?;
    let small = |error: Error| {
        let parts = parts.iter();
        let parts = parts.map(|(key, value)| Some((*key, u32::try_from(*value).ok()?)));
        parts.collect::<Option<Vec<_>>>().ok_or(error)
    };
    Ok(match split.mode {
        SplitMode::Equal => SplitInput::Equal(parts.into_iter().map(|(key, _)| key).collect()),
        SplitMode::Amounts => SplitInput::Amounts(parts),
        SplitMode::Percent => SplitInput::Percent(small(Error::PercentSum)?),
        SplitMode::Shares => SplitInput::Shares(small(Error::InvalidField("SplitInput".into()))?),
    })
}

/// What the input cannot express is taken from `old`.
fn expense_body(
    input: ExpenseInput,
    id: RecordId,
    old: Option<&ExpenseBody>,
) -> Result<ExpenseBody> {
    let (split_mode, shares) = split(input.amount, &split_input(input.split)?, id)?;
    // The amount in a foreign currency only fits the old amount.
    let same_amount = old.filter(|old| old.amount == input.amount);
    Ok(ExpenseBody {
        title: input.title,
        amount: input.amount,
        payer: Participant::Member(member(&input.payer)?),
        date: input.date,
        category: input.category,
        split_mode,
        shares,
        original: same_amount.and_then(|old| old.original.clone()),
        attachments: old.map(|old| old.attachments.clone()).unwrap_or_default(),
        note: input.note,
    })
}

fn settlement_body(input: SettlementInput, old: Option<&SettlementBody>) -> Result<SettlementBody> {
    let same_amount = old.filter(|old| old.amount == input.amount);
    Ok(SettlementBody {
        from: Participant::Member(member(&input.from)?),
        to: Participant::Member(member(&input.to)?),
        amount: input.amount,
        date: input.date,
        original: same_amount.and_then(|old| old.original.clone()),
        note: input.note,
    })
}
