//! Copies of the current state for the user interface.

use std::collections::HashSet;

use splitp2p_core::balance::suggest_settlements;
use splitp2p_core::ids::{GroupId, MemberKey};
use splitp2p_core::record::{Content, ExpenseBody, Record, SettlementBody};
use splitp2p_core::state::RecordKey;
use splitp2p_net::node::Context;

use crate::{
    BalanceView, CommentView, EntryContent, EntryView, Error, ExpenseView, GroupSummary, GroupView,
    MemberView, Overview, Part, Profile, RecordRef, SettlementInput, ShareView, Split, SplitMode,
    Transfer,
};

impl From<RecordKey> for RecordRef {
    fn from((author, id): RecordKey) -> Self {
        Self {
            author: author.to_string(),
            id: id.to_string(),
        }
    }
}

/// 50,000 records of at most 10^12 each always fit.
fn small(balance: i128) -> i64 {
    i64::try_from(balance).unwrap_or(if balance < 0 { i64::MIN } else { i64::MAX })
}

pub(crate) fn overview(context: &Context, writable: bool) -> Result<Overview, Error> {
    let store = &context.store;
    let profile = store.profile();
    let groups = store.groups().map(|info| {
        let balances = store.state(info.id())?.balances();
        let own = profile.and_then(|p| balances.get(&p.key));
        Ok(GroupSummary {
            id: info.id().to_string(),
            name: info.name().to_owned(),
            currency: info.currency().as_str().to_owned(),
            own_balance: small(own.copied().unwrap_or(0)),
        })
    });
    Ok(Overview {
        groups: groups.collect::<Result<_, Error>>()?,
        profile: profile.map(|p| Profile {
            key: p.key.to_string(),
            name: p.name.clone(),
        }),
        writable,
        observer: store.is_observer(),
    })
}

pub(crate) fn group(context: &Context, id: GroupId) -> Result<GroupView, Error> {
    let store = &context.store;
    let (info, state, status) = (store.info(id)?, store.state(id)?, context.status(id));
    let own = store.profile().map(|p| p.key);
    let online: HashSet<MemberKey> = status.peers.iter().filter_map(|(_, m)| *m).collect();
    let balances = state.balances();
    let suggestions = suggest_settlements(&balances).unwrap_or_else(|error| {
        tracing::error!("no suggestions: {error}");
        Vec::new()
    });
    let mut threads = state.threads();
    let entries = state.timeline().into_iter().filter_map(|record| {
        let content = match record.content() {
            Content::Expense(body) => EntryContent::Expense(expense(body)),
            Content::Settlement(body) => EntryContent::Settlement(settlement(body)),
            _ => return None,
        };
        let key = (record.author(), record.id());
        let comments = threads.remove(&key).unwrap_or_default();
        Some(EntryView {
            record: key.into(),
            rev: record.rev(),
            created_at: record.created_at(),
            updated_at: record.updated_at(),
            own: Some(record.author()) == own,
            content,
            comments: comments
                .into_iter()
                .filter_map(|c| comment(c, own))
                .collect(),
        })
    });
    Ok(GroupView {
        id: id.to_string(),
        name: info.name().to_owned(),
        currency: info.currency().as_str().to_owned(),
        members: state
            .members()
            .map(|m| MemberView {
                online: online.contains(&m.key),
                key: m.key.to_string(),
                name: m.name,
                joined_at: m.joined_at,
            })
            .collect(),
        entries: entries.collect(),
        balances: balances
            .iter()
            .map(|(key, amount)| BalanceView {
                member: key.to_string(),
                amount: small(*amount),
            })
            .collect(),
        suggestions: suggestions
            .into_iter()
            .map(|t| Transfer {
                from: t.from.to_string(),
                to: t.to.to_string(),
                amount: t.amount,
            })
            .collect(),
        devices: u32::try_from(status.peers.len()).unwrap_or(u32::MAX),
        last_sync: status.last_sync,
        damaged: u32::try_from(state.damaged()).unwrap_or(u32::MAX),
    })
}

fn comment(record: &Record, own: Option<MemberKey>) -> Option<CommentView> {
    let Content::Comment(body) = record.content() else {
        return None;
    };
    Some(CommentView {
        record: (record.author(), record.id()).into(),
        rev: record.rev(),
        created_at: record.created_at(),
        updated_at: record.updated_at(),
        own: Some(record.author()) == own,
        text: body.text.clone(),
    })
}

fn expense(body: &ExpenseBody) -> ExpenseView {
    let mode = match body.split_mode {
        0 => SplitMode::Equal,
        2 => SplitMode::Percent,
        3 => SplitMode::Shares,
        _ => SplitMode::Amounts,
    };
    let parts = body.shares.iter().map(|share| Part {
        member: share.who.key().to_string(),
        value: match mode {
            SplitMode::Equal => 1,
            SplitMode::Amounts => share.amount,
            // Validation requires the input in these modes.
            SplitMode::Percent | SplitMode::Shares => share.input.unwrap_or(0).into(),
        },
    });
    let shares = body.shares.iter().map(|share| ShareView {
        member: share.who.key().to_string(),
        amount: share.amount,
    });
    ExpenseView {
        title: body.title.clone(),
        amount: body.amount,
        payer: body.payer.key().to_string(),
        date: body.date,
        category: body.category,
        split: Split {
            mode,
            parts: parts.collect(),
        },
        shares: shares.collect(),
        note: body.note.clone(),
    }
}

fn settlement(body: &SettlementBody) -> SettlementInput {
    SettlementInput {
        from: body.from.key().to_string(),
        to: body.to.key().to_string(),
        amount: body.amount,
        date: body.date,
        note: body.note.clone(),
    }
}
