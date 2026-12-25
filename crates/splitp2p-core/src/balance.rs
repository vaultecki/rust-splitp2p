//! Balances and suggested settlements (section 8).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use thiserror::Error;

use crate::ids::MemberKey;
use crate::record::{Content, Record};

/// Positive means: gets money back.
pub type Balances = BTreeMap<MemberKey, i128>;

/// Expects the current revision of each record of one group.
///
/// Amounts are limited by validation, so an `i128` cannot overflow.
pub fn balances<'a>(records: impl IntoIterator<Item = &'a Record>) -> Balances {
    let mut result = Balances::new();
    for record in records {
        match record.content() {
            Content::Expense(expense) => {
                // The payer gets the credit, not the author of the record.
                *result.entry(expense.payer.key()).or_default() += i128::from(expense.amount);
                for share in &expense.shares {
                    *result.entry(share.who.key()).or_default() -= i128::from(share.amount);
                }
            }
            Content::Settlement(paid) => {
                *result.entry(paid.from.key()).or_default() += i128::from(paid.amount);
                *result.entry(paid.to.key()).or_default() -= i128::from(paid.amount);
            }
            Content::Member(_) | Content::Comment(_) | Content::Deleted | Content::Unknown => {}
        }
    }
    result
}

/// A suggested payment. Not stored anywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transfer {
    pub from: MemberKey,
    pub to: MemberKey,
    pub amount: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SettleError {
    #[error("the balances do not add up to zero")]
    Unbalanced,
    #[error("a balance is too large")]
    TooLarge,
}

/// Repeatedly lets the largest debtor pay the largest creditor; ties go to
/// the smaller key. At most `n - 1` payments, not necessarily the minimum.
pub fn suggest_settlements(balances: &Balances) -> Result<Vec<Transfer>, SettleError> {
    let sum = balances
        .values()
        .try_fold(0i128, |sum, b| sum.checked_add(*b));
    if sum != Some(0) {
        return Err(SettleError::Unbalanced);
    }

    let mut debtors = BinaryHeap::new();
    let mut creditors = BinaryHeap::new();
    for (key, balance) in balances {
        let size = u64::try_from(balance.unsigned_abs()).map_err(|_| SettleError::TooLarge)?;
        match balance.signum() {
            -1 => debtors.push((size, Reverse(*key))),
            1 => creditors.push((size, Reverse(*key))),
            _ => {}
        }
    }

    let mut transfers = Vec::new();
    while let (Some((debt, from)), Some((credit, to))) = (debtors.pop(), creditors.pop()) {
        let amount = debt.min(credit);
        transfers.push(Transfer {
            from: from.0,
            to: to.0,
            amount,
        });
        if debt > amount {
            debtors.push((debt - amount, from));
        }
        if credit > amount {
            creditors.push((credit - amount, to));
        }
    }
    Ok(transfers)
}
