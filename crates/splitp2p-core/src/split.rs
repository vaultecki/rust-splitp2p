//! Splitting an amount (section 8.1). Integers only.

use std::cmp::Reverse;

use thiserror::Error;

use crate::ids::{MemberKey, RecordId};
use crate::record::{Participant, Share};
use crate::validate::{MAX_SHARES, PERCENT_TOTAL};

/// The four ways to enter a split.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SplitInput {
    Equal(Vec<MemberKey>),
    Amounts(Vec<(MemberKey, u64)>),
    /// Basis points, 10,000 in total.
    Percent(Vec<(MemberKey, u32)>),
    Shares(Vec<(MemberKey, u32)>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SplitError {
    #[error("between 1 and {MAX_SHARES} people must take part")]
    PeopleCount,
    #[error("a person takes part twice")]
    Duplicate,
    #[error("the amounts do not add up to the total")]
    AmountSum,
    #[error("the percentages do not add up to 100")]
    PercentSum,
    #[error("the shares add up to zero")]
    ShareSum,
}

/// Returns `split_mode` and the shares sorted by member key. The record id
/// decides who pays spare units, so it is not always the same person.
pub fn split(
    amount: u64,
    input: &SplitInput,
    id: RecordId,
) -> Result<(u8, Vec<Share>), SplitError> {
    Ok(match input {
        SplitInput::Equal(people) => {
            let weights: Vec<_> = people.iter().map(|p| (*p, 1)).collect();
            let mut shares = by_weight(amount, &weights, id)?;
            shares.iter_mut().for_each(|s| s.input = None);
            (0, shares)
        }
        SplitInput::Amounts(amounts) => {
            let sorted = sorted(amounts)?;
            let sum: u128 = sorted.iter().map(|(_, a)| u128::from(*a)).sum();
            if sum != u128::from(amount) {
                return Err(SplitError::AmountSum);
            }
            let shares = sorted.into_iter().map(|(who, amount)| Share {
                who: Participant::Member(who),
                amount,
                input: None,
            });
            (1, shares.collect())
        }
        SplitInput::Percent(weights) => {
            if weights.iter().map(|(_, w)| u64::from(*w)).sum::<u64>() != PERCENT_TOTAL {
                return Err(SplitError::PercentSum);
            }
            (2, by_weight(amount, weights, id)?)
        }
        SplitInput::Shares(weights) => (3, by_weight(amount, weights, id)?),
    })
}

fn sorted<T: Copy>(people: &[(MemberKey, T)]) -> Result<Vec<(MemberKey, T)>, SplitError> {
    if !(1..=MAX_SHARES).contains(&people.len()) {
        return Err(SplitError::PeopleCount);
    }
    let mut people = people.to_vec();
    people.sort_unstable_by_key(|(key, _)| *key);
    if people.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(SplitError::Duplicate);
    }
    Ok(people)
}

fn by_weight(
    amount: u64,
    weights: &[(MemberKey, u32)],
    id: RecordId,
) -> Result<Vec<Share>, SplitError> {
    let people = sorted(weights)?;
    let total: u128 = people.iter().map(|(_, w)| u128::from(*w)).sum();
    if total == 0 {
        return Err(SplitError::ShareSum);
    }

    let mut spare = amount;
    let mut remainders = Vec::with_capacity(people.len());
    let mut shares = Vec::with_capacity(people.len());
    for (who, weight) in people {
        let product = u128::from(amount) * u128::from(weight);
        // At most `amount`, because the weight is at most the total.
        let part = (product / total) as u64;
        spare -= part;
        remainders.push(product % total);
        shares.push(Share {
            who: Participant::Member(who),
            amount: part,
            input: Some(weight),
        });
    }

    let n = shares.len();
    let [a, b, c, d, e, f, g, h, ..] = id.0;
    let start = (u64::from_be_bytes([a, b, c, d, e, f, g, h]) % n as u64) as usize;
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_unstable_by_key(|i| (Reverse(remainders[*i]), (i + n - start) % n));
    // Fewer than `n` units are left, so nobody gets two.
    for i in order.into_iter().take(spare as usize) {
        shares[i].amount += 1;
    }
    Ok(shares)
}
