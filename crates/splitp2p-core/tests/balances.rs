#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use splitp2p_core::balance::{Balances, SettleError, Transfer, balances, suggest_settlements};
use splitp2p_core::crypto::KeyPair;
use splitp2p_core::ids::{MemberKey, RecordId};
use splitp2p_core::record::{Draft, DraftContent, Record, kind};

fn signed(by: &KeyPair, content: DraftContent) -> Record {
    let id = if matches!(content, DraftContent::Member(_)) {
        RecordId::MEMBER
    } else {
        ID
    };
    let draft = Draft {
        id,
        rev: 1,
        created_at: CREATED,
        updated_at: CREATED,
        content,
    };
    Record::sign(by, &scope(), draft).unwrap()
}

/// Acceptance: Alice records 10.00 EUR paid by Bob, so Bob has the credit.
/// Section 3: the balance follows the payer, not the author.
#[test]
fn credit_belongs_to_the_payer() {
    let record = signed(&alice(), DraftContent::Expense(expense()));
    assert_eq!(record.author(), key(&alice()));
    let result = balances([&record]);
    assert_eq!(result[&key(&bob())], 667);
    assert_eq!(result[&key(&alice())], -333);
    assert_eq!(result[&key(&carol())], -334);
}

/// The payer need not take part in the expense.
#[test]
fn payer_without_share() {
    let mut body = expense();
    body.shares = vec![share(key(&carol()), 1000, None)];
    let result = balances([&signed(&alice(), DraftContent::Expense(body))]);
    assert_eq!(
        result,
        Balances::from([(key(&bob()), 1000), (key(&carol()), -1000)])
    );
}

/// Settlements recorded by a third person move money from `from` to `to`.
#[test]
fn settlement_reduces_debt() {
    let spent = signed(&alice(), DraftContent::Expense(expense()));
    let paid = signed(&carol(), DraftContent::Settlement(settlement()));
    let alone = balances([&paid]);
    assert_eq!(
        alone,
        Balances::from([(key(&alice()), 333), (key(&bob()), -333)])
    );
    let result = balances([&spent, &paid]);
    assert_eq!(result[&key(&alice())], 0);
    assert_eq!(result[&key(&bob())], 334);
    assert_eq!(result[&key(&carol())], -334);
}

#[test]
fn only_live_expenses_and_settlements_count() {
    let deleted = |kind| signed(&alice(), DraftContent::Tombstone { kind });
    let records = [
        signed(&alice(), DraftContent::Member(member_body("Alice"))),
        signed(&alice(), DraftContent::Comment(comment("x"))),
        deleted(kind::EXPENSE),
        deleted(kind::SETTLEMENT),
    ];
    assert!(balances(&records).is_empty());
}

// --- Suggestions, section 8.2 ---

fn of(list: &[(u16, i128)]) -> Balances {
    list.iter().map(|(n, b)| (member(*n), *b)).collect()
}
fn t(from: u16, to: u16, amount: u64) -> Transfer {
    Transfer {
        from: member(from),
        to: member(to),
        amount,
    }
}

#[test]
fn nothing_to_settle() {
    assert_eq!(suggest_settlements(&of(&[])), Ok(vec![]));
    assert_eq!(suggest_settlements(&of(&[(1, 0), (2, 0)])), Ok(vec![]));
}

#[test]
fn largest_debtor_pays_largest_creditor() {
    let input = of(&[(1, -50), (2, 70), (3, -30), (4, 10)]);
    assert_eq!(
        suggest_settlements(&input),
        Ok(vec![t(1, 2, 50), t(3, 2, 20), t(3, 4, 10)])
    );
}

/// The order is decided anew after each step: 3 drops behind 4 once 2 has paid.
#[test]
fn remainder_competes_again() {
    let input = of(&[(1, -50), (2, -100), (3, 110), (4, 40)]);
    assert_eq!(
        suggest_settlements(&input),
        Ok(vec![t(2, 3, 100), t(1, 4, 40), t(1, 3, 10)])
    );
}

#[test]
fn ties_go_to_the_smaller_key() {
    let input = of(&[(4, -10), (3, -10), (2, 10), (1, 10)]);
    assert_eq!(
        suggest_settlements(&input),
        Ok(vec![t(3, 1, 10), t(4, 2, 10)])
    );
}

#[test]
fn suggestion_errors() {
    assert_eq!(
        suggest_settlements(&of(&[(1, 1)])),
        Err(SettleError::Unbalanced)
    );
    assert_eq!(
        suggest_settlements(&of(&[(1, i128::MAX), (2, 1)])),
        Err(SettleError::Unbalanced)
    );
    let big = i128::from(u64::MAX) + 1;
    assert_eq!(
        suggest_settlements(&of(&[(1, big), (2, -big)])),
        Err(SettleError::TooLarge)
    );
}

/// Recording the suggestions as payments brings everyone to zero.
#[test]
fn suggestions_as_payments_clear_the_group() {
    let mut records = vec![signed(&alice(), DraftContent::Expense(expense()))];
    for transfer in suggest_settlements(&balances(&records)).unwrap() {
        let mut body = settlement();
        let who = |k: MemberKey| splitp2p_core::record::Participant::Member(k);
        (body.from, body.to, body.amount) = (who(transfer.from), who(transfer.to), transfer.amount);
        records.push(signed(&bob(), DraftContent::Settlement(body)));
    }
    assert_eq!(records.len(), 3);
    assert!(balances(&records).values().all(|b| *b == 0));
}
