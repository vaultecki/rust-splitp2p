//! Merging (section 5.3) and display order (section 5.7).
#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use proptest::collection::vec;
use proptest::prelude::*;
use splitp2p_core::ids::RecordId;
use splitp2p_core::record::{Content, DraftContent, Record, kind};
use splitp2p_core::store::{Change, MergeOutcome as M, NewRecord, StoreError};
use splitp2p_core::validate::ValidationError;

const REPLACED: M = M::Replaced {
    displaced_own: false,
};

fn expense_titled(title: &str) -> DraftContent {
    let mut body = expense();
    body.title = title.into();
    DraftContent::Expense(body)
}

/// Revisions of a few records, including equal revisions with other content,
/// changed kinds and deletions.
fn any_record() -> impl Strategy<Value = Record> {
    (0u8..3, 1u8..4, 1u64..4, 0u8..5).prop_map(|(who, id, rev, what)| {
        let by = [alice, bob, carol][usize::from(who)]();
        let content = match what {
            0 => expense_titled("a"),
            1 => expense_titled("b"),
            2 => DraftContent::Settlement(settlement()),
            3 => DraftContent::Tombstone {
                kind: kind::EXPENSE,
            },
            _ => return signed_member(&by, rev, &format!("name {id}")),
        };
        signed(&by, RecordId([id; 16]), rev, content)
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Any order, any repetition and any batch size give the same state.
    #[test]
    fn order_and_repetition_do_not_matter(
        (first, second) in vec(any_record(), 1..14).prop_flat_map(|records| {
            let mut repeated = records.clone();
            repeated.extend(records.iter().take(5).cloned());
            (Just(records).prop_shuffle(), Just(repeated).prop_shuffle())
        }),
        batch in 1usize..6,
    ) {
        let envelopes = |r: &[Record]| r.iter().map(Record::to_envelope).collect::<Vec<_>>();
        let mut a = Device::joined(mallory(), "M");
        let mut b = Device::joined(mallory(), "M");
        let group = scope().id;
        a.receive(group, &envelopes(&first));
        for part in envelopes(&second).chunks(batch) {
            b.receive(group, part);
        }
        prop_assert_eq!(a.digest(group), b.digest(group));
        prop_assert_eq!(a.envelopes(group), b.envelopes(group));
        let (a, b) = (a.store.state(group).unwrap(), b.store.state(group).unwrap());
        prop_assert_eq!(a.balances(), b.balances());
        prop_assert_eq!(a.balances().values().sum::<i128>(), 0);
    }
}

#[test]
fn outcomes() {
    let group = scope().id;
    let mut alice = Device::joined(alice(), "Alice");
    let v = |rev, title| signed(&bob(), ID, rev, expense_titled(title)).to_envelope();
    assert_eq!(alice.receive_one(group, v(2, "b")), M::New);
    assert_eq!(alice.receive_one(group, v(2, "b")), M::Known);
    assert_eq!(alice.receive_one(group, v(1, "a")), M::Stale);
    assert_eq!(alice.receive_one(group, v(3, "c")), REPLACED);
    let foreign = Record::sign(
        &bob(),
        &splitp2p_core::validate::GroupScope {
            id: splitp2p_core::ids::GroupId([9; 16]),
            ..scope()
        },
        splitp2p_core::record::Draft {
            id: ID,
            rev: 9,
            created_at: 0,
            updated_at: 0,
            content: expense_titled("x"),
        },
    );
    let outcome = alice.receive_one(group, foreign.unwrap().to_envelope());
    assert_eq!(outcome, M::Rejected(ValidationError::WrongGroup));
    // Within one batch the same rules apply, and a bad record spoils nothing.
    let batch = [v(5, "e"), vec![0xff], v(4, "d"), v(5, "e"), v(6, "f")];
    let bad = M::Rejected(ValidationError::EnvelopeMalformed);
    assert_eq!(
        alice.receive(group, &batch),
        [REPLACED, bad, M::Stale, M::Known, REPLACED]
    );
}

/// Equal revisions: the larger hash wins, whatever comes first.
#[test]
fn equal_revisions_are_decided_by_hash() {
    let group = scope().id;
    let mut both = ["a", "b"].map(|t| signed(&bob(), ID, 1, expense_titled(t)));
    both.sort_by_key(Record::payload_hash);
    let [small, large] = both;
    let mut one = Device::joined(alice(), "Alice");
    assert_eq!(one.receive_one(group, small.to_envelope()), M::New);
    assert_eq!(one.receive_one(group, large.to_envelope()), REPLACED);
    let mut two = Device::joined(alice(), "Alice");
    assert_eq!(two.receive_one(group, large.to_envelope()), M::New);
    assert_eq!(two.receive_one(group, small.to_envelope()), M::Stale);
    assert_eq!(one.digest(group), two.digest(group));
}

/// A changed kind follows the normal rule.
#[test]
fn kind_may_change_on_receipt() {
    let group = scope().id;
    let mut alice = Device::joined(alice(), "Alice");
    let first = signed(&bob(), ID, 1, expense_titled("a"));
    let second = signed(&bob(), ID, 2, DraftContent::Settlement(settlement()));
    assert_eq!(alice.receive_one(group, first.to_envelope()), M::New);
    assert_eq!(alice.receive_one(group, second.to_envelope()), REPLACED);
    let state = alice.store.state(group).unwrap();
    assert_eq!(state.get((key(&bob()), ID)), Some(&second));
}

/// Section 5.3: the app shows when a received version replaces own content.
#[test]
fn displacing_own_content_is_reported() {
    let group = scope().id;
    let mut dev = Device::joined(alice(), "Alice");
    let newer = signed_member(&alice(), 2, "Alicia").to_envelope();
    assert_eq!(
        dev.receive_one(group, newer),
        M::Replaced {
            displaced_own: true
        }
    );
    assert_eq!(dev.name_of(group, dev.me()).as_deref(), Some("Alicia"));
    // A newer revision with the same content is no surprise.
    let same = signed_member(&alice(), 3, "Alicia").to_envelope();
    assert_eq!(dev.receive_one(group, same), REPLACED);
    // Unknown kinds are compared by their bytes.
    let unknown = |rev, body| {
        let mut p = payload(99, ID, body);
        p.rev = rev;
        sign_raw(&alice(), encode(&p))
    };
    assert_eq!(dev.receive_one(group, unknown(1, vec![1])), M::New);
    assert_eq!(dev.receive_one(group, unknown(2, vec![1])), REPLACED);
    assert_eq!(
        dev.receive_one(group, unknown(3, vec![2])),
        M::Replaced {
            displaced_own: true
        }
    );
}

/// Acceptance: Bob's versions 1 to 3 arrive in any order and repeatedly.
#[test]
fn latest_member_version_wins_in_every_order() {
    let group = scope().id;
    let v = [1, 2, 3].map(|rev| signed_member(&bob(), rev, &format!("Bob {rev}")).to_envelope());
    let mut digests = Vec::new();
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let mut dev = Device::joined(alice(), "Alice");
        for i in order.into_iter().chain(order) {
            dev.receive_one(group, v[i].clone());
        }
        assert_eq!(dev.name_of(group, key(&bob())).as_deref(), Some("Bob 3"));
        digests.push(dev.digest(group));
    }
    assert!(digests.windows(2).all(|d| d[0] == d[1]));
}

/// Acceptance: a version of Bob's record changed by Mallory is rejected.
#[test]
fn changed_member_version_is_rejected() {
    let group = scope().id;
    let mut dev = Device::joined(alice(), "Alice");
    let good = signed_member(&bob(), 3, "Bob");
    dev.receive_one(group, good.to_envelope());

    let forged = signed_member(&mallory(), 4, "Evil");
    let mut envelope = envelope_of(&mallory(), forged.payload().to_vec());
    envelope.author = key(&bob());
    let bad = M::Rejected(ValidationError::BadSignature);
    assert_eq!(dev.receive_one(group, encode(&envelope)), bad);
    envelope.sig = *good.sig();
    assert_eq!(dev.receive_one(group, encode(&envelope)), bad);
    assert_eq!(dev.name_of(group, key(&bob())).as_deref(), Some("Bob"));
}

/// Acceptance: Mallory uses the id of Alice's record.
#[test]
fn same_id_by_another_author_changes_nothing() {
    let group = scope().id;
    let mut alice = Device::joined(alice(), "Alice");
    let original = alice.create(group, NewRecord::Expense(expense()));
    let mut body = expense();
    body.title = "Evil".into();
    let evil = signed(&mallory(), original.id(), 99, DraftContent::Expense(body));
    assert_eq!(alice.receive_one(group, evil.to_envelope()), M::New);
    let gone = DraftContent::Tombstone {
        kind: kind::EXPENSE,
    };
    let deleted = signed(&mallory(), original.id(), 100, gone);
    assert_eq!(alice.receive_one(group, deleted.to_envelope()), REPLACED);
    let state = alice.store.state(group).unwrap();
    assert_eq!(state.get((alice.me(), original.id())), Some(&original));
    assert_eq!(state.balances()[&key(&bob())], 667);
}

// --- Display order, section 5.7 ---

fn comment_with(order: u32, text: &str) -> DraftContent {
    let mut body = comment(text);
    body.order = order;
    DraftContent::Comment(body)
}
fn texts(dev: &Device) -> Vec<String> {
    let state = dev.store.state(scope().id).unwrap();
    let list = state.comments((key(&alice()), ID));
    list.iter()
        .map(|r| match r.content() {
            Content::Comment(c) => c.text.clone(),
            other => panic!("{other:?}"),
        })
        .collect()
}
fn new_comment(text: &str) -> NewRecord {
    NewRecord::Comment {
        target: (key(&alice()), ID),
        text: text.into(),
    }
}
fn order_of(record: &Record) -> u32 {
    let Content::Comment(c) = record.content() else {
        panic!()
    };
    c.order
}

/// An answer follows the comment it refers to even if its clock is wrong.
#[test]
fn comments_are_ordered_by_counter_not_by_clock() {
    let group = scope().id;
    let mut alice = Device::joined(alice(), "Alice");
    let mut bob = Device::joined(bob(), "Bob");
    let first = alice.create(group, new_comment("Frage"));
    assert_eq!(order_of(&first), 1);
    sync(&mut alice, &mut bob, group);
    let answer = bob
        .store
        .create(group, &bob.key, new_comment("Antwort"), 0)
        .unwrap();
    assert_eq!(order_of(&answer), 2);
    sync(&mut alice, &mut bob, group);
    assert_eq!(texts(&alice), ["Frage", "Antwort"]);
    assert_eq!(texts(&bob), ["Frage", "Antwort"]);

    // Editing keeps the position.
    let key = (first.author(), first.id());
    let text = Change::Comment {
        text: "Frage?".into(),
    };
    let edited = alice
        .store
        .change(group, &alice.key, key, text, CREATED + 9)
        .unwrap();
    assert_eq!(order_of(&edited), 1);
    assert_eq!(texts(&alice), ["Frage?", "Antwort"]);
}

#[test]
fn comment_ties_use_time_author_and_id() {
    let group = scope().id;
    let mut dev = Device::joined(carol(), "Carol");
    let at = |by: &splitp2p_core::crypto::KeyPair, id: u8, created_at, text: &str| {
        let draft = splitp2p_core::record::Draft {
            id: RecordId([id; 16]),
            rev: 1,
            created_at,
            updated_at: CREATED,
            content: comment_with(1, text),
        };
        Record::sign(by, &scope(), draft).unwrap().to_envelope()
    };
    // Bob's key is smaller than Alice's.
    let list = [
        at(&alice(), 2, 50, "4"),
        at(&alice(), 1, 50, "3"),
        at(&bob(), 9, 50, "2"),
        at(&alice(), 9, 40, "1"),
        at(&bob(), 1, 60, "5"),
    ];
    dev.receive(group, &list);
    assert_eq!(texts(&dev), ["1", "2", "3", "4", "5"]);
}

#[test]
fn comment_counter() {
    let group = scope().id;
    let mut dev = Device::joined(alice(), "Alice");
    let put = |dev: &mut Device, id, rev, content| {
        dev.receive_one(
            group,
            signed(&bob(), RecordId([id; 16]), rev, content).to_envelope(),
        );
    };
    // Deleted comments and comments on other records do not count.
    put(&mut dev, 1, 1, comment_with(7, "x"));
    put(
        &mut dev,
        1,
        2,
        DraftContent::Tombstone {
            kind: kind::COMMENT,
        },
    );
    let mut other = comment("y");
    (other.order, other.target_id) = (50, RecordId([8; 16]));
    put(&mut dev, 2, 1, DraftContent::Comment(other));
    // Same id, but the record of another author.
    let mut other = comment("y");
    (other.order, other.target_author) = (60, key(&carol()));
    put(&mut dev, 5, 1, DraftContent::Comment(other));
    assert!(texts(&dev).is_empty());
    let mine = dev.create(group, new_comment("a"));
    assert_eq!(order_of(&mine), 1);
    put(&mut dev, 3, 1, comment_with(41, "z"));
    let mine = dev.create(group, new_comment("b"));
    assert_eq!(order_of(&mine), 42);
    // The counter stops at its limit instead of becoming invalid.
    put(&mut dev, 4, 1, comment_with(1_000_000, "end"));
    let mine = dev.create(group, new_comment("c"));
    assert_eq!(order_of(&mine), 1_000_000);
}

#[test]
fn timeline_is_newest_first_and_stable() {
    let group = scope().id;
    let mut dev = Device::joined(alice(), "Alice");
    let mut add = |date, created_at| {
        let mut body = settlement();
        body.date = date;
        let new = NewRecord::Settlement(body);
        let r = dev.store.create(group, &dev.key, new, created_at).unwrap();
        (r.author(), r.id())
    };
    let old_day = add(10, 900);
    let early = add(20, 100);
    let late = add(20, 200);
    let mut gone = add(30, 0);
    let keys = |dev: &Device| {
        let state = dev.store.state(group).unwrap();
        state
            .timeline()
            .iter()
            .map(|r| (r.author(), r.id()))
            .collect::<Vec<_>>()
    };
    assert_eq!(keys(&dev), [gone, late, early, old_day]);
    dev.store.delete(group, &dev.key, gone, CREATED).unwrap();
    // Editing without a new date keeps the place.
    let mut body = settlement();
    (body.date, body.amount) = (20, 5);
    dev.store
        .change(group, &dev.key, early, Change::Settlement(body), CREATED)
        .unwrap();
    assert_eq!(keys(&dev), [late, early, old_day]);
    gone.1 = RecordId([0xee; 16]);
    let missing = dev.store.delete(group, &dev.key, gone, CREATED);
    assert!(matches!(missing, Err(StoreError::UnknownRecord)));
}
