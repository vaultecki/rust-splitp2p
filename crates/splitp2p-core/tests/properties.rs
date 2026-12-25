#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use minicbor::bytes::ByteVec;
use proptest::collection::{btree_map, vec};
use proptest::prelude::*;
use splitp2p_core::balance::{Balances, balances, suggest_settlements};
use splitp2p_core::crypto::{Direction, MemberProof};
use splitp2p_core::digest::{DigestEntry, digest};
use splitp2p_core::ids::{Hash, Hash8, MemberKey, RecordId};
use splitp2p_core::invite::Invite;
use splitp2p_core::message::{Request, Response, ResponseError};
use splitp2p_core::record::{Draft, DraftContent, Participant, Record};
use splitp2p_core::split::{SplitInput, split};
use splitp2p_core::validate::validate;

const MAX_AMOUNT: u64 = 1_000_000_000_000;

fn people(n: usize) -> impl Strategy<Value = Vec<MemberKey>> {
    proptest::collection::btree_set(any::<[u8; 32]>(), 1..=n)
        .prop_map(|s| s.into_iter().map(MemberKey).collect::<Vec<_>>())
        .prop_shuffle()
}

/// All four modes with inputs that are valid for `amount`.
fn split_case() -> impl Strategy<Value = (u64, SplitInput)> {
    let percent = people(100).prop_flat_map(|p| {
        let n = p.len();
        (Just(p), vec(0..=10_000u32, n - 1)).prop_map(|(p, mut cuts)| {
            cuts.sort_unstable();
            cuts.push(10_000);
            let mut last = 0;
            let weights = p.into_iter().zip(cuts).map(|(m, c)| {
                let w = (m, c - last);
                last = c;
                w
            });
            SplitInput::Percent(weights.collect())
        })
    });
    let shares = people(100)
        .prop_flat_map(|p| {
            let n = p.len();
            (Just(p), vec(any::<u32>(), n))
        })
        .prop_filter("sum is zero", |(_, w)| w.iter().any(|w| *w > 0))
        .prop_map(|(p, w)| SplitInput::Shares(p.into_iter().zip(w).collect()));
    prop_oneof![
        (1..=MAX_AMOUNT, people(100).prop_map(SplitInput::Equal)),
        (1..=MAX_AMOUNT, percent),
        (1..=MAX_AMOUNT, shares),
        people(100).prop_flat_map(|p| {
            let n = p.len();
            (Just(p), vec(1..=MAX_AMOUNT / 100, n)).prop_map(|(p, a)| {
                (
                    a.iter().sum(),
                    SplitInput::Amounts(p.into_iter().zip(a).collect()),
                )
            })
        }),
    ]
}

/// Payments and expenses between five people, by any author.
fn money_record() -> impl Strategy<Value = Record> {
    let person = || (0u16..5).prop_map(member);
    let spent = (person(), split_case()).prop_map(|(payer, (amount, input))| {
        let mut body = expense();
        let (mode, shares) = split(amount, &input, ID).unwrap();
        (body.amount, body.split_mode, body.shares) = (amount, mode, shares);
        body.payer = Participant::Member(payer);
        DraftContent::Expense(body)
    });
    let paid = (person(), 1u16..5, 1..=MAX_AMOUNT).prop_map(|(from, step, amount)| {
        let index = u16::from_be_bytes([from.0[0], from.0[1]]);
        let mut body = settlement();
        body.from = Participant::Member(from);
        body.to = Participant::Member(member((index + step) % 5));
        body.amount = amount;
        DraftContent::Settlement(body)
    });
    (prop_oneof![spent, paid], any::<bool>()).prop_map(|(content, by_alice)| {
        let signer = if by_alice { alice() } else { bob() };
        let draft = Draft {
            id: ID,
            rev: 1,
            created_at: 0,
            updated_at: 0,
            content,
        };
        Record::sign(&signer, &scope(), draft).unwrap()
    })
}

fn balanced() -> impl Strategy<Value = Balances> {
    let some = -5_000i128..5_000; // small range, so ties are common
    btree_map(any::<[u8; 32]>().prop_map(MemberKey), some, 0..30).prop_map(|mut b| {
        let sum: i128 = b.values().sum();
        if let Some(mut last) = b.last_entry() {
            *last.get_mut() -= sum;
        }
        b
    })
}

/// A valid message of each kind, as a starting point for mutations.
fn sample_requests() -> Vec<Request> {
    let proof = MemberProof::sign(&alice(), scope().id, b"PEER-A").unwrap();
    vec![
        Request::Hello {
            proof: Some(proof),
            digest: Hash([1; 32]),
        },
        Request::Hello {
            proof: None,
            digest: Hash([1; 32]),
        },
        Request::GetSummary {
            after: Some((member(1), ID)),
        },
        Request::GetSummary { after: None },
        Request::GetRecords {
            keys: vec![(member(1), vec![ID, RecordId([3; 16])])],
        },
        Request::PushRecords {
            envelopes: vec![ByteVec::from(vec![0xff]), ByteVec::from(vec![])],
        },
        Request::GetBlob {
            hash: Hash([2; 32]),
            offset: 7,
        },
    ]
}
fn sample_responses() -> Vec<Response> {
    let proof = MemberProof::sign(&alice(), scope().id, b"PEER-A").unwrap();
    vec![
        Response::Hello {
            proof: Some(proof),
            digest: Hash([1; 32]),
        },
        Response::Summary {
            authors: vec![(member(1), vec![(ID, u64::MAX, Hash8([4; 8]))])],
            more: true,
        },
        Response::Records {
            envelopes: vec![ByteVec::from(vec![1, 2])],
        },
        Response::PushAck {
            accepted: 1,
            known: 2,
            rejected: 3,
        },
        Response::Blob {
            total: 9,
            data: ByteVec::from(vec![5; 9]),
        },
        Response::NotFound,
    ]
}

/// One request of each kind, in the order of their indices.
fn one_request_per_index() -> [Request; 5] {
    [
        Request::Hello {
            proof: None,
            digest: Hash([1; 32]),
        },
        Request::GetSummary { after: None },
        Request::GetRecords { keys: vec![] },
        Request::PushRecords { envelopes: vec![] },
        blob_request(),
    ]
}
fn blob_request() -> Request {
    Request::GetBlob {
        hash: Hash([2; 32]),
        offset: 0,
    }
}

#[test]
fn messages_round_trip_and_reject_trailing_bytes() {
    for m in sample_requests() {
        let mut bytes = m.encode();
        assert_eq!(Request::decode(&bytes).unwrap(), m);
        bytes.push(0);
        assert!(Request::decode(&bytes).is_err(), "{m:?}");
    }
    for m in sample_responses() {
        let mut bytes = m.encode();
        let request = &one_request_per_index()[usize::from(bytes[1]).min(4)];
        assert_eq!(Response::decode(&bytes, request).unwrap(), m);
        bytes.push(0);
        let error = Response::decode(&bytes, request).unwrap_err();
        assert!(matches!(error, ResponseError::Malformed(_)), "{m:?}");
    }
}

/// Every combination: only the same index fits, and 5 answers `GetBlob`.
#[test]
fn response_must_fit_the_request() {
    for (asked, request) in one_request_per_index().iter().enumerate() {
        for m in sample_responses() {
            let bytes = m.encode();
            let answered = usize::from(bytes[1]);
            let result = Response::decode(&bytes, request);
            if answered == asked || (asked, answered) == (4, 5) {
                assert_eq!(result.unwrap(), m);
            } else {
                let error = result.unwrap_err();
                assert!(
                    matches!(error, ResponseError::WrongKind),
                    "{asked} {answered}"
                );
            }
        }
    }
}

#[test]
fn blob_data_size() {
    let check = |len: usize| {
        let data = ByteVec::from(vec![7; len]);
        let bytes = Response::Blob {
            total: 10_000_000,
            data,
        }
        .encode();
        Response::decode(&bytes, &blob_request()).map(|_| ())
    };
    assert!(check(1).is_ok());
    assert!(matches!(check(0), Err(ResponseError::BlobSize)));
    assert!(check(256 * 1024).is_ok());
    assert!(matches!(
        check(256 * 1024 + 1),
        Err(ResponseError::BlobSize)
    ));
}

/// Changes, removes and appends bytes.
fn mutate(
    mut bytes: Vec<u8>,
    edits: &[(prop::sample::Index, u8)],
    cut: Option<prop::sample::Index>,
) -> Vec<u8> {
    for (at, value) in edits {
        let at = at.index(bytes.len());
        bytes[at] = *value;
    }
    if let Some(cut) = cut {
        bytes.truncate(cut.index(bytes.len()));
    }
    bytes
}
fn edits() -> impl Strategy<Value = Vec<(prop::sample::Index, u8)>> {
    vec(any::<(prop::sample::Index, u8)>(), 1..6)
}

proptest! {
    #[test]
    fn split_adds_up((amount, input) in split_case(), id in any::<[u8; 16]>()) {
        let (_, shares) = split(amount, &input, RecordId(id)).unwrap();
        prop_assert_eq!(shares.iter().map(|s| s.amount).sum::<u64>(), amount);
        prop_assert!(shares.is_sorted_by_key(|s| s.who.key()));
        // Someone with weight 0 never pays a spare unit.
        prop_assert!(shares.iter().all(|s| s.input != Some(0) || s.amount == 0));
    }

    #[test]
    fn equal_shares_differ_by_at_most_one(amount in 1..=MAX_AMOUNT, p in people(100), id in any::<[u8; 16]>()) {
        let (_, shares) = split(amount, &SplitInput::Equal(p), RecordId(id)).unwrap();
        let amounts: Vec<_> = shares.iter().map(|s| s.amount).collect();
        prop_assert!(amounts.iter().max().unwrap() - amounts.iter().min().unwrap() <= 1);
    }

    #[test]
    fn suggestions_clear_all_balances(start in balanced()) {
        let transfers = suggest_settlements(&start).unwrap();
        let people = start.values().filter(|b| **b != 0).count();
        prop_assert!(transfers.len() <= people.saturating_sub(1));
        let mut rest = start.clone();
        for t in &transfers {
            prop_assert!(t.amount > 0 && t.from != t.to);
            // Nobody pays or receives more than their own balance.
            prop_assert!(start[&t.from] < 0 && start[&t.to] > 0);
            *rest.get_mut(&t.from).unwrap() += i128::from(t.amount);
            *rest.get_mut(&t.to).unwrap() -= i128::from(t.amount);
        }
        prop_assert!(rest.values().all(|b| *b == 0));
    }

    #[test]
    fn digest_ignores_order(
        entries in btree_map(any::<([u8; 32], [u8; 16])>(), any::<(u64, [u8; 32])>(), 0..20)
            .prop_map(|m| m.into_iter().map(|((a, i), (rev, h))| DigestEntry {
                author: MemberKey(a), id: RecordId(i), rev, payload_hash: Hash(h),
            }).collect::<Vec<_>>())
            .prop_flat_map(|e| (Just(e.clone()), Just(e).prop_shuffle()))
    ) {
        prop_assert_eq!(digest(entries.0), digest(entries.1));
    }

    // --- Arbitrary bytes: an error, never a panic ---

    #[test]
    fn random_bytes(bytes in vec(any::<u8>(), 0..400)) {
        prop_assert!(validate(&bytes, &scope()).is_err());
        prop_assert!(Invite::parse(&String::from_utf8_lossy(&bytes)).is_err());
        prop_assert!(group_keys().open(b"a", b"b", Direction::Request, &bytes).is_err());
        // Short random input can be a valid message, for example `NotFound`.
        let _ = Request::decode(&bytes);
        for request in one_request_per_index() {
            let _ = Response::decode(&bytes, &request);
        }
    }

    /// Correctly signed nonsense reaches the inner decoders.
    #[test]
    fn signed_random_bytes(bytes in vec(any::<u8>(), 0..400), kind in 1u16..5) {
        prop_assert!(validate(&sign_raw(&alice(), bytes.clone()), &scope()).is_err());
        let id = if kind == 1 { RecordId::MEMBER } else { ID };
        let _ = check_payload(&payload(kind, id, bytes));
    }

    #[test]
    fn mutated_records(edits in edits(), cut in any::<Option<prop::sample::Index>>()) {
        let body = encode(&expense());
        let good = encode(&payload(2, ID, body.clone()));
        let env = sign_raw(&alice(), good.clone());
        let changed = mutate(env.clone(), &edits, cut);
        if let Ok(record) = validate(&changed, &scope()) {
            // Only a different spelling of the same signed content may pass.
            prop_assert_eq!(record.payload(), &good[..]);
        }
        let _ = validate(&sign_raw(&alice(), mutate(good, &edits, cut)), &scope());
        let _ = check_payload(&payload(2, ID, mutate(body, &edits, cut)));
    }

    #[test]
    fn mutated_messages(edits in edits(), cut in any::<Option<prop::sample::Index>>()) {
        for m in sample_requests() {
            let _ = Request::decode(&mutate(m.encode(), &edits, cut));
        }
        for m in sample_responses() {
            let bytes = mutate(m.encode(), &edits, cut);
            for request in one_request_per_index() {
                let _ = Response::decode(&bytes, &request);
            }
        }
    }

    #[test]
    fn random_invites(payload in vec(any::<u8>(), 0..400)) {
        use base64::Engine;
        use sha2::Digest;
        let mut bytes = payload.clone();
        bytes.extend_from_slice(&sha2::Sha256::digest(&payload)[..4]);
        let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let uri = format!("splitp2p://join/{text}");
        prop_assert!(Invite::parse(&uri).is_err());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn balances_sum_to_zero(records in vec(money_record(), 0..20)) {
        let result = balances(&records);
        prop_assert_eq!(result.values().sum::<i128>(), 0);
        let mut reversed = records;
        reversed.reverse();
        prop_assert_eq!(balances(&reversed), result);
    }
}

/// Huge claimed lengths must not allocate memory or run for long.
#[test]
fn claimed_lengths_are_not_trusted() {
    for prefix in [0x5b, 0x7b, 0x9b, 0xbb] {
        let mut bytes = vec![prefix];
        bytes.extend_from_slice(&u64::MAX.to_be_bytes());
        assert!(validate(&bytes, &scope()).is_err());
        assert!(Request::decode(&bytes).is_err());
        assert!(check_payload(&payload(2, ID, bytes.clone())).is_err());
        let mut message = vec![0x82, 0x03, 0xa1, 0x00];
        message.extend_from_slice(&bytes);
        assert!(Request::decode(&message).is_err());
    }
}

/// Deep nesting in an unknown field must not exhaust the stack.
#[test]
fn deep_nesting_is_harmless() {
    // Array of one, array of indefinite length, tag.
    for (open, close) in [(0x81, None), (0x9f, Some(0xff)), (0xc1, None)] {
        let mut bytes = vec![0xa2, 0x00, 0x61, b'A', 0x09];
        bytes.extend(vec![open; 30_000]);
        let unfinished = payload(1, RecordId::MEMBER, bytes.clone());
        assert!(check_payload(&unfinished).is_err());
        bytes.push(0);
        if let Some(close) = close {
            bytes.extend(vec![close; 30_000]);
        }
        assert_eq!(check_payload(&payload(1, RecordId::MEMBER, bytes)), Ok(()));
    }
}
