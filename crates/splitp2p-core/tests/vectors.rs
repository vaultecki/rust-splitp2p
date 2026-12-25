//! Every value of `docs/test-vectors.json` is produced and read back.
//! The two sealed messages are *produced* in the unit tests of
//! `src/crypto.rs`, because choosing a nonce is not part of the public API.
#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use serde_json::Value;
use splitp2p_core::balance::balances;
use splitp2p_core::crypto::{
    Currency, Direction, GroupKeys, GroupSecret, KeyPair, MemberProof, Signer,
};
use splitp2p_core::digest::{DigestEntry, digest};
use splitp2p_core::ids::{Hash, MemberKey, RecordId};
use splitp2p_core::invite::Invite;
use splitp2p_core::message::{Request, Response};
use splitp2p_core::record::{Content, Draft, DraftContent, Record, kind};
use splitp2p_core::split::{SplitInput, split};
use splitp2p_core::validate::validate;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../docs/test-vectors.json")).unwrap()
}
fn s<'a>(v: &'a Value, path: &str) -> &'a str {
    v.pointer(path)
        .unwrap_or_else(|| panic!("{path}"))
        .as_str()
        .unwrap()
}
fn b(v: &Value, path: &str) -> Vec<u8> {
    hex::decode(s(v, path)).unwrap()
}
fn arr<const N: usize>(v: &Value, path: &str) -> [u8; N] {
    b(v, path).try_into().unwrap()
}

/// A new top-level entry must not go unnoticed.
#[test]
fn all_vectors_are_covered() {
    let v = vectors();
    let names: Vec<_> = v.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        names,
        [
            "balances_after_expense",
            "comment_record_by_bob",
            "dht_key",
            "digest",
            "expense_record",
            "expense_tombstone",
            "identities",
            "invite",
            "kdf",
            "member_proof",
            "member_record",
            "messages",
            "sealed_message",
            "sealed_response",
            "split_equal_1000_by_3",
            "split_percent_999_50_30_20",
        ]
    );
}

#[test]
fn identities() {
    let v = vectors();
    for name in ["alice", "bob", "carol"] {
        let pair = KeyPair::from_seed(arr(&v, &format!("/identities/{name}/seed")));
        assert_eq!(
            pair.public_key(),
            arr(&v, &format!("/identities/{name}/public"))
        );
    }
}

#[test]
fn key_derivation() {
    let v = vectors();
    let secret = GroupSecret::from_bytes(arr(&v, "/kdf/secret"));
    let keys = GroupKeys::derive(&secret, Currency::parse(s(&v, "/kdf/currency")).unwrap());
    assert_eq!(keys.scope().id.0, arr(&v, "/kdf/group_id"));
    assert_eq!(keys.message_key(), &arr(&v, "/kdf/message_key"));
    assert_eq!(keys.rendezvous(), arr::<16>(&v, "/kdf/rendezvous"));
    assert_eq!(keys.rendezvous_namespace(), s(&v, "/kdf/rendezvous"));
    let usd = GroupKeys::derive(&secret, Currency::parse("USD").unwrap());
    assert_eq!(usd.scope().id.0, arr(&v, "/kdf/group_id_if_usd"));
    let day = u32::try_from(v["dht_key"]["day"].as_u64().unwrap()).unwrap();
    assert_eq!(
        keys.dht_multihash(day).to_vec(),
        b(&v, "/dht_key/multihash")
    );
}

/// Signs the draft, compares every byte and reads the result back.
fn record(v: &Value, name: &str, signer: &KeyPair, draft: Draft) -> Record {
    let record = Record::sign(signer, &scope(), draft).unwrap();
    assert_eq!(
        hex::encode(record.payload()),
        s(v, &format!("/{name}/payload"))
    );
    assert_eq!(
        hex::encode(record.sig()),
        s(v, &format!("/{name}/signature"))
    );
    let read = validate(&record.to_envelope(), &scope()).unwrap();
    assert_eq!(read, record);
    record
}
fn member_record(v: &Value) -> Record {
    let draft = Draft {
        id: RecordId::MEMBER,
        rev: 1,
        created_at: CREATED,
        updated_at: CREATED,
        content: DraftContent::Member(member_body("Alice")),
    };
    record(v, "member_record", &alice(), draft)
}
fn expense_record(v: &Value) -> Record {
    let draft = Draft {
        id: ID,
        rev: 1,
        created_at: CREATED,
        updated_at: CREATED,
        content: DraftContent::Expense(expense()),
    };
    record(v, "expense_record", &alice(), draft)
}

#[test]
fn member() {
    let v = vectors();
    let r = member_record(&v);
    assert_eq!(r.to_envelope(), b(&v, "/member_record/envelope"));
    assert_eq!(encode(&member_body("Alice")), b(&v, "/member_record/body"));
    assert_eq!(r.content(), &Content::Member(member_body("Alice")));
}

#[test]
fn expense_and_balances() {
    let v = vectors();
    let r = expense_record(&v);
    assert_eq!(encode(&expense()), b(&v, "/expense_record/body"));
    assert_eq!(
        r.payload_hash().0,
        arr(&v, "/expense_record/payload_sha256")
    );
    assert_eq!(r.content(), &Content::Expense(expense()));

    let result = balances([&r]);
    for (name, pair) in [("alice", alice()), ("bob", bob()), ("carol", carol())] {
        let expected = v["balances_after_expense"][name].as_i64().unwrap();
        assert_eq!(result[&key(&pair)], i128::from(expected), "{name}");
    }
    assert_eq!(result.len(), 3);
}

#[test]
fn tombstone() {
    let v = vectors();
    let draft = Draft {
        id: ID,
        rev: 2,
        created_at: CREATED,
        updated_at: 0x1a2_a127_a660,
        content: DraftContent::Tombstone {
            kind: kind::EXPENSE,
        },
    };
    let r = record(&v, "expense_tombstone", &alice(), draft);
    assert_eq!(r.content(), &Content::Deleted);
}

#[test]
fn comment_by_bob() {
    let v = vectors();
    let body = comment("Stimmt der Betrag?");
    assert_eq!(encode(&body), b(&v, "/comment_record_by_bob/body"));
    let draft = Draft {
        id: RecordId([0x44; 16]),
        rev: 1,
        created_at: CREATED,
        updated_at: CREATED,
        content: DraftContent::Comment(body),
    };
    record(&v, "comment_record_by_bob", &bob(), draft);
}

#[test]
fn digests() {
    let v = vectors();
    assert_eq!(digest([]).0, arr(&v, "/digest/empty"));
    let (m, e) = (member_record(&v), expense_record(&v));
    let expected = arr(&v, "/digest/member_and_expense_rev1");
    assert_eq!(
        digest([DigestEntry::from(&m), DigestEntry::from(&e)]).0,
        expected
    );
    assert_eq!(
        digest([DigestEntry::from(&e), DigestEntry::from(&m)]).0,
        expected
    );
}

#[test]
fn invite() {
    let v = vectors();
    let invite = Invite::new(
        GroupSecret::from_bytes([0x11; 32]),
        Currency::parse("EUR").unwrap(),
        " Kreta ",
        vec![],
    )
    .unwrap();
    let uri = invite.to_uri();
    assert_eq!(uri.as_str(), s(&v, "/invite/uri"));
    assert_eq!(invite.to_cbor().as_slice(), b(&v, "/invite/cbor"));
    let read = Invite::parse(s(&v, "/invite/uri")).unwrap();
    assert_eq!(read.secret().as_bytes(), &[0x11; 32]);
    assert_eq!(read.currency().as_str(), "EUR");
    assert_eq!(read.name(), "Kreta");
    assert!(read.servers().is_empty());
}

#[test]
fn sealed_messages_are_opened() {
    let v = vectors();
    let keys = group_keys();
    let request_nonce = arr(&v, "/sealed_response/request_nonce");
    for (name, direction) in [
        ("sealed_message", Direction::Request),
        (
            "sealed_response",
            Direction::Response {
                request_nonce: &request_nonce,
            },
        ),
    ] {
        let opened = keys
            .open(
                &b(&v, &format!("/{name}/sender_peer_id_bytes")),
                &b(&v, &format!("/{name}/receiver_peer_id_bytes")),
                direction,
                &b(&v, &format!("/{name}/sealed")),
            )
            .unwrap();
        assert_eq!(opened.plaintext, b(&v, &format!("/{name}/plaintext")));
        assert_eq!(opened.nonce, arr(&v, &format!("/{name}/nonce")));
    }
}

#[test]
fn member_proof() {
    let v = vectors();
    let peer = b(&v, "/member_proof/peer_id_bytes");
    let group = scope().id;
    let proof = MemberProof::sign(&alice(), group, &peer).unwrap();
    assert_eq!(proof.member.0, arr(&v, "/member_proof/member"));
    assert_eq!(proof.sig, arr(&v, "/member_proof/signature"));
    proof.verify(group, &peer).unwrap();
    assert!(proof.verify(group, b"PEER-B").is_err());
    let other = MemberProof {
        member: key(&bob()),
        ..proof
    };
    assert!(other.verify(group, &peer).is_err());
}

fn check_split(v: &Value, name: &str, amount: u64, input: &SplitInput) {
    let id = RecordId(arr(v, &format!("/{name}/record_id")));
    let (_, shares) = split(amount, input, id).unwrap();
    let got: Vec<_> = shares.iter().map(|s| (s.who.key(), s.amount)).collect();
    let want: Vec<_> = v[name]["shares"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (MemberKey(arr(x, "/member")), x["amount"].as_u64().unwrap()))
        .collect();
    assert_eq!(got, want);
}

#[test]
fn splits() {
    let v = vectors();
    let all = vec![key(&alice()), key(&bob()), key(&carol())];
    check_split(&v, "split_equal_1000_by_3", 1000, &SplitInput::Equal(all));
    let weights = v["split_percent_999_50_30_20"]["weights_in_member_order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| {
            (
                MemberKey(arr(w, "/0")),
                u32::try_from(w[1].as_u64().unwrap()).unwrap(),
            )
        })
        .collect();
    check_split(
        &v,
        "split_percent_999_50_30_20",
        999,
        &SplitInput::Percent(weights),
    );
}

/// Name in the vectors and the message it stands for.
fn requests(v: &Value) -> Vec<(&'static str, Request)> {
    let (m, e) = (member_record(v), expense_record(v));
    let alice = key(&alice());
    vec![
        ("get_blob", blob_request(0x4_0000)),
        (
            "get_records",
            Request::GetRecords {
                keys: vec![(alice, vec![RecordId::MEMBER, ID])],
            },
        ),
        (
            "get_summary_after_member",
            Request::GetSummary {
                after: Some((alice, RecordId::MEMBER)),
            },
        ),
        ("get_summary_first", Request::GetSummary { after: None }),
        (
            "hello",
            Request::Hello {
                proof: Some(MemberProof::sign(&common::alice(), scope().id, b"PEER-A").unwrap()),
                digest: digest([DigestEntry::from(&m), DigestEntry::from(&e)]),
            },
        ),
        (
            "hello_observer",
            Request::Hello {
                proof: None,
                digest: digest([]),
            },
        ),
        (
            "push_records",
            Request::PushRecords {
                envelopes: vec![m.to_envelope().into(), e.to_envelope().into()],
            },
        ),
    ]
}
fn blob_request(offset: u32) -> Request {
    Request::GetBlob {
        hash: Hash::of(b"hello"),
        offset,
    }
}

/// Name, the request it answers and the message.
fn responses(v: &Value) -> Vec<(&'static str, Request, Response)> {
    let (m, e) = (member_record(v), expense_record(v));
    let hello = requests(v).swap_remove(4).1;
    let Request::Hello { proof, digest } = hello.clone() else {
        panic!("not a hello")
    };
    let line = |r: &Record| (r.id(), r.rev(), r.payload_hash().short());
    let blob = Response::Blob {
        total: 5,
        data: b"hello".to_vec().into(),
    };
    let ack = Response::PushAck {
        accepted: 2,
        known: 1,
        rejected: 0,
    };
    let records = Response::Records {
        envelopes: vec![m.to_envelope().into(), e.to_envelope().into()],
    };
    let summary = Response::Summary {
        authors: vec![(key(&alice()), vec![line(&m), line(&e)])],
        more: false,
    };
    vec![
        ("blob", blob_request(0), blob),
        ("hello", hello, Response::Hello { proof, digest }),
        ("not_found", blob_request(5), Response::NotFound),
        (
            "push_ack_accepted2_known1_rejected0",
            Request::PushRecords { envelopes: vec![] },
            ack,
        ),
        ("records", Request::GetRecords { keys: vec![] }, records),
        ("summary", Request::GetSummary { after: None }, summary),
    ]
}

/// The lists above must name every vector, so a new one is not missed.
fn assert_names(v: &Value, part: &str, names: Vec<&str>) {
    let all: Vec<_> = v["messages"][part].as_object().unwrap().keys().collect();
    assert_eq!(names, all, "{part}");
}

#[test]
fn request_messages() {
    let v = vectors();
    let list = requests(&v);
    assert_names(&v, "request", list.iter().map(|(n, _)| *n).collect());
    for (name, message) in list {
        let expected = s(&v, &format!("/messages/request/{name}"));
        assert_eq!(hex::encode(message.encode()), expected, "{name}");
        let read = Request::decode(&hex::decode(expected).unwrap()).unwrap();
        assert_eq!(read, message, "{name}");
    }
}

#[test]
fn response_messages() {
    let v = vectors();
    let list = responses(&v);
    assert_names(&v, "response", list.iter().map(|(n, ..)| *n).collect());
    for (name, request, message) in list {
        let expected = s(&v, &format!("/messages/response/{name}"));
        assert_eq!(hex::encode(message.encode()), expected, "{name}");
        let read = Response::decode(&hex::decode(expected).unwrap(), &request).unwrap();
        assert_eq!(read, message, "{name}");
    }
}

/// The records inside the messages are valid records of the group.
#[test]
fn records_in_messages_are_valid() {
    let v = vectors();
    let bytes = b(&v, "/messages/response/records");
    let request = Request::GetRecords { keys: vec![] };
    let Response::Records { envelopes } = Response::decode(&bytes, &request).unwrap() else {
        panic!("not records")
    };
    let read: Vec<_> = envelopes
        .iter()
        .map(|e| validate(e, &scope()).unwrap())
        .collect();
    assert_eq!(read, [member_record(&v), expense_record(&v)]);
}
