//! Every limit of spec section 5.6 and 10.1: just valid and just invalid.
#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use minicbor::Encoder;
use minicbor::data::Type;
use splitp2p_core::crypto::{Currency, GroupSecret};
use splitp2p_core::ids::{GroupId, RecordId};
use splitp2p_core::invite::{Invite, InviteError};
use splitp2p_core::record::{
    Content, Draft, DraftContent, ExpenseBody, Original, Record, RecordPayload, SettlementBody,
    kind,
};
use splitp2p_core::text::clean_file_name;
use splitp2p_core::validate::{Field, ValidationError as E, validate};

const MAX_AMOUNT: u64 = 1_000_000_000_000;

fn field(f: Field) -> Result<(), E> {
    Err(E::Limit(f))
}
fn expense_with(change: impl FnOnce(&mut ExpenseBody)) -> Result<(), E> {
    let mut body = expense();
    change(&mut body);
    check_body(kind::EXPENSE, &body)
}
fn settlement_with(change: impl FnOnce(&mut SettlementBody)) -> Result<(), E> {
    let mut body = settlement();
    change(&mut body);
    check_body(kind::SETTLEMENT, &body)
}
fn payload_with(change: impl FnOnce(&mut RecordPayload)) -> Result<(), E> {
    let mut p = payload(kind::EXPENSE, ID, encode(&expense()));
    change(&mut p);
    check_payload(&p)
}
/// "ä" is two bytes, so this also proves that characters are counted.
fn text(n: usize) -> String {
    "ä".repeat(n)
}

// --- Step 1: size and envelope ---

fn payload_of_len(len: usize) -> Vec<u8> {
    let make = |n| encode(&payload(99, ID, vec![0; n]));
    let overhead = make(60_000).len() - 60_000;
    let bytes = make(len - overhead);
    assert_eq!(bytes.len(), len);
    bytes
}

#[test]
fn payload_size() {
    let check = |n| validate(&sign_raw(&alice(), payload_of_len(n)), &scope()).map(|_| ());
    assert_eq!(check(65_000), Ok(()));
    assert_eq!(check(65_001), Err(E::PayloadTooLarge));
}

/// Encodes an envelope with the given field numbers; unknown ones hold 0.
fn envelope_fields(fields: &[u32], indefinite: bool) -> Vec<u8> {
    let env = envelope_of(
        &alice(),
        encode(&payload(kind::EXPENSE, ID, encode(&expense()))),
    );
    let mut e = Encoder::new(Vec::new());
    if indefinite {
        e.begin_map().unwrap();
    } else {
        e.map(fields.len() as u64).unwrap();
    }
    for f in fields {
        e.u32(*f).unwrap();
        match f {
            0 => e.bytes(&env.author.0).unwrap(),
            1 => e.bytes(&env.sig).unwrap(),
            2 => e.bytes(&env.payload).unwrap(),
            _ => e.u8(0).unwrap(),
        };
    }
    if indefinite {
        e.end().unwrap();
    }
    e.into_writer()
}

#[test]
fn envelope_has_exactly_three_fields() {
    let check = |f: &[u32]| validate(&envelope_fields(f, false), &scope()).map(|_| ());
    assert_eq!(check(&[0, 1, 2]), Ok(()));
    assert_eq!(check(&[0, 1]), Err(E::EnvelopeMalformed));
    assert_eq!(check(&[0, 1, 2, 3]), Err(E::EnvelopeMalformed));
    assert_eq!(check(&[0, 1, 2, 2]), Err(E::EnvelopeMalformed));
    assert_eq!(check(&[0, 1, 3]), Err(E::EnvelopeMalformed));
    // Same rule for maps of indefinite length.
    let check = |f: &[u32]| validate(&envelope_fields(f, true), &scope()).map(|_| ());
    assert_eq!(check(&[0, 1, 2]), Ok(()));
    assert_eq!(check(&[0, 1, 2, 3]), Err(E::EnvelopeMalformed));
}

#[test]
fn trailing_bytes() {
    let body = encode(&expense());
    let good = encode(&payload(kind::EXPENSE, ID, body.clone()));
    let mut env = sign_raw(&alice(), good.clone());
    assert!(validate(&env, &scope()).is_ok());
    env.push(0);
    assert_eq!(validate(&env, &scope()), Err(E::EnvelopeMalformed));

    let mut long_payload = good;
    long_payload.push(0);
    let env = sign_raw(&alice(), long_payload);
    assert_eq!(validate(&env, &scope()), Err(E::PayloadMalformed));

    let mut long_body = body;
    long_body.push(0);
    let p = payload(kind::EXPENSE, ID, long_body);
    assert_eq!(check_payload(&p), Err(E::BodyMalformed));
}

// --- Step 2: signature ---

#[test]
fn signature() {
    let p = encode(&payload(kind::EXPENSE, ID, encode(&expense())));
    let good = envelope_of(&alice(), p);
    assert!(validate(&encode(&good), &scope()).is_ok());

    let mut changed = good.clone();
    *changed.payload.last_mut().unwrap() ^= 1;
    assert_eq!(validate(&encode(&changed), &scope()), Err(E::BadSignature));
    let mut changed = good.clone();
    changed.sig[0] ^= 1;
    assert_eq!(validate(&encode(&changed), &scope()), Err(E::BadSignature));
    let mut changed = good;
    changed.author = key(&bob());
    assert_eq!(validate(&encode(&changed), &scope()), Err(E::BadSignature));
}

/// The signature is checked before anything inside the payload is read.
#[test]
fn signature_comes_before_decoding() {
    let mut env = envelope_of(&alice(), vec![0xff; 10]);
    assert_eq!(validate(&encode(&env), &scope()), Err(E::PayloadMalformed));
    env.sig[0] ^= 1;
    assert_eq!(validate(&encode(&env), &scope()), Err(E::BadSignature));
}

// --- Step 3: header ---

#[test]
fn version_and_group() {
    assert_eq!(payload_with(|_| ()), Ok(()));
    assert_eq!(payload_with(|p| p.v = 1), Err(E::WrongVersion));
    assert_eq!(payload_with(|p| p.v = 3), Err(E::WrongVersion));
    assert_eq!(
        payload_with(|p| p.group = GroupId([9; 16])),
        Err(E::WrongGroup)
    );
}

#[test]
fn revision() {
    assert_eq!(payload_with(|p| p.rev = 1), Ok(()));
    assert_eq!(payload_with(|p| p.rev = 0), Err(E::Revision));
    assert_eq!(payload_with(|p| p.rev = (1 << 63) - 1), Ok(()));
    assert_eq!(payload_with(|p| p.rev = 1 << 63), Err(E::Revision));
}

#[test]
fn timestamps() {
    const MAX: i64 = 253_402_300_799_999;
    for set in [
        (|p, t| p.created_at = t) as fn(&mut RecordPayload, i64),
        |p, t| p.updated_at = t,
    ] {
        assert_eq!(payload_with(|p| set(p, 0)), Ok(()));
        assert_eq!(payload_with(|p| set(p, -1)), Err(E::Timestamp));
        assert_eq!(payload_with(|p| set(p, MAX)), Ok(()));
        assert_eq!(payload_with(|p| set(p, MAX + 1)), Err(E::Timestamp));
    }
}

// --- Step 4: ids and deletion ---

#[test]
fn zero_id_only_for_members() {
    let zero = RecordId([0; 16]);
    let mut one = [0; 16];
    one[15] = 1;
    let one = RecordId(one);
    let check = |kind, id, body: Vec<u8>| check_payload(&payload(kind, id, body));
    assert_eq!(check(kind::MEMBER, zero, encode(&member_body("A"))), Ok(()));
    assert_eq!(
        check(kind::MEMBER, one, encode(&member_body("A"))),
        Err(E::RecordId)
    );
    for (k, body) in [
        (kind::EXPENSE, encode(&expense())),
        (kind::SETTLEMENT, encode(&settlement())),
        (kind::COMMENT, encode(&comment("x"))),
        (99, vec![1, 2, 3]),
        (0, vec![]),
    ] {
        assert_eq!(check(k, one, body.clone()), Ok(()), "kind {k}");
        assert_eq!(check(k, zero, body), Err(E::RecordId), "kind {k}");
    }
}

#[test]
fn deletion() {
    let check = |k, id, body| {
        let mut p = payload(k, id, body);
        p.deleted = true;
        check_payload(&p)
    };
    for k in [kind::EXPENSE, kind::SETTLEMENT, kind::COMMENT, 99] {
        assert_eq!(check(k, ID, vec![]), Ok(()), "kind {k}");
        assert_eq!(check(k, ID, vec![0]), Err(E::DeletedWithBody), "kind {k}");
    }
    assert_eq!(
        check(kind::MEMBER, RecordId::MEMBER, vec![]),
        Err(E::NotDeletable)
    );
}

// --- Step 5: content ---

#[test]
fn body_must_match_kind() {
    assert_eq!(
        check_body(kind::EXPENSE, &member_body("A")),
        Err(E::BodyMalformed)
    );
    let p = payload(kind::EXPENSE, ID, vec![]);
    assert_eq!(check_payload(&p), Err(E::BodyMalformed));
}

#[test]
fn amounts() {
    let single = |amount| {
        expense_with(|b| {
            b.amount = amount;
            b.shares = vec![share(key(&bob()), amount, None)];
        })
    };
    let original = |amount| {
        expense_with(|b| {
            b.original = Some(Original {
                amount,
                currency: "USD".into(),
                rate: "1".into(),
            })
        })
    };
    let paid = |amount| settlement_with(|b| b.amount = amount);
    for check in [&single as &dyn Fn(u64) -> _, &original, &paid] {
        assert_eq!(check(1), Ok(()));
        assert_eq!(check(0), field(Field::Amount));
        assert_eq!(check(MAX_AMOUNT), Ok(()));
        assert_eq!(check(MAX_AMOUNT + 1), field(Field::Amount));
    }
}

fn check_text(max: usize, multiline: bool, f: Field, check: &dyn Fn(String) -> Result<(), E>) {
    assert_eq!(check(text(1)), Ok(()));
    assert_eq!(check(String::new()), field(f));
    assert_eq!(check(text(max)), Ok(()));
    assert_eq!(check(text(max + 1)), field(f));
    assert_eq!(check("a b".into()), Ok(()));
    for bad in [" a", "a ", "\u{a0}a", "a\u{2003}", "\na", "a\n", " "] {
        assert_eq!(check(bad.into()), field(f), "{bad:?}");
    }
    for bad in ["a\0b", "a\tb", "a\rb", "a\r\nb", "a\u{7f}b", "a\u{85}b"] {
        assert_eq!(check(bad.into()), field(f), "{bad:?}");
    }
    let expected = if multiline { Ok(()) } else { field(f) };
    assert_eq!(check("a\nb".into()), expected);
}

#[test]
fn texts() {
    check_text(40, false, Field::Name, &|t| {
        check_body(kind::MEMBER, &member_body(&t))
    });
    check_text(120, false, Field::Title, &|t| expense_with(|b| b.title = t));
    check_text(2000, true, Field::Note, &|t| {
        expense_with(|b| b.note = Some(t))
    });
    check_text(2000, true, Field::Note, &|t| {
        settlement_with(|b| b.note = Some(t))
    });
    check_text(2000, true, Field::Text, &|t| {
        check_body(kind::COMMENT, &comment(&t))
    });
    check_text(255, false, Field::AttachmentName, &|t| {
        expense_with(|b| {
            let mut a = attachment(1);
            a.name = t;
            b.attachments = vec![a];
        })
    });
}

#[test]
fn dates() {
    const MAX: i32 = 2_932_896;
    let paid = |d| settlement_with(|b| b.date = d);
    let spent = |d| expense_with(|b| b.date = d);
    for check in [&paid as &dyn Fn(i32) -> _, &spent] {
        assert_eq!(check(0), Ok(()));
        assert_eq!(check(-1), field(Field::Date));
        assert_eq!(check(MAX), Ok(()));
        assert_eq!(check(MAX + 1), field(Field::Date));
    }
}

#[test]
fn shares() {
    let count = |n: u16| {
        expense_with(|b| {
            b.shares = (0..n).map(|i| share(member(i), 0, None)).collect();
            if let Some(first) = b.shares.first_mut() {
                first.amount = b.amount; // the others show that 0 is allowed
            }
        })
    };
    assert_eq!(count(1), Ok(()));
    assert_eq!(count(0), field(Field::Shares));
    assert_eq!(count(100), Ok(()));
    assert_eq!(count(101), field(Field::Shares));

    let twice = expense_with(|b| b.shares[1].who = b.shares[0].who);
    assert_eq!(twice, field(Field::Shares));
    assert_eq!(
        expense_with(|b| b.shares[0].amount += 1),
        field(Field::ShareSum)
    );
    assert_eq!(
        expense_with(|b| b.shares[0].amount -= 1),
        field(Field::ShareSum)
    );
    // The sum must not wrap around.
    let wrap = expense_with(|b| {
        b.shares[0].amount = u64::MAX;
        b.shares[1].amount = 1001;
        b.shares[2].amount = 0;
    });
    assert_eq!(wrap, field(Field::ShareSum));
}

#[test]
fn split_modes() {
    let check = |mode, inputs: [Option<u32>; 3]| {
        expense_with(|b| {
            b.split_mode = mode;
            for (s, i) in b.shares.iter_mut().zip(inputs) {
                s.input = i;
            }
        })
    };
    let bad = field(Field::SplitInput);
    for mode in [0, 1] {
        assert_eq!(check(mode, [None; 3]), Ok(()));
        assert_eq!(check(mode, [None, Some(1), None]), bad);
    }
    // The amounts do not match these inputs; the amount counts.
    assert_eq!(check(2, [Some(10_000), Some(0), Some(0)]), Ok(()));
    assert_eq!(check(2, [Some(9_999), Some(0), Some(0)]), bad);
    assert_eq!(check(2, [Some(9_999), Some(1), Some(1)]), bad);
    assert_eq!(check(2, [Some(5_000), Some(5_000), None]), bad);
    assert_eq!(check(3, [Some(1), Some(0), Some(0)]), Ok(()));
    assert_eq!(check(3, [Some(u32::MAX); 3]), Ok(()));
    assert_eq!(check(3, [Some(0); 3]), bad);
    assert_eq!(check(3, [Some(1), None, Some(1)]), bad);
    assert_eq!(check(4, [None; 3]), field(Field::SplitMode));
}

#[test]
fn comment_order() {
    let check = |order| {
        let mut c = comment("x");
        c.order = order;
        check_body(kind::COMMENT, &c)
    };
    assert_eq!(check(1), Ok(()));
    assert_eq!(check(0), field(Field::Order));
    assert_eq!(check(1_000_000), Ok(()));
    assert_eq!(check(1_000_001), field(Field::Order));
}

#[test]
fn settlement_parties_differ() {
    assert_eq!(settlement_with(|_| ()), Ok(()));
    assert_eq!(settlement_with(|b| b.to = b.from), field(Field::Parties));
}

#[test]
fn original() {
    let check = |currency: &str, rate: &str| {
        let original = Some(Original {
            amount: 1,
            currency: currency.into(),
            rate: rate.into(),
        });
        let a = expense_with(|b| b.original = original.clone());
        let b = settlement_with(|b| b.original = original);
        assert_eq!(a, b);
        a
    };
    assert_eq!(check("USD", "1"), Ok(()));
    for bad in ["EUR", "US", "USDX", "usd", "US1", "ÄUS", ""] {
        assert_eq!(check(bad, "1"), field(Field::OriginalCurrency), "{bad}");
    }
    for good in [
        "0.92",
        "1.08250",
        "007",
        "0.000000000000000001",
        "12345678901234567890",
    ] {
        assert_eq!(check("USD", good), Ok(()), "{good}");
    }
    for bad in [
        "",
        "0",
        "0.000",
        ".5",
        "5.",
        "1.2.3",
        "1,5",
        "+1",
        "-1",
        "1e5",
        " 1",
        "1 ",
        "١",
        "123456789012345678901",
        ".",
    ] {
        assert_eq!(check("USD", bad), field(Field::OriginalRate), "{bad:?}");
    }
}

#[test]
fn attachments() {
    let count = |n: u8| expense_with(|b| b.attachments = (0..n).map(attachment).collect());
    assert_eq!(count(5), Ok(()));
    assert_eq!(count(6), field(Field::Attachments));
    let twice = expense_with(|b| b.attachments = vec![attachment(1), attachment(1)]);
    assert_eq!(twice, field(Field::Attachments));

    let size = |size| {
        expense_with(|b| {
            let mut a = attachment(1);
            a.size = size;
            b.attachments = vec![a];
        })
    };
    assert_eq!(size(1), Ok(()));
    assert_eq!(size(0), field(Field::AttachmentSize));
    assert_eq!(size(10 * 1024 * 1024), Ok(()));
    assert_eq!(size(10 * 1024 * 1024 + 1), field(Field::AttachmentSize));

    let mime = |mime: &str| {
        expense_with(|b| {
            let mut a = attachment(1);
            a.mime = mime.into();
            b.attachments = vec![a];
        })
    };
    for good in ["image/jpeg", "image/png", "image/webp", "application/pdf"] {
        assert_eq!(mime(good), Ok(()));
    }
    for bad in ["image/gif", "IMAGE/PNG", "image/png ", ""] {
        assert_eq!(mime(bad), field(Field::AttachmentMime));
    }
}

// --- Forward compatibility and local input ---

/// Unknown fields are ignored, but the signed bytes keep them.
#[test]
fn unknown_fields_and_kinds_are_kept() {
    let mut bytes = encode(&payload(kind::EXPENSE, ID, encode(&expense())));
    assert_eq!(bytes[0], 0xa9);
    bytes[0] = 0xaa;
    // Field 200 with nested content of indefinite length and a float.
    bytes.extend_from_slice(&[0x18, 200, 0x82, 0x9f, 0x01, 0xff, 0xf9, 0x3c, 0x00]);
    let env = sign_raw(&alice(), bytes.clone());
    let record = validate(&env, &scope()).unwrap();
    assert_eq!(record.payload(), bytes);
    assert_eq!(record.to_envelope(), env);
    assert_eq!(record.content(), &Content::Expense(expense()));

    let env = sign_raw(&alice(), encode(&payload(4711, ID, vec![0xff, 0x00])));
    let record = validate(&env, &scope()).unwrap();
    assert_eq!((record.kind(), record.content()), (4711, &Content::Unknown));
    assert_eq!(record.to_envelope(), env);
}

#[test]
fn unknown_participants_are_rejected() {
    // Participant index 1 is reserved.
    let mut body = encode(&settlement());
    let at = body
        .windows(4)
        .position(|w| w == [0x82, 0x00, 0x81, 0x58])
        .unwrap();
    body[at + 1] = 1;
    assert_eq!(
        check_payload(&payload(kind::SETTLEMENT, ID, body)),
        Err(E::BodyMalformed)
    );
}

/// `None` is left out entirely.
#[test]
fn none_is_omitted() {
    let body = encode(&expense());
    let mut d = minicbor::Decoder::new(&body);
    assert_eq!(d.datatype().unwrap(), Type::Map);
    assert_eq!(d.map().unwrap(), Some(8));
}

fn sign(content: DraftContent) -> Result<Record, splitp2p_core::record::SignRecordError> {
    let id = if matches!(content, DraftContent::Member(_)) {
        RecordId::MEMBER
    } else {
        ID
    };
    let draft = Draft {
        id,
        rev: 1,
        created_at: 0,
        updated_at: 0,
        content,
    };
    Record::sign(&alice(), &scope(), draft)
}

#[test]
fn local_input_is_cleaned_before_signing() {
    let mut body = expense();
    body.title = "  Essen\r\n".into();
    body.note = Some("\n a\r\nb \r\n".into());
    body.attachments = vec![attachment(1)];
    body.attachments[0].name = "\0".into();
    let record = sign(DraftContent::Expense(body)).unwrap();
    let Content::Expense(body) = record.content() else {
        panic!()
    };
    assert_eq!(body.title, "Essen");
    assert_eq!(body.note.as_deref(), Some("a\nb"));
    assert_eq!(body.attachments[0].name, "Anhang");

    let mut body = settlement();
    body.note = Some(" \r\n ".into());
    let record = sign(DraftContent::Settlement(body)).unwrap();
    assert_eq!(record.content(), &Content::Settlement(settlement()));

    let record = sign(DraftContent::Comment(comment(" x "))).unwrap();
    assert_eq!(record.content(), &Content::Comment(comment("x")));
    let record = sign(DraftContent::Member(member_body(" Al "))).unwrap();
    assert_eq!(record.content(), &Content::Member(member_body("Al")));
}

/// Local records go through the same check as received ones.
#[test]
fn local_input_is_validated() {
    assert!(sign(DraftContent::Member(member_body("  "))).is_err());
    assert!(sign(DraftContent::Tombstone { kind: kind::MEMBER }).is_err());
    let mut body = expense();
    body.amount = 0;
    assert!(sign(DraftContent::Expense(body)).is_err());
}

#[test]
fn file_names() {
    assert_eq!(clean_file_name(" a\tb\r\n.jpg "), "ab.jpg");
    assert_eq!(clean_file_name(" \u{1} "), "Anhang");
    assert_eq!(clean_file_name(&text(300)), text(255));
    // Cutting must not leave a space at the end.
    assert_eq!(clean_file_name(&format!("{} x", text(254))), text(254));
    assert_eq!(clean_file_name("\u{1} a"), "a");
}

// --- Invitations, section 10.1 ---

fn invite(name: &str, servers: Vec<String>) -> Result<Invite, InviteError> {
    Invite::new(
        GroupSecret::from_bytes([7; 32]),
        Currency::parse("EUR").unwrap(),
        name,
        servers,
    )
}
fn uri_of(cbor: &[u8]) -> String {
    use base64::Engine;
    use sha2::Digest;
    let mut bytes = cbor.to_vec();
    bytes.extend_from_slice(&sha2::Sha256::digest(cbor)[..4]);
    let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    format!("splitp2p://join/{text}")
}
/// Invitation with free text fields and an unknown field of `padding` bytes.
fn invite_cbor(currency: &str, name: &str, servers: &[&str], padding: Option<usize>) -> Vec<u8> {
    let mut e = Encoder::new(Vec::new());
    e.map(4 + u64::from(padding.is_some())).unwrap();
    e.u8(0).unwrap().bytes(&[7; 32]).unwrap();
    e.u8(1).unwrap().str(currency).unwrap();
    e.u8(2).unwrap().str(name).unwrap();
    e.u8(3).unwrap().array(servers.len() as u64).unwrap();
    for s in servers {
        e.str(s).unwrap();
    }
    if let Some(n) = padding {
        e.u8(9).unwrap().bytes(&vec![0; n]).unwrap();
    }
    e.into_writer()
}

#[test]
fn invite_fields() {
    let read = |c: &str, n: &str, s: &[&str]| {
        Invite::parse(&uri_of(&invite_cbor(c, n, s, None))).map(|_| ())
    };
    assert_eq!(read("EUR", &text(1), &[]), Ok(()));
    assert_eq!(read("EUR", &text(60), &[]), Ok(()));
    for bad in ["", &text(61), " a", "a\nb"] {
        assert_eq!(read("EUR", bad, &[]), Err(InviteError::Name));
    }
    for bad in ["eur", "EU", "EURO", ""] {
        assert_eq!(read(bad, "a", &[]), Err(InviteError::Currency));
    }

    let long = |n: usize| format!("/p2p/{}", "x".repeat(n - 5));
    let max = long(255);
    let good = max.as_str();
    assert_eq!(read("EUR", "a", &[good; 4]), Ok(()));
    assert_eq!(read("EUR", "a", &[good; 5]), Err(InviteError::Servers));
    for bad in [
        long(256).as_str(),
        "/ip4/1.2.3.4",
        "x/p2p/y",
        "/dns/ä/p2p/x",
        "",
    ] {
        assert_eq!(read("EUR", "a", &[bad]), Err(InviteError::Servers));
    }
}

#[test]
fn invite_encoding() {
    let cbor = invite_cbor("EUR", "Kreta", &[], None);
    let good = uri_of(&cbor);
    assert!(Invite::parse(&good).is_ok());
    assert!(Invite::parse(&format!(" \n{good}\t")).is_ok());

    let mut long = cbor;
    long.push(0);
    assert_eq!(
        Invite::parse(&uri_of(&long)).map(|_| ()),
        Err(InviteError::Malformed)
    );

    let without_scheme = good.trim_start_matches("splitp2p://join/");
    let mut wrong_checksum = good.clone();
    let last = if wrong_checksum.pop() == Some('A') {
        'Q'
    } else {
        'A'
    };
    wrong_checksum.push(last);
    for bad in [
        String::new(),
        "splitp2p://join/".into(),
        without_scheme.into(),
        format!("{good}="),
        good.replacen("join/p", "join/+", 1),
        good.replacen("join/", "join/ ", 1),
        wrong_checksum,
    ] {
        assert!(Invite::parse(&bad).is_err(), "{bad}");
    }
}

#[test]
fn invite_length() {
    let of_len = |chars: usize| {
        (1500..2300)
            .map(|n| uri_of(&invite_cbor("EUR", "a", &[], Some(n))))
            .find(|u| u.len() >= chars)
            .unwrap()
    };
    // base64 cannot produce every length; 2,900 itself is reachable.
    let max = of_len(2900);
    assert_eq!(max.len(), 2900);
    assert!(Invite::parse(&max).is_ok());
    assert!(Invite::parse(&format!("  {max}  ")).is_ok());
    let over = of_len(2901);
    assert!(over.len() <= 2902);
    assert_eq!(Invite::parse(&over).map(|_| ()), Err(InviteError::TooLong));
}

/// The largest invitation the app can create can always be read again.
#[test]
fn largest_own_invite_is_readable() {
    let server = format!("/p2p/{}", "x".repeat(250));
    let name = "😀".repeat(60);
    let invite = invite(&name, vec![server; 4]).unwrap();
    assert_eq!(Invite::parse(&invite.to_uri()).unwrap().name(), name);
}
