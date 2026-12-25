//! Secrets never appear in `Debug` output (section 4.1).
#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use splitp2p_core::crypto::{Currency, GroupSecret, KeyPair};
use splitp2p_core::invite::Invite;

#[test]
fn debug_output_is_redacted() {
    let seed = [0xab; 32];
    let secret = GroupSecret::from_bytes(seed);
    let invite = Invite::new(
        GroupSecret::from_bytes(seed),
        Currency::parse("EUR").unwrap(),
        "x",
        vec![],
    )
    .unwrap();
    let keys = group_keys();
    let message_key = keys.message_key();
    let outputs = [
        format!("{secret:?}"),
        format!("{:?}", KeyPair::from_seed(seed)),
        format!("{invite:?}"),
        format!("{keys:?}"),
    ];
    for out in outputs {
        let lower = out.to_lowercase();
        assert!(!lower.contains("abab"), "{out}");
        assert!(!lower.contains("171, 171"), "{out}");
        assert!(!lower.contains(&hex::encode(message_key)), "{out}");
        assert!(!out.contains(&format!("{message_key:?}")), "{out}");
    }
}

/// Two seals of the same text differ, and each binds sender, receiver and
/// direction.
#[test]
fn sealing_binds_context() {
    use splitp2p_core::crypto::Direction::{Request, Response};
    let keys = group_keys();
    let one = keys.seal(b"A", b"B", Request, b"hi").unwrap();
    let two = keys.seal(b"A", b"B", Request, b"hi").unwrap();
    assert_ne!(one.bytes, two.bytes);
    let opened = keys.open(b"A", b"B", Request, &one.bytes).unwrap();
    assert_eq!(
        (opened.plaintext.as_slice(), opened.nonce),
        (&b"hi"[..], one.nonce)
    );

    let answer = Response {
        request_nonce: &one.nonce,
    };
    assert!(keys.open(b"B", b"A", Request, &one.bytes).is_err());
    assert!(keys.open(b"A", b"B", answer, &one.bytes).is_err());
    let reply = keys.seal(b"B", b"A", answer, b"ho").unwrap();
    assert!(keys.open(b"B", b"A", answer, &reply.bytes).is_ok());
    let wrong = Response {
        request_nonce: &two.nonce,
    };
    assert!(keys.open(b"B", b"A", wrong, &reply.bytes).is_err());
    assert!(keys.seal(&vec![0; 65_536], b"B", Request, b"").is_err());

    let mut changed = one.bytes;
    *changed.last_mut().unwrap() ^= 1;
    assert!(keys.open(b"A", b"B", Request, &changed).is_err());
}

#[test]
fn stored_groups_are_redacted() {
    let dev = Device::joined(alice(), "Alice");
    let group = scope().id;
    let info = dev.store.info(group).unwrap();
    let out = format!("{info:?} {:?}", dev.store).to_lowercase();
    assert!(!out.contains("1111") && !out.contains("17, 17"), "{out}");
}
