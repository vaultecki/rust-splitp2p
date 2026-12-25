#![no_main]
//! Random bytes as envelope, as signed payload and as signed body.

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use splitp2p_core::crypto::{Currency, GroupKeys, GroupSecret, KeyPair, Signer};
use splitp2p_core::ids::{MemberKey, RecordId};
use splitp2p_core::record::{Envelope, RecordPayload};
use splitp2p_core::validate::validate;

static KEYS: LazyLock<GroupKeys> = LazyLock::new(|| {
    let currency = Currency::parse("EUR").unwrap();
    GroupKeys::derive(&GroupSecret::from_bytes([1; 32]), currency)
});
static AUTHOR: LazyLock<KeyPair> = LazyLock::new(|| KeyPair::from_seed([2; 32]));

/// Mutations would never find a valid signature.
fn signed(payload: Vec<u8>) -> Vec<u8> {
    let message = [b"splitp2p/record/2\0".as_slice(), &payload].concat();
    let envelope = Envelope {
        author: MemberKey(AUTHOR.public_key()),
        sig: AUTHOR.sign(&message).unwrap(),
        payload,
    };
    minicbor::to_vec(envelope).unwrap()
}

fuzz_target!(|data: &[u8]| {
    let Some((mode, data)) = data.split_first() else {
        return;
    };
    let kind = u16::from(mode >> 1 & 7);
    let envelope = match mode & 1 {
        _ if *mode >= 128 => data.to_vec(),
        0 => signed(data.to_vec()),
        _ => signed(
            minicbor::to_vec(RecordPayload {
                v: 2,
                group: KEYS.scope().id,
                kind,
                id: RecordId(if kind == 1 { [0; 16] } else { [7; 16] }),
                rev: 1,
                updated_at: 1,
                deleted: mode & 16 != 0,
                body: data.to_vec(),
                created_at: 1,
            })
            .unwrap(),
        ),
    };
    let _ = Envelope::version_of(&envelope);
    if let Ok(record) = validate(&envelope, &KEYS.scope()) {
        // The signed bytes stay, and what is passed on is valid again.
        let again = record.to_envelope();
        let copy = validate(&again, &KEYS.scope()).unwrap();
        assert_eq!(copy, record);
        assert_eq!(copy.payload(), record.payload());
        let sum: i128 = splitp2p_core::balance::balances([&record]).values().sum();
        assert_eq!(sum, 0);
    }
});
