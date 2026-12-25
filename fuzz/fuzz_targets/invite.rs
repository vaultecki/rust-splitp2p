#![no_main]
//! Random text as invitation, and random content with a correct checksum.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use libfuzzer_sys::fuzz_target;
use splitp2p_core::ids::Hash;
use splitp2p_core::invite::Invite;

fuzz_target!(|data: &[u8]| {
    let text = match data.split_first() {
        Some((0, data)) => String::from_utf8_lossy(data).into_owned(),
        Some((_, cbor)) => {
            let bytes = [cbor, &Hash::of(cbor).0[..4]].concat();
            format!("splitp2p://join/{}", URL_SAFE_NO_PAD.encode(bytes))
        }
        None => return,
    };
    if let Ok(invite) = Invite::parse(&text) {
        let again = Invite::parse(&invite.to_uri()).unwrap();
        assert_eq!(again.group_id(), invite.group_id());
        assert_eq!(again.name(), invite.name());
        assert_eq!(again.servers(), invite.servers());
    }
});
