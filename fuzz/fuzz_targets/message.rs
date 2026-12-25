#![no_main]
//! Random bytes as request, as response to every kind of request, and as
//! sealed message.

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use splitp2p_core::crypto::{Currency, Direction, GroupKeys, GroupSecret};
use splitp2p_core::ids::{Hash, MemberKey, RecordId};
use splitp2p_core::message::{Request, Response};

static KEYS: LazyLock<GroupKeys> = LazyLock::new(|| {
    let currency = Currency::parse("EUR").unwrap();
    GroupKeys::derive(&GroupSecret::from_bytes([1; 32]), currency)
});

static REQUESTS: LazyLock<[Request; 5]> = LazyLock::new(|| {
    [
        Request::Hello {
            proof: None,
            digest: Hash([0; 32]),
        },
        Request::GetSummary { after: None },
        Request::GetRecords {
            keys: vec![(MemberKey([1; 32]), vec![RecordId([2; 16])])],
        },
        Request::PushRecords { envelopes: vec![] },
        Request::GetBlob {
            hash: Hash([0; 32]),
            offset: 0,
        },
    ]
});

fuzz_target!(|data: &[u8]| {
    if let Ok(request) = Request::decode(data) {
        assert_eq!(Request::decode(&request.encode()).unwrap(), request);
    }
    for request in REQUESTS.iter() {
        if let Ok(response) = Response::decode(data, request) {
            let again = Response::decode(&response.encode(), request).unwrap();
            assert_eq!(again, response);
        }
    }
    assert!(KEYS.open(b"a", b"b", Direction::Request, data).is_err());
});
