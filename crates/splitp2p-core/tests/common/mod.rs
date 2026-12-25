//! Shared helpers. Invalid records are built by hand here, because the
//! library itself refuses to sign them.
#![allow(dead_code)]

use splitp2p_core::crypto::{Currency, GroupKeys, GroupSecret, KeyPair, Signer};
use splitp2p_core::ids::{GroupId, Hash, MemberKey, RecordId};
use splitp2p_core::invite::Invite;
use splitp2p_core::record::{
    Attachment, CommentBody, Draft, DraftContent, Envelope, ExpenseBody, MemberBody, Participant,
    Record, RecordPayload, SettlementBody, Share, kind,
};
use splitp2p_core::store::{MergeOutcome, NewRecord, Store};
use splitp2p_core::validate::{GroupScope, ValidationError, validate};

pub const CREATED: i64 = 0x1a2_a126_bc00;
pub const ID: RecordId = RecordId([0x22; 16]);

pub fn alice() -> KeyPair {
    KeyPair::from_seed([1; 32])
}
pub fn bob() -> KeyPair {
    KeyPair::from_seed([2; 32])
}
pub fn carol() -> KeyPair {
    KeyPair::from_seed([3; 32])
}
pub fn key(k: &KeyPair) -> MemberKey {
    MemberKey(k.public_key())
}
pub fn member(n: u16) -> MemberKey {
    let mut bytes = [0; 32];
    bytes[..2].copy_from_slice(&n.to_be_bytes());
    MemberKey(bytes)
}

pub fn group_keys() -> GroupKeys {
    GroupKeys::derive(
        &GroupSecret::from_bytes([0x11; 32]),
        Currency::parse("EUR").unwrap(),
    )
}
pub fn scope() -> GroupScope {
    group_keys().scope()
}

pub fn encode<T: minicbor::Encode<()>>(value: &T) -> Vec<u8> {
    minicbor::to_vec(value).unwrap()
}

/// Signs arbitrary payload bytes without any check.
pub fn envelope_of(signer: &KeyPair, payload: Vec<u8>) -> Envelope {
    let mut message = b"splitp2p/record/2\0".to_vec();
    message.extend_from_slice(&payload);
    Envelope {
        author: MemberKey(signer.public_key()),
        sig: signer.sign(&message).unwrap(),
        payload,
    }
}
pub fn sign_raw(signer: &KeyPair, payload: Vec<u8>) -> Vec<u8> {
    encode(&envelope_of(signer, payload))
}

pub fn payload(kind: u16, id: RecordId, body: Vec<u8>) -> RecordPayload {
    RecordPayload {
        v: 2,
        group: scope().id,
        kind,
        id,
        rev: 1,
        updated_at: CREATED,
        deleted: false,
        body,
        created_at: CREATED,
    }
}

pub fn check_payload(p: &RecordPayload) -> Result<(), ValidationError> {
    validate(&sign_raw(&alice(), encode(p)), &scope()).map(|_| ())
}
pub fn check_body<T: minicbor::Encode<()>>(kind: u16, body: &T) -> Result<(), ValidationError> {
    let id = if kind == kind::MEMBER {
        RecordId([0; 16])
    } else {
        ID
    };
    check_payload(&payload(kind, id, encode(body)))
}

pub fn share(who: MemberKey, amount: u64, input: Option<u32>) -> Share {
    Share {
        who: Participant::Member(who),
        amount,
        input,
    }
}
pub fn member_body(name: &str) -> MemberBody {
    MemberBody { name: name.into() }
}
/// 10.00 EUR paid by Bob, split equally, exactly as in the test vectors.
pub fn expense() -> ExpenseBody {
    ExpenseBody {
        title: "Abendessen | Hafen".into(),
        amount: 1000,
        payer: Participant::Member(key(&bob())),
        date: 20811,
        category: 1,
        split_mode: 0,
        shares: vec![
            share(key(&bob()), 333, None),
            share(key(&alice()), 333, None),
            share(key(&carol()), 334, None),
        ],
        original: None,
        attachments: vec![],
        note: None,
    }
}
pub fn settlement() -> SettlementBody {
    SettlementBody {
        from: Participant::Member(key(&alice())),
        to: Participant::Member(key(&bob())),
        amount: 333,
        date: 20811,
        original: None,
        note: None,
    }
}
pub fn comment(text: &str) -> CommentBody {
    CommentBody {
        target_author: key(&alice()),
        target_id: ID,
        text: text.into(),
        order: 1,
    }
}
pub fn attachment(n: u8) -> Attachment {
    Attachment {
        hash: Hash([n; 32]),
        name: "beleg.jpg".into(),
        mime: "image/jpeg".into(),
        size: 1,
    }
}

// --- Storage ---

/// One person with their own database.
pub struct Device {
    pub key: KeyPair,
    pub store: Store,
}

pub fn mallory() -> KeyPair {
    KeyPair::from_seed([4; 32])
}
pub fn invite_named(secret: u8, name: &str) -> Invite {
    let currency = Currency::parse("EUR").unwrap();
    Invite::new(
        GroupSecret::from_bytes([secret; 32]),
        currency,
        name,
        vec![],
    )
    .unwrap()
}
/// The group of the test vectors.
pub fn invite() -> Invite {
    invite_named(0x11, "Kreta")
}

impl Device {
    pub fn with_store(key: KeyPair, name: &str, mut store: Store) -> Self {
        store.create_profile(&key, name).unwrap();
        Self { key, store }
    }
    pub fn new(key: KeyPair, name: &str) -> Self {
        Self::with_store(key, name, Store::open_in_memory().unwrap())
    }
    /// Already a member of the usual group.
    pub fn joined(key: KeyPair, name: &str) -> Self {
        let mut device = Self::new(key, name);
        device.join(&invite());
        device
    }
    pub fn join(&mut self, invite: &Invite) -> GroupId {
        self.store.join(&self.key, invite, CREATED).unwrap().id
    }
    pub fn me(&self) -> MemberKey {
        key(&self.key)
    }
    pub fn create(&mut self, group: GroupId, new: NewRecord) -> Record {
        self.store.create(group, &self.key, new, CREATED).unwrap()
    }
    pub fn rename(&mut self, group: GroupId, name: &str) -> Record {
        self.store
            .rename_member(group, &self.key, name, CREATED)
            .unwrap()
    }
    pub fn receive(&mut self, group: GroupId, envelopes: &[Vec<u8>]) -> Vec<MergeOutcome> {
        self.store.receive(group, envelopes, CREATED).unwrap()
    }
    pub fn receive_one(&mut self, group: GroupId, envelope: Vec<u8>) -> MergeOutcome {
        self.receive(group, &[envelope]).remove(0)
    }
    pub fn envelopes(&self, group: GroupId) -> Vec<Vec<u8>> {
        let state = self.store.state(group).unwrap();
        state.records().map(Record::to_envelope).collect()
    }
    pub fn name_of(&self, group: GroupId, who: MemberKey) -> Option<String> {
        let state = self.store.state(group).unwrap();
        state.members().find(|m| m.key == who).map(|m| m.name)
    }
    pub fn digest(&self, group: GroupId) -> Hash {
        self.store.state(group).unwrap().digest()
    }
}

/// Exchanges all records in both directions.
pub fn sync(a: &mut Device, b: &mut Device, group: GroupId) {
    let (from_a, from_b) = (a.envelopes(group), b.envelopes(group));
    a.receive(group, &from_b);
    b.receive(group, &from_a);
    assert_eq!(a.digest(group), b.digest(group));
}

/// A signed record of the usual group.
pub fn signed(by: &KeyPair, id: RecordId, rev: u64, content: DraftContent) -> Record {
    let draft = Draft {
        id,
        rev,
        created_at: CREATED,
        updated_at: CREATED,
        content,
    };
    Record::sign(by, &scope(), draft).unwrap()
}
pub fn signed_member(by: &KeyPair, rev: u64, name: &str) -> Record {
    signed(
        by,
        RecordId::MEMBER,
        rev,
        DraftContent::Member(member_body(name)),
    )
}
