//! Checksum over all records of a group (section 6.2).

use sha2::{Digest, Sha256};

use crate::ids::{Hash, MemberKey, RecordId};
use crate::record::Record;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct DigestEntry {
    pub author: MemberKey,
    pub id: RecordId,
    pub rev: u64,
    pub payload_hash: Hash,
}

impl From<&Record> for DigestEntry {
    fn from(record: &Record) -> Self {
        Self {
            author: record.author(),
            id: record.id(),
            rev: record.rev(),
            payload_hash: record.payload_hash(),
        }
    }
}

/// Expects the current revision of each record; the order does not matter.
pub fn digest(entries: impl IntoIterator<Item = DigestEntry>) -> Hash {
    let mut entries: Vec<_> = entries.into_iter().collect();
    entries.sort_unstable();
    let mut hasher = Sha256::new();
    for entry in entries {
        hasher.update(entry.author.0);
        hasher.update(entry.id.0);
        hasher.update(entry.rev.to_be_bytes());
        hasher.update(entry.payload_hash.0);
    }
    Hash(hasher.finalize().into())
}
