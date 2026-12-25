//! Fixed-size identifiers. All are encoded as CBOR byte strings.

use std::fmt;

use minicbor::{Decode, Encode};

macro_rules! byte_id {
    ($(#[$doc:meta])* $name:ident, $len:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode)]
        #[cbor(transparent)]
        pub struct $name(#[cbor(n(0), with = "minicbor::bytes")] pub [u8; $len]);

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({self})", stringify!($name))
            }
        }
    };
}

byte_id!(
    /// Public Ed25519 identity key of a member in raw form.
    MemberKey,
    32
);
byte_id!(
    /// Derived from the group secret and currency (section 4.2).
    GroupId,
    16
);
byte_id!(
    /// Unique per author, not globally: the key is `(group, author, id)`.
    RecordId,
    16
);
byte_id!(
    /// SHA-256.
    Hash,
    32
);
byte_id!(
    /// First 8 bytes of a [`struct@Hash`], used in summaries (section 6.3).
    Hash8,
    8
);

impl RecordId {
    /// The one id of every member record; invalid for all other kinds.
    pub const MEMBER: Self = Self([0; 16]);

    pub fn random() -> Result<Self, getrandom::Error> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes)?;
        Ok(Self(bytes))
    }
}

impl Hash {
    pub fn of(bytes: &[u8]) -> Self {
        Self::of_parts(&[bytes])
    }

    /// Hash of all parts in a row.
    pub(crate) fn of_parts(parts: &[&[u8]]) -> Self {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        parts.iter().for_each(|part| hasher.update(part));
        Self(hasher.finalize().into())
    }

    pub fn short(&self) -> Hash8 {
        let [a, b, c, d, e, f, g, h, ..] = self.0;
        Hash8([a, b, c, d, e, f, g, h])
    }
}
