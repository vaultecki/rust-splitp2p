//! Sync messages (section 6.3). They travel encrypted, see
//! [`GroupKeys::seal`](crate::crypto::GroupKeys::seal).

use minicbor::{Decode, Encode, bytes::ByteVec, decode};
use thiserror::Error;

use crate::crypto::MemberProof;
use crate::ids::{Hash, Hash8, MemberKey, RecordId};
use crate::wire;

#[derive(Debug, Error)]
#[error("the message is malformed")]
pub struct MessageError(#[from] decode::Error);

/// The response is discarded in all cases.
#[derive(Debug, Error)]
pub enum ResponseError {
    #[error(transparent)]
    Malformed(#[from] MessageError),
    #[error("the response does not fit the request")]
    WrongKind,
    #[error("a piece of a file must have 1 to {MAX_BLOB_PIECE} bytes")]
    BlobSize,
}

/// Most bytes in one [`Response::Blob`].
pub const MAX_BLOB_PIECE: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub enum Request {
    #[n(0)]
    Hello {
        #[n(0)]
        proof: Option<MemberProof>,
        #[n(1)]
        digest: Hash,
    },
    #[n(1)]
    GetSummary {
        #[n(0)]
        after: Option<(MemberKey, RecordId)>,
    },
    #[n(2)]
    GetRecords {
        #[n(0)]
        keys: Vec<(MemberKey, Vec<RecordId>)>,
    },
    #[n(3)]
    PushRecords {
        /// Each an encoded envelope, so a bad one does not spoil the rest.
        #[n(0)]
        envelopes: Vec<ByteVec>,
    },
    #[n(4)]
    GetBlob {
        #[n(0)]
        hash: Hash,
        #[n(1)]
        offset: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub enum Response {
    #[n(0)]
    Hello {
        #[n(0)]
        proof: Option<MemberProof>,
        #[n(1)]
        digest: Hash,
    },
    #[n(1)]
    Summary {
        /// Sorted by author and id.
        #[n(0)]
        authors: Vec<AuthorSummary>,
        #[n(1)]
        more: bool,
    },
    #[n(2)]
    Records {
        #[n(0)]
        envelopes: Vec<ByteVec>,
    },
    #[n(3)]
    PushAck {
        #[n(0)]
        accepted: u32,
        #[n(1)]
        known: u32,
        #[n(2)]
        rejected: u32,
    },
    #[n(4)]
    Blob {
        #[n(0)]
        total: u32,
        #[n(1)]
        data: ByteVec,
    },
    #[n(5)]
    NotFound,
}

/// An author with id, revision and short payload hash of each record.
pub type AuthorSummary = (MemberKey, Vec<(RecordId, u64, Hash8)>);

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        wire::encode(self)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        Ok(wire::decode_exact(bytes)?)
    }
}

impl Response {
    pub fn encode(&self) -> Vec<u8> {
        wire::encode(self)
    }

    /// Reads the response to `request` and checks that it fits.
    pub fn decode(bytes: &[u8], request: &Request) -> Result<Self, ResponseError> {
        let response: Self = wire::decode_exact(bytes).map_err(MessageError)?;
        if !response.answers(request) {
            return Err(ResponseError::WrongKind);
        }
        if let Self::Blob { data, .. } = &response
            && !(1..=MAX_BLOB_PIECE).contains(&data.len())
        {
            return Err(ResponseError::BlobSize);
        }
        Ok(response)
    }

    fn answers(&self, request: &Request) -> bool {
        matches!(
            (request, self),
            (Request::Hello { .. }, Self::Hello { .. })
                | (Request::GetSummary { .. }, Self::Summary { .. })
                | (Request::GetRecords { .. }, Self::Records { .. })
                | (Request::PushRecords { .. }, Self::PushAck { .. })
                | (Request::GetBlob { .. }, Self::Blob { .. } | Self::NotFound)
        )
    }
}
