//! Invitations (section 10.1).

use std::fmt;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use minicbor::{Decode, Encode};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{Currency, GroupKeys, GroupSecret};
use crate::ids::{GroupId, Hash};
use crate::text::{clean, is_line};
use crate::wire::{decode_exact, encode};

const PREFIX: &str = "splitp2p://join/";
/// Fits into a QR code.
const MAX_URI_CHARS: usize = 2_900;
const MAX_NAME: usize = 60;
const CHECKSUM_LEN: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InviteError {
    #[error("the invitation is longer than {MAX_URI_CHARS} characters")]
    TooLong,
    #[error("the text is not a SplitP2P invitation")]
    NotAnInvite,
    #[error("the invitation is damaged or incomplete")]
    Checksum,
    #[error("the content of the invitation is malformed")]
    Malformed,
    #[error("the invitation contains an invalid currency")]
    Currency,
    #[error("the group name must have 1 to {MAX_NAME} characters")]
    Name,
}

#[derive(Encode, Decode)]
#[cbor(map)]
struct Wire {
    #[cbor(n(0), with = "minicbor::bytes")]
    secret: [u8; 32],
    #[n(1)]
    currency: String,
    #[n(2)]
    name: String,
}

impl Drop for Wire {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// A checked invitation. Whoever has it can read the whole group.
#[derive(Clone)]
pub struct Invite {
    secret: GroupSecret,
    currency: Currency,
    name: String,
}

impl Invite {
    /// Cleans the name.
    pub fn new(secret: GroupSecret, currency: Currency, name: &str) -> Result<Self, InviteError> {
        Self::checked(secret, currency, clean(name))
    }

    fn checked(secret: GroupSecret, currency: Currency, name: String) -> Result<Self, InviteError> {
        if !is_line(&name, MAX_NAME) {
            return Err(InviteError::Name);
        }
        Ok(Self {
            secret,
            currency,
            name,
        })
    }

    pub fn parse(text: &str) -> Result<Self, InviteError> {
        let text = text.trim();
        if text.chars().count() > MAX_URI_CHARS {
            return Err(InviteError::TooLong);
        }
        let encoded = text.strip_prefix(PREFIX).ok_or(InviteError::NotAnInvite)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| InviteError::NotAnInvite)?;
        let bytes = Zeroizing::new(bytes);
        let (cbor, checksum) = bytes
            .split_last_chunk::<CHECKSUM_LEN>()
            .ok_or(InviteError::Checksum)?;
        if !Hash::of(cbor).0.starts_with(checksum) {
            return Err(InviteError::Checksum);
        }
        let mut wire: Wire = decode_exact(cbor).map_err(|_| InviteError::Malformed)?;
        let currency = Currency::parse(&wire.currency).map_err(|_| InviteError::Currency)?;
        Self::checked(
            GroupSecret::from_bytes(wire.secret),
            currency,
            std::mem::take(&mut wire.name),
        )
    }

    pub fn to_cbor(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(encode(&Wire {
            secret: *self.secret.as_bytes(),
            currency: self.currency.as_str().to_owned(),
            name: self.name.clone(),
        }))
    }

    /// Contains the group secret and must not be logged.
    pub fn to_uri(&self) -> Zeroizing<String> {
        let mut bytes = self.to_cbor();
        let checksum = Hash::of(&bytes);
        bytes.extend_from_slice(&checksum.0[..CHECKSUM_LEN]);
        let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_slice()));
        Zeroizing::new([PREFIX, encoded.as_str()].concat())
    }

    /// The group this invitation leads to.
    pub fn group_id(&self) -> GroupId {
        GroupKeys::derive(&self.secret, self.currency).scope().id
    }
    pub fn secret(&self) -> &GroupSecret {
        &self.secret
    }
    pub fn currency(&self) -> Currency {
        self.currency
    }
    /// A suggestion; the name is only local.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Debug for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invite")
            .field("currency", &self.currency)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}
