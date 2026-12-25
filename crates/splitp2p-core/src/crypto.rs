//! Keys, signatures and message encryption (sections 4, 6.3 and 7.5).

use std::fmt;

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use minicbor::{Decode, Encode};
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::ids::{GroupId, MemberKey};
use crate::validate::GroupScope;

const HKDF_SALT: &[u8] = b"splitp2p/2";
const RECORD_CONTEXT: &[u8] = b"splitp2p/record/2\0";
const PEER_CONTEXT: &[u8] = b"splitp2p/peer/2\0";
const MESSAGE_CONTEXT: &[u8] = b"splitp2p/msg/2\0";
const NONCE_LEN: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("a currency is three ASCII capital letters")]
pub struct InvalidCurrency;

/// Three ASCII capital letters, such as `EUR`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Currency([u8; 3]);

impl Currency {
    pub fn parse(text: &str) -> Result<Self, InvalidCurrency> {
        match <[u8; 3]>::try_from(text.as_bytes()) {
            Ok(code) if code.iter().all(u8::is_ascii_uppercase) => Ok(Self(code)),
            _ => Err(InvalidCurrency),
        }
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default() // always ASCII
    }
}

impl fmt::Debug for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The 32 random bytes that make up a group. Whoever has them can read it.
#[derive(Clone)]
pub struct GroupSecret(Zeroizing<[u8; 32]>);

impl GroupSecret {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut bytes = Zeroizing::new([0; 32]);
        getrandom::fill(bytes.as_mut_slice())?;
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for GroupSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GroupSecret(..)")
    }
}

/// All keys derived from the group secret and currency (section 4.2).
#[derive(Clone)]
pub struct GroupKeys {
    scope: GroupScope,
    prk: Zeroizing<[u8; 32]>,
    message_key: Zeroizing<[u8; 32]>,
    rendezvous: [u8; 16],
}

#[expect(clippy::expect_used, reason = "both lengths are constants and valid")]
fn expand<const N: usize>(prk: &[u8; 32], info: &[&[u8]]) -> [u8; N] {
    let mut out = [0; N];
    Hkdf::<Sha256>::from_prk(prk)
        .expect("32 bytes are enough for SHA-256")
        .expand_multi_info(info, &mut out)
        .expect("output is at most 32 bytes");
    out
}

impl GroupKeys {
    pub fn derive(secret: &GroupSecret, currency: Currency) -> Self {
        let mut input = Zeroizing::new([0; 35]);
        input[..32].copy_from_slice(secret.as_bytes());
        input[32..].copy_from_slice(&currency.0);
        let (prk, _) = Hkdf::<Sha256>::extract(Some(HKDF_SALT), input.as_slice());
        let prk = Zeroizing::new(prk.into());
        Self {
            scope: GroupScope {
                id: GroupId(expand(&prk, &[b"group-id"])),
                currency,
            },
            message_key: Zeroizing::new(expand(&prk, &[b"message-key"])),
            rendezvous: expand(&prk, &[b"rendezvous"]),
            prk,
        }
    }

    pub fn scope(&self) -> GroupScope {
        self.scope
    }

    pub fn message_key(&self) -> &[u8; 32] {
        &self.message_key
    }

    pub fn rendezvous(&self) -> [u8; 16] {
        self.rendezvous
    }

    /// Namespace on a private server: 32 hexadecimal characters.
    pub fn rendezvous_namespace(&self) -> String {
        self.rendezvous.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Multihash of the DHT provider entry. `day` counts UTC days since 1970.
    pub fn dht_multihash(&self, day: u32) -> [u8; 34] {
        let key: [u8; 32] = expand(&self.prk, &[b"dht", &day.to_be_bytes()]);
        let mut out = [0; 34];
        out[..2].copy_from_slice(&[0x12, 0x20]);
        out[2..].copy_from_slice(&key);
        out
    }

    /// Encrypts one message for exactly this sender, receiver and direction.
    pub fn seal(
        &self,
        sender: &[u8],
        receiver: &[u8],
        direction: Direction<'_>,
        plaintext: &[u8],
    ) -> Result<Sealed, SealError> {
        let mut nonce = [0; NONCE_LEN];
        getrandom::fill(&mut nonce)?;
        self.seal_with_nonce(sender, receiver, direction, plaintext, nonce)
    }

    /// Private, because a repeated nonce breaks the encryption.
    fn seal_with_nonce(
        &self,
        sender: &[u8],
        receiver: &[u8],
        direction: Direction<'_>,
        plaintext: &[u8],
        nonce: [u8; NONCE_LEN],
    ) -> Result<Sealed, SealError> {
        let aad = message_aad(sender, receiver, direction).ok_or(SealError::PeerId)?;
        let payload = Payload {
            msg: plaintext,
            aad: &aad,
        };
        let encrypted = self
            .cipher()
            .encrypt(&XNonce::from(nonce), payload)
            .map_err(|_| SealError::Encrypt)?;
        let mut bytes = nonce.to_vec();
        bytes.extend_from_slice(&encrypted);
        Ok(Sealed { bytes, nonce })
    }

    /// Fails alike for a foreign group, a wrong context and changed bytes.
    pub fn open(
        &self,
        sender: &[u8],
        receiver: &[u8],
        direction: Direction<'_>,
        sealed: &[u8],
    ) -> Result<Opened, OpenError> {
        let aad = message_aad(sender, receiver, direction).ok_or(OpenError)?;
        let (nonce, encrypted) = sealed.split_first_chunk::<NONCE_LEN>().ok_or(OpenError)?;
        let payload = Payload {
            msg: encrypted,
            aad: &aad,
        };
        let plaintext = self
            .cipher()
            .decrypt(&XNonce::from(*nonce), payload)
            .map_err(|_| OpenError)?;
        Ok(Opened {
            plaintext,
            nonce: *nonce,
        })
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&*self.message_key).into())
    }
}

impl fmt::Debug for GroupKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupKeys")
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Direction<'a> {
    Request,
    /// Bound to the request by its nonce.
    Response {
        request_nonce: &'a [u8; NONCE_LEN],
    },
}

/// An encrypted message including its nonce at the front.
#[derive(Debug, Clone)]
pub struct Sealed {
    pub bytes: Vec<u8>,
    /// Needed to open the response.
    pub nonce: [u8; NONCE_LEN],
}

#[derive(Clone)]
pub struct Opened {
    pub plaintext: Vec<u8>,
    /// Needed to seal the response.
    pub nonce: [u8; NONCE_LEN],
}

impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opened").finish_non_exhaustive()
    }
}

#[derive(Debug, Error)]
pub enum SealError {
    #[error("the operating system provides no random numbers")]
    Random(#[from] getrandom::Error),
    #[error("a peer id is longer than 65535 bytes")]
    PeerId,
    #[error("encryption failed")]
    Encrypt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the message does not belong to this group, peer or request")]
pub struct OpenError;

/// `None` if a peer id does not fit its length field.
fn message_aad(sender: &[u8], receiver: &[u8], direction: Direction<'_>) -> Option<Vec<u8>> {
    let mut aad = MESSAGE_CONTEXT.to_vec();
    for peer in [sender, receiver] {
        aad.extend_from_slice(&u16::try_from(peer.len()).ok()?.to_be_bytes());
        aad.extend_from_slice(peer);
    }
    match direction {
        Direction::Request => aad.push(0),
        Direction::Response { request_nonce } => {
            aad.push(1);
            aad.extend_from_slice(request_nonce);
        }
    }
    Some(aad)
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("signing failed: {0}")]
pub struct SignError(pub String);

/// Signs with the identity key without revealing it (section 4.1).
pub trait Signer: Send + Sync {
    /// Raw 32 bytes, not X.509.
    fn public_key(&self) -> [u8; 32];
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignError>;
}

/// Identity key held in memory. It is wiped when dropped.
pub struct KeyPair(SigningKey);

impl KeyPair {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let seed = Zeroizing::new(seed);
        Self(SigningKey::from_bytes(&seed))
    }

    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(seed.as_mut_slice())?;
        Ok(Self(SigningKey::from_bytes(&seed)))
    }
}

impl Signer for KeyPair {
    fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64], SignError> {
        let signature = self
            .0
            .try_sign(message)
            .map_err(|e| SignError(e.to_string()))?;
        Ok(signature.to_bytes())
    }
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyPair(public: {})", MemberKey(self.public_key()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("invalid signature")]
pub struct BadSignature;

fn verify(author: &MemberKey, message: &[u8], sig: &[u8; 64]) -> Result<(), BadSignature> {
    VerifyingKey::from_bytes(&author.0)
        .and_then(|key| key.verify_strict(message, &Signature::from_bytes(sig)))
        .map_err(|_| BadSignature)
}

pub(crate) fn sign_record(signer: &dyn Signer, payload: &[u8]) -> Result<[u8; 64], SignError> {
    signer.sign(&[RECORD_CONTEXT, payload].concat())
}

pub(crate) fn verify_record(
    author: &MemberKey,
    payload: &[u8],
    sig: &[u8; 64],
) -> Result<(), BadSignature> {
    verify(author, &[RECORD_CONTEXT, payload].concat(), sig)
}

/// Shows which member is behind a peer. Used only for the online display.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct MemberProof {
    #[n(0)]
    pub member: MemberKey,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub sig: [u8; 64],
}

impl MemberProof {
    /// `peer_id` is the signer's own peer id.
    pub fn sign(signer: &dyn Signer, group: GroupId, peer_id: &[u8]) -> Result<Self, SignError> {
        Ok(Self {
            member: MemberKey(signer.public_key()),
            sig: signer.sign(&[PEER_CONTEXT, &group.0, peer_id].concat())?,
        })
    }

    pub fn verify(&self, group: GroupId, peer_id: &[u8]) -> Result<(), BadSignature> {
        let message = [PEER_CONTEXT, &group.0, peer_id].concat();
        verify(&self.member, &message, &self.sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test vectors `sealed_message` and `sealed_response`, byte for byte.
    #[test]
    fn sealed_vectors() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../../docs/test-vectors.json")).unwrap();
        let keys = GroupKeys::derive(
            &GroupSecret::from_bytes([0x11; 32]),
            Currency::parse("EUR").unwrap(),
        );
        for name in ["sealed_message", "sealed_response"] {
            let get = |field: &str| hex::decode(v[name][field].as_str().unwrap()).unwrap();
            let request_nonce;
            let direction = if v[name]["direction"] == 0 {
                Direction::Request
            } else {
                request_nonce = get("request_nonce").try_into().unwrap();
                Direction::Response {
                    request_nonce: &request_nonce,
                }
            };
            let sender = get("sender_peer_id_bytes");
            let receiver = get("receiver_peer_id_bytes");
            assert_eq!(
                message_aad(&sender, &receiver, direction).unwrap(),
                get("aad")
            );
            let nonce = get("nonce").try_into().unwrap();
            let sealed = keys
                .seal_with_nonce(&sender, &receiver, direction, &get("plaintext"), nonce)
                .unwrap();
            assert_eq!(sealed.bytes, get("sealed"));
        }
    }
}
