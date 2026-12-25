//! One small message in both directions: greeting, 50 KB, confirmation.

use std::io;

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::{StreamProtocol, request_response};
use sha2::{Digest, Sha256};

pub const PROTOCOL: StreamProtocol = StreamProtocol::new("/splitp2p-m5/1");
pub const PAYLOAD: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Hello = 0,
    Data = 1,
    Done = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub kind: Kind,
    /// Shows that the sender knows the code.
    pub proof: [u8; 32],
    /// Unix time of the sender in milliseconds.
    pub clock: i64,
    /// Whether the payload received before was right.
    pub ok: bool,
    pub hash: [u8; 32],
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn new(kind: Kind, proof: [u8; 32], ok: bool, payload: Vec<u8>) -> Self {
        Self {
            kind,
            proof,
            clock: crate::unix_ms(),
            ok,
            hash: Sha256::digest(&payload).into(),
            payload,
        }
    }
    pub fn payload_is_right(&self) -> bool {
        self.payload.len() == PAYLOAD
            && <[u8; 32]>::from(Sha256::digest(&self.payload)) == self.hash
    }
}

/// Bytes that no transport can compress or guess.
pub fn payload(seed: &[u8]) -> Vec<u8> {
    let blocks = (0u32..).flat_map(|i| {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(i.to_be_bytes());
        <[u8; 32]>::from(h.finalize())
    });
    blocks.take(PAYLOAD).collect()
}

#[derive(Default, Clone)]
pub struct Codec;

const HEAD: usize = 1 + 32 + 8 + 1 + 32 + 4;

async fn read<T: AsyncRead + Unpin + Send>(io: &mut T) -> io::Result<Packet> {
    let bad = || io::Error::from(io::ErrorKind::InvalidData);
    let mut head = [0; HEAD];
    io.read_exact(&mut head).await?;
    let (kind, rest) = (head[0], &head[1..]);
    let array = |at: usize| <[u8; 32]>::try_from(&rest[at..at + 32]).map_err(|_| bad());
    let len = u32::from_be_bytes(rest[73..77].try_into().map_err(|_| bad())?) as usize;
    if len > PAYLOAD {
        return Err(bad());
    }
    let packet = Packet {
        kind: match kind {
            0 => Kind::Hello,
            1 => Kind::Data,
            2 => Kind::Done,
            _ => return Err(bad()),
        },
        proof: array(0)?,
        clock: i64::from_be_bytes(rest[32..40].try_into().map_err(|_| bad())?),
        ok: rest[40] == 1,
        hash: array(41)?,
        payload: vec![0; len],
    };
    let mut packet = packet;
    io.read_exact(&mut packet.payload).await?;
    Ok(packet)
}

async fn write<T: AsyncWrite + Unpin + Send>(io: &mut T, p: Packet) -> io::Result<()> {
    let mut out = Vec::with_capacity(HEAD + p.payload.len());
    out.push(p.kind as u8);
    out.extend_from_slice(&p.proof);
    out.extend_from_slice(&p.clock.to_be_bytes());
    out.push(u8::from(p.ok));
    out.extend_from_slice(&p.hash);
    out.extend_from_slice(&(p.payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&p.payload);
    io.write_all(&out).await?;
    io.close().await
}

impl request_response::Codec for Codec {
    type Protocol = StreamProtocol;
    type Request = Packet;
    type Response = Packet;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Packet>
    where
        T: AsyncRead + Unpin + Send,
    {
        read(io).await
    }
    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Packet>
    where
        T: AsyncRead + Unpin + Send,
    {
        read(io).await
    }
    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        p: Packet,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write(io, p).await
    }
    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        p: Packet,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write(io, p).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_survive_and_damage_is_noticed() {
        futures::executor::block_on(async {
            let packet = Packet::new(Kind::Data, [7; 32], true, payload(b"x"));
            let mut bytes = futures::io::Cursor::new(Vec::new());
            write(&mut bytes, packet.clone()).await.unwrap();
            let mut bytes = bytes.into_inner();
            let read_back = read(&mut bytes.as_slice()).await.unwrap();
            assert_eq!(read_back, packet);
            assert!(read_back.payload_is_right());
            *bytes.last_mut().unwrap() ^= 1;
            assert!(
                !read(&mut bytes.as_slice())
                    .await
                    .unwrap()
                    .payload_is_right()
            );
            bytes.pop();
            assert!(read(&mut bytes.as_slice()).await.is_err());
        });
        assert_ne!(payload(b"x"), payload(b"y"));
    }
}
