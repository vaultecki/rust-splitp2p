//! Framing (section 7.5): length as `u32` big-endian, then the sealed bytes.

use std::io;
use std::sync::Arc;

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::StreamProtocol;
use libp2p::request_response::Codec;
use tokio::sync::OwnedSemaphorePermit;

use crate::gate::{Budget, Gate, Handover, MAX_MESSAGE, Place};

pub(crate) const PROTOCOL: StreamProtocol = StreamProtocol::new("/splitp2p/sync/2");
/// A message on its way. A received one holds its share of the limits until
/// it is dropped.
#[derive(Debug, Default)]
pub(crate) struct Message {
    pub bytes: Vec<u8>,
    _reserved: Option<OwnedSemaphorePermit>,
    _place: Option<Place>,
}

impl From<Vec<u8>> for Message {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            ..Self::default()
        }
    }
}

#[derive(Debug)]
pub(crate) struct Framed {
    /// `None` only in the original, which never reads.
    gate: Option<Arc<Gate>>,
    handover: Handover,
    budget: Budget,
}

impl Framed {
    pub(crate) fn new(handover: Handover, budget: Budget) -> Self {
        Self {
            gate: None,
            handover,
            budget,
        }
    }

    async fn read<T: AsyncRead + Unpin + Send>(
        &self,
        io: &mut T,
        is_request: bool,
    ) -> io::Result<Message> {
        // A closed gate, should one ever be missing.
        let gate = self.gate.clone().unwrap_or_default();
        // The number of responses is limited by the own requests.
        let place = if is_request { gate.enter()? } else { None };
        let mut len = [0; 4];
        io.read_exact(&mut len).await?;
        let len = u32::from_be_bytes(len);
        if len as usize > gate.max_message() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "message too large",
            ));
        }
        let reserved = self.budget.reserve(len).await?;
        // The buffer grows with what really arrives, not with what is claimed.
        let mut bytes = Vec::new();
        io.take(len.into()).read_to_end(&mut bytes).await?;
        if bytes.len() == len as usize {
            Ok(Message {
                bytes,
                _reserved: Some(reserved),
                _place: place,
            })
        } else {
            Err(io::ErrorKind::UnexpectedEof.into())
        }
    }
}

/// The behaviour clones its codec for each connection, and the connection
/// clones it again for each stream. The first clone takes the gate that lies
/// ready, all later ones keep it.
impl Clone for Framed {
    fn clone(&self) -> Self {
        Self {
            gate: self.gate.clone().or_else(|| self.handover.get()),
            handover: self.handover.clone(),
            budget: self.budget.clone(),
        }
    }
}

async fn write_frame<T: AsyncWrite + Unpin + Send>(io: &mut T, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message too large",
        ));
    }
    io.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    io.write_all(bytes).await?;
    io.close().await
}

impl Codec for Framed {
    type Protocol = StreamProtocol;
    type Request = Message;
    type Response = Message;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Message>
    where
        T: AsyncRead + Unpin + Send,
    {
        self.read(io, true).await
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Message>
    where
        T: AsyncRead + Unpin + Send,
    {
        self.read(io, false).await
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        message: Message,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_frame(io, &message.bytes).await
    }

    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        message: Message,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_frame(io, &message.bytes).await
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use futures::FutureExt;
    use futures::executor::block_on;
    use futures::io::Cursor;

    use super::*;

    const EARLY: usize = 64 * 1024;

    fn codec(greeted: bool) -> Framed {
        let codec = Framed {
            gate: Some(Arc::default()),
            handover: Handover::default(),
            budget: Budget::new(),
        };
        if greeted {
            codec.gate.as_ref().unwrap().open();
        }
        codec
    }

    fn frame(len: usize, body: &[u8]) -> Cursor<Vec<u8>> {
        let len = u32::try_from(len).unwrap();
        Cursor::new([&len.to_be_bytes()[..], body].concat())
    }

    fn read(codec: &Framed, mut io: impl AsyncRead + Unpin + Send) -> io::Result<Message> {
        block_on(codec.read(&mut io, true))
    }

    #[test]
    fn round_trip() {
        for body in [&b""[..], b"x", &vec![7; MAX_MESSAGE]] {
            let mut io = Cursor::new(Vec::new());
            block_on(write_frame(&mut io, body)).unwrap();
            io.set_position(0);
            assert_eq!(read(&codec(true), io).unwrap().bytes, body);
        }
        let mut io = Cursor::new(Vec::new());
        assert!(block_on(write_frame(&mut io, &vec![0; MAX_MESSAGE + 1])).is_err());
    }

    /// Hands out the length and fails the test if more is read.
    struct OnlyLength(u32, bool);

    impl AsyncRead for OnlyLength {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            assert!(!self.1, "read beyond the length");
            self.1 = true;
            buf[..4].copy_from_slice(&self.0.to_be_bytes());
            Poll::Ready(Ok(4))
        }
    }

    #[test]
    fn too_large_is_refused_before_reading() {
        for (greeted, len) in [
            (false, EARLY + 1),
            (false, MAX_MESSAGE),
            (true, MAX_MESSAGE + 1),
            (true, u32::MAX as usize),
        ] {
            let codec = codec(greeted);
            for is_request in [true, false] {
                let mut io = OnlyLength(u32::try_from(len).unwrap(), false);
                let error = block_on(codec.read(&mut io, is_request)).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            }
        }
        let largest = frame(EARLY, &vec![1; EARLY]);
        assert_eq!(read(&codec(false), largest).unwrap().bytes.len(), EARLY);
    }

    #[test]
    fn truncated_is_refused() {
        let codec = codec(true);
        assert!(read(&codec, frame(5, b"1234")).is_err());
        assert!(read(&codec, Cursor::new(vec![0, 0, 1])).is_err());
        assert_eq!(read(&codec, frame(3, b"1234")).unwrap().bytes, b"123");
    }

    #[test]
    fn four_requests_at_a_time_before_a_greeting() {
        let codec = codec(false);
        let one = || read(&codec, frame(1, b"x"));
        let mut held: Vec<_> = (0..4).map(|_| one().unwrap()).collect();
        for _ in 0..3 {
            assert!(one().is_err());
        }
        // Responses do not count.
        assert!(block_on(codec.read(&mut frame(1, b"x"), false)).is_ok());
        // One is processed, so another one fits, also after failed ones.
        held.pop();
        assert!(read(&codec, frame(9, b"x")).is_err());
        held.push(one().unwrap());
        assert!(one().is_err());
        // Another connection of the same peer shares the limit.
        assert!(read(&codec.clone(), frame(1, b"x")).is_err());
        codec.gate.as_ref().unwrap().open();
        held.extend((0..20).map(|_| one().unwrap()));
        assert_eq!(held.len(), 24);
    }

    #[test]
    fn all_unprocessed_messages_share_64_mib() {
        let first = codec(true);
        // Another peer with the same budget.
        let second = Framed {
            budget: first.budget.clone(),
            ..codec(true)
        };
        let full = || frame(MAX_MESSAGE, &vec![0; MAX_MESSAGE]);
        let mut held: Vec<_> = (0..16).map(|_| read(&first, full()).unwrap()).collect();
        let mut io = frame(1, b"x");
        let mut waiting = Box::pin(second.read(&mut io, true));
        assert!((&mut waiting).now_or_never().is_none());
        held.pop();
        assert!((&mut waiting).now_or_never().unwrap().is_ok());
    }

    #[test]
    fn clones_keep_their_gate() {
        let handover = Handover::default();
        let original = Framed::new(handover.clone(), Budget::new());
        assert!(original.clone().gate.is_none());
        let codec = codec(false);
        assert!(Arc::ptr_eq(
            codec.gate.as_ref().unwrap(),
            codec.clone().gate.as_ref().unwrap()
        ));
        // Without a gate the strict limits apply.
        assert!(read(&original, frame(EARLY + 1, b"")).is_err());
    }
}
