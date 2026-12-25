//! Framing (section 7.5): length as `u32` big-endian, then the sealed bytes.

use std::io;

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::StreamProtocol;
use libp2p::request_response::Codec;

pub(crate) const PROTOCOL: StreamProtocol = StreamProtocol::new("/splitp2p/sync/2");
pub(crate) const MAX_MESSAGE: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub(crate) struct Framed;

async fn read_frame<T: AsyncRead + Unpin + Send>(io: &mut T) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    io.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len);
    if len as usize > MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message too large",
        ));
    }
    // The buffer grows with what really arrives, not with what is claimed.
    let mut bytes = Vec::new();
    io.take(len.into()).read_to_end(&mut bytes).await?;
    if bytes.len() == len as usize {
        Ok(bytes)
    } else {
        Err(io::ErrorKind::UnexpectedEof.into())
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
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Vec<u8>>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_frame(io).await
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Vec<u8>>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_frame(io).await
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        bytes: Vec<u8>,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_frame(io, &bytes).await
    }

    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        bytes: Vec<u8>,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        write_frame(io, &bytes).await
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use futures::executor::block_on;
    use futures::io::Cursor;

    use super::*;

    fn frame(len: u32, body: &[u8]) -> Cursor<Vec<u8>> {
        Cursor::new([&len.to_be_bytes()[..], body].concat())
    }

    #[test]
    fn round_trip() {
        for body in [&b""[..], b"x", &vec![7; MAX_MESSAGE]] {
            let mut io = Cursor::new(Vec::new());
            block_on(write_frame(&mut io, body)).unwrap();
            io.set_position(0);
            assert_eq!(block_on(read_frame(&mut io)).unwrap(), body);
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
        for len in [MAX_MESSAGE as u32 + 1, u32::MAX] {
            let error = block_on(read_frame(&mut OnlyLength(len, false))).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn truncated_is_refused() {
        assert!(block_on(read_frame(&mut frame(5, b"1234"))).is_err());
        assert!(block_on(read_frame(&mut Cursor::new(vec![0, 0, 1]))).is_err());
        assert_eq!(
            block_on(read_frame(&mut frame(3, b"1234"))).unwrap(),
            b"123"
        );
    }
}
