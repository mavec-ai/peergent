//! Length-prefixed JSON framing (4-byte big-endian u32 + UTF-8 JSON payload).
//!
//! Both sides bound frames before allocating: the reader rejects an oversized
//! length prefix immediately with [`PostboxError::FrameTooLarge`] and never
//! reads the body, and the writer refuses to emit payloads above the cap.

use std::io::ErrorKind;

use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::PostboxError;

pub(crate) fn map_io_error(err: std::io::Error) -> PostboxError {
    match err.kind() {
        ErrorKind::UnexpectedEof
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe => PostboxError::ConnectionClosed,
        ErrorKind::TimedOut => PostboxError::Timeout,
        _ => PostboxError::Io,
    }
}

/// Read one frame, rejecting lengths above `max_bytes` before reading a body.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, PostboxError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(map_io_error)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(PostboxError::Protocol);
    }
    if len > max_bytes {
        return Err(PostboxError::FrameTooLarge);
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(map_io_error)?;
    Ok(payload)
}

/// Serialize and write one length-prefixed JSON frame, rejecting payloads above
/// `max_bytes` before writing anything.
pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
    max_bytes: usize,
) -> Result<(), PostboxError> {
    let payload = serde_json::to_vec(value).map_err(|_| PostboxError::Protocol)?;
    if payload.is_empty() || payload.len() > max_bytes || payload.len() > u32::MAX as usize {
        return Err(PostboxError::FrameTooLarge);
    }
    let len = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len).await.map_err(map_io_error)?;
    writer.write_all(&payload).await.map_err(map_io_error)?;
    writer.flush().await.map_err(map_io_error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use tokio::io::duplex;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        v: u8,
        text: String,
    }

    #[tokio::test]
    async fn frame_roundtrip_and_exact_limit() {
        let (mut client, mut server) = duplex(4096);
        let sample = Sample {
            v: 1,
            text: "hello".to_string(),
        };
        let payload_len = serde_json::to_vec(&sample).unwrap().len();
        write_frame(&mut client, &sample, payload_len)
            .await
            .unwrap();
        let bytes = read_frame(&mut server, payload_len).await.unwrap();
        assert_eq!(serde_json::from_slice::<Sample>(&bytes).unwrap(), sample);
    }

    #[tokio::test]
    async fn write_frame_rejects_oversize_before_writing() {
        let (mut client, mut server) = duplex(4096);
        let sample = Sample {
            v: 1,
            text: "too big".to_string(),
        };
        assert_eq!(
            write_frame(&mut client, &sample, 4).await,
            Err(PostboxError::FrameTooLarge)
        );
        drop(client);
        let mut buf = [0u8; 1];
        let n = server.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "nothing may be written on FrameTooLarge");
    }

    #[tokio::test]
    async fn read_frame_rejects_oversize_length_without_allocating_body() {
        let (mut client, mut server) = duplex(64);
        // Declare a 1 GiB body but send none: read must fail immediately on the
        // length prefix rather than waiting/allocating.
        client
            .write_all(&(1024u32 * 1024 * 1024).to_be_bytes())
            .await
            .unwrap();
        assert_eq!(
            read_frame(&mut server, 128 * 1024).await,
            Err(PostboxError::FrameTooLarge)
        );
    }

    #[tokio::test]
    async fn read_frame_reports_truncation_empty_and_partial_body() {
        let (mut client, mut server) = duplex(64);
        client.write_all(&[0, 0, 0, 0]).await.unwrap();
        assert_eq!(
            read_frame(&mut server, 1024).await,
            Err(PostboxError::Protocol)
        );

        let (mut client, mut server) = duplex(64);
        client.write_all(&[0, 0, 0, 10, b'{']).await.unwrap();
        drop(client);
        assert_eq!(
            read_frame(&mut server, 1024).await,
            Err(PostboxError::ConnectionClosed)
        );

        let (client, mut server) = duplex(64);
        drop(client);
        assert_eq!(
            read_frame(&mut server, 1024).await,
            Err(PostboxError::ConnectionClosed)
        );
    }
}
