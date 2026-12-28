//! Length-prefixed JSON framing: `u32` big-endian length followed by a JSON document.

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroize;

/// Maximum frame payload (32 MiB). Ordinary messages are a few KiB; the room is for attachment
/// content (base64 on the wire, at most [`MAX_ATTACHMENT_BYTES`] raw bytes per attachment).
pub const MAX_FRAME_LEN: usize = 32 << 20;

/// Hard upper bound of `[limits] attachment_max_bytes`: base64 of this many bytes plus the JSON
/// envelope fits into one frame (several attachments in one multi-part request share a frame).
pub const MAX_ATTACHMENT_BYTES: u64 = 16 << 20;

/// Why reading or writing a frame failed.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// The transport failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The announced or serialized length exceeds [`MAX_FRAME_LEN`].
    #[error("frame of {0} bytes exceeds the {MAX_FRAME_LEN} byte limit")]
    TooLarge(usize),
    /// The payload is not the expected JSON.
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// The peer closed the connection cleanly between frames.
    #[error("connection closed")]
    Closed,
}

/// Serializes `msg` and writes one frame. Buffers holding (possibly secret) payloads are zeroized.
///
/// # Errors
/// If the message cannot be serialized or is too large, or writing fails.
pub async fn write_frame<W, T>(w: &mut W, msg: &T) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut body = serde_json::to_vec(msg)?;
    let res = write_body(w, &body).await;
    body.zeroize();
    res
}

/// Writes length and body; refuses oversized bodies before sending.
async fn write_body<W: AsyncWrite + Unpin>(w: &mut W, body: &[u8]) -> Result<(), FrameError> {
    if body.len() > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(body.len()));
    }
    // Length fits: checked against MAX_FRAME_LEN (1 MiB) above.
    let len = u32::try_from(body.len()).map_err(|_| FrameError::TooLarge(body.len()))?;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(body).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one frame and deserializes it. Returns [`FrameError::Closed`] on a clean EOF
/// before the first length byte.
///
/// # Errors
/// If the peer closed, the frame is too large or not a `T`, or reading fails.
pub async fn read_frame<R, T>(r: &mut R) -> Result<T, FrameError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            // Distinguish "no bytes at all" from a truncated header is not possible with
            // read_exact; both mean the peer is gone, treat as closed.
            return Err(FrameError::Closed);
        }
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(len));
    }
    let mut body = vec![0u8; len];
    let res = r.read_exact(&mut body).await;
    let out = match res {
        Ok(_) => serde_json::from_slice(&body).map_err(FrameError::from),
        Err(e) => Err(e.into()),
    };
    body.zeroize();
    out
}

/// Result of [`read_frame_lenient`]: a frame that parsed, or one that is valid JSON framing but
/// does not deserialize as `T` (e.g. a request variant of a newer client).
#[derive(Debug)]
pub enum Lenient<T> {
    /// The body parsed.
    Ok(T),
    /// `id` is the envelope's `id` when it could be read; `kind` the `body.type` tag if any.
    Malformed {
        /// Envelope `id`, if readable.
        id: Option<u64>,
        /// `body.type` tag, if any.
        kind: Option<String>,
    },
}

/// Like [`read_frame`], but a body that does not deserialize as `T` does not fail the read: the
/// caller can answer it with an error and keep the connection (a request of a newer client must
/// not drop the connection). Transport errors and bytes that are no JSON object stay errors.
///
/// # Errors
/// If the peer closed, the frame is too large or no JSON object, or reading fails.
pub async fn read_frame_lenient<R, T>(r: &mut R) -> Result<Lenient<T>, FrameError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    #[derive(serde::Deserialize)]
    struct Tag {
        r#type: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct Head {
        id: Option<u64>,
        body: Option<Tag>,
    }
    let mut body = read_frame_raw(r, MAX_FRAME_LEN).await?;
    let out = match serde_json::from_slice::<T>(&body) {
        Ok(v) => Ok(Lenient::Ok(v)),
        Err(e) => match serde_json::from_slice::<Head>(&body) {
            Ok(h) => Ok(Lenient::Malformed { id: h.id, kind: h.body.and_then(|b| b.r#type) }),
            Err(_) => Err(FrameError::Json(e)),
        },
    };
    body.zeroize();
    out
}

/// Reads one frame without interpreting it (the bytes are returned as sent; the caller zeroizes
/// them). Used by the relay, which forwards the agent's first frame unchanged.
///
/// # Errors
/// If the peer closed, the frame is longer than `max_len`, or reading fails.
pub async fn read_frame_raw<R>(r: &mut R, max_len: usize) -> Result<Vec<u8>, FrameError>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(FrameError::Closed),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_len.min(MAX_FRAME_LEN) {
        return Err(FrameError::TooLarge(len));
    }
    let mut body = vec![0u8; len];
    if let Err(e) = r.read_exact(&mut body).await {
        body.zeroize();
        return Err(e.into());
    }
    Ok(body)
}

/// Writes already serialized frame bytes (counterpart of [`read_frame_raw`]).
///
/// # Errors
/// If the body is too large or writing fails.
pub async fn write_frame_raw<W>(w: &mut W, body: &[u8]) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
{
    write_body(w, body).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use tokio::io::duplex;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Msg {
        a: u32,
        b: String,
    }

    #[tokio::test]
    async fn roundtrip_multiple_frames() {
        let (mut a, mut b) = duplex(4096);
        let m1 = Msg { a: 1, b: "x".into() };
        let m2 = Msg { a: 2, b: "ü".repeat(100) };
        write_frame(&mut a, &m1).await.unwrap();
        write_frame(&mut a, &m2).await.unwrap();
        assert_eq!(read_frame::<_, Msg>(&mut b).await.unwrap(), m1);
        assert_eq!(read_frame::<_, Msg>(&mut b).await.unwrap(), m2);
    }

    #[tokio::test]
    async fn lenient_reads_keep_the_stream_usable() {
        let (mut a, mut b) = duplex(4096);
        write_frame(&mut a, &serde_json::json!({"id": 7, "body": {"type": "nope"}})).await.unwrap();
        write_frame(&mut a, &Msg { a: 1, b: "x".into() }).await.unwrap();
        match read_frame_lenient::<_, Msg>(&mut b).await.unwrap() {
            Lenient::Malformed { id, kind } => {
                assert_eq!(id, Some(7));
                assert_eq!(kind.as_deref(), Some("nope"));
            }
            Lenient::Ok(_) => panic!("must not parse"),
        }
        assert!(matches!(
            read_frame_lenient::<_, Msg>(&mut b).await.unwrap(),
            Lenient::Ok(Msg { a: 1, .. })
        ));
    }

    #[tokio::test]
    async fn length_prefix_is_big_endian() {
        let (mut a, mut b) = duplex(64);
        write_frame(&mut a, &1u8).await.unwrap();
        let mut buf = [0u8; 5];
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, [0, 0, 0, 1, b'1']);
    }

    #[tokio::test]
    async fn rejects_oversized_write() {
        let (mut a, _b) = duplex(64);
        let big = "x".repeat(MAX_FRAME_LEN);
        assert!(matches!(write_frame(&mut a, &big).await, Err(FrameError::TooLarge(_))));
    }

    #[tokio::test]
    async fn rejects_oversized_read_before_allocating() {
        let (mut a, mut b) = duplex(64);
        a.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        assert!(matches!(read_frame::<_, Msg>(&mut b).await, Err(FrameError::TooLarge(_))));
    }

    #[tokio::test]
    async fn clean_eof_is_closed_and_truncated_body_is_io() {
        let (a, mut b) = duplex(64);
        drop(a);
        assert!(matches!(read_frame::<_, Msg>(&mut b).await, Err(FrameError::Closed)));

        let (mut a, mut b) = duplex(64);
        a.write_all(&10u32.to_be_bytes()).await.unwrap();
        a.write_all(b"{}").await.unwrap();
        drop(a);
        assert!(matches!(read_frame::<_, Msg>(&mut b).await, Err(FrameError::Io(_))));
    }

    #[tokio::test]
    async fn invalid_json_is_reported() {
        let (mut a, mut b) = duplex(64);
        a.write_all(&3u32.to_be_bytes()).await.unwrap();
        a.write_all(b"xyz").await.unwrap();
        assert!(matches!(read_frame::<_, Msg>(&mut b).await, Err(FrameError::Json(_))));
    }
}
