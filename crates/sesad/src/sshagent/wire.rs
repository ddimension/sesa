//! OpenSSH agent protocol (draft-miller-ssh-agent): framing, message codec, `session-bind`
//! extension and classification of the data to sign. Pure functions, no I/O besides framing.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest accepted message (OpenSSH uses 256 KiB as well).
pub const MAX_MESSAGE: usize = 256 * 1024;

/// Generic failure reply.
pub const FAILURE: u8 = 5;
/// Generic success reply.
pub const SUCCESS: u8 = 6;
/// Client asks for the identities.
pub const REQUEST_IDENTITIES: u8 = 11;
/// Reply listing identities.
pub const IDENTITIES_ANSWER: u8 = 12;
/// Client asks for a signature.
pub const SIGN_REQUEST: u8 = 13;
/// Reply with a signature.
pub const SIGN_RESPONSE: u8 = 14;
/// Extension message.
pub const EXTENSION: u8 = 27;
/// `SSH_AGENT_RSA_SHA2_256` / `SSH_AGENT_RSA_SHA2_512` sign flags.
pub const FLAG_RSA_SHA2_256: u32 = 2;
/// `SSH_AGENT_RSA_SHA2_512` sign flag.
pub const FLAG_RSA_SHA2_512: u32 = 4;

/// Extension binding the connection to a host key and session.
pub const SESSION_BIND: &str = "session-bind@openssh.com";
/// Extension listing supported extensions.
pub const QUERY: &str = "query";

/// A parsed client message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// List identities.
    RequestIdentities,
    /// Sign data with a key.
    SignRequest {
        /// Public key blob selecting the key.
        key_blob: Vec<u8>,
        /// Data to sign.
        data: Vec<u8>,
        /// Signature flags.
        flags: u32,
    },
    /// Protocol extension.
    Extension {
        /// Extension name.
        name: String,
        /// Extension payload.
        body: Vec<u8>,
    },
    /// Anything else (add/remove/lock/unlock identities, smartcards, ...): answered with
    /// `FAILURE`; the agent is read-only.
    Other(u8),
}

/// A message that does not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("malformed ssh-agent message")]
pub struct Malformed;

/// Cursor over an SSH wire buffer.
pub struct Reader<'a> {
    /// Unread bytes.
    buf: &'a [u8],
}

impl std::fmt::Debug for Reader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader").field("remaining", &self.buf.len()).finish_non_exhaustive()
    }
}

impl<'a> Reader<'a> {
    /// Cursor at the start of `buf`.
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }
    /// True if everything is consumed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    /// Unread bytes.
    #[must_use]
    pub const fn rest(&self) -> &'a [u8] {
        self.buf
    }
    /// Reads one byte.
    ///
    /// # Errors
    /// If the buffer is exhausted.
    pub fn u8(&mut self) -> Result<u8, Malformed> {
        let (&b, rest) = self.buf.split_first().ok_or(Malformed)?;
        self.buf = rest;
        Ok(b)
    }
    /// Reads a big-endian `u32`.
    ///
    /// # Errors
    /// If fewer than four bytes remain.
    pub fn u32(&mut self) -> Result<u32, Malformed> {
        let (h, rest) = self.buf.split_at_checked(4).ok_or(Malformed)?;
        self.buf = rest;
        Ok(u32::from_be_bytes([h[0], h[1], h[2], h[3]]))
    }
    /// Reads a length-prefixed string.
    ///
    /// # Errors
    /// If the buffer is too short.
    pub fn string(&mut self) -> Result<&'a [u8], Malformed> {
        let n = usize::try_from(self.u32()?).map_err(|_| Malformed)?;
        let (s, rest) = self.buf.split_at_checked(n).ok_or(Malformed)?;
        self.buf = rest;
        Ok(s)
    }
    /// Reads a length-prefixed UTF-8 string.
    ///
    /// # Errors
    /// If it is truncated or not UTF-8.
    pub fn utf8(&mut self) -> Result<&'a str, Malformed> {
        std::str::from_utf8(self.string()?).map_err(|_| Malformed)
    }
}

/// Appends a big-endian `u32`.
pub fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Appends a length-prefixed string.
pub fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    // Messages are bounded by MAX_MESSAGE, so the length always fits.
    put_u32(out, u32::try_from(s.len()).unwrap_or(u32::MAX));
    out.extend_from_slice(s);
}

/// Parses the payload of one frame (the type byte and the body).
///
/// # Errors
///
/// If the payload is malformed.
pub fn parse(payload: &[u8]) -> Result<Message, Malformed> {
    let mut r = Reader::new(payload);
    match r.u8()? {
        REQUEST_IDENTITIES => Ok(Message::RequestIdentities),
        SIGN_REQUEST => {
            let key_blob = r.string()?.to_vec();
            let data = r.string()?.to_vec();
            let flags = r.u32()?;
            Ok(Message::SignRequest { key_blob, data, flags })
        }
        EXTENSION => {
            let name = r.utf8()?.to_owned();
            Ok(Message::Extension { name, body: r.rest().to_vec() })
        }
        other => Ok(Message::Other(other)),
    }
}

/// `SSH_AGENT_IDENTITIES_ANSWER` for `(public key blob, comment)` pairs.
#[must_use]
pub fn identities_answer(ids: &[(Vec<u8>, String)]) -> Vec<u8> {
    let mut out = vec![IDENTITIES_ANSWER];
    put_u32(&mut out, u32::try_from(ids.len()).unwrap_or(u32::MAX));
    for (blob, comment) in ids {
        put_string(&mut out, blob);
        put_string(&mut out, comment.as_bytes());
    }
    out
}

/// `SSH_AGENT_SIGN_RESPONSE` carrying the signature blob (`string algo, string sig`).
#[must_use]
pub fn sign_response(signature_blob: &[u8]) -> Vec<u8> {
    let mut out = vec![SIGN_RESPONSE];
    put_string(&mut out, signature_blob);
    out
}

/// Answer to the `query` extension: success plus the supported extension names.
#[must_use]
pub fn query_answer() -> Vec<u8> {
    let mut out = vec![SUCCESS];
    put_string(&mut out, QUERY.as_bytes());
    put_string(&mut out, SESSION_BIND.as_bytes());
    out
}

/// Reads one frame; `Ok(None)` on a clean end of stream before the first byte.
///
/// # Errors
///
/// If reading fails, the stream ends inside a frame or the length is invalid.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > MAX_MESSAGE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ssh-agent message has an invalid length",
        ));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

/// Writes one frame.
///
/// # Errors
/// On I/O failure.
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    put_u32(&mut out, u32::try_from(payload.len()).unwrap_or(u32::MAX));
    out.extend_from_slice(payload);
    w.write_all(&out).await?;
    w.flush().await
}

/// Parsed `session-bind@openssh.com` extension (not yet verified).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBind {
    /// Host key blob.
    pub host_key: Vec<u8>,
    /// SSH session id.
    pub session_id: Vec<u8>,
    /// Signature blob over `session_id` made with the host key.
    pub signature: Vec<u8>,
    /// Bound for agent forwarding.
    pub is_forwarding: bool,
}

/// Parses the `session-bind` body.
///
/// # Errors
/// If it is truncated.
pub fn parse_session_bind(body: &[u8]) -> Result<SessionBind, Malformed> {
    let mut r = Reader::new(body);
    let host_key = r.string()?.to_vec();
    let session_id = r.string()?.to_vec();
    let signature = r.string()?.to_vec();
    let is_forwarding = r.u8()? != 0;
    Ok(SessionBind { host_key, session_id, signature, is_forwarding })
}

/// What the data of a sign request is (never kept beyond this classification).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataKind {
    /// SSH user authentication (`publickey`): session id and user name.
    UserAuth {
        /// SSH session id.
        session_id: Vec<u8>,
        /// Remote user name.
        user: String,
    },
    /// `ssh-keygen -Y sign` / git commit signing (`SSHSIG` magic) and its namespace.
    SshSig {
        /// Signature namespace.
        namespace: String,
    },
    /// Anything else.
    Unknown,
}

impl DataKind {
    /// Short name for audit and approval.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::UserAuth { .. } => "ssh_userauth",
            Self::SshSig { .. } => "sshsig",
            Self::Unknown => "unknown",
        }
    }
}

/// SSH message number of a user authentication request.
const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
/// Preamble of an `SSHSIG` blob.
const SSHSIG_MAGIC: &[u8] = b"SSHSIG";

/// Classifies the data to sign.
#[must_use]
pub fn classify(data: &[u8]) -> DataKind {
    if let Some(rest) = data.strip_prefix(SSHSIG_MAGIC) {
        let mut r = Reader::new(rest);
        return match r.utf8() {
            Ok(ns) => DataKind::SshSig {
                namespace: ns.chars().filter(|c| !c.is_control()).take(64).collect(),
            },
            Err(_) => DataKind::SshSig { namespace: String::new() },
        };
    }
    let mut r = Reader::new(data);
    if let Ok(session_id) = r.string()
        && r.u8() == Ok(SSH_MSG_USERAUTH_REQUEST)
        && let Ok(user) = r.utf8()
    {
        return DataKind::UserAuth {
            session_id: session_id.to_vec(),
            user: user.chars().filter(|c| !c.is_control()).take(64).collect(),
        };
    }
    DataKind::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(out: &mut Vec<u8>, b: &[u8]) {
        put_string(out, b);
    }

    #[test]
    fn parses_identities_and_sign_requests() {
        assert_eq!(parse(&[REQUEST_IDENTITIES]).unwrap(), Message::RequestIdentities);
        let mut p = vec![SIGN_REQUEST];
        s(&mut p, b"blob");
        s(&mut p, b"data");
        put_u32(&mut p, 4);
        assert_eq!(
            parse(&p).unwrap(),
            Message::SignRequest { key_blob: b"blob".to_vec(), data: b"data".to_vec(), flags: 4 }
        );
        // Truncated and over-long strings are rejected, unknown types are passed through.
        assert!(parse(&p[..p.len() - 2]).is_err());
        assert!(parse(&[SIGN_REQUEST, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert_eq!(parse(&[17, 1, 2]).unwrap(), Message::Other(17));
        assert!(parse(&[]).is_err());
    }

    #[test]
    fn encodes_identities_answer() {
        let a =
            identities_answer(&[(b"k1".to_vec(), "one".into()), (b"k2".to_vec(), "two".into())]);
        let mut r = Reader::new(&a);
        assert_eq!(r.u8().unwrap(), IDENTITIES_ANSWER);
        assert_eq!(r.u32().unwrap(), 2);
        assert_eq!(r.string().unwrap(), b"k1");
        assert_eq!(r.utf8().unwrap(), "one");
        assert_eq!(r.string().unwrap(), b"k2");
        assert_eq!(r.utf8().unwrap(), "two");
        assert!(r.is_empty());
        assert_eq!(identities_answer(&[]), [IDENTITIES_ANSWER, 0, 0, 0, 0]);
    }

    #[test]
    fn parses_extensions_and_session_bind() {
        let mut body = Vec::new();
        s(&mut body, b"hostkey");
        s(&mut body, b"sid");
        s(&mut body, b"sig");
        body.push(1);
        let mut p = vec![EXTENSION];
        s(&mut p, SESSION_BIND.as_bytes());
        p.extend_from_slice(&body);
        let Message::Extension { name, body: b } = parse(&p).unwrap() else {
            panic!("not an extension");
        };
        assert_eq!(name, SESSION_BIND);
        let sb = parse_session_bind(&b).unwrap();
        assert_eq!(sb.host_key, b"hostkey");
        assert_eq!(sb.session_id, b"sid");
        assert!(sb.is_forwarding);
        assert!(parse_session_bind(&b[..b.len() - 1]).is_err());
    }

    #[test]
    fn classifies_data() {
        let mut ua = Vec::new();
        s(&mut ua, &[7u8; 32]);
        ua.push(SSH_MSG_USERAUTH_REQUEST);
        s(&mut ua, b"alice");
        s(&mut ua, b"ssh-connection");
        s(&mut ua, b"publickey");
        assert_eq!(
            classify(&ua),
            DataKind::UserAuth { session_id: vec![7u8; 32], user: "alice".into() }
        );
        let mut sig = b"SSHSIG".to_vec();
        s(&mut sig, b"git");
        s(&mut sig, b"");
        assert_eq!(classify(&sig), DataKind::SshSig { namespace: "git".into() });
        assert_eq!(classify(b"random bytes"), DataKind::Unknown);
        assert_eq!(classify(b""), DataKind::Unknown);
        assert_eq!(DataKind::Unknown.label(), "unknown");
    }

    #[tokio::test]
    async fn framing_roundtrip_and_limits() {
        let (mut a, mut b) = tokio::io::duplex(1 << 20);
        write_frame(&mut a, b"hello").await.unwrap();
        assert_eq!(read_frame(&mut b).await.unwrap().unwrap(), b"hello");
        drop(a);
        assert!(read_frame(&mut b).await.unwrap().is_none());
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&u32::to_be_bytes(u32::try_from(MAX_MESSAGE).unwrap() + 1)).await.unwrap();
        assert!(read_frame(&mut b).await.is_err());
    }
}
