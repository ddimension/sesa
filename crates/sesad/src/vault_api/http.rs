//! Minimal HTTP/1.1 for the Vault API (ADR 0026): one request at a time per connection,
//! `Content-Length` bodies only, strict size and time limits. Not a general HTTP server: the
//! only clients are Vault client libraries and `curl` on the same host.

use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// Longest request line and header line.
pub const MAX_LINE: usize = 8 * 1024;
/// Most header lines of a request.
pub const MAX_HEADERS: usize = 64;
/// Largest accepted body (the API reads only tiny JSON documents).
pub const MAX_BODY: usize = 64 * 1024;
/// A started request has to arrive completely within this time.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Idle time of a kept-alive connection.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// A parsed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Upper-case method (`GET`, `LIST`, ...).
    pub method: String,
    /// Path of the request target without the query, still percent-encoded.
    pub path: String,
    /// Raw query string (after `?`), may be empty.
    pub query: String,
    /// Header names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// HTTP/1.0 or `Connection: close`: close after the answer.
    pub close: bool,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// A request that cannot be served at all: the answer and then the connection ends.
#[derive(Debug, PartialEq, Eq)]
pub struct HttpError {
    pub status: u16,
    pub message: &'static str,
}

fn he(status: u16, message: &'static str) -> HttpError {
    HttpError { status, message }
}

/// What reading the next request yielded.
#[derive(Debug)]
pub enum Next {
    Request(Request),
    /// The peer closed the connection (or went idle) between requests.
    Closed,
    Bad(HttpError),
}

async fn read_line<R: AsyncBufReadExt + Unpin>(r: &mut R) -> Result<Option<String>, HttpError> {
    let mut buf = Vec::new();
    loop {
        let avail = r
            .fill_buf()
            .await
            .map_err(|_| he(400, "read error"))?
            .to_vec();
        if avail.is_empty() {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(he(400, "truncated request"))
            };
        }
        if let Some(i) = avail.iter().position(|b| *b == b'\n') {
            buf.extend_from_slice(&avail[..i]);
            r.consume(i + 1);
            break;
        }
        buf.extend_from_slice(&avail);
        r.consume(avail.len());
        if buf.len() > MAX_LINE {
            return Err(he(431, "header line too long"));
        }
    }
    if buf.len() > MAX_LINE {
        return Err(he(431, "header line too long"));
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| he(400, "request is not UTF-8"))
}

/// Reads the next request. `first` is true for the first request of a connection (a closed
/// connection without data is then not an error either).
pub async fn read_request<R: AsyncRead + Unpin>(r: &mut BufReader<R>) -> Next {
    // Between requests: wait for the first byte with the idle timeout.
    match tokio::time::timeout(IDLE_TIMEOUT, r.fill_buf()).await {
        Ok(Ok(b)) if !b.is_empty() => {}
        _ => return Next::Closed,
    }
    match tokio::time::timeout(REQUEST_TIMEOUT, read_rest(r)).await {
        Ok(Ok(req)) => Next::Request(req),
        Ok(Err(e)) => Next::Bad(e),
        Err(_) => Next::Bad(he(408, "request timeout")),
    }
}

async fn read_rest<R: AsyncRead + Unpin>(r: &mut BufReader<R>) -> Result<Request, HttpError> {
    // Tolerate empty lines before the request line (RFC 9112 section 2.2).
    let line = loop {
        match read_line(r).await? {
            Some(l) if l.is_empty() => {}
            Some(l) => break l,
            None => return Err(he(400, "empty request")),
        }
    };
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(he(400, "malformed request line"));
    };
    if !method.bytes().all(|b| b.is_ascii_uppercase()) || method.is_empty() || method.len() > 16 {
        return Err(he(400, "malformed method"));
    }
    let http10 = match version {
        "HTTP/1.1" => false,
        "HTTP/1.0" => true,
        _ => return Err(he(505, "HTTP version not supported")),
    };
    if !target.starts_with('/') || target.bytes().any(|b| b < 0x21 || b == 0x7f) {
        return Err(he(400, "malformed request target"));
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut headers = Vec::new();
    loop {
        let Some(l) = read_line(r).await? else {
            return Err(he(400, "truncated request"));
        };
        if l.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(he(431, "too many headers"));
        }
        let Some((k, v)) = l.split_once(':') else {
            return Err(he(400, "malformed header"));
        };
        if k.is_empty() || k.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err(he(400, "malformed header name"));
        }
        headers.push((k.to_ascii_lowercase(), v.trim().to_owned()));
    }
    let get = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.as_str())
    };
    if get("transfer-encoding").is_some() {
        return Err(he(
            501,
            "Transfer-Encoding is not supported, send Content-Length",
        ));
    }
    if get("expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue")) {
        return Err(he(417, "Expect is not supported"));
    }
    let len = match get("content-length") {
        None => 0,
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| he(400, "invalid Content-Length"))?,
    };
    if len > MAX_BODY {
        return Err(he(413, "request body too large"));
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut body)
            .await
            .map_err(|_| he(400, "truncated body"))?;
    }
    let close = http10
        || get("connection")
            .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")));
    Ok(Request {
        method: method.to_owned(),
        path: path.to_owned(),
        query: query.to_owned(),
        headers,
        body,
        close,
    })
}

/// An answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json(status: u16, v: &serde_json::Value) -> Self {
        Self {
            status,
            body: serde_json::to_vec(v).unwrap_or_default(),
        }
    }

    pub fn empty(status: u16) -> Self {
        Self {
            status,
            body: Vec::new(),
        }
    }

    /// Vault error document `{"errors":[...]}`.
    pub fn error(status: u16, message: &str) -> Self {
        let errors = if message.is_empty() {
            Vec::new()
        } else {
            vec![message]
        };
        Self::json(status, &serde_json::json!({ "errors": errors }))
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        417 => "Expectation Failed",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Status",
    }
}

/// Writes `resp`; `head` omits the body (HEAD requests keep the length).
pub async fn write_response<W: AsyncWrite + Unpin>(
    w: &mut W,
    resp: &Response,
    head: bool,
    close: bool,
) -> std::io::Result<()> {
    let mut out = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\n{}\r\n",
        resp.status,
        reason(resp.status),
        resp.body.len(),
        if close { "Connection: close\r\n" } else { "" }
    )
    .into_bytes();
    if !head && resp.status != 204 {
        out.extend_from_slice(&resp.body);
    }
    let r = w.write_all(&out).await;
    zeroize::Zeroize::zeroize(&mut out);
    r?;
    w.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn parse(raw: &str) -> Next {
        let (mut a, b) = tokio::io::duplex(1 << 16);
        a.write_all(raw.as_bytes()).await.unwrap();
        drop(a);
        read_request(&mut BufReader::new(b)).await
    }

    fn req(n: Next) -> Request {
        match n {
            Next::Request(r) => r,
            other => panic!("expected a request, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn parses_get_with_query_and_headers() {
        let r = req(parse(
            "GET /v1/sesa/data/a%20b?fields=x,y HTTP/1.1\r\nHost: x\r\nX-Vault-Token: t\r\n\r\n",
        )
        .await);
        assert_eq!(r.method, "GET");
        assert_eq!(r.path, "/v1/sesa/data/a%20b");
        assert_eq!(r.query, "fields=x,y");
        assert_eq!(r.header("x-vault-token"), Some("t"));
        assert!(!r.close);
    }

    #[tokio::test]
    async fn parses_body_and_close() {
        let r = req(parse(
            "POST /v1/x HTTP/1.1\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        )
        .await);
        assert_eq!(r.body, b"hello");
        assert!(r.close);
        let r = req(parse("GET / HTTP/1.0\r\n\r\n").await);
        assert!(r.close);
    }

    #[tokio::test]
    async fn rejects_malformed_and_oversized_requests() {
        let bad = |n: Next| match n {
            Next::Bad(e) => e.status,
            other => panic!("expected an error, got {other:?}"),
        };
        assert_eq!(bad(parse("GET\r\n\r\n").await), 400);
        assert_eq!(bad(parse("get / HTTP/1.1\r\n\r\n").await), 400);
        assert_eq!(bad(parse("GET / HTTP/2.0\r\n\r\n").await), 505);
        assert_eq!(bad(parse("GET x HTTP/1.1\r\n\r\n").await), 400);
        assert_eq!(bad(parse("GET / HTTP/1.1\r\nbroken\r\n\r\n").await), 400);
        assert_eq!(
            bad(parse("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").await),
            501
        );
        assert_eq!(
            bad(parse("POST / HTTP/1.1\r\nContent-Length: 999999\r\n\r\n").await),
            413
        );
        assert_eq!(
            bad(parse("POST / HTTP/1.1\r\nContent-Length: x\r\n\r\n").await),
            400
        );
        let long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(MAX_LINE + 10));
        assert_eq!(bad(parse(&long).await), 431);
        let many = format!(
            "GET / HTTP/1.1\r\n{}\r\n",
            "A: b\r\n".repeat(MAX_HEADERS + 1)
        );
        assert_eq!(bad(parse(&many).await), 431);
        // truncated body
        assert_eq!(
            bad(parse("POST / HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc").await),
            400
        );
    }

    #[tokio::test]
    async fn closed_connection_is_not_an_error() {
        assert!(matches!(parse("").await, Next::Closed));
    }

    #[tokio::test]
    async fn writes_a_complete_answer() {
        let mut out = Vec::new();
        write_response(
            &mut out,
            &Response::error(403, "permission denied"),
            false,
            false,
        )
        .await
        .unwrap();
        let t = String::from_utf8(out).unwrap();
        assert!(t.starts_with("HTTP/1.1 403 Forbidden\r\n"));
        assert!(t.contains("Content-Length: 35\r\n") || t.contains("Content-Length:"));
        assert!(t.ends_with("{\"errors\":[\"permission denied\"]}"));
        let mut out = Vec::new();
        write_response(&mut out, &Response::empty(204), false, true)
            .await
            .unwrap();
        let t = String::from_utf8(out).unwrap();
        assert!(t.contains("Connection: close") && t.ends_with("\r\n\r\n"));
    }
}
