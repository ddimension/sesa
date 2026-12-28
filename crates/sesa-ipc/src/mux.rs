//! Stream multiplexing over one byte stream (ADR 0040 point 9): `sesa link-stdio` and the
//! daemon speak this over the stdin/stdout of an `ssh` child, so that a desktop whose ssh cannot
//! forward to a local socket (Windows) reaches hubs, gateways and `sesa remote` hosts.
//!
//! **Handshake** (both directions): 8 bytes [`MAGIC`], version (`u16` big endian, [`VERSION`]),
//! role (`u8`, [`Role`]). Each side checks the other's version and expected role.
//!
//! **Frames**: type (`u8`), channel (`u32` BE), length (`u32` BE), payload. `OPEN`, `EOF` and
//! `CLOSE` carry nothing, `DATA` 1 to [`MAX_DATA`] bytes, `WINDOW` a `u32` credit; `PING` and
//! `PONG` are on channel 0. `EOF` ends one direction of a channel (the sender's local end finished
//! writing, no `DATA` follows), so a half-closing client still gets its answer; `CLOSE` ends the
//! channel and follows when both directions are done or the local end failed. One side of a link opens channels (strictly increasing ids, never reused), the
//! other one accepts them. Every channel has its own flow control: a side may send
//! [`Limits::window`] bytes and more only after `WINDOW` credit. Frames of a channel that was
//! closed are ignored; everything else that does not fit this description ends the link.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

/// First bytes of each direction.
pub const MAGIC: [u8; 8] = *b"sesamux\n";
/// Protocol version; both sides must have the same one.
pub const VERSION: u16 = 1;
/// Longest payload of a `DATA` frame.
pub const MAX_DATA: usize = 64 * 1024;
/// Magic, version (u16) and role (u8).
const HELLO_LEN: usize = MAGIC.len() + 3;
/// Frame type (u8), channel (u32) and payload length (u32).
const HEADER_LEN: usize = 9;
/// Data frames that may wait for the writer before the channels stop reading.
const QUEUED_DATA: usize = 32;
/// A local peer that does not read for this long loses the rest of its channel.
const WRITE_STALL: Duration = Duration::from_secs(60);

/// Opens a channel.
const T_OPEN: u8 = 1;
/// Carries payload bytes.
const T_DATA: u8 = 2;
/// Closes a channel.
const T_CLOSE: u8 = 3;
/// Returns send credit.
const T_WINDOW: u8 = 4;
/// Keepalive request.
const T_PING: u8 = 5;
/// Keepalive answer.
const T_PONG: u8 = 6;
/// Half-close: the sender writes no more.
const T_EOF: u8 = 7;
/// Where the local ends cannot signal a half-close (Windows named pipes), a channel whose other
/// direction ended is closed after this long without output of the local end.
const HALF_CLOSE_LINGER: Duration = Duration::from_secs(10);

/// Which end of a link a side is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The desktop daemon.
    Daemon = 1,
    /// `sesa link-stdio --mode listen`: opens a channel per local connection.
    Listen = 2,
    /// `sesa link-stdio --mode connect`: connects each channel to a local socket.
    Connect = 3,
}

/// Why a link ended.
#[derive(Debug, thiserror::Error)]
pub enum MuxError {
    /// The other end closed the stream.
    #[error("the link was closed by the other end")]
    Closed,
    /// Reading or writing failed.
    #[error("link I/O error: {0}")]
    Io(#[from] io::Error),
    /// Nothing that is a sesa link answered (old sesa, shell output, another program).
    #[error("no sesa link on the other end{0}")]
    NotALink(String),
    /// The other end speaks another protocol version.
    #[error("link protocol version {0} is not supported (this side speaks {VERSION}): update sesa")]
    Version(u16),
    /// A frame that the protocol does not allow.
    #[error("link protocol violation: {0}")]
    Violation(&'static str),
    /// No answer (handshake or keepalive).
    #[error("the link timed out")]
    Timeout,
}

/// One frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// A new channel with this id.
    Open(u32),
    /// Payload of a channel.
    Data(u32, Vec<u8>),
    /// The channel is gone.
    Close(u32),
    /// The sender's local end finished writing.
    Eof(u32),
    /// Returns this many bytes of send credit to a channel.
    Window(u32, u32),
    /// Keepalive request.
    Ping,
    /// Keepalive answer.
    Pong,
}

impl Frame {
    /// Appends the wire form to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let credit;
        let (t, ch, payload): (u8, u32, &[u8]) = match self {
            Self::Open(c) => (T_OPEN, *c, &[]),
            Self::Data(c, d) => (T_DATA, *c, d),
            Self::Close(c) => (T_CLOSE, *c, &[]),
            Self::Eof(c) => (T_EOF, *c, &[]),
            Self::Window(c, n) => {
                credit = n.to_be_bytes();
                (T_WINDOW, *c, &credit)
            }
            Self::Ping => (T_PING, 0, &[]),
            Self::Pong => (T_PONG, 0, &[]),
        };
        out.push(t);
        out.extend_from_slice(&ch.to_be_bytes());
        out.extend_from_slice(&u32::try_from(payload.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(payload);
    }
}

/// Incremental frame parser: the bytes may arrive split anywhere.
#[derive(Debug, Default)]
pub struct Decoder {
    /// Received bytes.
    buf: Vec<u8>,
    /// Start of the unparsed part of `buf`.
    at: usize,
}

impl Decoder {
    /// Adds received bytes.
    pub fn push(&mut self, bytes: &[u8]) {
        if self.at > 0 {
            self.buf.drain(..self.at);
            self.at = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    /// The next complete frame, `None` if more bytes are needed. A wrong type, length or
    /// channel is a violation as soon as the header is there.
    ///
    /// # Errors
    /// If the header is not one the protocol allows.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, MuxError> {
        let rest = &self.buf[self.at..];
        let Some(h) = rest.first_chunk::<HEADER_LEN>() else {
            return Ok(None);
        };
        let t = h[0];
        let ch = u32::from_be_bytes([h[1], h[2], h[3], h[4]]);
        let len = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) as usize;
        let ok_len = match t {
            T_OPEN | T_CLOSE | T_EOF | T_PING | T_PONG => len == 0,
            T_DATA => (1..=MAX_DATA).contains(&len),
            T_WINDOW => len == 4,
            _ => return Err(MuxError::Violation("unknown frame type")),
        };
        if !ok_len {
            return Err(MuxError::Violation("wrong frame length"));
        }
        if matches!(t, T_PING | T_PONG) != (ch == 0) {
            return Err(MuxError::Violation("wrong channel"));
        }
        let Some(payload) = rest.get(HEADER_LEN..HEADER_LEN + len) else {
            return Ok(None);
        };
        let frame = match t {
            T_OPEN => Frame::Open(ch),
            T_DATA => Frame::Data(ch, payload.to_vec()),
            T_CLOSE => Frame::Close(ch),
            T_EOF => Frame::Eof(ch),
            T_WINDOW => Frame::Window(
                ch,
                u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]),
            ),
            T_PING => Frame::Ping,
            _ => Frame::Pong,
        };
        self.at += HEADER_LEN + len;
        Ok(Some(frame))
    }
}

/// Exchanges the hellos. `peer` is the role the other end must have.
///
/// # Errors
/// On I/O failure, timeout, or a peer that is no sesa link, has another version or another role.
pub async fn handshake<R, W>(
    rd: &mut R,
    wr: &mut W,
    mine: Role,
    peer: Role,
    timeout: Duration,
) -> Result<(), MuxError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let step = async {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&VERSION.to_be_bytes());
        out.push(mine as u8);
        wr.write_all(&out).await?;
        wr.flush().await?;
        let mut got = [0u8; HELLO_LEN];
        let mut n = 0;
        while n < HELLO_LEN {
            let r = rd.read(&mut got[n..]).await?;
            if r == 0 {
                return Err(if n == 0 {
                    MuxError::Closed
                } else {
                    MuxError::NotALink(preview(&got[..n]))
                });
            }
            n += r;
            // Fail at once on other output: it would never become a hello.
            let m = n.min(MAGIC.len());
            if got[..m] != MAGIC[..m] {
                return Err(MuxError::NotALink(preview(&got[..n])));
            }
        }
        let version = u16::from_be_bytes([got[8], got[9]]);
        if version != VERSION {
            return Err(MuxError::Version(version));
        }
        if got[10] != peer as u8 {
            return Err(MuxError::Violation("the other end has the wrong role"));
        }
        Ok(())
    };
    tokio::time::timeout(timeout, step).await.map_err(|_| MuxError::Timeout)?
}

/// Unexpected output, printable, for the error message.
fn preview(bytes: &[u8]) -> String {
    let text: String = String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    format!(" (unexpected output: \"{}\")", text.trim())
}

/// Limits of a link; both ends must use the same window.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Bytes a channel may have in flight towards one end.
    pub window: u32,
    /// Most channels open at once.
    pub max_channels: usize,
    /// Interval between keepalive pings.
    pub ping: Duration,
    /// Without any byte from the other end for this long the link is dead.
    pub idle: Duration,
    /// Close a channel this long after its other direction ended if the local end stays silent
    /// (only where a local end cannot be told of the end; `None` = wait for it).
    pub linger: Option<Duration>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            window: 256 * 1024,
            max_channels: 64,
            ping: Duration::from_secs(15),
            idle: Duration::from_secs(45),
            linger: cfg!(windows).then_some(HALF_CLOSE_LINGER),
        }
    }
}

/// A byte stream a channel can be connected to.
pub trait Io: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Io for T {}

/// Makes the local end of a channel the other side opened.
pub type Acceptor = Box<
    dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<Box<dyn Io>>> + Send>>
        + Send
        + Sync
        + 'static,
>;

/// A frame for the writer; data frames hold their queue slot until written.
type Item = (Frame, Option<OwnedSemaphorePermit>);

/// What the handle and the channel tasks ask of the driver.
enum Cmd {
    /// Open a channel to this stream; the reply says whether it was done.
    Open(Box<dyn Io>, oneshot::Sender<bool>),
    /// The local end of a channel is finished.
    Done(u32),
    /// Bytes of a channel were handed to the local end.
    Consumed(u32, u32),
}

/// State of one channel in the driver.
struct Channel {
    /// `None` after the other end sent `EOF`.
    inbound: Option<mpsc::UnboundedSender<Vec<u8>>>,
    /// Bytes this side may still send.
    send_credit: Arc<Semaphore>,
    /// Bytes the other end may still send.
    recv_left: u32,
    /// Stops the reading half when the entry is removed.
    _stop: oneshot::Sender<()>,
}

/// A running link.
pub struct Link {
    /// Commands to the driver.
    cmd: mpsc::UnboundedSender<Cmd>,
    /// The driver task; its result says why the link ended.
    task: JoinHandle<MuxError>,
}

impl Link {
    /// Starts the link on a stream that passed [`handshake`]. `acceptor` = this side accepts the
    /// channels of the other one; `None` = this side opens them with [`Link::open`].
    pub fn start<R, W>(rd: R, wr: W, acceptor: Option<Acceptor>, limits: Limits) -> Self
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(drive(rd, wr, acceptor, limits, cmd_tx.clone(), cmd_rx));
        Self { cmd: cmd_tx, task }
    }

    /// Carries `stream` as a new channel. False: the link is gone or has no channel free (the
    /// stream is dropped).
    pub async fn open(&self, stream: impl Io) -> bool {
        let (tx, rx) = oneshot::channel();
        if self.cmd.send(Cmd::Open(Box::new(stream), tx)).is_err() {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    /// Whether the link still runs.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        !self.task.is_finished()
    }

    /// Waits for the end of the link. Cancel safe.
    pub async fn closed(&mut self) -> MuxError {
        match (&mut self.task).await {
            Ok(e) => e,
            Err(_) => MuxError::Closed,
        }
    }
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link").finish_non_exhaustive()
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Writes the queued frames until the queue closes or writing fails.
async fn write_loop<W: AsyncWrite + Unpin>(
    mut wr: W,
    mut rx: mpsc::UnboundedReceiver<Item>,
    pong_queued: Arc<AtomicBool>,
) -> MuxError {
    let mut buf = Vec::with_capacity(HEADER_LEN + MAX_DATA);
    while let Some((frame, permit)) = rx.recv().await {
        if frame == Frame::Pong {
            pong_queued.store(false, Ordering::SeqCst);
        }
        buf.clear();
        frame.encode(&mut buf);
        let r = async {
            wr.write_all(&buf).await?;
            wr.flush().await
        };
        if let Err(e) = r.await {
            return MuxError::Io(e);
        }
        drop(permit);
    }
    MuxError::Closed
}

/// Parses incoming bytes into frames for the driver.
async fn read_loop<R: AsyncRead + Unpin>(mut rd: R, tx: mpsc::Sender<Result<Frame, MuxError>>) {
    let mut decoder = Decoder::default();
    let mut chunk = vec![0u8; 32 * 1024];
    loop {
        loop {
            match decoder.next_frame() {
                Ok(Some(f)) => {
                    if tx.send(Ok(f)).await.is_err() {
                        return;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    return;
                }
            }
        }
        match rd.read(&mut chunk).await {
            Ok(0) => {
                let _ = tx.send(Err(MuxError::Closed)).await;
                return;
            }
            Ok(n) => decoder.push(&chunk[..n]),
            Err(e) => {
                let _ = tx.send(Err(e.into())).await;
                return;
            }
        }
    }
}

/// Aborts a task when dropped.
struct Aborted<T>(JoinHandle<T>);

impl<T> Drop for Aborted<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Owns the channel table of a running link.
struct Driver {
    /// Limits of the link.
    limits: Limits,
    /// Queue of the writer.
    out: mpsc::UnboundedSender<Item>,
    /// Commands back to the driver, for the channel tasks.
    cmd: mpsc::UnboundedSender<Cmd>,
    /// Bounds the queued data frames.
    data_slots: Arc<Semaphore>,
    /// Open channels by id.
    channels: HashMap<u32, Channel>,
    /// Highest channel id used so far (ours when we open, the peer's when we accept).
    last_id: u32,
    /// One task per channel.
    tasks: JoinSet<()>,
}

impl Driver {
    /// Queues a control frame.
    fn send(&self, f: Frame) {
        let _ = self.out.send((f, None));
    }

    /// A channel frame for an id we do not have: late frames of a closed channel are fine.
    const fn known(&self, id: u32) -> Result<(), MuxError> {
        if id <= self.last_id {
            Ok(())
        } else {
            Err(MuxError::Violation("frame for a channel that was never opened"))
        }
    }

    /// Registers channel `id` and starts its task.
    fn add(&mut self, id: u32, local: Local) {
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let (stop_tx, stop_rx) = oneshot::channel();
        let credit = Arc::new(Semaphore::new(self.limits.window as usize));
        self.channels.insert(
            id,
            Channel {
                inbound: Some(in_tx),
                send_credit: credit.clone(),
                recv_left: self.limits.window,
                _stop: stop_tx,
            },
        );
        let ch = ChannelTask {
            id,
            out: self.out.clone(),
            cmd: self.cmd.clone(),
            data_slots: self.data_slots.clone(),
            credit,
            linger: self.limits.linger,
        };
        self.tasks.spawn(ch.run(local, in_rx, stop_rx));
    }

    /// Handles one frame of the other end; an error ends the link.
    fn frame(&mut self, f: Frame, acceptor: Option<&Arc<Acceptor>>) -> Result<(), MuxError> {
        match f {
            Frame::Open(id) => {
                let Some(a) = acceptor else {
                    return Err(MuxError::Violation("this side does not accept channels"));
                };
                if id <= self.last_id {
                    return Err(MuxError::Violation("channel id used again"));
                }
                if self.channels.len() >= self.limits.max_channels {
                    return Err(MuxError::Violation("too many channels"));
                }
                self.last_id = id;
                self.add(id, Local::Accept(a.clone()));
            }
            Frame::Data(id, data) => {
                self.known(id)?;
                if let Some(c) = self.channels.get_mut(&id) {
                    let n = u32::try_from(data.len()).unwrap_or(u32::MAX);
                    c.recv_left = c
                        .recv_left
                        .checked_sub(n)
                        .ok_or(MuxError::Violation("more data than the window"))?;
                    let Some(inbound) = &c.inbound else {
                        return Err(MuxError::Violation("data after the end of the stream"));
                    };
                    let _ = inbound.send(data);
                }
            }
            Frame::Close(id) => {
                self.known(id)?;
                self.channels.remove(&id);
            }
            Frame::Eof(id) => {
                self.known(id)?;
                if let Some(c) = self.channels.get_mut(&id)
                    && c.inbound.take().is_none()
                {
                    return Err(MuxError::Violation("end of the stream sent twice"));
                }
            }
            Frame::Window(id, n) => {
                self.known(id)?;
                if let Some(c) = self.channels.get(&id) {
                    let have = c.send_credit.available_permits();
                    if n == 0
                        || n > self.limits.window
                        || have + n as usize > self.limits.window as usize
                    {
                        return Err(MuxError::Violation("wrong window credit"));
                    }
                    c.send_credit.add_permits(n as usize);
                }
            }
            Frame::Ping | Frame::Pong => {}
        }
        Ok(())
    }

    /// Handles one command; `accepts` is true on the side that takes channels.
    fn command(&mut self, c: Cmd, accepts: bool) {
        match c {
            Cmd::Open(stream, reply) => {
                let ok = !accepts
                    && self.channels.len() < self.limits.max_channels
                    && self.last_id < u32::MAX;
                if ok {
                    self.last_id += 1;
                    let id = self.last_id;
                    self.send(Frame::Open(id));
                    self.add(id, Local::Ready(stream));
                }
                let _ = reply.send(ok);
            }
            Cmd::Done(id) => {
                if self.channels.remove(&id).is_some() {
                    self.send(Frame::Close(id));
                }
            }
            Cmd::Consumed(id, n) => {
                if let Some(c) = self.channels.get_mut(&id) {
                    c.recv_left = c.recv_left.saturating_add(n).min(self.limits.window);
                    self.send(Frame::Window(id, n));
                }
            }
        }
    }
}

/// Runs a link until it fails or is closed.
async fn drive<R, W>(
    rd: R,
    wr: W,
    acceptor: Option<Acceptor>,
    limits: Limits,
    cmd_tx: mpsc::UnboundedSender<Cmd>,
    mut cmd_rx: mpsc::UnboundedReceiver<Cmd>,
) -> MuxError
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    let acceptor = acceptor.map(Arc::new);
    let (out_tx, out_rx) = mpsc::unbounded_channel();
    let pong_queued = Arc::new(AtomicBool::new(false));
    let mut writer = Aborted(tokio::spawn(write_loop(wr, out_rx, pong_queued.clone())));
    let (in_tx, mut in_rx) = mpsc::channel(8);
    let _reader = Aborted(tokio::spawn(read_loop(rd, in_tx)));
    let mut d = Driver {
        limits,
        out: out_tx,
        cmd: cmd_tx,
        data_slots: Arc::new(Semaphore::new(QUEUED_DATA)),
        channels: HashMap::new(),
        last_id: 0,
        tasks: JoinSet::new(),
    };
    let mut ping = tokio::time::interval(limits.ping);
    let mut last_rx = Instant::now();
    loop {
        tokio::select! {
            f = in_rx.recv() => {
                let frame = match f {
                    Some(Ok(f)) => f,
                    Some(Err(e)) => return e,
                    None => return MuxError::Closed,
                };
                last_rx = Instant::now();
                if frame == Frame::Ping {
                    // One queued answer is enough, however many pings arrive.
                    if !pong_queued.swap(true, Ordering::SeqCst) {
                        d.send(Frame::Pong);
                    }
                } else if let Err(e) = d.frame(frame, acceptor.as_ref()) {
                    return e;
                }
            }
            c = cmd_rx.recv() => {
                if let Some(c) = c {
                    d.command(c, acceptor.is_some());
                }
            }
            r = &mut writer.0 => return r.unwrap_or(MuxError::Closed),
            _ = ping.tick() => {
                if last_rx.elapsed() > limits.idle {
                    return MuxError::Timeout;
                }
                d.send(Frame::Ping);
            }
            Some(_) = d.tasks.join_next(), if !d.tasks.is_empty() => {}
        }
    }
}

/// Where the local end of a new channel comes from.
enum Local {
    /// A stream that exists.
    Ready(Box<dyn Io>),
    /// A stream to make.
    Accept(Arc<Acceptor>),
}

/// What the task of one channel needs.
struct ChannelTask {
    /// Channel id.
    id: u32,
    /// Queue of the writer.
    out: mpsc::UnboundedSender<Item>,
    /// Commands to the driver.
    cmd: mpsc::UnboundedSender<Cmd>,
    /// Bounds the queued data frames.
    data_slots: Arc<Semaphore>,
    /// Bytes that may still be sent.
    credit: Arc<Semaphore>,
    /// See [`Limits::linger`].
    linger: Option<Duration>,
}

/// How the local end of a channel stopped sending.
#[derive(Debug, PartialEq, Eq)]
enum Upload {
    /// End of stream: the other direction goes on.
    Eof,
    /// Failed, or the link is gone.
    Broken,
}

/// Returns `after` once the other direction ended, never without a limit.
async fn linger(ended: &mut watch::Receiver<bool>, after: Option<Duration>) {
    match after {
        Some(d) if ended.wait_for(|e| *e).await.is_ok() => tokio::time::sleep(d).await,
        _ => std::future::pending().await,
    }
}

impl ChannelTask {
    /// Copies both directions between the local end and the link.
    async fn run(
        self,
        local: Local,
        mut inbound: mpsc::UnboundedReceiver<Vec<u8>>,
        mut stop: oneshot::Receiver<()>,
    ) {
        let stream = match local {
            Local::Ready(s) => s,
            Local::Accept(a) => match a().await {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("link channel: cannot connect the local end: {e}");
                    let _ = self.cmd.send(Cmd::Done(self.id));
                    return;
                }
            },
        };
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (ended_tx, mut ended_rx) = watch::channel(false);
        // local -> link, until the local end is done or the channel is removed
        let up = async {
            tokio::select! {
                _ = &mut stop => {}
                r = self.upload(&mut rd, &mut ended_rx) => match r {
                    Upload::Eof => {
                        let _ = self.out.send((Frame::Eof(self.id), None));
                    }
                    Upload::Broken => {
                        let _ = self.cmd.send(Cmd::Done(self.id));
                    }
                }
            }
        };
        // link -> local, until the other end is done and everything is written
        let down = async {
            let mut consumed = 0u32;
            while let Some(data) = inbound.recv().await {
                let write = async {
                    wr.write_all(&data).await?;
                    wr.flush().await
                };
                if !matches!(tokio::time::timeout(WRITE_STALL, write).await, Ok(Ok(()))) {
                    let _ = self.cmd.send(Cmd::Done(self.id));
                    break;
                }
                consumed += u32::try_from(data.len()).unwrap_or(0);
                if consumed >= 16 * 1024 || inbound.is_empty() {
                    let _ = self.cmd.send(Cmd::Consumed(self.id, consumed));
                    consumed = 0;
                }
            }
            let _ = wr.shutdown().await;
            let _ = ended_tx.send(true);
        };
        tokio::join!(up, down);
        // both directions are done (nothing happens if the channel is already gone)
        let _ = self.cmd.send(Cmd::Done(self.id));
    }

    /// Sends what the local end writes, as far as the credit allows.
    async fn upload(
        &self,
        rd: &mut (impl AsyncRead + Unpin),
        ended: &mut watch::Receiver<bool>,
    ) -> Upload {
        let mut buf = vec![0u8; MAX_DATA];
        loop {
            // At least one byte of credit, then whatever else is there.
            let Ok(first) = self.credit.acquire().await else {
                return Upload::Broken;
            };
            first.forget();
            let extra = self.credit.available_permits().min(MAX_DATA - 1);
            let extra = u32::try_from(extra).unwrap_or(0);
            if let Ok(p) = self.credit.try_acquire_many(extra) {
                p.forget();
            } else {
                // Only this task takes credit, so the permits are still there.
                return Upload::Broken;
            }
            let have = 1 + extra as usize;
            let read = tokio::select! {
                r = rd.read(&mut buf[..have]) => r,
                () = linger(ended, self.linger) => return Upload::Broken,
            };
            let n = match read {
                Ok(0) => return Upload::Eof,
                Err(_) => return Upload::Broken,
                Ok(n) => n,
            };
            self.credit.add_permits(have - n);
            let Ok(slot) = self.data_slots.clone().acquire_owned().await else {
                return Upload::Broken;
            };
            if self.out.send((Frame::Data(self.id, buf[..n].to_vec()), Some(slot))).is_err() {
                return Upload::Broken;
            }
        }
    }
}

#[cfg(test)]
#[expect(clippy::cast_possible_truncation, reason = "test data is built from small numbers")]
mod tests {
    use super::*;
    use tokio::io::{DuplexStream, duplex};

    /// Small deterministic generator (the tests need no randomness crate).
    struct Rng(u64);
    impl Rng {
        fn next(&mut self, below: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % below as u64) as usize
        }
    }

    fn random_frame(r: &mut Rng) -> Frame {
        let ch = 1 + r.next(1000) as u32;
        match r.next(7) {
            0 => Frame::Open(ch),
            1 => {
                let len = 1 + if r.next(8) == 0 { r.next(MAX_DATA) } else { r.next(200) };
                Frame::Data(ch, (0..len).map(|i| (i ^ len) as u8).collect())
            }
            2 => Frame::Close(ch),
            3 => Frame::Window(ch, r.next(1 << 20) as u32),
            6 => Frame::Eof(ch),
            4 => Frame::Ping,
            _ => Frame::Pong,
        }
    }

    #[test]
    fn frames_survive_any_split() {
        let mut r = Rng(0x1234_5678_9abc_def1);
        for _ in 0..200 {
            let frames: Vec<Frame> = (0..=r.next(20)).map(|_| random_frame(&mut r)).collect();
            let mut wire = Vec::new();
            for f in &frames {
                f.encode(&mut wire);
            }
            let mut d = Decoder::default();
            let mut got = Vec::new();
            let mut at = 0;
            while at < wire.len() {
                let max = if r.next(2) == 0 { 7 } else { 9000 };
                let n = (1 + r.next(max)).min(wire.len() - at);
                d.push(&wire[at..at + n]);
                at += n;
                while let Some(f) = d.next_frame().unwrap() {
                    got.push(f);
                }
            }
            assert_eq!(got, frames);
        }
    }

    #[test]
    fn garbage_never_panics_and_bad_headers_are_violations() {
        let mut r = Rng(42);
        for _ in 0..2000 {
            let junk: Vec<u8> = (0..r.next(64)).map(|_| r.next(256) as u8).collect();
            let mut d = Decoder::default();
            d.push(&junk);
            while let Ok(Some(_)) = d.next_frame() {}
        }
        let header = |t: u8, ch: u32, len: u32| {
            let mut v = vec![t];
            v.extend_from_slice(&ch.to_be_bytes());
            v.extend_from_slice(&len.to_be_bytes());
            v
        };
        for bad in [
            header(0, 1, 0),
            header(8, 1, 0),
            header(T_EOF, 1, 1),
            header(T_EOF, 0, 0),
            header(T_OPEN, 1, 1),
            header(T_DATA, 1, 0),
            header(T_DATA, 1, MAX_DATA as u32 + 1),
            header(T_DATA, 1, u32::MAX),
            header(T_WINDOW, 1, 3),
            header(T_PING, 1, 0),
            header(T_CLOSE, 0, 0),
        ] {
            let mut d = Decoder::default();
            d.push(&bad);
            assert!(matches!(d.next_frame(), Err(MuxError::Violation(_))), "{bad:?}");
        }
    }

    #[tokio::test]
    #[expect(clippy::many_single_char_names, reason = "two ends with a read and a write half each")]
    async fn handshake_checks_magic_version_role_and_time() {
        let t = Duration::from_secs(5);
        let (a, b) = duplex(64);
        let (mut ar, mut aw) = tokio::io::split(a);
        let (mut br, mut bw) = tokio::io::split(b);
        let (x, y) = tokio::join!(
            handshake(&mut ar, &mut aw, Role::Daemon, Role::Listen, t),
            handshake(&mut br, &mut bw, Role::Listen, Role::Daemon, t),
        );
        assert!(x.is_ok() && y.is_ok());
        let answer = |bytes: &'static [u8]| async move {
            let (a, mut b) = duplex(64);
            let (mut ar, mut aw) = tokio::io::split(a);
            b.write_all(bytes).await.unwrap();
            handshake(&mut ar, &mut aw, Role::Daemon, Role::Listen, Duration::from_millis(100))
                .await
        };
        let e = answer(b"Welcome to host\n").await.unwrap_err();
        assert!(matches!(&e, MuxError::NotALink(s) if s.contains("Welcome")), "{e}");
        assert!(matches!(answer(b"sesamux\n\x00\x02\x02").await, Err(MuxError::Version(2))));
        assert!(matches!(answer(b"sesamux\n\x00\x01\x03").await, Err(MuxError::Violation(_))));
        assert!(matches!(answer(b"sesa").await, Err(MuxError::Timeout)));
    }

    fn links(limits: Limits, acceptor: Acceptor) -> (Link, Link) {
        let (a, b) = duplex(4096);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        (Link::start(ar, aw, None, limits), Link::start(br, bw, Some(acceptor), limits))
    }

    /// An acceptor that echoes.
    fn echo() -> Acceptor {
        Box::new(|| {
            Box::pin(async {
                let (mine, theirs) = duplex(1024);
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(theirs);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
                Ok(Box::new(mine) as Box<dyn Io>)
            })
        })
    }

    #[expect(clippy::similar_names, reason = "`send` and `seed` are clear here")]
    async fn round_trip(open: &Link, len: usize, seed: u8) {
        let (local, mine) = duplex(1000);
        assert!(open.open(mine).await);
        let (mut r, mut w) = tokio::io::split(local);
        let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_add(seed)).collect();
        let send = data.clone();
        let writer = tokio::spawn(async move {
            w.write_all(&send).await.unwrap();
            w
        });
        let mut got = vec![0u8; len];
        r.read_exact(&mut got).await.unwrap();
        assert_eq!(got, data);
        drop(writer.await.unwrap());
    }

    #[tokio::test]
    async fn channels_carry_more_than_a_window_concurrently() {
        let limits = Limits { window: 8 * 1024, ..Limits::default() };
        let (open, _accept) = links(limits, echo());
        let open = Arc::new(open);
        let mut set = JoinSet::new();
        for i in 0..20u8 {
            let o = open.clone();
            set.spawn(async move { round_trip(&o, 100_000 + usize::from(i), i).await });
        }
        while let Some(r) = set.join_next().await {
            r.unwrap();
        }
        assert!(open.is_alive());
    }

    #[tokio::test]
    #[expect(clippy::large_stack_arrays, reason = "a test payload")]
    async fn a_stalled_channel_does_not_block_the_others() {
        let limits = Limits { window: 4 * 1024, ..Limits::default() };
        let (open, _accept) = links(limits, echo());
        // never read: the echo fills the windows of this channel only
        let (mut stalled, mine) = duplex(100);
        assert!(open.open(mine).await);
        let _w = tokio::spawn(async move {
            let _ = stalled.write_all(&[1u8; 100_000]).await;
            stalled
        });
        tokio::time::timeout(Duration::from_secs(10), round_trip(&open, 50_000, 3)).await.unwrap();
    }

    #[tokio::test]
    async fn close_reaches_the_other_end_and_the_channel_limit_holds() {
        let limits = Limits { max_channels: 2, ..Limits::default() };
        let (open, _accept) = links(limits, echo());
        let mut ends = Vec::new();
        for _ in 0..2 {
            let (local, mine) = duplex(64);
            assert!(open.open(mine).await);
            ends.push(local);
        }
        let (_l, mine) = duplex(64);
        assert!(!open.open(mine).await, "third channel refused");
        // closing one local end frees its channel
        let mut first = ends.remove(0);
        first.write_all(b"x").await.unwrap();
        first.shutdown().await.unwrap();
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), first.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        // the slot is free as soon as both directions of that channel are done
        for i in 0.. {
            let (mut local, mine) = duplex(64);
            if open.open(mine).await {
                local.write_all(b"y").await.unwrap();
                let mut got = [0u8; 1];
                local.read_exact(&mut got).await.unwrap();
                break;
            }
            assert!(i < 500, "slot not freed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// An acceptor whose local end answers only after it read everything.
    fn answers_at_the_end() -> Acceptor {
        Box::new(|| {
            Box::pin(async {
                let (mine, mut theirs) = duplex(1024);
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    theirs.read_to_end(&mut req).await.unwrap();
                    theirs.write_all(&req).await.unwrap();
                    theirs.write_all(b" done").await.unwrap();
                    theirs.shutdown().await.unwrap();
                });
                Ok(Box::new(mine) as Box<dyn Io>)
            })
        })
    }

    #[tokio::test]
    async fn a_half_closed_client_still_gets_the_answer() {
        let (open, _accept) = links(Limits::default(), answers_at_the_end());
        let (mut local, mine) = duplex(64);
        assert!(open.open(mine).await);
        local.write_all(b"request").await.unwrap();
        local.shutdown().await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), local.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"request done");
        assert!(open.is_alive());
    }

    #[tokio::test]
    async fn a_silent_local_end_is_closed_after_the_linger_where_set() {
        let limits = Limits {
            max_channels: 1,
            linger: Some(Duration::from_millis(100)),
            ..Limits::default()
        };
        // never ends and never writes, whatever it is told
        let deaf: Acceptor = Box::new(|| {
            Box::pin(async {
                let (mine, theirs) = duplex(64);
                tokio::spawn(async move {
                    let _keep = theirs;
                    std::future::pending::<()>().await;
                });
                Ok(Box::new(mine) as Box<dyn Io>)
            })
        });
        let (open, _accept) = links(limits, deaf);
        let (mut local, mine) = duplex(64);
        assert!(open.open(mine).await);
        local.shutdown().await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), local.read_to_end(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert!(got.is_empty() && open.is_alive());
    }

    #[tokio::test]
    async fn a_refused_local_end_closes_the_channel_and_the_end_drops_streams() {
        let refuse: Acceptor =
            Box::new(|| Box::pin(async { Err(io::Error::other("nothing there")) }));
        let (mut open, mut accept) = links(Limits::default(), refuse);
        let (mut local, mine) = duplex(64);
        assert!(open.open(mine).await);
        let mut buf = Vec::new();
        local.read_to_end(&mut buf).await.unwrap();
        assert!(buf.is_empty() && open.is_alive());
        accept.task.abort();
        let _ = accept.closed().await;
        assert!(matches!(open.closed().await, MuxError::Closed | MuxError::Io(_)));
    }

    /// A raw peer: whatever it writes goes into a link that accepts channels.
    async fn violates(frames: &[Frame], limits: Limits) -> MuxError {
        let (a, mut raw): (DuplexStream, DuplexStream) = duplex(1 << 20);
        let (ar, aw) = tokio::io::split(a);
        let hang: Acceptor = Box::new(|| Box::pin(std::future::pending()));
        let mut link = Link::start(ar, aw, Some(hang), limits);
        let mut wire = Vec::new();
        for f in frames {
            f.encode(&mut wire);
        }
        raw.write_all(&wire).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), link.closed()).await.unwrap()
    }

    #[tokio::test]
    async fn protocol_violations_end_the_link() {
        let small = Limits { window: 10, max_channels: 1, ..Limits::default() };
        for bad in [
            vec![Frame::Data(1, vec![0])],
            vec![Frame::Close(5)],
            vec![Frame::Open(1), Frame::Open(1)],
            vec![Frame::Open(1), Frame::Open(2)],
            vec![Frame::Open(1), Frame::Data(1, vec![0; 11])],
            vec![Frame::Open(1), Frame::Window(1, 1)],
            vec![Frame::Eof(3)],
            vec![Frame::Open(1), Frame::Eof(1), Frame::Eof(1)],
            vec![Frame::Open(1), Frame::Eof(1), Frame::Data(1, vec![0])],
        ] {
            let e = violates(&bad, small).await;
            assert!(matches!(e, MuxError::Violation(_)), "{bad:?}: {e}");
        }
        // late frames of a closed channel are not a violation; silence is a timeout
        let quick = Limits {
            ping: Duration::from_millis(20),
            idle: Duration::from_millis(100),
            ..Limits::default()
        };
        let e = violates(
            &[
                Frame::Open(1),
                Frame::Close(1),
                Frame::Data(1, vec![0]),
                Frame::Window(1, 5),
                Frame::Ping,
            ],
            quick,
        )
        .await;
        assert!(matches!(e, MuxError::Timeout), "{e}");
    }
}
