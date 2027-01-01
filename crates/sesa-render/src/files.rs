//! Delivery of secret content as files for `sesa run --file NAME=...` (P2.11, ADR 0014).
//!
//! Three modes, all of which hand the command a PATH (never the content):
//!
//! * [`FileMode::Memfd`] (Linux default): an anonymous `memfd_create` file, sealed against
//!   writes, shrinking and growing after it was filled. The path is `/proc/self/fd/N`; it is
//!   valid only inside the process tree that inherited the descriptor (the child clears
//!   `FD_CLOEXEC` on exactly these descriptors, see [`FileDelivery::inherit_fds`]). Nothing
//!   exists in the file system, re-opening and seeking work.
//! * [`FileMode::Fifo`]: a named pipe in a private `0700` directory below
//!   `$XDG_RUNTIME_DIR/sesa/render/`. A helper thread writes the content to every reader, at
//!   most `max_reads` times (default 1); afterwards the fifo is unlinked. No seek, no
//!   second read by default.
//! * [`FileMode::Tmpfs`]: a `0600` file in the same kind of private directory (tmpfs when
//!   `$XDG_RUNTIME_DIR` is one), removed on [`FileDelivery::cleanup`] / drop and by
//!   [`crate::sweep_stale`] after a crash.
//!
//! Without `$XDG_RUNTIME_DIR` (macOS, minimal environments) the directory falls back to
//! `/dev/shm` on Linux and to a private directory in the temp dir elsewhere, with a warning
//! when it is not a tmpfs. Content is never written to a path outside the private directory.
//!
//! **Windows** has only the file mode (`tmpfs` by name, `memfd` falls back to it): a file with an
//! owner-only DACL in a private directory below `%LOCALAPPDATA%\sesa\tmp`, on disk, deleted after
//! the command. It is weaker than memfd and fifo: other processes of the same user can open it
//! while the command runs, nothing limits the number of reads, and it can reach the disk (see the
//! crate documentation). `fifo` is refused with an error rather than silently downgraded.

use std::fs;
use std::io::Write;
#[cfg(target_os = "linux")]
use std::os::fd::FromRawFd;
#[cfg(unix)]
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::thread::JoinHandle;
#[cfg(unix)]
use std::time::Duration;

use sesa_platform::fs as private;

use crate::{
    RenderError, Result, check_base, env_runtime_dir, remove_file_reliably, render_base,
    statfs_is_memfs,
};

/// Shorthand for an `Err` with a message.
fn e<T>(m: impl Into<String>) -> Result<T> {
    Err(RenderError::Msg(m.into()))
}

/// How a file is handed to the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileMode {
    /// Sealed anonymous `memfd` (Linux only).
    Memfd,
    /// Named pipe that serves the content a limited number of times.
    Fifo,
    /// `0600` file in the private directory.
    Tmpfs,
}

impl FileMode {
    /// The mode named `memfd`, `fifo` or `tmpfs`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "memfd" => Some(Self::Memfd),
            "fifo" => Some(Self::Fifo),
            "tmpfs" => Some(Self::Tmpfs),
            _ => None,
        }
    }

    /// The name accepted by [`FileMode::parse`].
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Memfd => "memfd",
            Self::Fifo => "fifo",
            Self::Tmpfs => "tmpfs",
        }
    }

    /// `memfd` where the kernel has it (Linux), `fifo` on macOS (nothing on disk), else
    /// `tmpfs`.
    #[must_use]
    pub const fn platform_default() -> Self {
        if cfg!(target_os = "linux") {
            Self::Memfd
        } else if cfg!(target_os = "macos") {
            Self::Fifo
        } else {
            Self::Tmpfs
        }
    }

    /// The mode used on the system `os` (`std::env::consts::OS`) when `self` is asked for, and
    /// the warning when it differs: only Linux has `memfd`.
    fn on_system(self, os: &str) -> (Self, Option<&'static str>) {
        match (self, os) {
            (Self::Memfd, "macos") => (
                Self::Fifo,
                Some("memfd is Linux-only; using a named pipe (fifo, readable once) instead"),
            ),
            (Self::Memfd, os) if os != "linux" => {
                (Self::Tmpfs, Some("memfd is Linux-only; using a tmpfs-style file instead"))
            }
            (mode, _) => (mode, None),
        }
    }
}

/// One file to deliver.
pub struct FileItem<'a> {
    /// Target name (`NAME` of `--file NAME=...`): the environment variable and the
    /// `{{file:NAME}}` placeholder.
    pub name: &'a str,
    /// Secret bytes to deliver.
    pub content: &'a [u8],
    /// File name for fifo / tmpfs paths (tools sometimes look at the extension); falls back to
    /// `name` when absent or not a plain file name.
    pub file_name: Option<&'a str>,
}

/// Options of [`FileDelivery::create`].
#[derive(Debug, Clone)]
pub struct FileOptions {
    /// Delivery mode.
    pub mode: FileMode,
    /// Fifo mode: how many readers are served before the fifo disappears (default 1).
    pub max_reads: u32,
    /// Base directory instead of `$XDG_RUNTIME_DIR` (tests).
    pub runtime_dir: Option<PathBuf>,
}

impl Default for FileOptions {
    fn default() -> Self {
        Self { mode: FileMode::platform_default(), max_reads: 1, runtime_dir: None }
    }
}

/// A named pipe and the thread that serves it.
#[cfg(unix)]
struct Fifo {
    /// Path of the named pipe.
    path: PathBuf,
    /// Tells the writer thread to end.
    stop: Arc<AtomicBool>,
    /// Writer thread, joined on cleanup.
    thread: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for FileItem<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileItem")
            .field("name", &self.name)
            .field("file_name", &self.file_name)
            .finish_non_exhaustive()
    }
}

/// The delivered files of one run; everything is released on [`FileDelivery::cleanup`] / drop.
pub struct FileDelivery {
    /// Effective mode after the platform fallback.
    mode: FileMode,
    /// Private directory (fifo and tmpfs modes).
    dir: Option<PathBuf>,
    /// `(NAME, path)` of each delivered file.
    files: Vec<(String, PathBuf)>,
    /// Sealed memory files, open until cleanup.
    #[cfg(unix)]
    memfds: Vec<OwnedFd>,
    /// Named pipes being served.
    #[cfg(unix)]
    fifos: Vec<Fifo>,
    /// Non-fatal findings to show the user.
    warnings: Vec<String>,
}

impl std::fmt::Debug for FileDelivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileDelivery")
            .field("mode", &self.mode)
            .field("files", &self.files)
            .finish_non_exhaustive()
    }
}

/// Whether `n` is safe as a single path component.
fn plain_file_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 128
        && n != "."
        && n != ".."
        && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// True for a name that Windows reads as a device (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`,
/// `LPT1`-`LPT9`), in any case and also with an extension: writing a secret "file" of that name
/// would go to the device, and the command reading it would read from it.
fn reserved_device_name(n: &str) -> bool {
    let stem = n.split('.').next().unwrap_or(n).trim_end_matches(' ');
    let s = stem.to_ascii_lowercase();
    matches!(s.as_str(), "con" | "prn" | "aux" | "nul")
        || matches!(s.as_bytes(), [b'c', b'o', b'm', d] | [b'l', b'p', b't', d] if matches!(d, b'1'..=b'9'))
}

/// Refuses a delivered or rendered file name that is a device name (Windows only).
pub(crate) fn check_file_name(n: &str) -> Result<()> {
    if cfg!(windows) && reserved_device_name(n) {
        return e(format!(
            "`{n}` is a reserved Windows device name and cannot be a file; choose another name"
        ));
    }
    Ok(())
}

/// Per-user directory for when there is no runtime directory.
#[expect(clippy::unnecessary_wraps, reason = "same signature as the Windows version, which fails")]
#[cfg(unix)]
fn fallback_dir() -> Result<PathBuf> {
    let uid = sesa_platform::user::current_uid();
    let shm = Path::new("/dev/shm");
    let base = if cfg!(target_os = "linux") && shm.is_dir() {
        shm.to_path_buf()
    } else {
        std::env::temp_dir()
    };
    Ok(base.join(format!("sesa-{uid}")))
}

/// Windows: without a profile directory there is no private place.
#[cfg(windows)]
fn fallback_dir() -> Result<PathBuf> {
    e("%LOCALAPPDATA% is not set; refusing to write files")
}

/// Base directory for fifo / tmpfs files plus a warning when it is not a tmpfs/ramfs.
fn base_dir(opt: Option<&Path>) -> Result<(PathBuf, Option<String>)> {
    let runtime = match opt {
        Some(p) => Some(p.to_path_buf()),
        None => env_runtime_dir(),
    };
    let (rt, fallback) = match runtime {
        Some(r) if r.is_absolute() => (r, false),
        Some(_) => return e("XDG_RUNTIME_DIR is not an absolute path; refusing to write files"),
        None => (fallback_dir()?, true),
    };
    let base = render_base(&rt);
    private::create_private_dir_all(&base)
        .map_err(|x| RenderError::Msg(format!("cannot create {}: {}", base.display(), x.kind())))?;
    check_base(&base)?;
    let warn = (statfs_is_memfs(&base) != Some(true)).then(|| {
        if fallback {
            "XDG_RUNTIME_DIR is not set and the fallback directory is not a tmpfs/ramfs; \
             delivered files may reach disk"
                .to_owned()
        } else {
            "runtime dir is not a tmpfs/ramfs; delivered files may reach disk".to_owned()
        }
    });
    Ok((base, warn))
}

impl FileDelivery {
    /// Creates the files. Errors never contain content.
    ///
    /// # Errors
    /// Duplicate names, an unusable runtime dir, or a file/descriptor operation failed.
    pub fn create(items: &[FileItem<'_>], opts: &FileOptions) -> Result<Self> {
        let (mode, fallback) = opts.mode.on_system(std::env::consts::OS);
        let warnings = fallback.map(str::to_owned).into_iter().collect();
        let mut d = Self {
            mode,
            dir: None,
            files: Vec::new(),
            #[cfg(unix)]
            memfds: Vec::new(),
            #[cfg(unix)]
            fifos: Vec::new(),
            warnings,
        };
        if items.is_empty() {
            return Ok(d);
        }
        if cfg!(windows) && mode == FileMode::Fifo {
            return e("fifo delivery is not available on Windows; use --file-mode tmpfs");
        }
        let mut seen = std::collections::HashSet::new();
        for it in items {
            if !seen.insert(it.name) {
                return e(format!("two file targets are both named `{}`", it.name));
            }
        }
        if mode != FileMode::Memfd {
            let (base, warn) = base_dir(opts.runtime_dir.as_deref())?;
            d.warnings.extend(warn);
            let id: u128 = rand::random();
            let dir = base.join(format!("{id:032x}"));
            private::create_private_dir(&dir)
                .map_err(|x| RenderError::Msg(format!("cannot create file dir: {}", x.kind())))?;
            d.dir = Some(dir);
        }
        for it in items {
            match mode {
                FileMode::Memfd => d.add_memfd(it)?,
                FileMode::Tmpfs => d.add_tmpfs(it)?,
                #[cfg(unix)]
                FileMode::Fifo => d.add_fifo(it, opts.max_reads.max(1))?,
                #[cfg(not(unix))]
                FileMode::Fifo => return e("fifo delivery is not available on this platform"),
            }
        }
        Ok(d)
    }

    /// The delivery mode in effect.
    #[must_use]
    pub const fn mode(&self) -> FileMode {
        self.mode
    }

    /// Non-fatal findings to show the user.
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// `(NAME, path)` for the environment variable and the `{{file:NAME}}` placeholder.
    #[must_use]
    pub fn placeholders(&self) -> Vec<(String, PathBuf)> {
        self.files.clone()
    }

    /// Descriptors the child must inherit (memfd mode): the caller clears `FD_CLOEXEC` on
    /// them between fork and exec ([`clear_cloexec`]).
    #[cfg(unix)]
    pub fn inherit_fds(&self) -> Vec<RawFd> {
        self.memfds.iter().map(AsRawFd::as_raw_fd).collect()
    }

    /// Path of a file inside the private directory.
    fn entry_path(&self, it: &FileItem<'_>) -> Result<PathBuf> {
        let dir = self.dir.as_ref().ok_or_else(|| RenderError::Msg("no file dir".into()))?;
        let fname = it.file_name.filter(|n| plain_file_name(n)).unwrap_or(it.name);
        check_file_name(fname)?;
        Ok(dir.join(fname))
    }

    /// Puts the content into a sealed `memfd`.
    #[expect(unsafe_code, reason = "std has no memfd or file seals")]
    #[cfg(target_os = "linux")]
    fn add_memfd(&mut self, it: &FileItem<'_>) -> Result<()> {
        let label = std::ffi::CString::new("sesa-file").unwrap_or_default();
        // SAFETY: valid NUL-terminated name; flags are plain constants.
        let raw = unsafe {
            libc::memfd_create(label.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
        };
        if raw < 0 {
            return e(format!(
                "memfd_create failed: {} (try --file-mode tmpfs)",
                std::io::Error::last_os_error().kind()
            ));
        }
        // SAFETY: `raw` is a fresh descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut f = fs::File::from(
            fd.try_clone()
                .map_err(|x| RenderError::Msg(format!("cannot duplicate memfd: {}", x.kind())))?,
        );
        f.write_all(it.content)
            .map_err(|x| RenderError::Msg(format!("cannot write memfd: {}", x.kind())))?;
        drop(f);
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        // SAFETY: plain fcntl on our own descriptor.
        let rc = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) };
        if rc < 0 {
            return e(format!("cannot seal memfd: {}", std::io::Error::last_os_error().kind()));
        }
        let path = PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
        self.files.push((it.name.to_owned(), path));
        self.memfds.push(fd);
        Ok(())
    }

    /// Stub for platforms without `memfd_create`.
    #[cfg(not(target_os = "linux"))]
    #[expect(clippy::unused_self, reason = "same signature as the Linux version")]
    fn add_memfd(&mut self, _it: &FileItem<'_>) -> Result<()> {
        e("memfd is not available on this platform")
    }

    /// Writes the content to a new `0600` file, never following a symlink.
    fn add_tmpfs(&mut self, it: &FileItem<'_>) -> Result<()> {
        let path = self.entry_path(it)?;
        let mut f = private::create_private_temp_file(&path)
            .map_err(|x| RenderError::Msg(format!("cannot create file: {}", x.kind())))?;
        self.files.push((it.name.to_owned(), path));
        f.write_all(it.content)
            .map_err(|x| RenderError::Msg(format!("cannot write file: {}", x.kind())))?;
        Ok(())
    }

    /// Creates a named pipe and the thread that serves it.
    #[expect(unsafe_code, reason = "std cannot create a named pipe")]
    #[cfg(unix)]
    fn add_fifo(&mut self, it: &FileItem<'_>, max_reads: u32) -> Result<()> {
        use std::os::unix::ffi::OsStrExt;
        let path = self.entry_path(it)?;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes())
            .map_err(|_| RenderError::Msg("invalid fifo path".into()))?;
        // SAFETY: valid NUL-terminated path.
        if unsafe { libc::mkfifo(c.as_ptr(), 0o600) } != 0 {
            return e(format!("cannot create fifo: {}", std::io::Error::last_os_error().kind()));
        }
        let stop = Arc::new(AtomicBool::new(false));
        let data = zeroize::Zeroizing::new(it.content.to_vec());
        let (p2, s2) = (path.clone(), stop.clone());
        let thread = std::thread::Builder::new()
            .name("sesa-fifo".into())
            .spawn(move || serve_fifo(&p2, &data, max_reads, &s2))
            .map_err(|x| RenderError::Msg(format!("cannot start fifo writer: {}", x.kind())))?;
        self.files.push((it.name.to_owned(), path.clone()));
        self.fifos.push(Fifo { path, stop, thread: Some(thread) });
        Ok(())
    }

    /// Stops fifo writers and removes files and the directory. Idempotent.
    pub fn cleanup(&mut self) {
        #[cfg(unix)]
        {
            for f in &self.fifos {
                f.stop.store(true, Ordering::SeqCst);
            }
            for f in &mut self.fifos {
                if let Some(t) = f.thread.take() {
                    let _ = t.join();
                }
                let _ = fs::remove_file(&f.path);
            }
            self.fifos.clear();
        }
        for (_, p) in self.files.drain(..) {
            if !p.starts_with("/proc/") {
                remove_file_reliably(&p);
            }
        }
        #[cfg(unix)]
        self.memfds.clear();
        if let Some(d) = self.dir.take() {
            let _ = fs::remove_dir(d);
        }
    }
}

impl Drop for FileDelivery {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Clears `FD_CLOEXEC` on `fds`. Async-signal-safe: meant for `pre_exec` closures.
///
/// # Errors
/// If `fcntl` fails for a descriptor.
#[expect(unsafe_code, reason = "std has no fcntl")]
#[cfg(unix)]
pub fn clear_cloexec(fds: &[RawFd]) -> std::io::Result<()> {
    for &fd in fds {
        // SAFETY: fcntl with F_GETFD/F_SETFD is async-signal-safe and has no memory effects.
        unsafe {
            let fl = libc::fcntl(fd, libc::F_GETFD);
            if fl < 0 || libc::fcntl(fd, libc::F_SETFD, fl & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// Puts a new named pipe in place of the one at `path` (atomically, through a rename). On
/// failure the old one stays.
#[cfg(unix)]
#[expect(unsafe_code, reason = "std cannot create a named pipe")]
fn replace_fifo(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let mut next = path.as_os_str().to_owned();
    next.push("~next");
    let next = PathBuf::from(next);
    let Ok(c) = std::ffi::CString::new(next.as_os_str().as_bytes()) else {
        return;
    };
    // SAFETY: valid NUL-terminated path.
    if unsafe { libc::mkfifo(c.as_ptr(), 0o600) } == 0 && fs::rename(&next, path).is_err() {
        let _ = fs::remove_file(&next);
    }
}

/// Writes `data` to the fifo once per reader, `max_reads` readers at most, then unlinks it
/// (a later `open` fails with `ENOENT` instead of blocking forever).
#[cfg(unix)]
#[expect(clippy::cast_sign_loss, reason = "`n` is checked to be non-negative")]
#[expect(unsafe_code, reason = "std has no non-blocking open, poll or FIONREAD on a fifo")]
fn serve_fifo(path: &Path, data: &[u8], max_reads: u32, stop: &AtomicBool) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    let mut served = 0;
    while served < max_reads && !stop.load(Ordering::SeqCst) {
        // SAFETY: valid path; O_NONBLOCK makes the open fail with ENXIO while nobody reads.
        let fd =
            unsafe { libc::open(c.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if fd < 0 {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }
        let mut off = 0;
        while off < data.len() && !stop.load(Ordering::SeqCst) {
            // SAFETY: `off < len`, the slice is valid for the remaining bytes.
            let n = unsafe { libc::write(fd, data[off..].as_ptr().cast(), data.len() - off) };
            if n >= 0 {
                off += n as usize;
                continue;
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EAGAIN) => {
                    let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
                    // SAFETY: one valid pollfd.
                    unsafe { libc::poll(&raw mut p, 1, 20) };
                }
                Some(libc::EINTR) => {}
                // EPIPE: the reader went away early; that still counts as its read.
                _ => break,
            }
        }
        // macOS answers FIONREAD on the write end of a fifo with nothing about the reader, so
        // the next reader gets a pipe of its own instead: this one keeps its data and its EOF.
        if cfg!(target_os = "macos") && served + 1 < max_reads {
            replace_fifo(path);
        }
        // Keep the write end open until the reader has taken the data, so that it sees EOF
        // only after everything arrived; then close and give it a moment to close its end
        // before the next reader is served (readers must come one after another).
        while !stop.load(Ordering::SeqCst) {
            let mut queued: libc::c_int = 0;
            // SAFETY: FIONREAD stores one int.
            let rc = unsafe { libc::ioctl(fd, libc::FIONREAD, &raw mut queued) };
            if rc != 0 || queued == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        // SAFETY: closing our own descriptor.
        unsafe { libc::close(fd) };
        served += 1;
        std::thread::sleep(Duration::from_millis(30));
    }
    let _ = fs::remove_file(path);
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[cfg(target_os = "linux")]
    use std::os::unix::process::CommandExt;
    #[cfg(target_os = "linux")]
    use std::process::{Command, Stdio};

    /// Binary content with a NUL and invalid UTF-8.
    const BIN: &[u8] = b"\x00\x01\x02binary\xff\xfe line two\nline three\n";

    /// Runs `script` with the first delivered path in `$env`, inheriting the descriptors.
    #[cfg(target_os = "linux")]
    #[expect(clippy::unwrap_used, reason = "test code: a panic is the failure report")]
    #[expect(unsafe_code, reason = "std has no safe pre_exec")]
    fn run_sh(script: &str, d: &FileDelivery, env: &str) -> (bool, Vec<u8>) {
        let (_, path) = d.placeholders().remove(0);
        let fds = d.inherit_fds();
        let mut c = Command::new("sh");
        c.arg("-c").arg(script).env(env, &path).stdout(Stdio::piped()).stderr(Stdio::null());
        // SAFETY: only fcntl between fork and exec.
        unsafe {
            c.pre_exec(move || clear_cloexec(&fds));
        }
        let out = c.output().unwrap();
        (out.status.success(), out.stdout)
    }

    /// One-read options rooted at `rt`.
    fn opts(mode: FileMode, rt: &Path) -> FileOptions {
        FileOptions { mode, max_reads: 1, runtime_dir: Some(rt.to_path_buf()) }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[expect(unsafe_code, reason = "std has no fcntl")]
    fn memfd_is_sealed_and_readable_in_the_child() {
        let rt = tempfile::tempdir().unwrap();
        let d = FileDelivery::create(
            &[FileItem { name: "CERT", content: BIN, file_name: None }],
            &opts(FileMode::Memfd, rt.path()),
        )
        .unwrap();
        assert!(d.placeholders()[0].1.starts_with("/proc/self/fd/"));
        // nothing was created on disk
        assert_eq!(fs::read_dir(rt.path()).unwrap().count(), 0);
        let (ok, out) = run_sh(r#"cat "$P""#, &d, "P");
        assert!(ok);
        assert_eq!(out, BIN);
        // re-open and a second read work; a grandchild inherits it as well
        let (ok, out) = run_sh(r#"cat "$P" >/dev/null; sh -c 'cat "$P"'"#, &d, "P");
        assert!(ok);
        assert_eq!(out, BIN);
        // writing, truncating and appending are refused by the seals
        let (ok, _) = run_sh(r#"echo x > "$P""#, &d, "P");
        assert!(!ok);
        let (ok, _) = run_sh(r#"echo x >> "$P""#, &d, "P");
        assert!(!ok);
        let (ok, _) = run_sh(r#": > "$P""#, &d, "P");
        assert!(!ok);
        // the descriptor is close-on-exec for processes that do not ask for it
        let fd = d.inherit_fds()[0];
        // SAFETY: plain fcntl query.
        let fl = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        assert!(fl & libc::FD_CLOEXEC != 0);
        let mut c = Command::new("sh");
        c.arg("-c").arg(r#"cat "$P""#).env("P", &d.placeholders()[0].1).stderr(Stdio::null());
        assert!(!c.output().unwrap().status.success());
    }

    #[test]
    fn memfd_falls_back_by_system() {
        assert_eq!(FileMode::Memfd.on_system("linux"), (FileMode::Memfd, None));
        assert_eq!(FileMode::Memfd.on_system("macos").0, FileMode::Fifo);
        assert_eq!(FileMode::Memfd.on_system("windows").0, FileMode::Tmpfs);
        assert!(FileMode::Memfd.on_system("macos").1.is_some());
        assert_eq!(FileMode::Tmpfs.on_system("macos"), (FileMode::Tmpfs, None));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn memfd_is_a_fifo_on_macos() {
        let rt = tempfile::tempdir().unwrap();
        let d = FileDelivery::create(
            &[FileItem { name: "CERT", content: BIN, file_name: None }],
            &opts(FileMode::Memfd, rt.path()),
        )
        .unwrap();
        assert_eq!(d.mode(), FileMode::Fifo);
        assert_eq!(fs::read(&d.placeholders()[0].1).unwrap(), BIN);
    }

    #[test]
    fn a_replaced_fifo_is_a_new_pipe() {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let rt = tempfile::tempdir().unwrap();
        let path = rt.path().join("p");
        replace_fifo(&path);
        let first = fs::metadata(&path).unwrap();
        // the old inode stays allocated while it is linked elsewhere
        fs::hard_link(&path, rt.path().join("keep")).unwrap();
        replace_fifo(&path);
        let second = fs::metadata(&path).unwrap();
        assert!(second.file_type().is_fifo());
        assert_ne!(first.ino(), second.ino());
    }

    #[test]
    fn tmpfs_file_perms_content_and_cleanup() {
        let rt = tempfile::tempdir().unwrap();
        let mut d = FileDelivery::create(
            &[FileItem { name: "CERT", content: BIN, file_name: Some("client.pem") }],
            &opts(FileMode::Tmpfs, rt.path()),
        )
        .unwrap();
        let path = d.placeholders()[0].1.clone();
        assert!(path.ends_with("client.pem"));
        assert_eq!(fs::read(&path).unwrap(), BIN);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let dir = path.parent().unwrap().to_path_buf();
        assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        d.cleanup();
        assert!(!path.exists() && !dir.exists());
        d.cleanup(); // idempotent
    }

    #[test]
    fn tmpfs_removed_on_drop_and_swept_when_stale() {
        let rt = tempfile::tempdir().unwrap();
        let path = {
            let d = FileDelivery::create(
                &[FileItem { name: "X", content: b"abc", file_name: None }],
                &opts(FileMode::Tmpfs, rt.path()),
            )
            .unwrap();
            d.placeholders()[0].1.clone()
        };
        assert!(!path.exists());
        // a stale directory of a crashed run is removed by the existing sweep
        let stale = crate::render_base(rt.path()).join("0".repeat(32));
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join("X"), b"old").unwrap();
        assert_eq!(crate::sweep_stale(rt.path(), Duration::ZERO), 1);
        assert!(!stale.exists());
    }

    #[test]
    fn fifo_serves_exactly_one_read_by_default() {
        let rt = tempfile::tempdir().unwrap();
        let d = FileDelivery::create(
            &[FileItem { name: "CERT", content: BIN, file_name: None }],
            &opts(FileMode::Fifo, rt.path()),
        )
        .unwrap();
        let path = d.placeholders()[0].1.clone();
        assert_eq!(fs::read(&path).unwrap(), BIN);
        // the fifo is unlinked after the single read: a second open fails instead of blocking
        let mut gone = false;
        for _ in 0..200 {
            if !path.exists() {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(gone, "fifo still present after its single read");
        assert!(fs::read(&path).is_err());
    }

    #[test]
    fn fifo_max_reads_and_large_content() {
        let rt = tempfile::tempdir().unwrap();
        let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let mut o = opts(FileMode::Fifo, rt.path());
        o.max_reads = 2;
        let d =
            FileDelivery::create(&[FileItem { name: "BIG", content: &big, file_name: None }], &o)
                .unwrap();
        let path = d.placeholders()[0].1.clone();
        assert_eq!(fs::read(&path).unwrap(), big);
        assert_eq!(fs::read(&path).unwrap(), big);
    }

    #[test]
    fn fifo_without_reader_cleans_up_promptly() {
        let rt = tempfile::tempdir().unwrap();
        let start = std::time::Instant::now();
        let dir = {
            let d = FileDelivery::create(
                &[FileItem { name: "CERT", content: BIN, file_name: None }],
                &opts(FileMode::Fifo, rt.path()),
            )
            .unwrap();
            d.placeholders()[0].1.parent().unwrap().to_path_buf()
        };
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(!dir.exists());
    }

    #[test]
    fn duplicate_names_and_bad_runtime_dir_are_refused() {
        let rt = tempfile::tempdir().unwrap();
        let it = |n| FileItem { name: n, content: b"x", file_name: None };
        assert!(
            FileDelivery::create(&[it("A"), it("A")], &opts(FileMode::Tmpfs, rt.path())).is_err()
        );
        let mut o = opts(FileMode::Tmpfs, rt.path());
        o.runtime_dir = Some("relative".into());
        assert!(FileDelivery::create(&[it("A")], &o).is_err());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    fn opts(mode: FileMode, rt: &Path) -> FileOptions {
        FileOptions { mode, max_reads: 1, runtime_dir: Some(rt.to_path_buf()) }
    }

    const fn item(name: &str) -> FileItem<'_> {
        FileItem { name, content: b"dummy\x00content", file_name: Some("client.pem") }
    }

    #[test]
    fn device_names_are_recognized() {
        for bad in ["CON", "con", "Nul.txt", "AUX.tar.gz", "prn.", "COM1", "lpt9.cfg", "NUL .x"] {
            assert!(reserved_device_name(bad), "{bad}");
        }
        for good in ["CONFIG", "com0", "com10", "lpt", "null", "a.nul", ".con", "console"] {
            assert!(!reserved_device_name(good), "{good}");
        }
    }

    #[test]
    #[expect(clippy::assert_is_empty, reason = "emptiness is what these tests state")]
    fn private_file_and_cleanup() {
        let rt = tempfile::tempdir().unwrap();
        for mode in [FileMode::Tmpfs, FileMode::Memfd] {
            let mut d = FileDelivery::create(&[item("CERT")], &opts(mode, rt.path())).unwrap();
            assert_eq!(d.mode(), FileMode::Tmpfs);
            assert!(!d.warnings().is_empty());
            let path = d.placeholders()[0].1.clone();
            assert_eq!(fs::read(&path).unwrap(), b"dummy\x00content");
            private::check_private(&path).unwrap();
            private::check_private(path.parent().unwrap()).unwrap();
            d.cleanup();
            assert!(!path.exists() && !path.parent().unwrap().exists());
        }
    }

    #[test]
    fn fifo_is_refused_and_stale_dirs_are_swept() {
        let rt = tempfile::tempdir().unwrap();
        let r = FileDelivery::create(&[item("A")], &opts(FileMode::Fifo, rt.path()));
        assert!(r.unwrap_err().to_string().contains("Windows"));
        let base = render_base(rt.path());
        private::create_private_dir_all(&base).unwrap();
        let stale = base.join("0".repeat(32));
        private::create_private_dir(&stale).unwrap();
        fs::write(stale.join("X"), b"old").unwrap();
        assert_eq!(crate::sweep_stale(rt.path(), std::time::Duration::ZERO), 1);
        assert!(!stale.exists());
    }
}
