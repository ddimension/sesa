//! Quick unlock (ADR 0010): after a lock the decrypted user key is kept in memory, wrapped, and
//! released by a PIN or by polkit / fingerprint authentication. Everything else (SDK keys,
//! item cache) is dropped by the backend as before.
//!
//! * PIN: key = Argon2id(PIN, random salt); the user key is sealed with XChaCha20-Poly1305
//!   (AAD = account id). The PIN and the derived key are never stored; without the PIN the blob
//!   is useless, an attacker with a memory dump can only guess PINs offline (memory-hard KDF).
//! * polkit / fprint: the user key is sealed with a random key that lives next to the blob in
//!   `mlock`ed, zeroized memory. This only keeps casual access away; root or a memory dump of
//!   the same user recovers the key (see the threat model).
//! * Limits: `max_pin_attempts` failures wipe the blob, `lifetime_secs` after the last *full*
//!   unlock the blob is wiped, a daemon restart loses everything (nothing is written to disk
//!   except the settings in `quick-unlock.json`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use argon2::{Algorithm, Argon2, Params, Version};
use async_trait::async_trait;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sesa_backend::BackendStatus;
use sesa_core::config::QuickMethod;
use sesa_core::ids::AccountId;
use sesa_core::model::AuditKind;
use sesa_ipc::proto::{ErrorCode, Event, QuickUnlockInfo, QuickUnlockOutcome, Response};
use tokio::sync::Mutex;
use zeroize::{Zeroize, Zeroizing};

use crate::{Inner, bad, err};

/// polkit action id checked for [`QuickMethod::Polkit`] (shipped in `assets/polkit/`).
pub const POLKIT_ACTION: &str = "org.sesa.quick-unlock";
/// Settings file in the state directory.
const SETTINGS_FILE: &str = "quick-unlock.json";
/// Accepted PIN length (characters).
pub const PIN_LEN: std::ops::RangeInclusive<usize> = 4..=64;

/// Argon2id parameters for the PIN key. Defaults: 64 MiB, 3 passes, 1 lane (about 100-200 ms;
/// above the OWASP minimum of 19 MiB / 2 passes). Tests use cheaper values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self { m_kib: 64 * 1024, t: 3, p: 1 }
    }
}

impl KdfParams {
    /// Cheap parameters for tests.
    #[must_use]
    pub const fn light() -> Self {
        Self { m_kib: 8, t: 1, p: 1 }
    }

    /// Argon2id of the PIN.
    fn derive(&self, pin: &[u8], salt: &[u8]) -> Result<LockedKey, String> {
        let params =
            Params::new(self.m_kib, self.t, self.p, Some(32)).map_err(|e| e.to_string())?;
        let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut k = LockedKey::zeroed();
        a.hash_password_into(pin, salt, &mut k.bytes[..]).map_err(|e| e.to_string())?;
        Ok(k)
    }
}

/// 32 key bytes in `mlock`ed memory (best effort), zeroized on drop.
pub struct LockedKey {
    /// The key.
    bytes: Box<[u8; 32]>,
    /// `mlock` succeeded.
    locked: bool,
}

impl std::fmt::Debug for LockedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockedKey").field("locked", &self.locked).finish_non_exhaustive()
    }
}

impl LockedKey {
    /// A zero key in locked memory, to be filled by the caller.
    fn zeroed() -> Self {
        let bytes = Box::new([0u8; 32]);
        let res = sesa_platform::mem::lock(&bytes[..]);
        if let Err(e) = &res {
            tracing::debug!("locking the memory of a quick-unlock key failed: {e}");
        }
        Self { bytes, locked: res.is_ok() }
    }

    /// Locked buffer with a random key.
    fn random() -> Self {
        let mut k = Self::zeroed();
        rand::fill(&mut k.bytes[..]);
        k
    }
}

impl Drop for LockedKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if self.locked {
            sesa_platform::mem::unlock(&self.bytes[..]);
        }
    }
}

/// A sealed user key.
struct Sealed {
    /// KDF salt.
    salt: [u8; 16],
    /// AEAD nonce.
    nonce: [u8; 24],
    /// Ciphertext with tag.
    ct: Vec<u8>,
}

/// Encrypts `plain` with XChaCha20-Poly1305 under `key`, bound to `aad`.
fn seal(key: &LockedKey, plain: &[u8], aad: &[u8], salt: [u8; 16]) -> Result<Sealed, String> {
    let mut nonce = [0u8; 24];
    rand::fill(&mut nonce[..]);
    #[expect(clippy::expect_used, reason = "the key is always 32 bytes")]
    let cipher = XChaCha20Poly1305::new_from_slice(&key.bytes[..]).expect("32-byte key");
    let ct = cipher
        .encrypt(&XNonce::from(nonce), Payload { msg: plain, aad })
        .map_err(|_| "seal failed".to_owned())?;
    Ok(Sealed { salt, nonce, ct })
}

/// Decrypts a sealed value; `None` for a wrong key or `aad`, or changed data.
fn open(key: &LockedKey, s: &Sealed, aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    #[expect(clippy::expect_used, reason = "the key is always 32 bytes")]
    let cipher = XChaCha20Poly1305::new_from_slice(&key.bytes[..]).expect("32-byte key");
    cipher.decrypt(&XNonce::from(s.nonce), Payload { msg: &s.ct, aad }).ok().map(Zeroizing::new)
}

/// Why a polkit / fingerprint authentication did not succeed.
#[derive(Debug, PartialEq, Eq)]
pub enum AuthFail {
    /// The user failed or dismissed the authentication.
    Denied(String),
    /// The mechanism cannot be used on this system.
    Unavailable(String),
}

/// The local client process a polkit check is made for (from `SO_PEERCRED` of the connection).
/// polkit decides by the logind session of the subject, so it must be the requesting client
/// (which sits in the user's session), not the daemon (often a session-less systemd user service).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerRef {
    /// Client pid.
    pub pid: u32,
    /// Client uid.
    pub uid: u32,
    /// Start time of the process in clock ticks (`/proc/<pid>/stat` field 22) as seen when it
    /// connected; read from `/proc` at check time if `None`.
    pub start_ticks: Option<u64>,
}

/// Authentication that releases a keyless quick unlock (polkit / fingerprint).
#[async_trait]
pub trait QuickAuth: Send + Sync {
    /// Whether `method` can work on this system (checked when enabling).
    ///
    /// # Errors
    ///
    /// If the method cannot be used here, with the reason.
    fn check_available(&self, method: QuickMethod) -> Result<(), String>;
    /// `peer` is the local client that asked (polkit subject); `None` only if there is no local
    /// peer (relay caller, internal use): the daemon's own process is the subject then.
    async fn authenticate(
        &self,
        method: QuickMethod,
        account: &AccountId,
        peer: Option<PeerRef>,
    ) -> Result<(), AuthFail>;
}

/// Start time (stat field 22) of a process from the text of its `/proc/<pid>/stat`.
#[cfg_attr(
    all(any(windows, target_os = "macos"), not(test)),
    expect(dead_code, reason = "only the polkit path reads it, which Windows and macOS lack")
)]
pub(crate) fn start_ticks_from_stat(stat: &str) -> Option<u64> {
    sesa_ipc::peer::parse_stat(stat).ok().map(|f| f.start_time_ticks)
}

/// The `--process` argument of `pkcheck`: `pid,start-time,uid` (race-free against pid reuse).
/// `read_stat` returns the content of `/proc/<pid>/stat`. `None` if the start time cannot be
/// read: the caller refuses then instead of falling back to the bare pid.
#[cfg_attr(
    all(any(windows, target_os = "macos"), not(test)),
    expect(dead_code, reason = "only the polkit path calls it, which Windows and macOS lack")
)]
pub(crate) fn polkit_subject(
    peer: PeerRef,
    read_stat: impl Fn(u32) -> Option<String>,
) -> Option<String> {
    let ticks = match peer.start_ticks.filter(|t| *t != 0) {
        Some(t) => t,
        None => start_ticks_from_stat(&read_stat(peer.pid)?)?,
    };
    Some(format!("{},{},{}", peer.pid, ticks, peer.uid))
}

/// Maps the outcome of `pkcheck` (exit code and its output) to a result.
#[cfg_attr(
    all(any(windows, target_os = "macos"), not(test)),
    expect(dead_code, reason = "only the polkit path calls it, which Windows and macOS lack")
)]
pub(crate) fn map_pkcheck(code: Option<i32>, output: &str) -> Result<(), AuthFail> {
    const NO_AGENT: &str = "polkit could not ask for your password (no authentication agent for \
        this session); run the command on a desktop terminal, install pkttyagent (polkitd / \
        pkexec), or use the master password: `sesa login <account>`";
    const NO_POLICY: &str = "the polkit policy org.sesa.quick-unlock is not installed (Debian \
        package `sesa` ships it under /usr/share/polkit-1/actions)";
    let low = output.to_lowercase();
    match code {
        Some(0) => Ok(()),
        Some(127) => Err(AuthFail::Unavailable(
            "`pkcheck` not found or the polkit policy org.sesa.quick-unlock is not installed"
                .into(),
        )),
        _ if low.contains("unknown action")
            || low.contains("no such action")
            || (low.contains("action") && low.contains("not registered"))
            || low.contains("not a registered action") =>
        {
            Err(AuthFail::Unavailable(NO_POLICY.into()))
        }
        _ if low.contains("dismissed") => Err(AuthFail::Denied("authentication dismissed".into())),
        Some(2) => Err(AuthFail::Unavailable(NO_AGENT.into())),
        Some(1 | 3) if low.contains("not authorized") || low.trim().is_empty() => {
            Err(AuthFail::Denied("authentication failed".into()))
        }
        Some(1 | 3) => {
            Err(AuthFail::Unavailable(format!("polkit check failed: {}", first_line(output))))
        }
        c => Err(AuthFail::Unavailable(format!(
            "authentication helper failed (exit {})",
            c.map_or_else(|| "signal".into(), |c| c.to_string())
        ))),
    }
}

/// Result of a Windows Hello verification (`UserConsentVerificationResult`), by its number so
/// that the mapping is testable on every platform.
#[cfg_attr(
    not(any(windows, test)),
    expect(
        dead_code,
        reason = "only Windows Hello calls it; tests cover the mapping on every platform"
    )
)]
pub(crate) fn map_hello_result(code: i32) -> Result<(), AuthFail> {
    match code {
        0 => Ok(()), // Verified
        1 => Err(AuthFail::Unavailable("no Windows Hello device found".into())),
        2 => Err(AuthFail::Unavailable(
            "Windows Hello is not set up for this user (Settings > Accounts > Sign-in options)"
                .into(),
        )),
        3 => Err(AuthFail::Unavailable("Windows Hello is disabled by policy".into())),
        4 => Err(AuthFail::Unavailable("the Windows Hello device is busy; try again".into())),
        5 => Err(AuthFail::Denied("too many failed attempts".into())),
        6 => Err(AuthFail::Denied("authentication dismissed".into())),
        c => Err(AuthFail::Unavailable(format!("Windows Hello failed (result {c})"))),
    }
}

/// Outcome of a failed `LocalAuthentication` call, by its `LAError` code so that the mapping is
/// testable on every platform. There is no success code: only `success == YES` releases a key.
#[cfg_attr(
    not(any(target_os = "macos", test)),
    expect(
        dead_code,
        reason = "only Touch ID calls it; tests cover the mapping on every platform"
    )
)]
pub(crate) fn map_touch_id_error(code: isize, biometry: isize) -> AuthFail {
    let denied = |m: &str| AuthFail::Denied(m.into());
    let unavailable = |m: &str| AuthFail::Unavailable(m.into());
    match code {
        -1 => denied("the finger was not recognised"),
        -2 | -3 => denied("authentication dismissed"),
        -4 | -9 => denied("authentication was cancelled by the system"),
        -5 => unavailable("no login password is set on this Mac"),
        -6 if biometry == NO_BIOMETRY => unavailable("this Mac has no Touch ID sensor"),
        -6 => unavailable("Touch ID is not available right now (lid closed?)"),
        -7 => unavailable("Touch ID has no enrolled fingerprint (System Settings > Touch ID)"),
        -8 => unavailable(
            "Touch ID is locked after too many failed attempts; lock the screen and enter the \
             login password",
        ),
        -12 => unavailable("no Touch ID keyboard is paired with this Mac"),
        -13 => unavailable("the Touch ID keyboard is not connected"),
        -1004 => unavailable("macOS does not allow a Touch ID dialog for sesad here"),
        c => AuthFail::Unavailable(format!("Touch ID failed (LAError {c})")),
    }
}

/// `LABiometryTypeNone`: `LAContext.biometryType` of a Mac without biometric hardware.
const NO_BIOMETRY: isize = 0;

/// Whether the failure of the availability check means that this Mac has no Touch ID (then
/// `hello_confirm = "auto"` goes on without), not that it cannot be used right now. A
/// disconnected keyboard or a lockout are "right now": a program of the user can cause them.
/// macOS also answers -6 (`biometryNotAvailable`) on a `MacBook` with a closed lid; only the
/// `biometry` type of the context tells that apart from a Mac without a sensor.
#[cfg_attr(
    not(any(target_os = "macos", test)),
    expect(dead_code, reason = "only Touch ID calls it; tests cover it on every platform")
)]
pub(crate) const fn touch_id_absent(code: isize, biometry: isize) -> bool {
    match code {
        -5 | -7 | -12 => true,
        -6 => biometry == NO_BIOMETRY,
        _ => false,
    }
}

/// First output line without control characters, at most 200 characters (for messages).
#[cfg_attr(
    all(any(windows, target_os = "macos"), not(test)),
    expect(dead_code, reason = "only the polkit path calls it, which Windows and macOS lack")
)]
fn first_line(s: &str) -> String {
    s.lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

/// Error text for Touch ID outside macOS.
#[cfg(not(target_os = "macos"))]
const TOUCH_ID_ELSEWHERE: &str = "Touch ID is only available on macOS";

/// `pkcheck` (polkit) and `fprintd-verify` (fprintd). Programs can be overridden with
/// `SESA_PKCHECK` / `SESA_FPRINTD_VERIFY` (tests, unusual installs).
///
/// Windows has Windows Hello instead, asked by the daemon itself (`quick_hello`); polkit and
/// fprintd are refused there, so that no program of that name in `PATH` can stand in for them.
/// macOS has neither and refuses both for the same reason: there the PIN and Touch ID work, the
/// latter asked by the daemon itself (`quick_touchid`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemAuth;

/// Helper program name, overridable by the environment variable `env`.
#[cfg_attr(
    any(windows, target_os = "macos"),
    expect(dead_code, reason = "only polkit and fprintd run programs, refused here")
)]
fn program(env: &str, default: &str) -> String {
    std::env::var(env).unwrap_or_else(|_| default.to_owned())
}

/// Whether the program is a file in `PATH`, or exists if given as a path.
#[cfg_attr(
    any(windows, target_os = "macos"),
    expect(dead_code, reason = "only polkit and fprintd run programs, refused here")
)]
fn in_path(prog: &str) -> bool {
    if prog.contains('/') {
        return Path::new(prog).exists();
    }
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(prog).is_file()))
}

#[async_trait]
impl QuickAuth for SystemAuth {
    fn check_available(&self, method: QuickMethod) -> Result<(), String> {
        #[cfg(windows)]
        return match method {
            QuickMethod::Pin => Ok(()),
            QuickMethod::Hello => crate::quick_hello::check_available(),
            QuickMethod::TouchId => Err(TOUCH_ID_ELSEWHERE.into()),
            m => Err(not_on_windows(m)),
        };
        #[cfg(target_os = "macos")]
        return match method {
            QuickMethod::Pin => Ok(()),
            QuickMethod::Hello => Err(HELLO_ELSEWHERE.into()),
            QuickMethod::TouchId => crate::quick_touchid::check_available(),
            m => Err(not_on_macos(m)),
        };
        #[cfg(not(any(windows, target_os = "macos")))]
        match method {
            QuickMethod::Pin => Ok(()),
            QuickMethod::Hello => Err(HELLO_ELSEWHERE.into()),
            QuickMethod::TouchId => Err(TOUCH_ID_ELSEWHERE.into()),
            QuickMethod::Polkit => {
                let p = program("SESA_PKCHECK", "pkcheck");
                if in_path(&p) { Ok(()) } else { Err("`pkcheck` (polkit) is not installed".into()) }
            }
            QuickMethod::Fprint => {
                let p = program("SESA_FPRINTD_VERIFY", "fprintd-verify");
                if in_path(&p) {
                    Ok(())
                } else {
                    Err("`fprintd-verify` (fprintd) is not installed".into())
                }
            }
        }
    }

    async fn authenticate(
        &self,
        method: QuickMethod,
        account: &AccountId,
        peer: Option<PeerRef>,
    ) -> Result<(), AuthFail> {
        // Windows: only Windows Hello; nothing of the caller takes part in the verification.
        #[cfg(windows)]
        {
            let _ = peer;
            match method {
                QuickMethod::Hello => crate::quick_hello::verify(account).await,
                m => Err(AuthFail::Unavailable(not_on_windows(m))),
            }
        }
        // macOS: only Touch ID; nothing of the caller takes part in the verification.
        #[cfg(target_os = "macos")]
        {
            let _ = peer;
            match method {
                QuickMethod::TouchId => crate::quick_touchid::verify(account).await,
                m => Err(AuthFail::Unavailable(not_on_macos(m))),
            }
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            let _ = account;
            unix_authenticate(method, peer).await
        }
    }
}

/// Error text for a Unix-only quick unlock method.
#[cfg(windows)]
fn not_on_windows(method: QuickMethod) -> String {
    format!("`{}` is not available on Windows; use `hello` or `pin`", method.as_str())
}

/// Error text for Windows Hello outside Windows.
#[cfg(not(windows))]
const HELLO_ELSEWHERE: &str = "Windows Hello is only available on Windows";

/// Error text for the quick unlock methods macOS lacks.
#[cfg(target_os = "macos")]
fn not_on_macos(method: QuickMethod) -> String {
    format!("`{}` is not available on macOS; use `touch_id` or `pin`", method.as_str())
}

/// polkit / fprintd verification through their command line helpers.
#[cfg(not(any(windows, target_os = "macos")))]
async fn unix_authenticate(method: QuickMethod, peer: Option<PeerRef>) -> Result<(), AuthFail> {
    let mut cmd = match method {
        QuickMethod::Pin => return Err(AuthFail::Unavailable("not a keyless method".into())),
        QuickMethod::Hello => return Err(AuthFail::Unavailable(HELLO_ELSEWHERE.into())),
        QuickMethod::TouchId => return Err(AuthFail::Unavailable(TOUCH_ID_ELSEWHERE.into())),
        QuickMethod::Polkit => {
            // The subject is the requesting client; the daemon itself only if there is no
            // local peer (it is in no logind session as a systemd user service).
            let subject = match peer {
                Some(p) => polkit_subject(p, |pid| {
                    std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()
                })
                .ok_or_else(|| {
                    AuthFail::Unavailable(
                        "cannot read the start time of the requesting process".into(),
                    )
                })?,
                None => std::process::id().to_string(),
            };
            let mut c = tokio::process::Command::new(program("SESA_PKCHECK", "pkcheck"));
            c.args([
                "--action-id",
                POLKIT_ACTION,
                "--process",
                &subject,
                "--allow-user-interaction",
            ]);
            c
        }
        QuickMethod::Fprint => {
            tokio::process::Command::new(program("SESA_FPRINTD_VERIFY", "fprintd-verify"))
        }
    };
    // Output is captured for the error message only (pkcheck prints no secrets).
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let child = cmd
        .spawn()
        .map_err(|e| AuthFail::Unavailable(format!("cannot run the authentication helper: {e}")))?;
    match tokio::time::timeout(std::time::Duration::from_secs(60), child.wait_with_output()).await {
        Ok(Ok(o)) if o.status.success() => Ok(()),
        Ok(Ok(o)) if method == QuickMethod::Polkit => {
            let text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&o.stderr),
                String::from_utf8_lossy(&o.stdout)
            );
            map_pkcheck(o.status.code(), &text)
        }
        Ok(Ok(_)) => Err(AuthFail::Denied("authentication failed".into())),
        Ok(Err(e)) => Err(AuthFail::Unavailable(e.to_string())),
        Err(_) => Err(AuthFail::Denied("authentication timed out".into())),
    }
}

/// Persisted per-account overrides of the configuration (set via `set_quick_unlock`).
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Settings {
    /// Overrides `enabled`.
    #[serde(default)]
    enabled: Option<bool>,
    /// Overrides the method.
    #[serde(default)]
    method: Option<QuickMethod>,
    /// Overrides the lifetime.
    #[serde(default)]
    lifetime_secs: Option<u64>,
}

/// Wrapped key of one account.
struct Slot {
    /// How it is released.
    method: QuickMethod,
    /// The sealed user key.
    sealed: Sealed,
    /// Random sealing key of the keyless methods.
    key: Option<LockedKey>,
    /// Failed PIN attempts.
    attempts: u32,
}

/// State behind the mutex.
#[derive(Default)]
struct Data {
    /// Wrapped keys.
    slots: HashMap<AccountId, Slot>,
    /// Time of the last full unlock.
    full_unlock: HashMap<AccountId, DateTime<Utc>>,
    /// Persisted overrides.
    settings: HashMap<AccountId, Settings>,
}

/// Quick unlock state of the daemon.
pub struct QuickState {
    /// Keys and settings.
    data: Mutex<Data>,
    /// Settings file.
    path: PathBuf,
    /// Backend for polkit, fingerprint and Windows Hello.
    pub(crate) auth: Arc<dyn QuickAuth>,
    /// PIN KDF cost.
    kdf: KdfParams,
}

impl std::fmt::Debug for QuickState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuickState").finish_non_exhaustive()
    }
}

/// Effective settings of an account (config + overrides).
struct Effective {
    /// Release method.
    method: QuickMethod,
    /// Lifetime since the last full unlock.
    lifetime_secs: u64,
    /// PIN attempts before the wipe.
    max_attempts: u32,
}

impl QuickState {
    /// Loads the persisted settings.
    pub fn load(state_dir: &Path, auth: Arc<dyn QuickAuth>, kdf: KdfParams) -> Self {
        let path = state_dir.join(SETTINGS_FILE);
        let settings = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Self { data: Mutex::new(Data { settings, ..Data::default() }), path, auth, kdf }
    }

    /// Writes the settings, mode 0600.
    fn save(&self, d: &Data) {
        use std::io::Write;
        let Ok(bytes) = serde_json::to_vec_pretty(&d.settings) else {
            return;
        };
        let tmp = self.path.with_extension("json.tmp");
        let res = crate::os::private_options()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .and_then(|mut f| f.write_all(&bytes))
            .and_then(|()| std::fs::rename(&tmp, &self.path));
        if let Err(e) = res {
            tracing::warn!("cannot save quick unlock settings: {e}");
        }
    }

    /// Forgets everything of an account (account removed from the configuration).
    pub async fn forget(&self, account: &AccountId) {
        let mut d = self.data.lock().await;
        d.slots.remove(account);
        d.full_unlock.remove(account);
    }
}

/// AAD binding a blob to its account.
fn aad(account: &AccountId) -> Vec<u8> {
    format!("sesa-quick-unlock:{account}").into_bytes()
}

impl Inner {
    /// Settings of an account if quick unlock is enabled for it.
    fn quick_effective(&self, d: &Data, account: &AccountId) -> Option<Effective> {
        let cfg = self.cfg();
        let acct = cfg.accounts.iter().find(|a| &a.id == account)?;
        let st = d.settings.get(account);
        let enabled =
            st.and_then(|s| s.enabled).or(acct.quick_unlock).unwrap_or(cfg.quick_unlock.enabled);
        enabled.then(|| Effective {
            method: st.and_then(|s| s.method).unwrap_or(cfg.quick_unlock.method),
            lifetime_secs: st
                .and_then(|s| s.lifetime_secs)
                .unwrap_or(cfg.quick_unlock.lifetime_secs),
            max_attempts: cfg.quick_unlock.max_pin_attempts,
        })
    }

    /// When the wrapped key expires.
    fn lifetime_end(d: &Data, account: &AccountId, eff: &Effective) -> Option<DateTime<Utc>> {
        d.full_unlock.get(account).map(|t| {
            *t + chrono::Duration::seconds(i64::try_from(eff.lifetime_secs).unwrap_or(i64::MAX / 2))
        })
    }

    /// Quick unlock state for `Status` (None = disabled).
    pub(crate) async fn quick_info(&self, account: &AccountId) -> Option<QuickUnlockInfo> {
        let d = self.quick.data.lock().await;
        let eff = self.quick_effective(&d, account)?;
        let slot = d.slots.get(account);
        let end = Self::lifetime_end(&d, account, &eff);
        let live = slot.is_some() && end.is_none_or(|e| self.clock.now() < e);
        Some(QuickUnlockInfo {
            method: eff.method,
            available: live,
            needs_pin: eff.method == QuickMethod::Pin && slot.is_none(),
            lifetime_secs: eff.lifetime_secs,
            expires_at: if slot.is_some() { end } else { None },
            attempts_left: eff.max_attempts.saturating_sub(slot.map_or(0, |s| s.attempts)),
        })
    }

    /// A full unlock succeeded: restarts the lifetime and the attempt counter.
    pub(crate) async fn quick_full_unlock(&self, account: &AccountId) {
        let mut d = self.quick.data.lock().await;
        d.full_unlock.insert(account.clone(), self.clock.now());
        if let Some(s) = d.slots.get_mut(account) {
            s.attempts = 0;
        }
    }

    /// Called before an account is locked: arms the keyless methods (fresh random key).
    pub(crate) async fn quick_before_lock(
        &self,
        account: &AccountId,
        backend: &dyn sesa_backend::VaultBackend,
    ) {
        let mut d = self.quick.data.lock().await;
        let Some(eff) = self.quick_effective(&d, account) else {
            d.slots.remove(account);
            return;
        };
        if eff.method == QuickMethod::Pin {
            return; // armed when the PIN was set; stays across the lock
        }
        let Ok(user_key) = backend.export_user_key().await else {
            return;
        };
        let key = LockedKey::random();
        match seal(&key, user_key.expose_secret().as_bytes(), &aad(account), [0; 16]) {
            Ok(sealed) => {
                d.full_unlock.entry(account.clone()).or_insert_with(|| self.clock.now());
                d.slots.insert(
                    account.clone(),
                    Slot { method: eff.method, sealed, key: Some(key), attempts: 0 },
                );
            }
            Err(e) => tracing::warn!(%account, "quick unlock not armed: {e}"),
        }
    }

    /// True if any account holds a PIN-sealed key (a presence check by PIN is possible).
    pub(crate) async fn quick_has_pin(&self) -> bool {
        let d = self.quick.data.lock().await;
        d.slots.values().any(|s| s.method == QuickMethod::Pin)
    }

    /// Checks a PIN against the sealed keys (of `account`, else of any account) without
    /// unlocking anything and without touching the quick-unlock attempt counters (the presence
    /// check has its own rate limit).
    pub(crate) async fn quick_verify_pin(
        &self,
        pin: &SecretString,
        account: Option<&AccountId>,
    ) -> bool {
        let jobs: Vec<(AccountId, [u8; 16])> = {
            let d = self.quick.data.lock().await;
            d.slots
                .iter()
                .filter(|(id, s)| s.method == QuickMethod::Pin && account.is_none_or(|a| a == *id))
                .map(|(id, s)| (id.clone(), s.sealed.salt))
                .collect()
        };
        for (id, salt) in jobs {
            let kdf = self.quick.kdf;
            let pin_bytes = Zeroizing::new(pin.expose_secret().as_bytes().to_vec());
            let Ok(Ok(key)) =
                tokio::task::spawn_blocking(move || kdf.derive(&pin_bytes, &salt)).await
            else {
                continue;
            };
            let d = self.quick.data.lock().await;
            if d.slots.get(&id).is_some_and(|s| open(&key, &s.sealed, &aad(&id)).is_some()) {
                return true;
            }
        }
        false
    }

    /// Drops the wrapped key of an account.
    pub(crate) async fn quick_wipe(&self, account: &AccountId, reason: &str) {
        let had = self.quick.data.lock().await.slots.remove(account).is_some();
        if had {
            tracing::info!(%account, "quick unlock wiped: {reason}");
            let mut ev = self.ev(AuditKind::Locked);
            ev.detail = Some(format!("account={account} quick-unlock wiped: {reason}"));
            self.audit.record(ev);
        }
    }

    /// `SetQuickUnlock`: enable/disable, method, lifetime, PIN (account must be unlocked to
    /// set a PIN).
    pub(crate) async fn set_quick_unlock(
        &self,
        account: AccountId,
        enable: bool,
        method: Option<QuickMethod>,
        pin: Option<SecretString>,
        lifetime_secs: Option<u64>,
    ) -> Response {
        let Some(entry) = self.accounts.get(&account) else {
            return err(ErrorCode::NotFound, format!("account `{account}` is not configured"));
        };
        if !entry.backend.capabilities().quick_unlock {
            return err(ErrorCode::Unsupported, "this backend has no quick unlock");
        }
        if lifetime_secs == Some(0) {
            return bad("the lifetime must be greater than 0");
        }
        let mut d = self.quick.data.lock().await;
        let st = d.settings.entry(account.clone()).or_default();
        if let Some(m) = method {
            st.method = Some(m);
        }
        if let Some(l) = lifetime_secs {
            st.lifetime_secs = Some(l);
        }
        st.enabled = Some(enable);
        if !enable {
            d.slots.remove(&account);
            self.quick.save(&d);
            self.audit_quick(&account, "disabled");
            return Response::Ok;
        }
        let Some(eff) = self.quick_effective(&d, &account) else {
            return bad("quick unlock is not enabled");
        };
        if let Err(m) = self.quick.auth.check_available(eff.method) {
            // roll back: do not leave an unusable method enabled
            if let Some(s) = d.settings.get_mut(&account) {
                s.enabled = Some(false);
            }
            return err(ErrorCode::Unsupported, m);
        }
        // method changed or key material invalid: start over
        if d.slots.get(&account).is_some_and(|s| s.method != eff.method) {
            d.slots.remove(&account);
        }
        if eff.method == QuickMethod::Pin
            && let Some(pin) = pin
        {
            let n = pin.expose_secret().chars().count();
            if !PIN_LEN.contains(&n) {
                return bad(format!(
                    "the PIN must have {} to {} characters",
                    PIN_LEN.start(),
                    PIN_LEN.end()
                ));
            }
            if entry.backend.status().await != BackendStatus::Unlocked {
                return err(ErrorCode::Locked, "unlock the account before setting a PIN");
            }
            let user_key = match entry.backend.export_user_key().await {
                Ok(k) => k,
                Err(e) => return err(ErrorCode::Internal, e.to_string()),
            };
            let mut salt = [0u8; 16];
            rand::fill(&mut salt[..]);
            let kdf = self.quick.kdf;
            let pin_bytes = Zeroizing::new(pin.expose_secret().as_bytes().to_vec());
            #[expect(
                clippy::manual_let_else,
                reason = "the match stays readable with its error arms"
            )]
            let key = match tokio::task::spawn_blocking(move || kdf.derive(&pin_bytes, &salt)).await
            {
                Ok(Ok(k)) => k,
                _ => return err(ErrorCode::Internal, "key derivation failed"),
            };
            match seal(&key, user_key.expose_secret().as_bytes(), &aad(&account), salt) {
                Ok(sealed) => {
                    d.full_unlock.entry(account.clone()).or_insert_with(|| self.clock.now());
                    d.slots.insert(
                        account.clone(),
                        Slot { method: QuickMethod::Pin, sealed, key: None, attempts: 0 },
                    );
                }
                Err(e) => return err(ErrorCode::Internal, e),
            }
        }
        self.quick.save(&d);
        self.audit_quick(&account, &format!("enabled method={}", eff.method.as_str()));
        Response::Ok
    }

    /// Audits a quick unlock event.
    fn audit_quick(&self, account: &AccountId, what: &str) {
        let mut ev = self.ev(AuditKind::Unlocked);
        ev.detail = Some(format!("account={account} quick-unlock {what}"));
        self.audit.record(ev);
    }

    /// `QuickUnlock`.
    #[expect(
        clippy::too_many_lines,
        reason = "one linear sequence of checks; splitting it would scatter them"
    )]
    pub(crate) async fn quick_unlock(
        self: &Arc<Self>,
        account: AccountId,
        pin: Option<SecretString>,
        peer: Option<PeerRef>,
    ) -> Response {
        use QuickUnlockOutcome as O;
        let out = |o| Response::QuickUnlock { outcome: o };
        let Some(entry) = self.accounts.get(&account) else {
            return err(ErrorCode::NotFound, format!("account `{account}` is not configured"));
        };
        let mut d = self.quick.data.lock().await;
        let Some(eff) = self.quick_effective(&d, &account) else {
            return out(O::Unavailable {
                message: "quick unlock is not enabled for this account".into(),
            });
        };
        match entry.backend.status().await {
            BackendStatus::Unlocked => return out(O::Unlocked),
            BackendStatus::LoggedOut => {
                d.slots.remove(&account);
                return out(O::Wiped {
                    reason: "the login session is gone; unlock with the full login".into(),
                });
            }
            BackendStatus::Locked => {}
        }
        if !d.slots.contains_key(&account) {
            return out(O::Unavailable {
                message: if eff.method == QuickMethod::Pin {
                    "no PIN is armed; unlock with the full login and set the PIN".into()
                } else {
                    "quick unlock is not armed; unlock with the full login".into()
                },
            });
        }
        if Self::lifetime_end(&d, &account, &eff).is_some_and(|e| self.clock.now() >= e) {
            drop(d);
            self.quick_wipe(&account, "lifetime over").await;
            return out(O::Wiped {
                reason: "the quick unlock lifetime is over; unlock with the full login".into(),
            });
        }
        // Release the sealing key.
        let slot_method = d.slots.get(&account).map_or(eff.method, |s| s.method);
        let derived: Option<LockedKey> = match slot_method {
            QuickMethod::Pin => {
                let Some(pin) = pin else {
                    return bad("a PIN is required");
                };
                let salt = d.slots.get(&account).map_or([0; 16], |s| s.sealed.salt);
                let kdf = self.quick.kdf;
                let pin_bytes = Zeroizing::new(pin.expose_secret().as_bytes().to_vec());
                match tokio::task::spawn_blocking(move || kdf.derive(&pin_bytes, &salt)).await {
                    Ok(Ok(k)) => Some(k),
                    _ => return err(ErrorCode::Internal, "key derivation failed"),
                }
            }
            m => {
                if let Err(f) = self.quick.auth.authenticate(m, &account, peer).await {
                    return match f {
                        AuthFail::Denied(message) => {
                            let slot = d.slots.get_mut(&account);
                            let wiped = slot.is_some_and(|s| {
                                s.attempts += 1;
                                s.attempts >= eff.max_attempts
                            });
                            drop(d);
                            if wiped {
                                self.quick_wipe(&account, "too many failed attempts").await;
                                return out(O::Wiped {
                                    reason: "too many failed attempts; unlock with the full login"
                                        .into(),
                                });
                            }
                            out(O::Denied { message })
                        }
                        AuthFail::Unavailable(message) => out(O::Unavailable { message }),
                    };
                }
                None
            }
        };
        let Some(slot) = d.slots.get_mut(&account) else {
            return out(O::Unavailable { message: "quick unlock was wiped meanwhile".into() });
        };
        let key_ref = derived.as_ref().or(slot.key.as_ref());
        let plain = key_ref.and_then(|k| open(k, &slot.sealed, &aad(&account)));
        let Some(plain) = plain else {
            slot.attempts += 1;
            let left = eff.max_attempts.saturating_sub(slot.attempts);
            if left == 0 {
                drop(d);
                self.quick_wipe(&account, "too many failed PIN attempts").await;
                return out(O::Wiped {
                    reason: "too many failed PIN attempts; unlock with the full login".into(),
                });
            }
            return out(O::WrongPin { attempts_left: left });
        };
        let Ok(text) = String::from_utf8(plain.to_vec()) else {
            return err(ErrorCode::Internal, "corrupt quick unlock key");
        };
        let key = SecretString::from(text);
        match entry.backend.unlock_with_user_key(&key).await {
            Ok(()) => {
                if let Some(s) = d.slots.get_mut(&account) {
                    s.attempts = 0;
                }
                drop(d);
                self.grant_keys_open(&account).await;
                let mut ev = self.ev(AuditKind::Unlocked);
                ev.detail =
                    Some(format!("account={account} method=quick-{}", slot_method.as_str()));
                self.audit.record(ev);
                let _ = self.events.send(Event::LockStateChanged {
                    account,
                    status: entry.backend.status().await,
                });
                out(O::Unlocked)
            }
            Err(
                e @ (sesa_backend::BackendError::Auth(_)
                | sesa_backend::BackendError::SessionExpired(_)),
            ) => {
                drop(d);
                self.quick_wipe(&account, "session no longer valid").await;
                out(O::Wiped { reason: format!("{e}; unlock with the full login") })
            }
            Err(e) => err(ErrorCode::Internal, e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_roundtrip_and_tamper() {
        let k = LockedKey::random();
        let s = seal(&k, b"user-key-b64", b"aad", [1; 16]).unwrap();
        assert_eq!(&**open(&k, &s, b"aad").unwrap(), b"user-key-b64");
        assert!(open(&k, &s, b"other").is_none(), "AAD is bound");
        assert!(open(&LockedKey::random(), &s, b"aad").is_none());
        let mut t = Sealed { salt: s.salt, nonce: s.nonce, ct: s.ct.clone() };
        t.ct[0] ^= 1;
        assert!(open(&k, &t, b"aad").is_none());
    }

    #[test]
    #[expect(clippy::many_single_char_names, reason = "short names in a compact test")]
    fn pin_key_depends_on_pin_and_salt() {
        let p = KdfParams::light();
        let a = p.derive(b"1234", &[1; 16]).unwrap();
        let b = p.derive(b"1234", &[1; 16]).unwrap();
        let c = p.derive(b"1235", &[1; 16]).unwrap();
        let d = p.derive(b"1234", &[2; 16]).unwrap();
        assert_eq!(a.bytes, b.bytes);
        assert_ne!(a.bytes, c.bytes);
        assert_ne!(a.bytes, d.bytes);
    }
}

#[cfg(test)]
mod hello_tests {
    use super::*;

    #[test]
    fn only_verified_releases_the_key() {
        assert_eq!(map_hello_result(0), Ok(()));
        assert!(matches!(map_hello_result(5), Err(AuthFail::Denied(_))));
        assert!(matches!(map_hello_result(6), Err(AuthFail::Denied(_))));
        for c in [1, 2, 3, 4, 7, -1] {
            assert!(matches!(map_hello_result(c), Err(AuthFail::Unavailable(_))), "{c}");
        }
    }

    /// polkit / fprintd must not be answered by whatever `pkcheck.exe` is in `PATH`.
    #[cfg(windows)]
    #[test]
    fn unix_mechanisms_are_refused_on_windows() {
        for m in [QuickMethod::Polkit, QuickMethod::Fprint] {
            assert!(SystemAuth.check_available(m).is_err(), "{m:?}");
        }
    }

    /// No program in `PATH` stands in for polkit or fprintd on macOS.
    #[cfg(target_os = "macos")]
    #[test]
    fn unix_mechanisms_are_refused_on_macos() {
        for m in [QuickMethod::Polkit, QuickMethod::Fprint] {
            assert!(SystemAuth.check_available(m).is_err(), "{m:?}");
        }
    }

    /// Every `LAError` is a refusal; the user's own failures are told apart from a missing
    /// mechanism.
    #[test]
    fn touch_id_errors_never_release_a_key() {
        for biometry in [0, 1] {
            for c in [-1, -2, -3, -4, -9] {
                let fail = map_touch_id_error(c, biometry);
                assert!(matches!(fail, AuthFail::Denied(_)), "{c}");
            }
            for c in [0, -5, -6, -7, -8, -10, -11, -12, -13, -1004, 7] {
                let fail = map_touch_id_error(c, biometry);
                assert!(matches!(fail, AuthFail::Unavailable(_)), "{c}");
            }
        }
        let AuthFail::Unavailable(closed) = map_touch_id_error(-6, 1) else { panic!() };
        assert!(closed.contains("lid closed"), "{closed}");
    }

    /// `"auto"` only goes on without a confirmation when there is no Touch ID at all: the
    /// decision table of `LAError` code and `LABiometryType` (0 none, 1 Touch ID, 4 Optic ID).
    #[test]
    fn touch_id_absent_only_when_not_set_up() {
        for biometry in [0, 1, 2, 4] {
            for c in [-5, -7, -12] {
                assert!(touch_id_absent(c, biometry), "{c} {biometry}");
            }
            for c in [-1, -2, -4, -8, -9, -10, -11, -13, -1004, 0] {
                assert!(!touch_id_absent(c, biometry), "{c} {biometry}");
            }
        }
        assert!(touch_id_absent(-6, 0), "no sensor");
        for biometry in [1, 2, 4, -1] {
            assert!(!touch_id_absent(-6, biometry), "closed lid {biometry}");
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn touch_id_is_macos_only() {
        assert!(SystemAuth.check_available(QuickMethod::TouchId).is_err());
    }

    #[cfg(not(windows))]
    #[test]
    fn hello_is_windows_only() {
        assert!(SystemAuth.check_available(QuickMethod::Hello).is_err());
    }
}

#[cfg(test)]
mod polkit_tests {
    use super::*;

    const STAT: &str = "4242 (my (weird) prog) S 1 4242 4242 34816 4242 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000000 200 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0";

    #[test]
    fn subject_has_pid_start_and_uid() {
        let p = PeerRef { pid: 4242, uid: 1000, start_ticks: None };
        assert_eq!(polkit_subject(p, |_| Some(STAT.into())).as_deref(), Some("4242,987654,1000"));
        // a start time known from the connection wins over /proc
        let p = PeerRef { start_ticks: Some(5), ..p };
        assert_eq!(polkit_subject(p, |_| None).as_deref(), Some("4242,5,1000"));
    }

    #[test]
    fn subject_refused_without_start_time() {
        let p = PeerRef { pid: 1, uid: 0, start_ticks: None };
        assert_eq!(polkit_subject(p, |_| None), None);
        assert_eq!(polkit_subject(p, |_| Some("garbage".into())), None);
        let p = PeerRef { start_ticks: Some(0), ..p };
        assert_eq!(polkit_subject(p, |_| None), None);
    }

    #[test]
    fn pkcheck_outcomes() {
        assert_eq!(map_pkcheck(Some(0), ""), Ok(()));
        assert!(matches!(map_pkcheck(Some(1), "Not authorized."), Err(AuthFail::Denied(_))));
        assert!(matches!(
            map_pkcheck(Some(3), "Authorization challenge was dismissed"),
            Err(AuthFail::Denied(m)) if m.contains("dismissed")
        ));
        match map_pkcheck(Some(2), "") {
            Err(AuthFail::Unavailable(m)) => {
                assert!(m.contains("no authentication agent") && m.contains("pkttyagent"));
            }
            o => panic!("{o:?}"),
        }
        match map_pkcheck(
            Some(1),
            "Error checking for authorization org.sesa.quick-unlock: Unknown action",
        ) {
            Err(AuthFail::Unavailable(m)) => assert!(m.contains("not installed")),
            o => panic!("{o:?}"),
        }
        assert!(matches!(
            map_pkcheck(Some(127), ""),
            Err(AuthFail::Unavailable(m)) if m.contains("`pkcheck` not found")
        ));
        assert!(matches!(
            map_pkcheck(Some(3), "something else broke"),
            Err(AuthFail::Unavailable(m)) if m.contains("something else broke")
        ));
    }

    // Linux only: a shell script stands in for pkcheck.
    #[cfg(all(unix, not(target_os = "macos")))]
    /// End to end with `SESA_PKCHECK` pointing at a script that records its arguments.
    #[expect(unsafe_code, reason = "changing the environment is unsafe")]
    #[tokio::test]
    async fn pkcheck_gets_the_peer_as_subject() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("args");
        let sh = d.path().join("pk.sh");
        std::fs::write(&sh, format!("#!/bin/sh\necho \"$@\" > {}\nexit 0\n", out.display()))
            .unwrap();
        std::fs::set_permissions(&sh, std::fs::Permissions::from_mode(0o755)).unwrap();
        // SAFETY: only this test uses SESA_PKCHECK in this test binary.
        unsafe { std::env::set_var("SESA_PKCHECK", &sh) };
        let me = std::process::id();
        let peer = PeerRef { pid: me, uid: 1234, start_ticks: Some(77) };
        SystemAuth
            .authenticate(QuickMethod::Polkit, &AccountId::from("a"), Some(peer))
            .await
            .unwrap();
        let args = std::fs::read_to_string(&out).unwrap();
        assert!(args.contains(&format!("--process {me},77,1234")), "{args}");
        assert!(args.contains("--allow-user-interaction"));
        unsafe { std::env::remove_var("SESA_PKCHECK") };
    }
}
