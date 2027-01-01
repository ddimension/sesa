//! Usability hints of the GUI (package U4): a replaced executable, a missing tray, the
//! dismissed-notices file, the "Check setup" doctor and the enrollment terminal of the attach
//! wizard (package U2). Pure decisions are separate functions with tests.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};

use crate::core::Core;

/// Command result; the error is the message shown in the UI.
type Res<T> = Result<T, String>;
/// The managed connection core.
type Ctx<'a> = State<'a, Arc<Core>>;

// ---- replaced executable ----

/// Identity of the executable file: a new install replaces the file (new inode, or a changed
/// modification time when it is overwritten in place).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExeId {
    /// Inode number.
    pub ino: u64,
    /// Modification time, seconds since the epoch.
    pub mtime: i64,
    /// Nanosecond part of the modification time.
    pub mtime_nsec: i64,
    /// Size in bytes.
    pub len: u64,
}

impl ExeId {
    /// Identity of the file at `path`; `None` if it cannot be read.
    #[must_use]
    pub fn of(path: &Path) -> Option<Self> {
        let m = std::fs::metadata(path).ok()?;
        #[cfg(unix)]
        let (ino, mtime, mtime_nsec) = {
            use std::os::unix::fs::MetadataExt;
            (m.ino(), m.mtime(), m.mtime_nsec())
        };
        #[cfg(windows)]
        let (ino, mtime, mtime_nsec) = {
            let t = m.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
            (
                sesa_platform::windows::file_identity(path).ok()?.1,
                i64::try_from(t.as_secs()).ok()?,
                i64::from(t.subsec_nanos()),
            )
        };
        Some(Self { ino, mtime, mtime_nsec, len: m.len() })
    }
}

/// The path, identity and arguments of this process at start.
struct StartInfo {
    /// Path of the executable, without the kernel's deleted suffix.
    path: PathBuf,
    /// Identity at start.
    id: Option<ExeId>,
}

/// Set once by [`init_start`].
static START: OnceLock<StartInfo> = OnceLock::new();

/// Removes the ` (deleted)` suffix the kernel appends to the path of a replaced executable.
#[must_use]
pub fn strip_deleted(p: &str) -> &str {
    p.strip_suffix(" (deleted)").unwrap_or(p)
}

/// Records the executable at start (call once, early).
pub fn init_start() {
    let path = std::env::current_exe()
        .ok()
        .map_or_else(PathBuf::new, |p| PathBuf::from(strip_deleted(&p.to_string_lossy())));
    let id = ExeId::of(&path);
    let _ = START.set(StartInfo { path, id });
}

/// Whether the installed executable differs from the running one: the running image was
/// deleted, or the file at the original path has another identity than at start.
#[must_use]
pub fn exe_replaced(start: Option<&ExeId>, now: Option<&ExeId>, link_deleted: bool) -> bool {
    link_deleted
        || match (start, now) {
            (Some(a), Some(b)) => a != b,
            // the file is gone (an install in progress): not a finished replacement
            _ => false,
        }
}

/// Whether the kernel reports the running image as deleted.
fn link_deleted() -> bool {
    std::fs::read_link("/proc/self/exe").is_ok_and(|p| p.to_string_lossy().ends_with(" (deleted)"))
}

#[cfg(not(windows))]
/// The program and arguments that start the new executable once this process is gone: the
/// single-instance plugin would hand a second start over to the old instance and exit, so the
/// helper waits until `pid` has exited and then execs the binary at the original path.
pub fn restart_command(pid: u32, exe: &Path, args: &[String]) -> (String, Vec<OsString>) {
    let script = format!("while kill -0 {pid} 2>/dev/null; do sleep 0.2; done; exec \"$@\"");
    let mut v: Vec<OsString> = vec!["-c".into(), script.into(), "sesa-gui-restart".into()];
    v.push(exe.into());
    v.extend(args.iter().map(OsString::from));
    ("sh".into(), v)
}

/// Windows has no `exec`: the new GUI is started right away and waits itself (`--wait-pid`)
/// until `pid` has exited.
#[cfg(windows)]
pub fn restart_command(pid: u32, exe: &Path, args: &[String]) -> (String, Vec<OsString>) {
    let mut v: Vec<OsString> =
        args.iter().filter(|a| !a.starts_with("--wait-pid=")).map(OsString::from).collect();
    v.push(format!("--wait-pid={pid}").into());
    (exe.display().to_string(), v)
}

// ---- tray ----

/// Whether the tray icon could be built; false until then.
static TRAY_CREATED: AtomicBool = AtomicBool::new(false);

/// Records whether the tray icon could be built.
pub fn set_tray_created(created: bool) {
    TRAY_CREATED.store(created, Ordering::SeqCst);
}

/// No tray is visible: it could not be created, or no `StatusNotifierWatcher` owns its name on
/// the session bus (GNOME without the `AppIndicator` extension builds a tray nobody shows).
#[must_use]
pub fn tray_missing(created: bool, watcher: Option<bool>) -> bool {
    !created || watcher == Some(false)
}

/// `Some(true)` when something owns `org.kde.StatusNotifierWatcher`; `None` when `busctl` is not
/// available.
fn watcher_present() -> Option<bool> {
    // Windows (notification area) and macOS (menu bar): there when it could be created.
    if cfg!(any(windows, target_os = "macos")) {
        return None;
    }
    let st = Command::new("busctl")
        .args(["--user", "status", "org.kde.StatusNotifierWatcher"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    Some(st.success())
}

// ---- dismissed notices ----

/// Notices the user may dismiss for good.
const NOTICES: &[&str] = &["tray"];

/// Content of `gui-prefs.json`.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Prefs {
    /// Notices the user dismissed for good.
    #[serde(default)]
    dismissed: Vec<String>,
}

/// File of the GUI preferences in the state directory.
fn prefs_path(state_dir: &Path) -> PathBuf {
    state_dir.join("gui-prefs.json")
}

/// Stored preferences; defaults if the file is missing or invalid.
fn load_prefs(state_dir: &Path) -> Prefs {
    std::fs::read_to_string(prefs_path(state_dir))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Persists the dismissal of a known notice.
fn dismiss_notice(state_dir: &Path, name: &str) -> Res<()> {
    if !NOTICES.contains(&name) {
        return Err("unknown notice".into());
    }
    let mut p = load_prefs(state_dir);
    if !p.dismissed.iter().any(|n| n == name) {
        p.dismissed.push(name.to_owned());
    }
    std::fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
    let json = serde_json::to_vec_pretty(&p).map_err(|e| e.to_string())?;
    let path = prefs_path(state_dir);
    std::fs::write(&path, json).map_err(|e| format!("{}: {e}", path.display()))
}

// ---- commands ----

/// What the UI needs for its hints.
#[derive(Debug, Serialize)]
pub struct SelfStatus {
    /// The installed `sesa-gui` is not the running one.
    pub replaced: bool,
    /// No tray icon is visible.
    pub tray_missing: bool,
    /// The user dismissed the tray notice.
    pub tray_dismissed: bool,
}

/// Current state behind the hints.
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn app_self_status(core: Ctx) -> SelfStatus {
    let start = START.get();
    let now = start.and_then(|s| ExeId::of(&s.path));
    SelfStatus {
        replaced: exe_replaced(start.and_then(|s| s.id.as_ref()), now.as_ref(), link_deleted()),
        tray_missing: tray_missing(TRAY_CREATED.load(Ordering::SeqCst), watcher_present()),
        tray_dismissed: load_prefs(&core.paths.state_dir).dismissed.iter().any(|n| n == "tray"),
    }
}

/// Dismisses a notice for good.
///
/// # Errors
/// The notice is unknown or cannot be saved.
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn dismiss_hint(core: Ctx, name: String) -> Res<()> {
    dismiss_notice(&core.paths.state_dir, &name)
}

/// Starts the installed `sesa-gui` once this process has exited, then exits.
///
/// # Errors
/// The start information is missing or the helper cannot be spawned.
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn app_restart(app: AppHandle) -> Res<()> {
    let start = START.get().ok_or("start information missing")?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (prog, a) = restart_command(std::process::id(), &start.path, &args);
    Command::new(prog)
        .args(a)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot start the new version: {e}"))?;
    app.exit(0);
    Ok(())
}

/// One result of `sesa doctor` (the shape of `sesa_client::doctor::Check`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    /// Stable identifier of the check.
    pub id: String,
    /// Result of the check, e.g. `ok` or `warn`.
    pub status: String,
    /// Short name shown to the user.
    pub title: String,
    /// Explanation of the result.
    #[serde(default)]
    pub detail: String,
    /// Command or step that repairs it.
    #[serde(default)]
    pub fix: Option<String>,
}

/// Reads the output of `sesa doctor --json`: a list, or an object with `checks`.
///
/// # Errors
/// The output is not a JSON list of checks.
pub fn parse_doctor(out: &[u8]) -> Res<Vec<DoctorCheck>> {
    let v: serde_json::Value = serde_json::from_slice(out)
        .map_err(|e| format!("unexpected output of sesa doctor: {e}"))?;
    let list = if v.is_array() { v } else { v["checks"].clone() };
    serde_json::from_value(list).map_err(|e| format!("unexpected output of sesa doctor: {e}"))
}

/// Runs the setup check through the `sesa` command line tool next to the GUI.
///
/// # Errors
/// `sesa` is missing, cannot be run or prints no list.
#[tauri::command]
pub async fn doctor_run(core: Ctx<'_>) -> Res<Vec<DoctorCheck>> {
    let sesa = crate::commands::sesa_binary()?;
    let socket = core.paths.socket.clone();
    let config = core.paths.config_file.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let o = crate::os::command(&sesa)
            .arg("--socket")
            .arg(&socket)
            .arg("--config")
            .arg(&config)
            .args(["--json", "doctor"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("cannot run {}: {e}", sesa.display()))?;
        // a failing check gives a non-zero exit code but still prints the list
        parse_doctor(&o.stdout).map_err(|e| {
            let err = String::from_utf8_lossy(&o.stderr);
            match err.lines().rev().find(|l| !l.trim().is_empty()) {
                Some(l) => l.trim().to_owned(),
                None => e,
            }
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

// ---- attach wizard: enrollment terminal ----

/// Terminal emulators in order of preference with the argument that precedes the command.
#[cfg(not(any(windows, target_os = "macos")))]
const TERMINALS: &[(&str, &[&str])] = &[
    ("x-terminal-emulator", &["-e"]),
    ("gnome-terminal", &["--"]),
    ("konsole", &["-e"]),
    ("xfce4-terminal", &["-x"]),
    ("xterm", &["-e"]),
];

/// `sh -c` wrapper that runs `ssh -t DEST COMMAND` and keeps the window open at the end.
#[must_use]
pub fn enroll_terminal_argv(dest: &str, command: &str) -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        "ssh -t -- \"$1\" \"$2\"; echo; printf 'Press Enter to close ... '; read _".into(),
        "sesa-enroll".into(),
        dest.into(),
        command.into(),
    ]
}

/// Opens a terminal that runs the enrollment on the hub. Everything is rebuilt and validated
/// here from the parts, never taken as a command line from the page.
///
/// # Errors
/// Invalid destination or enrollment parts, or no terminal emulator.
#[expect(clippy::needless_pass_by_value, reason = "Tauri commands take owned values")]
#[tauri::command]
pub fn hub_enroll_terminal(
    ssh: String,
    approver: String,
    pubkey: String,
    can_unlock: bool,
) -> Res<String> {
    if !crate::hubs::valid_destination(&ssh) {
        return Err("invalid ssh destination".into());
    }
    let command = sesa_client::hub_attach::enroll_command(&approver, &pubkey, can_unlock)
        .map_err(|e| e.to_string())?;
    open_enroll_terminal(&ssh, &command)
}

/// Opens a terminal with the enrollment; returns its name.
#[cfg(windows)]
fn open_enroll_terminal(ssh: &str, command: &str) -> Res<String> {
    crate::os::enroll_terminal(ssh, command)
}

/// Content of the script that Terminal runs on macOS: it removes itself, runs the enrollment
/// on the hub and keeps the window open at the end.
#[cfg(any(target_os = "macos", test))]
fn enroll_script(dest: &str, command: &str) -> String {
    let (dest, command) = (crate::pages::sh_quote(dest), crate::pages::sh_quote(command));
    format!(
        "#!/bin/sh\nrm -f -- \"$0\"\nssh -t -- {dest} {command}\necho\n\
         printf 'Press Enter to close ... '\nread _\n"
    )
}

/// Opens Terminal with the enrollment; returns its name. A `.command` file needs no permission
/// to control other applications (unlike `AppleScript`).
#[cfg(target_os = "macos")]
fn open_enroll_terminal(ssh: &str, command: &str) -> Res<String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    // The temporary directory of macOS belongs to the user alone.
    let path =
        std::env::temp_dir().join(format!("sesa-enroll-{}-{nanos}.command", std::process::id()));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&path)
        .and_then(|mut f| f.write_all(enroll_script(ssh, command).as_bytes()))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let opened = Command::new("/usr/bin/open").args(["-a", "Terminal"]).arg(&path).status();
    if opened.is_ok_and(|s| s.success()) {
        return Ok("Terminal".to_owned());
    }
    let _ = std::fs::remove_file(&path);
    Err("cannot open Terminal: copy the command and run it in a terminal".into())
}

/// Opens a terminal with the enrollment; returns its name.
#[cfg(not(any(windows, target_os = "macos")))]
fn open_enroll_terminal(ssh: &str, command: &str) -> Res<String> {
    let argv = enroll_terminal_argv(ssh, command);
    for (term, pre) in TERMINALS {
        let spawned = Command::new(term)
            .args(*pre)
            .args(&argv)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        if spawned.is_ok() {
            return Ok((*term).to_owned());
        }
    }
    Err("no terminal emulator found: copy the command and run it in a terminal".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enroll_script_quotes_its_arguments() {
        let s = enroll_script("user@hub", "sesa hub enroll 'a b'");
        assert!(s.starts_with("#!/bin/sh\nrm -f -- \"$0\"\n"));
        assert!(s.contains("ssh -t -- user@hub 'sesa hub enroll '\\''a b'\\'''\n"));
    }

    fn id(ino: u64, m: i64) -> ExeId {
        ExeId { ino, mtime: m, mtime_nsec: 0, len: 10 }
    }

    #[test]
    fn replaced_executable_is_detected() {
        let a = id(1, 100);
        assert!(!exe_replaced(Some(&a), Some(&a), false));
        assert!(exe_replaced(Some(&a), Some(&id(2, 100)), false), "new inode");
        assert!(exe_replaced(Some(&a), Some(&id(1, 200)), false), "new mtime");
        assert!(exe_replaced(Some(&a), Some(&a), true), "image deleted");
        assert!(!exe_replaced(Some(&a), None, false), "file briefly missing");
        assert!(!exe_replaced(None, None, false));
        assert_eq!(strip_deleted("/x/sesa-gui (deleted)"), "/x/sesa-gui");
        assert_eq!(strip_deleted("/x/sesa-gui"), "/x/sesa-gui");
    }

    #[test]
    fn real_file_identity_changes_on_replace() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("bin");
        std::fs::write(&p, "one").unwrap();
        let before = ExeId::of(&p).unwrap();
        std::fs::write(d.path().join("new"), "two!").unwrap();
        std::fs::rename(d.path().join("new"), &p).unwrap();
        assert!(exe_replaced(Some(&before), ExeId::of(&p).as_ref(), false));
    }

    #[test]
    #[cfg(unix)]
    fn restart_waits_for_the_old_process() {
        let (prog, a) =
            restart_command(42, Path::new("/home/u/bin/sesa-gui"), &["--background".into()]);
        assert_eq!(prog, "sh");
        let a: Vec<String> = a.iter().map(|s| s.to_string_lossy().into_owned()).collect();
        assert!(a[1].contains("kill -0 42") && a[1].contains("exec \"$@\""));
        assert_eq!(&a[3..], ["/home/u/bin/sesa-gui", "--background"]);
    }

    #[test]
    fn tray_decision() {
        assert!(tray_missing(false, Some(true)));
        assert!(tray_missing(true, Some(false)));
        assert!(!tray_missing(true, Some(true)));
        assert!(!tray_missing(true, None), "unknown watcher: no notice");
    }

    #[test]
    fn dismissal_is_persisted_and_restricted() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(load_prefs(d.path()).dismissed, Vec::<String>::new());
        dismiss_notice(d.path(), "tray").unwrap();
        dismiss_notice(d.path(), "tray").unwrap();
        assert_eq!(load_prefs(d.path()).dismissed, ["tray"]);
        assert!(dismiss_notice(d.path(), "../x").is_err());
    }

    #[test]
    fn doctor_output_is_parsed() {
        let list = br#"[{"id":"daemon","status":"ok","title":"Daemon","detail":"running","fix":null},
                        {"id":"tray","status":"warn","title":"Tray","fix":"gnome-extensions enable x"}]"#;
        let c = parse_doctor(list).unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(c[1].fix.as_deref(), Some("gnome-extensions enable x"));
        assert_eq!(parse_doctor(br#"{"checks":[]}"#).unwrap().len(), 0);
        assert!(parse_doctor(b"not json").is_err());
    }

    #[test]
    fn terminal_argv_passes_the_parts_as_arguments() {
        let v = enroll_terminal_argv("admin@hub", "sesa hub approver add 'x'");
        assert_eq!(v[4], "admin@hub");
        assert_eq!(v[5], "sesa hub approver add 'x'");
        assert!(!v[2].contains("admin@hub"));
    }
}
