//! The Windows checks of `sesa doctor`: version of the GUI, the logon task of `sesad` (the
//! counterpart of the systemd user unit) and the trust in `sesa-gui.exe`. The decisions are pure
//! and tested on every platform; only the gathering is Windows code.

use super::{Check, Status};

/// `dwFileVersionMS`/`dwFileVersionLS` as a version: `0.3.3.0` is `0.3.3`.
pub fn format_file_version(ms: u32, ls: u32) -> String {
    let (major, minor, patch, build) = (ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff);
    if build == 0 {
        format!("{major}.{minor}.{patch}")
    } else {
        format!("{major}.{minor}.{patch}.{build}")
    }
}

/// The version resource has no build id and no pre-release part.
fn release_of(version: &str) -> &str {
    version.split(['+', '-']).next().unwrap_or(version)
}

/// A GUI of another release than this CLI.
pub fn gui_version_check(check: Check, gui: Option<&str>, cli: &str) -> Check {
    match gui {
        Some(g) if check.status != Status::Warn && release_of(g) != release_of(cli) => {
            Check::warn(check.id, format!("sesa-gui is {g}, but this CLI is {cli}"))
                .detail(check.detail)
                .fix("install the same version of all programs: repair or reinstall the sesa MSI")
        }
        _ => check,
    }
}

/// What the logon task says.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Task {
    /// False if the task or its logon trigger is disabled.
    pub enabled: bool,
    /// Program the task starts, without quotes.
    pub command: Option<String>,
}

/// The text between `<tag>` and `</tag>`.
fn element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let start = xml.find(&format!("<{tag}>"))? + tag.len() + 2;
    let len = xml[start..].find(&format!("</{tag}>"))?;
    Some(&xml[start..start + len])
}

/// Resolves the five predefined XML entities.
fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Parses `schtasks /query /xml`. An absent `Enabled` element means enabled.
pub fn parse_task_xml(xml: &str) -> Task {
    // the header claims UTF-16; if the output really is, only the NULs are in the way
    let xml = xml.replace('\0', "");
    let off = |block: &str| {
        element(&xml, block)
            .and_then(|b| element(b, "Enabled"))
            .is_some_and(|v| v.trim() == "false")
    };
    Task {
        enabled: !off("Settings") && !off("LogonTrigger"),
        command: element(&xml, "Exec")
            .and_then(|e| element(e, "Command"))
            .map(|c| unescape(c.trim()).trim_matches('"').to_owned()),
    }
}

/// `task`: `None` if there is none. `expected`: the `sesad.exe` of the running daemon, else the
/// installed one. `exists`: whether the program of the task is there.
pub fn task_check(task: Option<&Task>, expected: Option<&str>, exists: bool) -> Check {
    let id = "autostart.task";
    let fix = "`sesa daemon install` (or `sesad --install-autostart`)";
    let Some(t) = task else {
        return Check::warn(id, "no logon task for sesad: it does not start at logon").fix(fix);
    };
    if !t.enabled {
        return Check::warn(id, "the logon task of sesad is disabled").fix(fix);
    }
    let Some(command) = &t.command else {
        return Check::warn(id, "the logon task of sesad starts no program").fix(fix);
    };
    if command.contains('\u{fffd}') {
        return Check::info(id, "the logon task exists; its program path cannot be compared")
            .detail(command.clone());
    }
    if !exists {
        return Check::warn(id, format!("the logon task starts {command}, which does not exist"))
            .fix(fix);
    }
    match expected {
        Some(e) if !same_path(e, command) => {
            Check::warn(id, format!("the logon task starts {command}, not {e}"))
                .fix(format!("{fix}, run from the installation that shall start at logon"))
        }
        _ => Check::ok(id, format!("the logon task starts {command}")),
    }
}

/// Windows paths ignore case; `\\?\` is only another spelling.
fn same_path(a: &str, b: &str) -> bool {
    let norm = |p: &str| p.strip_prefix(r"\\?\").unwrap_or(p).replace('/', "\\").to_lowercase();
    norm(a) == norm(b)
}

/// How far the `sesa-gui.exe` found at a candidate path can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// No file at the candidate path.
    Missing,
    /// Changeable by another user, or reached through a link: `sesad` refuses it.
    Refused,
    /// Accepted by `sesad`, but this user can replace it (not an administrator's installation).
    UserWritable,
    /// Changeable only by administrators.
    Installed,
}

/// Reports the most trusted of the candidates.
pub fn gui_trust_check(found: &[(String, Trust)]) -> Check {
    let id = "gui.binary";
    let first = |t: Trust| found.iter().find(|(_, x)| *x == t).map(|(p, _)| p);
    if let Some(p) = first(Trust::Installed) {
        return Check::ok(id, format!("sesa-gui is installed where the daemon trusts it: {p}"));
    }
    if let Some(p) = first(Trust::UserWritable) {
        return Check::info(id, format!("sesad accepts {p}, but your programs can replace it"))
            .detail("only an installation owned by administrators protects the approver GUI")
            .fix("install the sesa MSI (into Program Files)");
    }
    if let Some(p) = first(Trust::Refused) {
        return Check::warn(id, format!("sesad does not accept {p} as approver GUI"))
            .detail("others can change the file or its folder, or a link leads to it")
            .fix("install the sesa MSI (into Program Files)");
    }
    let list: Vec<&str> = found.iter().map(|(p, _)| p.as_str()).collect();
    Check::warn(id, "no sesa-gui.exe where the daemon trusts it: nothing can approve in a window")
        .detail(format!("checked: {}", list.join(", ")))
        .fix("repair or reinstall the sesa MSI, or set `[approver] gui_path`")
}

/// The part that asks Windows.
#[cfg(windows)]
#[expect(clippy::redundant_pub_crate, reason = "re-exported crate-wide")]
mod imp {
    use std::path::{Path, PathBuf};

    use sesa_ipc::proto::SelfCheckInfo;
    use sesa_platform::windows::{
        check_admin_owned, check_not_writable_by_others, current_user_sid, system_directory,
    };
    use sesa_platform::windows_image::check_plain_path;

    use super::{Check, Trust, format_file_version, gui_trust_check, parse_task_xml, task_check};

    /// File version from the version resource, if it has one.
    pub(crate) fn file_version(path: &Path) -> Option<String> {
        sesa_platform::windows::file_version(path).map(|(ms, ls)| format_file_version(ms, ls))
    }

    /// The logon task of this user, read with the `schtasks.exe` of Windows itself.
    pub(crate) async fn logon_task(info: Option<&SelfCheckInfo>) -> Check {
        let unknown = || Check::info("autostart.task", "the logon task cannot be queried");
        let (Ok(sid), Ok(system)) = (current_user_sid(), system_directory()) else {
            return unknown();
        };
        let name = sesa_platform::user::logon_task_name(&sid);
        let Some(out) =
            super::super::run_cmd(system.join("schtasks.exe"), &["/Query", "/TN", &name, "/XML"])
                .await
        else {
            return unknown();
        };
        // success without a task definition tells nothing (wine's schtasks)
        if out.ok && !out.stdout.replace('\0', "").contains("<Task") {
            return unknown();
        }
        let task = out.ok.then(|| parse_task_xml(&out.stdout));
        let expected = info.and_then(|i| i.exe.clone()).or_else(|| {
            let sesad = std::env::current_exe().ok()?.with_file_name("sesad.exe");
            sesad.is_file().then(|| sesad.display().to_string())
        });
        let exists = task
            .as_ref()
            .and_then(|t| t.command.as_deref())
            .is_some_and(|c| Path::new(c).is_file());
        task_check(task.as_ref(), expected.as_deref(), exists)
    }

    /// The rule of `sesad` (`presence_windows::classify_gui`) for the file itself.
    fn trust(exe: &Path) -> Trust {
        if !exe.is_file() {
            return Trust::Missing;
        }
        let parts = || [Some(exe), exe.parent()].into_iter().flatten();
        if check_plain_path(exe, cfg!(debug_assertions)).is_err()
            || parts().any(|p| check_not_writable_by_others(p).is_err())
        {
            Trust::Refused
        } else if parts().any(|p| check_admin_owned(p).is_err()) {
            Trust::UserWritable
        } else {
            Trust::Installed
        }
    }

    /// Trust check of the candidate paths of `sesa-gui.exe`.
    pub(crate) fn gui_binary(candidates: &[PathBuf]) -> Check {
        let found: Vec<(String, Trust)> =
            candidates.iter().map(|c| (c.display().to_string(), trust(c))).collect();
        gui_trust_check(&found)
    }
}

#[cfg(windows)]
#[expect(clippy::redundant_pub_crate, reason = "re-exported crate-wide")]
pub(crate) use imp::{file_version, gui_binary, logon_task};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_of_the_resource() {
        assert_eq!(format_file_version(3, 3 << 16), "0.3.3");
        assert_eq!(format_file_version((1 << 16) | 2, (4 << 16) | 5), "1.2.4.5");
    }

    #[test]
    fn a_gui_of_another_release_warns() {
        let ok = || Check::ok("bin.sesa-gui", "x");
        let same = gui_version_check(ok(), Some("0.3.3"), "0.3.3+abc");
        assert_eq!(same.status, Status::Ok);
        assert_eq!(gui_version_check(ok(), None, "0.3.3").status, Status::Ok);
        let old = gui_version_check(ok(), Some("0.3.2"), "0.3.3");
        assert_eq!((old.status, old.id.as_str()), (Status::Warn, "bin.sesa-gui"));
        assert!(old.title.contains("0.3.2"));
    }

    const XML: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task><Triggers><LogonTrigger><UserId>S-1</UserId></LogonTrigger></Triggers>
<Settings><Hidden>true</Hidden><IdleSettings></IdleSettings></Settings>
<Actions><Exec><Command>"C:\Program Files\A &amp; B\sesad.exe"</Command>
<Arguments>--foreground</Arguments></Exec></Actions></Task>"#;

    #[test]
    fn the_task_is_parsed() {
        let t = parse_task_xml(XML);
        assert!(t.enabled);
        assert_eq!(t.command.as_deref(), Some(r"C:\Program Files\A & B\sesad.exe"));
        let wide: String = XML.chars().flat_map(|c| [c, '\0']).collect();
        assert_eq!(parse_task_xml(&wide), t);
        for block in ["<Settings>", "<LogonTrigger>"] {
            let off = XML.replace(block, &format!("{block}<Enabled>false</Enabled>"));
            assert!(!parse_task_xml(&off).enabled, "{block}");
        }
    }

    #[test]
    fn the_task_must_start_this_daemon() {
        let t = parse_task_xml(XML);
        let own = r"c:\program files\a & b\SESAD.EXE";
        assert_eq!(task_check(Some(&t), Some(own), true).status, Status::Ok);
        assert_eq!(task_check(Some(&t), None, true).status, Status::Ok);
        let other = task_check(Some(&t), Some(r"C:\other\sesad.exe"), true);
        assert_eq!(other.status, Status::Warn);
        assert_eq!(task_check(Some(&t), Some(own), false).status, Status::Warn);
        let missing = task_check(None, Some(own), false);
        assert_eq!(missing.status, Status::Warn);
        assert!(missing.fix.unwrap().contains("--install-autostart"));
        let off = Task { enabled: false, ..t };
        assert_eq!(task_check(Some(&off), Some(own), true).status, Status::Warn);
    }

    #[test]
    fn gui_trust() {
        let f = |t| vec![("gui".to_owned(), t)];
        assert_eq!(gui_trust_check(&f(Trust::Installed)).status, Status::Ok);
        assert_eq!(gui_trust_check(&f(Trust::UserWritable)).status, Status::Info);
        assert_eq!(gui_trust_check(&f(Trust::Refused)).status, Status::Warn);
        assert_eq!(gui_trust_check(&f(Trust::Missing)).status, Status::Warn);
        assert_eq!(gui_trust_check(&[]).status, Status::Warn);
    }
}
