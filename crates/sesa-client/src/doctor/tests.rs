use std::path::PathBuf;

use sesa_ipc::proto::{HubApproverReport, HubTargetInfo, SelfCheckInfo};

use super::hubs::*;
use super::local::*;
use super::*;

fn bin(path: &str, canonical: &str, version: Option<&str>) -> BinInfo {
    BinInfo {
        path: PathBuf::from(path),
        canonical: PathBuf::from(canonical),
        version: version.map(str::to_owned),
        fingerprint: None,
    }
}

#[test]
fn binaries_same_build_is_ok() {
    let c = analyze_binary(
        "sesad",
        &[
            bin("/usr/bin/sesad", "/usr/bin/sesad", Some("0.2.7")),
            bin("/home/u/bin/sesad", "/home/u/bin/sesad", Some("0.2.7")),
        ],
    );
    assert_eq!(c.status, Status::Ok);
    assert_eq!(c.id, "bin.sesad");
}

#[test]
fn binaries_old_copy_shadows_new() {
    let c = analyze_binary(
        "sesa",
        &[
            bin(
                "/home/u/.local/bin/sesa",
                "/home/u/.local/bin/sesa",
                Some("0.2.5"),
            ),
            bin("/usr/bin/sesa", "/usr/bin/sesa", Some("0.2.7")),
        ],
    );
    assert_eq!(c.status, Status::Warn);
    assert!(c.title.contains("shadows") && c.title.contains("0.2.5"));
    assert!(c.fix.unwrap().contains("/home/u/.local/bin/sesa"));
}

#[test]
fn binaries_symlink_chain_is_noted() {
    let c = analyze_binary(
        "sesad",
        &[bin(
            "/home/u/bin/sesad",
            "/home/u/.local/bin/sesad",
            Some("0.2.7"),
        )],
    );
    assert_eq!(c.status, Status::Info);
    assert!(c.detail.contains("symlink into another directory"));
}

#[test]
fn binaries_gui_compared_by_fingerprint() {
    let mut a = bin("/a/sesa-gui", "/a/sesa-gui", None);
    let mut b = bin("/b/sesa-gui", "/b/sesa-gui", None);
    a.fingerprint = Some("x".into());
    b.fingerprint = Some("y".into());
    assert_eq!(
        analyze_binary("sesa-gui", &[a.clone(), b]).status,
        Status::Warn
    );
    let mut same = bin("/b/sesa-gui", "/b/sesa-gui", None);
    same.fingerprint = Some("x".into());
    assert_eq!(analyze_binary("sesa-gui", &[a, same]).status, Status::Ok);
}

#[test]
fn binaries_missing() {
    assert_eq!(analyze_binary("sesa", &[]).status, Status::Warn);
    assert_eq!(analyze_binary("sesa-gui", &[]).status, Status::Info);
}

// Unix only: execute bits and `:`-separated PATH.
#[cfg(unix)]
#[test]
fn path_search_dedups_directories() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("tool");
    std::fs::write(&f, "#!/bin/sh\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
    let p = format!("{0}:{0}:/nonexistent", d.path().display());
    assert_eq!(find_in_path("tool", Some(&p)), vec![f]);
    assert!(find_in_path("nothing", Some(&p)).is_empty());
}

#[test]
fn version_output() {
    assert_eq!(
        parse_version_output("sesad 0.2.7+abc\n").as_deref(),
        Some("0.2.7+abc")
    );
    assert_eq!(parse_version_output("usage: x"), None);
}

#[test]
fn systemctl_show_and_sandbox() {
    let u = parse_systemctl_show(
        "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nFragmentPath=/usr/lib/systemd/user/sesad.service\n",
    );
    assert_eq!(u.load, "loaded");
    assert_eq!(
        u.fragment,
        Some(PathBuf::from("/usr/lib/systemd/user/sesad.service"))
    );
    let unit = "[Service]\n# PrivateTmp=yes\nNoNewPrivileges=yes\nProtectHome=read-only\nPrivateTmp=no\nProtectSystem=strict\n";
    assert_eq!(
        sandbox_directives(unit),
        vec!["ProtectHome=read-only", "ProtectSystem=strict"]
    );
    assert!(sandbox_directives("[Service]\nNoNewPrivileges=yes\n").is_empty());
}

fn unit(load: &str, file: &str, active: &str) -> UnitState {
    UnitState {
        load: load.into(),
        file_state: file.into(),
        active: active.into(),
        fragment: None,
    }
}

#[test]
fn unit_states() {
    let c = unit_check(&unit("not-found", "", "inactive"), None, true, &[]);
    assert_eq!(c.status, Status::Info);
    let c = unit_check(&unit("loaded", "disabled", "inactive"), None, true, &[]);
    assert_eq!(c.status, Status::Warn);
    assert!(c.fix.unwrap().contains("enable --now"));
    let c = unit_check(
        &unit("loaded", "enabled", "active"),
        None,
        true,
        &["PrivateTmp=yes".into()],
    );
    assert_eq!(c.status, Status::Fail);
    let c = unit_check(
        &unit("loaded", "enabled", "active"),
        Some("sesad.service"),
        true,
        &[],
    );
    assert_eq!(c.status, Status::Ok);
    // enabled, but the running daemon was started by hand
    let c = unit_check(&unit("loaded", "enabled", "inactive"), None, true, &[]);
    assert_eq!(c.status, Status::Warn);
    assert!(c.title.contains("another way"));
    let c = unit_check(&unit("loaded", "enabled", "failed"), None, false, &[]);
    assert_eq!(c.status, Status::Warn);
}

#[test]
fn linger_cases() {
    assert_eq!(parse_linger("Linger=yes\n"), Some(true));
    assert_eq!(parse_linger("Linger=no\n"), Some(false));
    assert_eq!(parse_linger(""), None);
    let c = linger_check(Some(false), true, "anna");
    assert_eq!(c.status, Status::Warn);
    assert_eq!(c.fix.as_deref(), Some("sudo loginctl enable-linger anna"));
    assert_eq!(
        linger_check(Some(false), false, "anna").status,
        Status::Info
    );
    assert_eq!(linger_check(Some(true), true, "anna").status, Status::Ok);
}

#[test]
fn polkit_cases() {
    assert_eq!(polkit_check(false, PkAction::Present, true, true).len(), 1);
    let v = polkit_check(true, PkAction::Missing, true, true);
    assert_eq!(v[0].status, Status::Warn);
    assert!(
        v[0].fix
            .as_ref()
            .unwrap()
            .contains("/usr/share/polkit-1/actions")
    );
    let v = polkit_check(true, PkAction::NoPolkit, false, false);
    assert_eq!(v.len(), 1);
    let v = polkit_check(true, PkAction::Present, false, true);
    assert_eq!(v[0].status, Status::Ok);
    assert_eq!(v[1].id, "polkit.agent");
    assert_eq!(v[1].status, Status::Warn);
}

#[test]
fn gui_binary_and_running() {
    let cands = vec![PathBuf::from("/usr/bin/sesa-gui")];
    assert_eq!(gui_binary_check(&cands, &[true], true).status, Status::Ok);
    assert_eq!(
        gui_binary_check(&cands, &[false], true).status,
        Status::Warn
    );
    assert_eq!(
        gui_binary_check(&cands, &[false], false).status,
        Status::Info
    );
    assert_eq!(gui_running_check(&[], &cands).status, Status::Info);
    let stale = GuiProc {
        pid: 7,
        exe: "/usr/bin/sesa-gui".into(),
        deleted: true,
    };
    let c = gui_running_check(&[stale], &cands);
    assert_eq!(c.status, Status::Warn);
    assert!(c.fix.unwrap().contains("pkill -x sesa-gui"));
    let other = GuiProc {
        pid: 8,
        exe: "/opt/x/sesa-gui".into(),
        deleted: false,
    };
    // a candidate that does not exist cannot be compared: ok (not /usr/bin, which may exist)
    let missing = vec![PathBuf::from("/nonexistent/sesa-test/sesa-gui")];
    assert_eq!(gui_running_check(&[other], &missing).status, Status::Ok);
}

#[test]
fn tray_cases() {
    let list = "NAME PID\norg.freedesktop.DBus 1\norg.kde.StatusNotifierWatcher 22 gnome-shell\n";
    assert!(has_watcher(list));
    assert!(!has_watcher("org.kde.StatusNotifierWatcherX 1\n"));
    assert_eq!(parse_name_has_owner("(true,)\n"), Some(true));
    assert_eq!(parse_name_has_owner("(false,)"), Some(false));
    assert_eq!(tray_check(false, None).status, Status::Info);
    let c = tray_check(true, Some(false));
    assert_eq!(c.status, Status::Warn);
    assert!(
        c.fix
            .unwrap()
            .contains("gnome-shell-extension-appindicator")
    );
    assert_eq!(tray_check(true, Some(true)).status, Status::Ok);
    assert_eq!(tray_check(true, None).status, Status::Info);
}

#[test]
fn daemon_version_and_exe() {
    assert_eq!(
        version_check(Some("0.2.7"), "0.2.7", Some("0.2.7")).status,
        Status::Ok
    );
    assert_eq!(
        version_check(Some("0.2.6"), "0.2.7", None).status,
        Status::Warn
    );
    let c = version_check(Some("0.2.7"), "0.2.7", Some("0.2.8"));
    assert_eq!(c.status, Status::Warn);
    assert!(c.title.contains("0.2.8"));
    assert_eq!(version_check(None, "0.2.7", None).status, Status::Warn);
    assert_eq!(
        exe_check(Some(("/usr/bin/sesad".into(), true))).status,
        Status::Fail
    );
    assert_eq!(
        exe_check(Some(("/usr/bin/sesad".into(), false))).status,
        Status::Ok
    );
    assert_eq!(exe_check(None).status, Status::Info);
    assert_eq!(split_deleted("/a/b (deleted)"), ("/a/b".to_owned(), true));
}

#[test]
fn proc_inspection() {
    let mut i = SelfCheckInfo {
        hello_warning: None,
        grant_problems: Vec::new(),
        proc_inspect_ok: true,
        ..Default::default()
    };
    assert_eq!(proc_check(&i).status, Status::Ok);
    i.proc_inspect_ok = false;
    i.proc_error = Some("/proc/1/exe: Permission denied".into());
    i.systemd_unit = Some("sesad.service".into());
    let c = proc_check(&i);
    assert_eq!(c.status, Status::Fail);
    assert!(c.detail.contains("sesad.service") && c.fix.unwrap().contains("restart sesad"));
}

#[test]
fn held_and_relay() {
    assert_eq!(held_check(&[]).status, Status::Ok);
    let c = held_check(&["hub.approver".into()]);
    assert_eq!(c.status, Status::Warn);
    assert!(c.detail.contains("hub.approver"));
    assert!(relay_check(true, true, false).is_some());
    assert!(relay_check(true, false, true).is_some());
    assert!(
        relay_check(true, false, false).is_none(),
        "a plain relay host"
    );
    assert!(relay_check(false, true, true).is_none());
}

fn target(name: &str, state: &str, err: Option<&str>) -> HubTargetInfo {
    HubTargetInfo {
        name: name.into(),
        state: state.into(),
        locked: Some(false),
        can_unlock: true,
        pending: 0,
        hub_id: None,
        ssh: Some("anna@office.example.org".into()),
        approver_name: "laptop".into(),
        socket: "/run/user/1000/sesa/hubs/office.sock".into(),
        remote_socket: "/run/user/1000/sesa/approver.sock".into(),
        last_error: err.map(str::to_owned),
        since: None,
    }
}

#[test]
fn hub_link_errors_map_to_hints() {
    let c = hub_link_check(&target("office", "attached", None));
    assert_eq!((c.status, c.id.as_str()), (Status::Ok, "hub.office.link"));
    let cases = [
        (
            "ssh_down",
            "ssh: Could not resolve hostname varus",
            "sesa hub attach office",
        ),
        (
            "ssh_down",
            "ssh exited (exit status: 0) without output",
            "ssh sesa-hub-office",
        ),
        (
            "ssh_down",
            "channel 2: open failed: connect failed: No such file",
            "--socket-path",
        ),
        (
            "ssh_down",
            "Connection reset by peer",
            "AllowStreamLocalForwarding",
        ),
        ("ssh_down", "Permission denied (publickey)", "IdentityFile"),
        ("vault_locked", "vault locked", "unlock"),
        (
            "not_enrolled",
            "the hub does not know this key",
            "approver add",
        ),
        ("refused", "x", "refused"),
    ];
    for (state, err, want) in cases {
        let c = hub_link_check(&target("office", state, Some(err)));
        assert_ne!(c.status, Status::Ok, "{err}");
        assert!(
            c.fix.as_deref().unwrap_or("").contains(want),
            "{err}: {:?}",
            c.fix
        );
    }
    assert_eq!(
        hub_link_check(&target("o", "vault_locked", None)).status,
        Status::Warn
    );
    assert_eq!(
        hub_link_check(&target("o", "connecting", None)).status,
        Status::Info
    );
    assert!(error_hint("ssh_down", "something unknown").is_none());
}

const BLOCK: &str = "hostname 192.168.3.44\nport 22\nuser anna\nlocalforward /run/user/1000/sesa/hubs/office.sock /run/user/1000/sesa/approver.sock\n";

#[test]
fn ssh_block_checks() {
    let sock = "/run/user/1000/sesa/approver.sock";
    let dest = "hostname 192.168.3.44\n";
    let c = ssh_check("office", Some("varus"), Some(BLOCK), Some(dest), sock);
    assert_eq!(c.status, Status::Ok, "{c:?}");
    // alias unknown to ssh: ssh -G echoes the name
    let c = ssh_check(
        "office",
        Some("varus"),
        Some("hostname sesa-hub-office\n"),
        Some(dest),
        sock,
    );
    assert_eq!(c.status, Status::Fail);
    // the destination moved
    let c = ssh_check(
        "office",
        Some("varus"),
        Some(BLOCK),
        Some("hostname 10.0.0.9\n"),
        sock,
    );
    assert_eq!(c.status, Status::Warn);
    // wrong forward target
    let c = ssh_check(
        "office",
        Some("varus"),
        Some(BLOCK),
        Some(dest),
        "/run/sesa-approvers/approver.sock",
    );
    if cfg!(windows) {
        // no forward in the block there: sesad names the socket to `sesa link-stdio` itself
        assert_eq!(c.status, Status::Ok);
    } else {
        assert_eq!(c.status, Status::Warn);
        assert!(c.title.contains("forward"));
    }
    assert_eq!(
        ssh_check("office", None, None, None, sock).status,
        Status::Info
    );
    assert_eq!(
        ssh_check("office", Some("v"), None, None, sock).status,
        Status::Info
    );
}

#[test]
fn version_relations() {
    assert_eq!(compare_versions("0.2.7", "0.2.7"), VersionRel::Same);
    assert_eq!(compare_versions("0.2.7+a", "0.2.7+b"), VersionRel::Build);
    assert_eq!(compare_versions("0.2.7", "0.2.8"), VersionRel::Differs);
    assert_eq!(
        hub_version_check("o", "0.2.8", Some("0.2.7"), "attached").status,
        Status::Warn
    );
    assert_eq!(
        hub_version_check("o", "0.2.8", Some("0.2.8"), "attached").status,
        Status::Ok
    );
    assert_eq!(
        hub_version_check("o", "0.2.8", None, "ssh_down").status,
        Status::Info
    );
}

#[test]
fn hub_side_cases() {
    let none = SelfCheckInfo::default();
    assert!(hub_side_checks(&none, false, false).is_empty());
    // configured but the daemon started before
    let c = hub_side_checks(&none, true, true);
    assert_eq!(c[0].status, Status::Warn);
    let mut hub = SelfCheckInfo {
        hello_warning: None,
        grant_problems: Vec::new(),
        hub: true,
        hub_desktop: true,
        ..Default::default()
    };
    let c = hub_side_checks(&hub, true, true);
    assert_eq!(c[0].status, Status::Ok);
    assert_eq!(c[1].status, Status::Fail, "socket not open");
    assert_eq!(c[2].status, Status::Warn, "no approver");
    hub.approver_socket = Some("/run/user/1000/sesa/approver.sock".into());
    hub.approvers = vec![HubApproverReport {
        name: "laptop".into(),
        fingerprint: "SHA256:x".into(),
        can_unlock: true,
        connections: 1,
        last_seen: None,
    }];
    hub.held_keys = vec!["hub.approver".into()];
    let c = hub_side_checks(&hub, true, true);
    assert_eq!(c[1].status, Status::Ok);
    assert!(c[1].title.contains("approver.sock"));
    assert_eq!(c[2].status, Status::Ok);
    assert_eq!(c.last().unwrap().id, "hubside.held");
}

#[test]
fn serde_shape_is_stable() {
    let c = Check::warn("bin.sesa", "t").detail("d").fix("f");
    let j = serde_json::to_value(&c).unwrap();
    assert_eq!(
        j,
        serde_json::json!({"id":"bin.sesa","status":"warn","title":"t","detail":"d","fix":"f"})
    );
    let ok = serde_json::to_value(Check::ok("x", "y")).unwrap();
    assert!(ok.get("fix").is_none());
    assert!(passed(&[Check::warn("a", "b")]));
    assert!(!passed(&[Check::fail("a", "b")]));
}

#[test]
fn desktop_entry_cases() {
    let entry = |exec: &str| format!("[Desktop Entry]\nType=Application\nExec={exec}\nIcon=sesa\n");
    assert_eq!(
        desktop_exec(&entry("/x/sesa-gui --background")).as_deref(),
        Some("/x/sesa-gui")
    );
    assert_eq!(desktop_exec("[Desktop Entry]\n"), None);
    let f = PathBuf::from("/home/u/.local/share/applications/sesa-gui.desktop");
    // a removed ~/bin copy: warn and offer the rm
    let gone = vec![(
        f.clone(),
        entry("/nonexistent/sesa-test/sesa-gui --background"),
    )];
    let c = desktop_entry_check(&gone, true, Some("/nonexistent/sesa-test"));
    assert_eq!(c.status, Status::Warn);
    assert!(c.detail.contains(SYSTEM_DESKTOP_ENTRY));
    assert_eq!(
        c.fix.as_deref(),
        Some("rm /home/u/.local/share/applications/sesa-gui.desktop")
    );
    // a bare name not on PATH is broken too
    let bare = vec![(f.clone(), entry("sesa-gui"))];
    assert_eq!(
        desktop_entry_check(&bare, false, Some("/nonexistent/sesa-test")).status,
        Status::Warn
    );
    // an entry of another program is ignored
    let other = vec![(f.clone(), entry("/nonexistent/other"))];
    assert_eq!(desktop_entry_check(&other, true, None).status, Status::Ok);
    // nothing at all: info
    assert_eq!(desktop_entry_check(&[], false, None).status, Status::Info);
    assert_eq!(desktop_entry_check(&[], true, None).status, Status::Ok);
}
