//! Managed ssh client configuration for `sesa remote` and `sesa hub attach` (pure text handling,
//! no I/O).
//!
//! The forwards live in a file of their own (`~/.ssh/config.d/sesa`, one `Host` block per remote,
//! delimited by marker comments). The user's `~/.ssh/config` only gets one `Include` line as its
//! first line (an `Include` inside a `Host` block would be conditional, so it must come first).

use std::fmt::Write as _;
use std::path::Path;

/// Explains the managed file to whoever opens it.
const HEADER: &str = "\
# Managed by `sesa remote add|remove|upgrade` and `sesa hub attach|detach`. Do not edit the marked blocks by hand:
# they are rewritten (and removed) by sesa. Everything outside the markers is kept.
";

/// One remote: the `Host` block that adds the sesa forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// ssh host alias or host name as given to `ssh` (the `Host` pattern).
    pub host: String,
    /// Forward socket path on the remote host; the ssh client expands `%r`, `%C`, ...
    pub remote_path: String,
    /// Socket of the local daemon.
    pub local_socket: String,
    /// `ControlPath` pattern (`<private dir>/%C`) for connection multiplexing: all sessions to the
    /// host become channels of one connection, so the forward exists once and every terminal
    /// shares the sshd session the relay maps agents to. `None` = the user has their own setting.
    pub control_path: Option<String>,
}

/// `ControlPersist` of the managed blocks: the master (and the forward) outlives the last terminal.
pub const CONTROL_PERSIST: &str = "10m";

/// Longest `ControlPath` directory the Unix socket address allows (`sun_path` is 108, on macOS
/// 104; ssh appends a suffix while binding); `%C` expands to 40 hex characters.
pub const MAX_CONTROL_DIR: usize = if cfg!(target_os = "macos") { 45 } else { 50 };

/// Start marker of a remote's block.
fn begin(host: &str) -> String {
    format!("# BEGIN sesa remote {host}")
}
/// End marker of a remote's block.
fn end(host: &str) -> String {
    format!("# END sesa remote {host}")
}

/// Quotes a path for an ssh config argument when it contains blanks.
pub fn quote_arg(s: &str) -> String {
    if s.contains(char::is_whitespace) || s.contains('"') {
        format!("\"{}\"", s.replace('"', "\\\""))
    } else {
        s.to_owned()
    }
}

/// The text of one block, including the markers and a final newline.
pub fn render_block(b: &Block) -> String {
    let mux = b.control_path.as_ref().map_or_else(String::new, |c| {
        format!(
            "    # One shared connection per host: the forward is opened once, all terminals use it.\n    ControlMaster auto\n    ControlPath {}\n    ControlPersist {CONTROL_PERSIST}\n",
            quote_arg(c)
        )
    });
    format!(
        "{}\nHost {}\n    RemoteForward {} {}\n    # A failing forward (stale socket, sshd refuses) must not stop the login.\n    ExitOnForwardFailure no\n{mux}{}\n",
        begin(&b.host),
        b.host,
        quote_arg(&b.remote_path),
        quote_arg(&b.local_socket),
        end(&b.host)
    )
}

/// Hosts that have a managed block in `content`.
#[must_use]
pub fn hosts(content: &str) -> Vec<String> {
    content
        .lines()
        .filter_map(|l| l.strip_prefix("# BEGIN sesa remote "))
        .map(|h| h.trim().to_owned())
        .collect()
}

/// Removes the block of `host`; returns the new text and whether a block was removed.
#[must_use]
pub fn remove(content: &str, host: &str) -> (String, bool) {
    remove_between(content, &begin(host), &end(host))
}

/// Drops the lines from marker `b` through marker `e`.
fn remove_between(content: &str, b: &str, e: &str) -> (String, bool) {
    let mut out = String::new();
    let mut skipping = false;
    let mut found = false;
    for line in content.split_inclusive('\n') {
        let t = line.trim_end();
        if !skipping && t == b {
            skipping = true;
            found = true;
            continue;
        }
        if skipping {
            if t == e {
                skipping = false;
            }
            continue;
        }
        out.push_str(line);
    }
    (out, found)
}

/// Inserts or replaces the block of `b.host`. A new file gets the header comment.
#[must_use]
pub fn upsert(content: &str, b: &Block) -> String {
    let block = render_block(b);
    let (mut base, found) = remove(content, &b.host);
    if found {
        // Keep the position: re-insert where the old block was is not worth the complexity;
        // blocks are independent, so appending is equivalent for ssh.
    }
    if base.trim().is_empty() {
        HEADER.clone_into(&mut base);
    }
    if !base.ends_with('\n') {
        base.push('\n');
    }
    if !base.ends_with("\n\n") {
        base.push('\n');
    }
    base.push_str(&block);
    base
}

/// True when no block is left in `content` (the managed file can be deleted).
#[must_use]
pub fn is_empty(content: &str) -> bool {
    hosts(content).is_empty() && hub_names(content).is_empty()
}

// ---------------------------------------------------------------------------------------------
// Hub blocks (`sesa hub attach`, ADR 0028)

/// One attached hub: the `Host sesa-hub-<name>` block that forwards the hub's approver socket
/// to a local Unix socket (`ssh -L`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubBlock {
    /// Hub name.
    pub name: String,
    /// Host name or address as ssh connects to it (`HostName`).
    pub host: String,
    /// Remote user.
    pub user: Option<String>,
    /// More `Key=Value` options from the allow-list of `sesa_core::hub::valid_ssh_option`.
    pub options: Vec<String>,
    /// Socket the forward creates on this desktop; `None` = no forward in the block (Windows:
    /// the daemon carries the link over `sesa link-stdio`, ADR 0040 point 9).
    pub local_socket: Option<String>,
    /// Approver socket on the hub.
    pub remote_socket: String,
    /// `ControlPath` pattern, as in [`Block::control_path`].
    pub control_path: Option<String>,
}

/// The `Host` alias of a hub block (what `ssh` and the daemon connect to).
#[must_use]
pub fn hub_alias(name: &str) -> String {
    format!("sesa-hub-{name}")
}

/// Start marker of a hub block.
fn hub_begin(name: &str) -> String {
    format!("# BEGIN sesa hub {name}")
}
/// End marker of a hub block.
fn hub_end(name: &str) -> String {
    format!("# END sesa hub {name}")
}

/// Splits a destination `[user@]host`.
#[must_use]
pub fn split_destination(dest: &str) -> (Option<String>, String) {
    match dest.rsplit_once('@') {
        Some((u, h)) => (Some(u.to_owned()), h.to_owned()),
        None => (None, dest.to_owned()),
    }
}

/// The text of one hub block, including the markers and a final newline.
#[must_use]
pub fn render_hub_block(b: &HubBlock) -> String {
    let mut t =
        format!("{}\nHost {}\n    HostName {}\n", hub_begin(&b.name), hub_alias(&b.name), b.host);
    if let Some(u) = &b.user {
        let _ = writeln!(t, "    User {u}");
    }
    for o in &b.options {
        if let Some((k, v)) = o.split_once('=') {
            let _ = writeln!(t, "    {k} {}", quote_arg(v));
        }
    }
    if let Some(local) = &b.local_socket {
        let _ = write!(
            t,
            "    # The hub's approver socket, reachable only through this forward (no TCP port).\n    LocalForward {} {}\n    StreamLocalBindUnlink yes\n    ExitOnForwardFailure yes\n",
            quote_arg(local),
            quote_arg(&b.remote_socket)
        );
    }
    t.push_str("    ServerAliveInterval 15\n    ServerAliveCountMax 3\n");
    if let Some(c) = &b.control_path {
        let _ = write!(
            t,
            "    # Interactive `ssh {}` shares one connection (host key confirmation, tests). The daemon's link\n    # never uses it: it needs non-interactive authentication (key in an ssh-agent, no 2FA).\n    ControlMaster auto\n    ControlPath {}\n    ControlPersist {CONTROL_PERSIST}\n",
            hub_alias(&b.name),
            quote_arg(c)
        );
    }
    t.push_str(&hub_end(&b.name));
    t.push('\n');
    t
}

/// Names of the hubs that have a block in `content`.
#[must_use]
pub fn hub_names(content: &str) -> Vec<String> {
    content
        .lines()
        .filter_map(|l| l.strip_prefix("# BEGIN sesa hub "))
        .map(|h| h.trim().to_owned())
        .collect()
}

/// Removes the block of hub `name`; returns the new text and whether a block was removed.
#[must_use]
pub fn remove_hub(content: &str, name: &str) -> (String, bool) {
    remove_between(content, &hub_begin(name), &hub_end(name))
}

/// Inserts or replaces the block of `b.name`. A new file gets the header comment.
#[must_use]
pub fn upsert_hub(content: &str, b: &HubBlock) -> String {
    let (base, _) = remove_hub(content, &b.name);
    append_block(base, &render_hub_block(b))
}

/// Appends a block, adding the header to an empty file.
fn append_block(mut base: String, block: &str) -> String {
    if base.trim().is_empty() {
        HEADER.clone_into(&mut base);
    }
    if !base.ends_with('\n') {
        base.push('\n');
    }
    if !base.ends_with("\n\n") {
        base.push('\n');
    }
    base.push_str(block);
    base
}

/// The `Include` line for the managed file. `~/.ssh/config` uses the path relative to `~/.ssh`
/// (`config.d/sesa`); any other configuration file (`--ssh-config`) gets the absolute path,
/// because relative includes are always resolved against `~/.ssh`.
#[must_use]
pub fn include_line(managed: &Path, default_config: bool) -> String {
    if default_config {
        "Include config.d/sesa".to_owned()
    } else {
        format!("Include {}", quote_arg(&managed.display().to_string()))
    }
}

/// Compares ignoring differences in whitespace.
fn is_include_of(line: &str, include: &str) -> bool {
    let norm = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    norm(line) == norm(include)
}

/// Makes `include` the first line of `content`. `None` when it already is.
#[must_use]
pub fn ensure_include(content: &str, include: &str) -> Option<String> {
    if content.lines().next().is_some_and(|l| is_include_of(l, include)) {
        return None;
    }
    let rest: String =
        content.split_inclusive('\n').filter(|l| !is_include_of(l, include)).collect();
    let mut out = format!("{include}\n");
    if !rest.is_empty() {
        out.push('\n');
        out.push_str(rest.trim_start_matches('\n'));
    }
    Some(out)
}

/// ssh pattern matching for `Host` lines: `*`, `?`, and `!` negation.
#[must_use]
pub fn host_matches(patterns: &[&str], host: &str) -> bool {
    fn glob(p: &[u8], s: &[u8]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(b'*'), _) => glob(&p[1..], s) || (!s.is_empty() && glob(p, &s[1..])),
            (Some(b'?'), Some(_)) => glob(&p[1..], &s[1..]),
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b) && glob(&p[1..], &s[1..]),
            _ => false,
        }
    }
    let mut hit = false;
    for p in patterns {
        if let Some(n) = p.strip_prefix('!') {
            if glob(n.as_bytes(), host.as_bytes()) {
                return false;
            }
        } else if glob(p.as_bytes(), host.as_bytes()) {
            hit = true;
        }
    }
    hit
}

/// First line of the user's own configuration that applies to `host` (matching `Host` block or
/// the global section; `Match` blocks are ignored) and for which `f(key, rest)` holds.
fn find_user_line(content: &str, host: &str, f: impl Fn(&str, &str) -> bool) -> Option<String> {
    let mut applies = true; // global section before the first Host
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, rest) = match line.split_once(|c: char| c.is_whitespace() || c == '=') {
            Some((k, r)) => (k.to_ascii_lowercase(), r.trim_start_matches(['=', ' ', '\t']).trim()),
            None => (line.to_ascii_lowercase(), ""),
        };
        match key.as_str() {
            "host" => {
                let pats: Vec<&str> =
                    rest.split_whitespace().map(|p| p.trim_matches('"')).collect();
                applies = host_matches(&pats, host);
            }
            "match" => applies = false,
            _ if applies && f(&key, rest) => return Some(line.to_owned()),
            _ => {}
        }
    }
    None
}

/// A `RemoteForward` line of the user's own configuration that already forwards the sesa daemon
/// socket for `host`.
#[must_use]
pub fn find_user_forward(content: &str, host: &str) -> Option<String> {
    find_user_line(content, host, |k, rest| {
        let l = rest.to_ascii_lowercase();
        k == "remoteforward" && (l.contains("sesa") || l.contains("upstream"))
    })
}

/// A `ControlMaster`/`ControlPath`/`ControlPersist` line of the user's own configuration for
/// `host`: sesa then leaves multiplexing to the user and does not override it.
#[must_use]
pub fn find_user_control(content: &str, host: &str) -> Option<String> {
    find_user_line(content, host, |k, _| {
        matches!(k, "controlmaster" | "controlpath" | "controlpersist")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blk(h: &str) -> Block {
        Block {
            host: h.into(),
            remote_path: "/tmp/sesa-%r/upstream-%C.sock".into(),
            local_socket: "/run/user/1000/sesa/sesad.sock".into(),
            control_path: Some("/home/u/.ssh/sesa-cm/%C".into()),
        }
    }

    #[test]
    fn render_and_upsert_are_idempotent() {
        let a = upsert("", &blk("build"));
        assert!(a.starts_with("# Managed by"));
        assert!(a.contains("Host build\n    RemoteForward /tmp/sesa-%r/upstream-%C.sock /run/user/1000/sesa/sesad.sock\n"));
        assert!(a.contains("ExitOnForwardFailure no"));
        assert_eq!(upsert(&a, &blk("build")), a);
        let b = upsert(&a, &blk("ci"));
        assert_eq!(hosts(&b), vec!["build", "ci"]);
        assert_eq!(upsert(&b, &blk("build")).matches("Host build").count(), 1);
    }

    #[test]
    fn remove_block_keeps_the_rest() {
        let a = upsert(&upsert("", &blk("build")), &blk("ci"));
        let (b, found) = remove(&a, "build");
        assert!(found);
        assert_eq!(hosts(&b), vec!["ci"]);
        assert!(!b.contains("Host build"));
        let (c, found) = remove(&b, "nope");
        assert!(!found);
        assert_eq!(c, b);
        let (d, _) = remove(&b, "ci");
        assert!(is_empty(&d));
    }

    #[test]
    fn multiplexing_lines_and_user_control_detection() {
        let a = render_block(&blk("h"));
        assert!(a.contains(
            "ControlMaster auto\n    ControlPath /home/u/.ssh/sesa-cm/%C\n    ControlPersist 10m\n"
        ));
        let mut b = blk("h");
        b.control_path = None;
        assert!(!render_block(&b).contains("Control"));
        let cfg = "Host *\n    ControlMaster auto\n";
        assert!(find_user_control(cfg, "any").is_some());
        assert!(find_user_control("Host other\n    ControlPath x\n", "h").is_none());
        assert!(
            find_user_control(&upsert("", &blk("h")), "h").is_some(),
            "only for the user's own config text"
        );
    }

    #[test]
    fn quoting_of_paths_with_blanks() {
        let mut b = blk("h");
        b.local_socket = "/home/a b/sesad.sock".into();
        assert!(render_block(&b).contains("\"/home/a b/sesad.sock\""));
    }

    #[test]
    fn include_goes_first_and_is_idempotent() {
        let inc = "Include config.d/sesa";
        let cfg = "Host *\n    ForwardAgent no\n";
        let new = ensure_include(cfg, inc).unwrap();
        assert_eq!(new, "Include config.d/sesa\n\nHost *\n    ForwardAgent no\n");
        assert_eq!(ensure_include(&new, inc), None);
        // Present but not first: moved.
        let moved = ensure_include("Host a\n  User x\nInclude  config.d/sesa\n", inc).unwrap();
        assert!(moved.starts_with("Include config.d/sesa\n"));
        assert_eq!(moved.matches("Include").count(), 1);
        // Empty or missing file.
        assert_eq!(ensure_include("", inc).unwrap(), "Include config.d/sesa\n");
        // Other content is preserved byte for byte.
        assert!(moved.contains("Host a\n  User x\n"));
    }

    #[test]
    fn include_line_forms() {
        let p = Path::new("/home/u/.ssh/config.d/sesa");
        assert_eq!(include_line(p, true), "Include config.d/sesa");
        assert_eq!(include_line(p, false), "Include /home/u/.ssh/config.d/sesa");
    }

    #[test]
    fn host_patterns() {
        assert!(host_matches(&["*"], "build"));
        assert!(host_matches(&["bu?ld", "x"], "build"));
        assert!(host_matches(&["*.example.org"], "ci.example.org"));
        assert!(!host_matches(&["*", "!build"], "build"));
        assert!(!host_matches(&["other"], "build"));
    }

    #[test]
    fn detects_existing_user_forward() {
        let cfg = "Host build\n    HostName b.example.org\n    RemoteForward /tmp/sesa-%r/upstream-%C.sock /run/user/1000/sesa/sesad.sock\nHost other\n    RemoteForward 8080 localhost:80\n";
        assert!(find_user_forward(cfg, "build").is_some());
        assert!(find_user_forward(cfg, "other").is_none());
        assert!(find_user_forward(cfg, "unrelated").is_none());
        let global = "RemoteForward /tmp/x/upstream.sock /s/sesad.sock\nHost a\n";
        assert!(find_user_forward(global, "anything").is_some());
        // Our own managed file is not the user's config.
        assert!(find_user_forward(&upsert("", &blk("build")), "zzz").is_none());
    }

    fn hub_blk(n: &str) -> HubBlock {
        HubBlock {
            name: n.into(),
            host: "hub.example.org".into(),
            user: Some("admin".into()),
            options: vec!["Port=2222".into(), "ProxyJump=jump@bastion".into()],
            local_socket: Some("/run/user/1000/sesa/hubs/hub1.sock".into()),
            remote_socket: "/run/sesa-approvers/approver.sock".into(),
            control_path: Some("/home/u/.ssh/sesa-cm/%C".into()),
        }
    }

    #[test]
    fn hub_block_renders_a_local_forward_with_multiplexing() {
        let t = render_hub_block(&hub_blk("hub1"));
        assert!(t.starts_with("# BEGIN sesa hub hub1\nHost sesa-hub-hub1\n    HostName hub.example.org\n    User admin\n    Port 2222\n    ProxyJump jump@bastion\n"));
        assert!(t.contains(
            "LocalForward /run/user/1000/sesa/hubs/hub1.sock /run/sesa-approvers/approver.sock\n"
        ));
        assert!(t.contains("StreamLocalBindUnlink yes") && t.contains("ExitOnForwardFailure yes"));
        assert!(t.contains(
            "ControlMaster auto\n    ControlPath /home/u/.ssh/sesa-cm/%C\n    ControlPersist 10m\n"
        ));
        assert!(t.ends_with("# END sesa hub hub1\n"));
        let mut b = hub_blk("hub1");
        b.control_path = None;
        b.user = None;
        assert!(
            !render_hub_block(&b).contains("Control") && !render_hub_block(&b).contains("User ")
        );
    }

    #[test]
    fn hub_and_remote_blocks_live_side_by_side() {
        let a = upsert("", &blk("build"));
        let b = upsert_hub(&a, &hub_blk("hub1"));
        assert_eq!(hosts(&b), vec!["build"]);
        assert_eq!(hub_names(&b), vec!["hub1"]);
        assert_eq!(upsert_hub(&b, &hub_blk("hub1")), b);
        let (c, found) = remove(&b, "build");
        assert!(found && !is_empty(&c), "a hub block keeps the file");
        let (d, found) = remove_hub(&c, "hub1");
        assert!(found && is_empty(&d));
        let (_, found) = remove_hub(&d, "hub1");
        assert!(!found);
        assert_eq!(split_destination("admin@h"), (Some("admin".into()), "h".into()));
        assert_eq!(split_destination("h"), (None, "h".into()));
        assert_eq!(hub_alias("x"), "sesa-hub-x");
    }
}
