//! Managed ssh client configuration for `sesa remote` (pure text handling, no I/O).
//!
//! The forwards live in a file of their own (`~/.ssh/config.d/sesa`, one `Host` block per remote,
//! delimited by marker comments). The user's `~/.ssh/config` only gets one `Include` line as its
//! first line (an `Include` inside a `Host` block would be conditional, so it must come first).

use std::path::Path;

const HEADER: &str = "\
# Managed by `sesa remote add|remove|upgrade`. Do not edit the marked blocks by hand:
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

/// Longest `ControlPath` the Unix socket address allows (sun_path is 108; ssh appends a suffix
/// while binding); `%C` expands to 40 hex characters.
pub const MAX_CONTROL_DIR: usize = 50;

fn begin(host: &str) -> String {
    format!("# BEGIN sesa remote {host}")
}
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
pub fn hosts(content: &str) -> Vec<String> {
    content
        .lines()
        .filter_map(|l| l.strip_prefix("# BEGIN sesa remote "))
        .map(|h| h.trim().to_owned())
        .collect()
}

/// Removes the block of `host`; returns the new text and whether a block was removed.
pub fn remove(content: &str, host: &str) -> (String, bool) {
    let (b, e) = (begin(host), end(host));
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
pub fn upsert(content: &str, b: &Block) -> String {
    let block = render_block(b);
    let (mut base, found) = remove(content, &b.host);
    if found {
        // Keep the position: re-insert where the old block was is not worth the complexity;
        // blocks are independent, so appending is equivalent for ssh.
    }
    if base.trim().is_empty() {
        base = HEADER.to_owned();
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
pub fn is_empty(content: &str) -> bool {
    hosts(content).is_empty()
}

/// The `Include` line for the managed file. `~/.ssh/config` uses the path relative to `~/.ssh`
/// (`config.d/sesa`); any other configuration file (`--ssh-config`) gets the absolute path,
/// because relative includes are always resolved against `~/.ssh`.
pub fn include_line(managed: &Path, default_config: bool) -> String {
    if default_config {
        "Include config.d/sesa".to_owned()
    } else {
        format!("Include {}", quote_arg(&managed.display().to_string()))
    }
}

fn is_include_of(line: &str, include: &str) -> bool {
    let norm = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    norm(line) == norm(include)
}

/// Makes `include` the first line of `content`. `None` when it already is.
pub fn ensure_include(content: &str, include: &str) -> Option<String> {
    if content
        .lines()
        .next()
        .is_some_and(|l| is_include_of(l, include))
    {
        return None;
    }
    let rest: String = content
        .split_inclusive('\n')
        .filter(|l| !is_include_of(l, include))
        .collect();
    let mut out = format!("{include}\n");
    if !rest.is_empty() {
        out.push('\n');
        out.push_str(rest.trim_start_matches('\n'));
    }
    Some(out)
}

/// ssh pattern matching for `Host` lines: `*`, `?`, and `!` negation.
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
            Some((k, r)) => (
                k.to_ascii_lowercase(),
                r.trim_start_matches(['=', ' ', '\t']).trim(),
            ),
            None => (line.to_ascii_lowercase(), ""),
        };
        match key.as_str() {
            "host" => {
                let pats: Vec<&str> = rest
                    .split_whitespace()
                    .map(|p| p.trim_matches('"'))
                    .collect();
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
pub fn find_user_forward(content: &str, host: &str) -> Option<String> {
    find_user_line(content, host, |k, rest| {
        let l = rest.to_ascii_lowercase();
        k == "remoteforward" && (l.contains("sesa") || l.contains("upstream"))
    })
}

/// A `ControlMaster`/`ControlPath`/`ControlPersist` line of the user's own configuration for
/// `host`: sesa then leaves multiplexing to the user and does not override it.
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
        assert_eq!(
            new,
            "Include config.d/sesa\n\nHost *\n    ForwardAgent no\n"
        );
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
}
