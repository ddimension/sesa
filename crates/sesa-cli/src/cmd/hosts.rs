//! `sesa hosts list|show|forget|rekey|probe` (approver; ADR 0038, package X2).

use std::fmt::Write as _;

use dialoguer::Confirm;
use sesa_client::proto::{HostInfo, HostKeyInfo};

use super::print_json;
use crate::cli::HostsCmd;
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::{table, ts};

/// `sesa hosts`.
pub async fn run(ctx: &Ctx, c: HostsCmd) -> Res<u8> {
    match c {
        HostsCmd::List { query } => list(ctx, query).await,
        HostsCmd::Show { host } => show(ctx, &host).await,
        HostsCmd::Forget { host, yes } => forget(ctx, &host, yes).await,
        HostsCmd::Rekey { host, yes } => rekey(ctx, &host, yes).await,
        HostsCmd::Probe { host } => probe(ctx, &host).await,
    }
}

/// Replaces control characters in host data before printing.
fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// `web1.example.org:2222` (the port only when it is not 22).
pub fn destination(h: &HostInfo) -> String {
    if h.port == 22 { h.hostname.clone() } else { format!("{}:{}", h.hostname, h.port) }
}

/// Login column: the remembered vault key, `local-agent` and/or `password: <login item>`, or `-`.
pub fn key_label(h: &HostInfo) -> String {
    let mut parts: Vec<String> = Vec::new();
    match (&h.key_item, h.local_agent) {
        (Some(k), _) => parts.push(clean(k)),
        (None, true) => parts.push("local-agent".to_owned()),
        (None, false) => {}
    }
    if let Some(p) = &h.password_item {
        parts.push(format!("password: {}", clean(p)));
    }
    for s in &h.su_items {
        parts.push(format!("su {}: {}", clean(&s.user), clean(&s.item)));
    }
    if parts.is_empty() { "-".to_owned() } else { parts.join(", ") }
}

/// System column: the pretty name or the uname.
pub fn system_label(h: &HostInfo) -> String {
    h.facts
        .as_ref()
        .and_then(|f| {
            f.os_pretty_name.clone().or_else(|| f.uname.clone()).or_else(|| {
                f.shell.filter(|s| s.is_windows()).map(|s| format!("Windows ({})", s.as_str()))
            })
        })
        .map_or_else(|| "-".to_owned(), |s| clean(&s))
}

/// Host keys, one per line, aligned with the other values.
fn keys_text(keys: &[HostKeyInfo]) -> String {
    keys.iter()
        .map(|k| format!("{} {}", k.key_type, k.fingerprint))
        .collect::<Vec<_>>()
        .join("\n              ")
}

/// `sesa hosts list`.
async fn list(ctx: &Ctx, query: Option<String>) -> Res<u8> {
    let c = ctx.approver().await?;
    let hosts = c.hosts_list(query).await?;
    if ctx.json {
        return print_json(&hosts);
    }
    if hosts.is_empty() {
        println!(
            "no hosts yet: the first ssh_exec to a host adds it after the first-contact approval"
        );
        return Ok(EXIT_OK);
    }
    let mut rows = vec![vec![
        "NAME".into(),
        "DESTINATION".into(),
        "USER".into(),
        "KEY".into(),
        "SYSTEM".into(),
        "LAST SEEN".into(),
    ]];
    for h in &hosts {
        rows.push(vec![
            clean(&h.name),
            clean(&destination(h)),
            h.user.as_deref().map_or_else(|| "-".into(), clean),
            key_label(h),
            system_label(h),
            h.last_seen.as_ref().map_or_else(|| "-".into(), |s| ts(s.at)),
        ]);
    }
    print!("{}", table(&rows));
    Ok(EXIT_OK)
}

/// The text of `sesa hosts show`.
pub fn render(h: &HostInfo) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "Host:         {}", clean(&h.name));
    let _ = writeln!(o, "Destination:  {}:{}", clean(&h.hostname), h.port);
    let _ = writeln!(o, "User:         {}", h.user.as_deref().map_or_else(|| "-".into(), clean));
    let _ = writeln!(o, "Host keys:    {}", keys_text(&h.host_keys));
    let _ = write!(o, "Key:          {}", key_label(h));
    if let Some(fp) = &h.key_fingerprint {
        let _ = write!(o, " ({fp})");
    }
    o.push('\n');
    if let Some(r) = &h.key_ref {
        let _ = writeln!(o, "Key item:     {}", clean(r));
    }
    if let Some(p) = &h.password_item {
        let _ = write!(o, "Password:     login item {}", clean(p));
        if let Some(r) = &h.password_ref {
            let _ = write!(o, " ({})", clean(r));
        }
        o.push('\n');
    }
    for s in &h.su_items {
        let _ = write!(o, "Su password:  {}: login item {}", clean(&s.user), clean(&s.item));
        if let Some(r) = &s.item_ref {
            let _ = write!(o, " ({})", clean(r));
        }
        o.push('\n');
    }
    for (label, s) in [("First seen", &h.first_seen), ("Last seen", &h.last_seen)] {
        if let Some(s) = s {
            let _ = writeln!(
                o,
                "{:<13} {} by {} on {}",
                format!("{label}:"),
                ts(s.at),
                clean(&s.agent),
                clean(&s.machine)
            );
        }
    }
    if let Some(t) = h.forward_agent_used {
        let _ = writeln!(o, "Agent fwd:    forwarded on the last run at {}", ts(t));
    }
    if let Some(f) = &h.facts {
        for (label, v) in [
            ("System", &f.os_pretty_name),
            ("OS id", &f.os_id),
            ("OS version", &f.os_version_id),
            ("Kernel", &f.uname),
            ("Remote name", &f.hostname),
        ] {
            if let Some(v) = v {
                let _ = writeln!(o, "{:<13} {}", format!("{label}:"), clean(v));
            }
        }
        if let Some(s) = f.shell {
            let _ = writeln!(o, "Shell:        {}", s.as_str());
        }
        if let Some(t) = f.collected_at {
            let _ = writeln!(o, "Facts from:   {}", ts(t));
        }
    }
    if let Some(e) = &h.facts_error {
        let _ = writeln!(o, "Facts error:  {}", clean(e));
    }
    if let (Some(a), Some(i)) = (&h.account, &h.item_id) {
        let _ = writeln!(o, "Inventory:    account {}, item {i}", clean(a));
    }
    o
}

/// `sesa hosts show`.
async fn show(ctx: &Ctx, host: &str) -> Res<u8> {
    let c = ctx.approver().await?;
    let h = find(&c.hosts_list(None).await?, host)?;
    if ctx.json {
        return print_json(&h);
    }
    print!("{}", render(&h));
    Ok(EXIT_OK)
}

/// The host named `arg` (name, host name or `host:port`).
fn find(all: &[HostInfo], arg: &str) -> Res<HostInfo> {
    let arg = arg.trim();
    let hits: Vec<&HostInfo> = all
        .iter()
        .filter(|h| {
            h.name == arg
                || h.hostname.eq_ignore_ascii_case(arg)
                || format!("{}:{}", h.hostname, h.port).eq_ignore_ascii_case(arg)
        })
        .collect();
    match hits.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(CliError::err(format!("no host `{arg}` in the inventory"))
            .hint("see `sesa hosts list`")),
        many => Err(CliError::err(format!(
            "several hosts match `{arg}`: {}",
            many.iter()
                .map(|h| format!("{} ({}:{})", clean(&h.name), clean(&h.hostname), h.port))
                .collect::<Vec<_>>()
                .join(", ")
        ))
        .hint("use `host:port`")),
    }
}

/// `sesa hosts forget`.
async fn forget(ctx: &Ctx, host: &str, yes: bool) -> Res<u8> {
    let c = ctx.approver().await?;
    let h = find(&c.hosts_list(None).await?, host)?;
    if !yes {
        if !ctx.interactive() {
            return Err(CliError::err("forgetting a host asks for confirmation").hint("use --yes"));
        }
        eprint!("{}", render(&h));
        if !Confirm::new()
            .with_prompt("Remove this host from the inventory? The next ssh_exec to it is a first contact again")
            .default(false)
            .interact()?
        {
            return Ok(1);
        }
    }
    c.host_forget(destination_arg(&h)).await?;
    if ctx.json {
        return print_json(&serde_json::json!({"forgotten": h.name}));
    }
    println!("forgot {}", clean(&h.name));
    Ok(EXIT_OK)
}

/// `host:port`: unambiguous even when two entries share a name.
fn destination_arg(h: &HostInfo) -> String {
    format!("{}:{}", h.hostname, h.port)
}

/// `sesa hosts rekey`: replaces the pinned host keys after confirmation.
async fn rekey(ctx: &Ctx, host: &str, yes: bool) -> Res<u8> {
    let c = ctx.approver().await?;
    let h = find(&c.hosts_list(None).await?, host)?;
    let arg = destination_arg(&h);
    let pv = c.host_rekey_preview(arg.clone()).await?;
    if pv.old == pv.new {
        if ctx.json {
            return print_json(&serde_json::json!({"changed": false}));
        }
        println!("the host keys of {} are unchanged", clean(&h.name));
        return Ok(EXIT_OK);
    }
    if !ctx.json {
        eprintln!("Host {} ({}:{})", clean(&h.name), clean(&h.hostname), h.port);
        eprintln!("  stored keys:  {}", keys_text(&pv.old));
        eprintln!("  offered now:  {}", keys_text(&pv.new));
    }
    if !yes {
        if !ctx.interactive() {
            return Err(CliError::err("replacing host keys asks for confirmation")
                .hint("use --yes after checking the fingerprints"));
        }
        if !Confirm::new()
            .with_prompt(
                "Is the change expected (reinstalled or re-keyed host)? Replace the stored keys",
            )
            .default(false)
            .interact()?
        {
            return Ok(1);
        }
    }
    let confirmed = pv.new.iter().map(|k| k.fingerprint.clone()).collect();
    c.host_rekey(arg, confirmed).await?;
    if ctx.json {
        return print_json(&serde_json::json!({"changed": true, "new": pv.new}));
    }
    println!("replaced the host keys of {}", clean(&h.name));
    Ok(EXIT_OK)
}

/// `sesa hosts probe`.
async fn probe(ctx: &Ctx, host: &str) -> Res<u8> {
    let c = ctx.approver().await?;
    let h = find(&c.hosts_list(None).await?, host)?;
    sesa_client::ssh_exec::probe_host(&c, &destination_arg(&h))
        .await
        .map_err(|e| CliError::err(e.to_string()))?;
    let after = find(&c.hosts_list(None).await?, &destination_arg(&h))?;
    if ctx.json {
        return print_json(&after);
    }
    match (&after.facts_error, &after.facts) {
        (Some(e), _) => {
            eprintln!("facts could not be collected: {}", clean(e));
            return Ok(1);
        }
        _ => print!("{}", render(&after)),
    }
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesa_client::proto::{HostFacts, HostSeen};

    fn host(name: &str, hostname: &str, port: u16) -> HostInfo {
        HostInfo {
            name: name.into(),
            hostname: hostname.into(),
            port,
            user: Some("root".into()),
            host_keys: vec![HostKeyInfo {
                key_type: "ssh-ed25519".into(),
                fingerprint: "SHA256:abc".into(),
            }],
            via: None,
            local_agent: true,
            key_item: None,
            key_fingerprint: None,
            key_ref: None,
            password_item: None,
            password_ref: None,
            su_items: Vec::new(),
            first_seen: Some(HostSeen {
                at: "2026-12-21T10:00:00Z".parse().unwrap(),
                agent: "claude".into(),
                machine: "desk".into(),
            }),
            last_seen: None,
            forward_agent_used: None,
            facts: Some(HostFacts {
                os_pretty_name: Some("Debian GNU/Linux 12".into()),
                uname: Some("Linux 6.1 x86_64".into()),
                shell: None,
                ..Default::default()
            }),
            facts_error: None,
            account: Some("alice".into()),
            item_id: Some("i-1".into()),
        }
    }

    #[test]
    fn host_lookup_by_name_hostname_and_port() {
        let all = vec![host("web1", "web1.example.org", 22), host("web1", "10.0.0.9", 2222)];
        assert_eq!(find(&all, "web1.example.org").unwrap().hostname, "web1.example.org");
        assert_eq!(find(&all, "10.0.0.9:2222").unwrap().port, 2222);
        assert!(find(&all, "web1").is_err(), "ambiguous");
        assert!(find(&all, "nope").is_err());
    }

    #[test]
    fn rendering_is_one_line_per_fact_and_sanitized() {
        let mut h = host("we\u{1b}b1", "web1.example.org", 2222);
        h.facts_error = Some("timed\nout".into());
        let t = render(&h);
        assert!(t.contains("Destination:  web1.example.org:2222"), "{t}");
        assert!(t.contains("ssh-ed25519 SHA256:abc"));
        assert!(t.contains("Key:          local-agent"));
        assert!(t.contains("claude on desk"));
        assert!(t.contains("System:       Debian GNU/Linux 12"));
        assert!(t.contains("Facts error:  timed?out"));
        assert!(!t.contains('\u{1b}'));
        assert_eq!(destination(&host("a", "h", 22)), "h");
        assert_eq!(system_label(&host("a", "h", 22)), "Debian GNU/Linux 12");
    }
}
