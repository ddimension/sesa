//! Merge of the `[relay]` section into the remote `config.toml` (text based: comments and the
//! rest of the file are preserved).

fn is_header(t: &str) -> bool {
    t.starts_with('[')
}

fn is_relay_header(line: &str) -> bool {
    line.trim().strip_prefix("[relay]").is_some_and(|r| {
        let r = r.trim_start();
        r.is_empty() || r.starts_with('#')
    })
}

/// Sets `[relay] forward_dir` to `forward_dir`, creating the section if needed.
pub fn merge_relay(existing: &str, forward_dir: &str) -> Result<String, String> {
    merge_key(
        existing,
        "forward_dir",
        toml::Value::String(forward_dir.to_owned()),
    )
}

/// Sets `[relay] ssh_agent = true` (the relay serves an ssh-agent socket, ADR 0022).
pub fn merge_relay_ssh_agent(existing: &str) -> Result<String, String> {
    merge_key(existing, "ssh_agent", toml::Value::Boolean(true))
}

/// Sets `[relay] <key>` to `value`, creating the section if needed.
fn merge_key(existing: &str, key_name: &str, value: toml::Value) -> Result<String, String> {
    let parsed: toml::Table = existing
        .parse()
        .map_err(|e| format!("the remote config.toml is not valid TOML: {e}"))?;
    let inline_relay = parsed.contains_key("relay") && !existing.lines().any(is_relay_header);
    if inline_relay {
        return Err(
            "the remote config.toml defines `relay` in a form this tool does not edit (inline table); set forward_dir by hand".into(),
        );
    }
    let line = format!("{key_name} = {value}");
    let lines: Vec<&str> = existing.split_inclusive('\n').collect();
    let out = if let Some(h) = lines.iter().position(|l| is_relay_header(l)) {
        let end = lines[h + 1..]
            .iter()
            .position(|l| is_header(l.trim()))
            .map_or(lines.len(), |p| h + 1 + p);
        let key = lines[h + 1..end]
            .iter()
            .position(|l| l.trim_start().starts_with(key_name) && l.contains('='))
            .map(|p| h + 1 + p);
        let mut v: Vec<String> = lines.iter().map(|s| (*s).to_owned()).collect();
        match key {
            Some(k) => v[k] = format!("{line}\n"),
            None => {
                if !v[h].ends_with('\n') {
                    v[h].push('\n');
                }
                v.insert(h + 1, format!("{line}\n"));
            }
        }
        v.concat()
    } else {
        let mut s = existing.to_owned();
        if !s.is_empty() && !s.ends_with('\n') {
            s.push('\n');
        }
        if !s.is_empty() {
            s.push('\n');
        }
        s.push_str(&format!(
            "# Added by `sesa remote add`: this host is a relay (sesad --relay) to the desktop.\n[relay]\n{line}\n"
        ));
        s
    };
    let check: toml::Table = out
        .parse()
        .map_err(|e| format!("merge produced invalid TOML: {e}"))?;
    let ok = check.get("relay").and_then(|r| r.get(key_name)) == Some(&value);
    if ok {
        Ok(out)
    } else {
        Err(format!(
            "merge did not produce the expected [relay] {key_name}"
        ))
    }
}

/// Removes the whole `[relay]` section (used by `sesa remote remove --uninstall`).
pub fn remove_relay(existing: &str) -> String {
    let lines: Vec<&str> = existing.split_inclusive('\n').collect();
    let Some(h) = lines.iter().position(|l| is_relay_header(l)) else {
        return existing.to_owned();
    };
    let end = lines[h + 1..]
        .iter()
        .position(|l| is_header(l.trim()))
        .map_or(lines.len(), |p| h + 1 + p);
    // Also drop our marker comment directly above the header.
    let start = if h > 0 && lines[h - 1].starts_with("# Added by `sesa remote add`") {
        h - 1
    } else {
        h
    };
    let mut out: String = lines[..start].concat();
    out.push_str(&lines[end..].concat());
    out.trim_end().to_owned() + if out.trim().is_empty() { "" } else { "\n" }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: &str = "/tmp/sesa-alice";

    #[test]
    fn creates_the_section_in_an_empty_file() {
        let s = merge_relay("", DIR).unwrap();
        assert!(s.contains("[relay]\nforward_dir = \"/tmp/sesa-alice\"\n"));
        assert_eq!(merge_relay(&s, DIR).unwrap(), s, "idempotent");
    }

    #[test]
    fn appends_and_keeps_comments() {
        let src = "# my config\nautostart_daemon = false # no\n\n[paths]\nsocket = \"/x\"\n";
        let s = merge_relay(src, DIR).unwrap();
        assert!(s.starts_with(src));
        assert!(s.ends_with("[relay]\nforward_dir = \"/tmp/sesa-alice\"\n"));
    }

    #[test]
    fn updates_and_inserts_in_an_existing_section() {
        let src = "[relay]\n# host = \"x\"\nhost = \"build-1\"\nforward_dir = \"/old\"\n\n[paths]\nsocket = \"/x\"\n";
        let s = merge_relay(src, DIR).unwrap();
        assert!(s.contains("host = \"build-1\"\nforward_dir = \"/tmp/sesa-alice\"\n\n[paths]"));
        assert!(!s.contains("/old"));
        let src2 = "[relay] # relay mode\nhost = \"b\"\n[paths]\nsocket = \"/x\"\n";
        let s2 = merge_relay(src2, DIR).unwrap();
        assert!(s2.starts_with(
            "[relay] # relay mode\nforward_dir = \"/tmp/sesa-alice\"\nhost = \"b\"\n[paths]"
        ));
    }

    #[test]
    fn sets_ssh_agent() {
        let s = merge_relay("", DIR).unwrap();
        let t = merge_relay_ssh_agent(&s).unwrap();
        assert!(
            t.contains("ssh_agent = true\n") && t.contains("forward_dir = \"/tmp/sesa-alice\"\n")
        );
        assert_eq!(merge_relay_ssh_agent(&t).unwrap(), t, "idempotent");
        assert!(merge_relay_ssh_agent("[relay\n").is_err());
    }

    #[test]
    fn rejects_invalid_and_inline() {
        assert!(merge_relay("[relay\n", DIR).is_err());
        assert!(merge_relay("relay = { host = \"x\" }\n", DIR).is_err());
    }

    #[test]
    fn removes_the_section() {
        let src = "# top\n[paths]\nsocket = \"/x\"\n";
        let with = merge_relay(src, DIR).unwrap();
        assert_eq!(remove_relay(&with), src);
        assert_eq!(remove_relay(&merge_relay("", DIR).unwrap()), "");
    }
}
