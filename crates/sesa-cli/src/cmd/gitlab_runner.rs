//! `sesa integrate gitlab-runner` (ADR 0030): prepares a GitLab runner host (docker executor)
//! whose `sesad --relay` serves the jobs sockets: proposes the changes to the runner's
//! `config.toml` (comment-preserving), applies them on request and prints the `.gitlab-ci.yml`
//! snippets. The runner is never restarted; it reloads `config.toml` itself.

use std::path::{Path, PathBuf};

use toml_edit::{Array, DocumentMut, Item, Table, value};

use crate::cli::GitlabRunnerArgs;
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};

/// Where the static `sesa` binary lives on the runner host by default.
pub const DEFAULT_SESA_BIN: &str = "/opt/sesa/bin/sesa";
/// Where it appears in the job containers.
pub const CONTAINER_SESA_BIN: &str = "/usr/local/bin/sesa";

/// What the runner configuration must provide to the job containers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Directory with the jobs sockets (mounted read-only at the same path).
    pub jobs_dir: PathBuf,
    /// The jobs agent socket (`SESA_SOCKET` in the jobs).
    pub agent_socket: PathBuf,
    /// The jobs Vault API socket (`SESA_VAULT_SOCKET`), if the relay serves one.
    pub vault_socket: Option<PathBuf>,
    /// Static `sesa` binary on the host.
    pub bin_host: PathBuf,
    /// Numeric group id the job containers get (`group_add`), for group-accessible sockets.
    pub gid: Option<u32>,
}

impl Plan {
    fn volumes(&self) -> Vec<(String, String)> {
        let d = self.jobs_dir.display().to_string();
        vec![
            (format!("{d}:{d}:ro"), d),
            (
                format!("{}:{CONTAINER_SESA_BIN}:ro", self.bin_host.display()),
                CONTAINER_SESA_BIN.to_owned(),
            ),
        ]
    }

    fn environment(&self) -> Vec<(&'static str, String)> {
        let mut e = vec![("SESA_SOCKET", self.agent_socket.display().to_string())];
        if let Some(v) = &self.vault_socket {
            e.push(("SESA_VAULT_SOCKET", v.display().to_string()));
        }
        e
    }
}

/// Result of editing the runner configuration.
#[derive(Debug, Default)]
pub struct Edited {
    pub text: String,
    /// One line per change, `runner: what`.
    pub changes: Vec<String>,
    /// Runners left alone and why (not docker, conflicting entry).
    pub skipped: Vec<String>,
    /// Things worth a look that were not changed.
    pub warnings: Vec<String>,
}

/// `host:container[:opts]` split; `None` for an anonymous volume (`/data`).
fn split_volume(v: &str) -> Option<(&str, &str, &str)> {
    let mut p = v.splitn(3, ':');
    let host = p.next()?;
    let container = p.next()?;
    Some((host, container, p.next().unwrap_or("")))
}

fn str_array<'a>(t: &'a mut Table, key: &str) -> Result<&'a mut Array, String> {
    if t.get(key).is_none() {
        t.insert(key, value(Array::new()));
    }
    t.get_mut(key)
        .and_then(Item::as_array_mut)
        .ok_or_else(|| format!("`{key}` is not an array of strings"))
}

/// Edits `[[runners]]` of a runner configuration: for every docker-executor runner (or the one
/// named `only`) the jobs directory and the sesa binary as read-only volumes, `group_add` for
/// the socket group and `SESA_SOCKET` (and `SESA_VAULT_SOCKET`) in the job environment.
/// Idempotent; comments and the rest of the file stay as they are.
pub fn edit_runner_config(text: &str, plan: &Plan, only: Option<&str>) -> Result<Edited, String> {
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|e| format!("the runner configuration is not valid TOML: {e}"))?;
    let runners = doc
        .get_mut("runners")
        .and_then(Item::as_array_of_tables_mut)
        .ok_or("the configuration has no [[runners]] section")?;
    let mut out = Edited::default();
    let mut names = Vec::new();
    for t in runners.iter_mut() {
        let name = t
            .get("name")
            .and_then(Item::as_str)
            .unwrap_or("(unnamed)")
            .to_owned();
        names.push(name.clone());
        if only.is_some_and(|o| o != name) {
            continue;
        }
        let exec = t.get("executor").and_then(Item::as_str).unwrap_or("");
        if exec != "docker" {
            out.skipped.push(format!(
                "{name}: executor `{exec}` is not `docker` (nothing to mount)"
            ));
            continue;
        }
        match edit_one(t, plan, &name, &mut out) {
            Ok(()) => {}
            Err(e) => out.skipped.push(format!("{name}: {e}")),
        }
    }
    if let Some(o) = only
        && !names.iter().any(|n| n == o)
    {
        return Err(format!(
            "no runner named `{o}` (found: {})",
            names.join(", ")
        ));
    }
    out.text = doc.to_string();
    Ok(out)
}

/// Edits one runner on a scratch copy and commits it only if all of it fits (a conflict leaves
/// the runner untouched).
fn edit_one(t: &mut Table, plan: &Plan, name: &str, out: &mut Edited) -> Result<(), String> {
    let mut w = t.clone();
    let mut changes = Vec::new();
    let mut warnings = Vec::new();

    // [runners.docker] volumes / group_add
    if w.get("docker").is_none() {
        w.insert("docker", Item::Table(Table::new()));
    }
    let docker = w
        .get_mut("docker")
        .and_then(Item::as_table_mut)
        .ok_or("`docker` is not a table")?;
    {
        let vols = str_array(docker, "volumes")?;
        for (want, container) in plan.volumes() {
            let (want_host, _, _) = split_volume(&want).ok_or("internal: volume")?;
            let mut present = false;
            for v in vols.iter().filter_map(|v| v.as_str()) {
                let Some((host, cont, opts)) = split_volume(v) else {
                    continue;
                };
                if cont != container {
                    continue;
                }
                if host != want_host {
                    return Err(format!(
                        "the container path {container} is already mounted from {host}; remove or change that volume first"
                    ));
                }
                present = true;
                if !opts.split(',').any(|o| o == "ro") {
                    warnings.push(format!(
                        "{name}: volume `{v}` is not read-only; a job could replace the sockets or the binary (use `:ro`)"
                    ));
                }
            }
            if !present {
                vols.push(want.as_str());
                changes.push(format!("{name}: volumes += \"{want}\""));
            }
        }
    }
    if let Some(gid) = plan.gid {
        let ga = str_array(docker, "group_add")?;
        let g = gid.to_string();
        if !ga.iter().any(|v| v.as_str() == Some(g.as_str())) {
            ga.push(g.as_str());
            changes.push(format!("{name}: [runners.docker] group_add += \"{g}\""));
        }
    }
    // environment (an array of `KEY=value` of the [[runners]] table)
    let env = str_array(&mut w, "environment")?;
    for (k, v) in plan.environment() {
        let prefix = format!("{k}=");
        let mut present = false;
        for e in env.iter().filter_map(|e| e.as_str()) {
            if let Some(cur) = e.strip_prefix(&prefix) {
                if cur != v {
                    return Err(format!(
                        "environment already sets {k}={cur}; change it to {v} or remove it first"
                    ));
                }
                present = true;
            }
        }
        if !present {
            let entry = format!("{k}={v}");
            env.push(entry.as_str());
            changes.push(format!("{name}: environment += \"{entry}\""));
        }
    }
    if env.is_empty() {
        w.remove("environment");
    }
    // Do not leave behind the empty tables we may have created.
    if let Some(d) = w.get_mut("docker").and_then(Item::as_table_mut) {
        for k in ["volumes", "group_add"] {
            if d.get(k)
                .and_then(Item::as_array)
                .is_some_and(Array::is_empty)
            {
                d.remove(k);
            }
        }
    }
    *t = w;
    out.changes.extend(changes);
    out.warnings.extend(warnings);
    Ok(())
}

/// Hunks of a line diff (longest common subsequence), one line of context.
pub fn line_diff(old: &str, new: &str) -> String {
    let (o, n): (Vec<&str>, Vec<&str>) = (old.lines().collect(), new.lines().collect());
    let mut lcs = vec![vec![0usize; n.len() + 1]; o.len() + 1];
    for i in (0..o.len()).rev() {
        for j in (0..n.len()).rev() {
            lcs[i][j] = if o[i] == n[j] {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }
    // (tag, line): ' ' keep, '-' removed, '+' added
    let mut ops: Vec<(char, &str)> = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < o.len() || j < n.len() {
        if i < o.len() && j < n.len() && o[i] == n[j] {
            ops.push((' ', o[i]));
            i += 1;
            j += 1;
        } else if i < o.len() && (j == n.len() || lcs[i + 1][j] >= lcs[i][j + 1]) {
            ops.push(('-', o[i]));
            i += 1;
        } else {
            ops.push(('+', n[j]));
            j += 1;
        }
    }
    let mut out = String::new();
    let mut last_shown: Option<usize> = None;
    for (k, (tag, line)) in ops.iter().enumerate() {
        let near_change = (k.saturating_sub(1)..=(k + 1).min(ops.len().saturating_sub(1)))
            .any(|x| ops[x].0 != ' ');
        if !near_change {
            continue;
        }
        if last_shown.is_some_and(|l| l + 1 != k) {
            out.push_str("  ...\n");
        }
        last_shown = Some(k);
        out.push_str(&format!("{tag} {line}\n"));
    }
    out
}

/// The `.gitlab-ci.yml` snippets: pattern A (any tier) and, if the relay serves the jobs Vault
/// API socket, pattern B (`secrets: vault:`, GitLab Premium or Ultimate).
pub fn job_snippets(plan: &Plan, audience: &str, issuer: &str) -> String {
    let mut s = format!(
        r#"# Ready-made template and CI/CD component (no copy-paste): contrib/gitlab in the sesa repository,
# docs/integration/gitlab-ci.md ("include:" the template and `extends: .sesa-run`).
#
# Pattern A (every GitLab tier): the job asks sesa itself.
deploy:
  id_tokens:
    SESA_ID_TOKEN:
      aud: {audience}
  script:
    # values reach only ./deploy.sh (masked output); the token never reaches it
    - sesa run --oidc-token-env SESA_ID_TOKEN --item "my-item" --map DEPLOY_PASSWORD=password -- ./deploy.sh
"#
    );
    if plan.vault_socket.is_some() {
        s.push_str(&format!(
            r#"
# Terraform / OpenTofu in the job (the provider needs TCP: an ephemeral loopback bridge)
terraform:
  id_tokens:
    SESA_ID_TOKEN:
      aud: {audience}
  script:
    - sesa run --oidc-token-env SESA_ID_TOKEN --vault-tcp -- tofu plan
"#
        ));
    }
    if let Some(v) = &plan.vault_socket {
        s.push_str(&format!(
            r#"
# Pattern B (GitLab Premium/Ultimate, `secrets:` keyword): the RUNNER on the host reads the value
# through the jobs Vault API socket before the job container starts. Set these CI/CD variables
# (project or group settings or `variables:`); the socket path is the HOST path:
#   VAULT_SERVER_URL = unix://{socket}
#   VAULT_AUTH_ROLE  = {issuer}      (the name of the [[oidc.issuer]]; may be left out with one issuer)
# Runner process environment (systemd drop-in): VAULT_CLIENT_TIMEOUT=300, because the first
# approval of a job can take longer than the 60 s default of the client.
read-secret:
  id_tokens:
    VAULT_ID_TOKEN:
      aud: {audience}
  secrets:
    DEPLOY_PASSWORD:
      # <instance>/<account>/personal/<item name>/<field>@sesa  ->  sesa/data/<instance>/<account>/personal/<item name>, field
      vault: vw-main/alice/personal/my-item/password@sesa
      token: $VAULT_ID_TOKEN
      file: false
  script:
    - ./deploy.sh        # the value is in $DEPLOY_PASSWORD (masked in the job log, visible to the job)
"#,
            socket = v.display()
        ));
    }
    s
}

/// True if the ELF file in `head` (the first bytes of the file) asks for a dynamic loader.
pub fn is_dynamic_elf(head: &[u8]) -> Option<bool> {
    if head.len() < 64 || &head[..4] != b"\x7fELF" || head[4] != 2 || head[5] != 1 {
        return None; // only little-endian ELF64
    }
    let u16_at = |o: usize| u16::from_le_bytes([head[o], head[o + 1]]) as usize;
    let u64_at = |o: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&head[o..o + 8]);
        usize::try_from(u64::from_le_bytes(b)).unwrap_or(usize::MAX)
    };
    let (phoff, phentsize, phnum) = (u64_at(0x20), u16_at(0x36), u16_at(0x38));
    for i in 0..phnum {
        let o = phoff.checked_add(i.checked_mul(phentsize)?)?;
        if o.checked_add(4)? > head.len() {
            return None;
        }
        // PT_INTERP = 3
        if u32::from_le_bytes([head[o], head[o + 1], head[o + 2], head[o + 3]]) == 3 {
            return Some(true);
        }
    }
    Some(false)
}

/// Numeric id of a group name in `/etc/group`.
fn gid_of(name: &str) -> Option<u32> {
    std::fs::read_to_string("/etc/group")
        .ok()?
        .lines()
        .find_map(|l| {
            let mut f = l.split(':');
            (f.next()? == name).then(|| f.nth(1)?.parse().ok())?
        })
}

fn sudo_hint(a: &GitlabRunnerArgs, plan: &Plan) -> String {
    let mut c = format!(
        "sudo sesa integrate gitlab-runner --config {} --jobs-dir {} --jobs-socket-name {} --sesa-bin {}",
        a.config.display(),
        plan.jobs_dir.display(),
        plan.agent_socket
            .file_name()
            .map_or_else(|| "agent.sock".into(), |n| n.to_string_lossy().into_owned()),
        plan.bin_host.display()
    );
    if let Some(g) = plan.gid {
        c.push_str(&format!(" --jobs-group {g}"));
    }
    if let Some(v) = &plan.vault_socket
        && let Some(n) = v.file_name()
    {
        c.push_str(&format!(
            " --jobs-vault-socket-name {}",
            n.to_string_lossy()
        ));
    }
    if let Some(r) = &a.runner {
        c.push_str(&format!(" --runner {r}"));
    }
    c.push_str(" --yes");
    c
}

/// Resolves the plan from the arguments and the relay configuration.
fn plan(ctx: &Ctx, a: &GitlabRunnerArgs) -> Res<Plan> {
    let cfg = sesa_client::config_edit::ConfigFile::load(&ctx.paths.config_file)
        .and_then(|f| f.config())
        .ok();
    let relay = cfg.as_ref().and_then(|c| c.relay.clone());
    let from_cfg_agent = relay.as_ref().and_then(|r| r.jobs_socket.clone());
    let from_cfg_vault = relay.as_ref().and_then(|r| r.jobs_vault_socket.clone());
    let jobs_dir = match (&a.jobs_dir, &from_cfg_agent) {
        (Some(d), _) => d.clone(),
        (None, Some(s)) => s.parent().map(Path::to_path_buf).unwrap_or_default(),
        (None, None) => {
            return Err(CliError::err(
                "this host does not serve a jobs socket ([relay] jobs_socket is not set)",
            )
            .hint(
                "add to the relay's config.toml:\n[relay]\njobs_socket = \"/run/sesa-jobs/agent.sock\"\njobs_vault_socket = \"/run/sesa-jobs/vault.sock\"   # optional, pattern B\njobs_socket_group = \"sesa-jobs\"\nthen restart `sesad --relay` (the change is held until `sesa config accept`); or pass --jobs-dir",
            ));
        }
    };
    if !jobs_dir.is_absolute() {
        return Err(CliError::err("--jobs-dir must be an absolute path"));
    }
    let agent_socket = match (&a.jobs_socket_name, &from_cfg_agent) {
        (Some(n), _) => jobs_dir.join(n),
        (None, Some(s)) => s.clone(),
        (None, None) => jobs_dir.join("agent.sock"),
    };
    let vault_socket = match (&a.jobs_vault_socket_name, &from_cfg_vault) {
        (Some(n), _) => Some(jobs_dir.join(n)),
        (None, Some(s)) => Some(s.clone()),
        (None, None) => None,
    };
    let group = a
        .jobs_group
        .clone()
        .or_else(|| relay.as_ref().and_then(|r| r.jobs_socket_group.clone()));
    let gid = match group {
        None => None,
        Some(g) => Some(
            g.parse::<u32>()
                .ok()
                .or_else(|| gid_of(&g))
                .ok_or_else(|| {
                    CliError::err(format!("group `{g}` is not in /etc/group"))
                        .hint("use the numeric group id with --jobs-group")
                })?,
        ),
    };
    Ok(Plan {
        jobs_dir,
        agent_socket,
        vault_socket,
        bin_host: a
            .sesa_bin
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_SESA_BIN)),
        gid,
    })
}

async fn relay_report(ctx: &Ctx, plan: &Plan) {
    let s = super::relay::summary(ctx).await;
    println!("relay checks:");
    println!(
        "  sesad --relay running:   {}",
        if s.running {
            "yes"
        } else {
            "no (start it, e.g. any `sesa` command autostarts it)"
        }
    );
    println!(
        "  paired with a hub/desktop: {}",
        if s.paired > 0 {
            "yes"
        } else {
            "no (`sesa remote add` on the hub side, or `sesa relay pair`)"
        }
    );
    println!(
        "  upstream (hub tunnel) live: {}",
        if s.live > 0 {
            "yes"
        } else {
            "no (the hub opens it; check `sesa hub status` there)"
        }
    );
    println!(
        "  jobs socket:             {} ({})",
        plan.agent_socket.display(),
        if plan.agent_socket.exists() {
            "present"
        } else {
            "not there yet: restart the relay after configuring it"
        }
    );
    println!(
        "  note: the hub must trust the GitLab issuer ([[oidc.issuer]], `sesa oidc issuers` on the hub);"
    );
    println!("        that cannot be checked from this host");
}

pub async fn run(ctx: &Ctx, a: &GitlabRunnerArgs) -> Res<u8> {
    // the jobs sockets and the runner configuration are those of a Linux runner host
    if cfg!(windows) {
        return Err(CliError::err(
            "`sesa integrate gitlab-runner` configures a Linux runner host, not Windows",
        )
        .hint("run it on the runner host: ssh <host> sesa integrate gitlab-runner"));
    }
    let plan = plan(ctx, a)?;
    let snippets = job_snippets(&plan, &a.audience, &a.issuer);
    if !a.print {
        relay_report(ctx, &plan).await;
        match std::fs::read(&plan.bin_host) {
            Ok(_) => match std::fs::File::open(&plan.bin_host).and_then(|mut f| {
                use std::io::Read;
                let mut b = vec![0u8; 8192];
                let n = f.read(&mut b)?;
                b.truncate(n);
                Ok(b)
            }) {
                Ok(h) if is_dynamic_elf(&h) == Some(true) => println!(
                    "warning: {} is dynamically linked; job images need the static build (linux-x86_64-musl)",
                    plan.bin_host.display()
                ),
                Ok(h) if is_dynamic_elf(&h).is_none() => println!(
                    "warning: {} is not a Linux x86-64/ELF64 executable",
                    plan.bin_host.display()
                ),
                _ => {}
            },
            Err(_) => println!(
                "warning: {} does not exist; install the static sesa build there (linux-x86_64-musl)",
                plan.bin_host.display()
            ),
        }
        println!();
    }
    if a.print {
        println!("{snippets}");
        return Ok(EXIT_OK);
    }

    let text = match std::fs::read_to_string(&a.config) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(CliError::err(format!(
                "cannot read {}: permission denied",
                a.config.display()
            ))
            .hint(sudo_hint(a, &plan)));
        }
        Err(e) => {
            return Err(
                CliError::err(format!("cannot read {}: {e}", a.config.display()))
                    .hint("pass the runner configuration with --config"),
            );
        }
    };
    let edited = edit_runner_config(&text, &plan, a.runner.as_deref()).map_err(CliError::err)?;
    for s in &edited.skipped {
        println!("skipped: {s}");
    }
    for w in &edited.warnings {
        println!("warning: {w}");
    }
    if edited.changes.is_empty() {
        println!("{} is up to date", a.config.display());
    } else {
        println!("{}:", a.config.display());
        print!("{}", line_diff(&text, &edited.text));
        println!();
        if !a.yes {
            if !ctx.interactive() {
                return Err(CliError::err("not applied (no terminal)")
                    .hint("re-run with --yes to apply, or --print to only show the job snippets"));
            }
            let ok = dialoguer::Confirm::new()
                .with_prompt("Apply these changes?")
                .default(false)
                .interact()?;
            if !ok {
                println!("nothing changed");
                return Ok(EXIT_OK);
            }
        }
        write_config(&a.config, &edited.text).map_err(|e| {
            let c = CliError::err(format!("cannot write {}: {e}", a.config.display()));
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                c.hint(sudo_hint(a, &plan))
            } else {
                c
            }
        })?;
        println!("written (a backup of the previous file was kept next to it)");
        println!(
            "the runner reloads config.toml by itself within a few seconds; to force it: sudo gitlab-runner restart  (or: sudo systemctl restart gitlab-runner)"
        );
        println!("sesa did not restart anything");
    }
    println!();
    println!("job snippets for .gitlab-ci.yml:");
    println!("{snippets}");
    Ok(EXIT_OK)
}

#[cfg(windows)]
fn write_config(path: &Path, text: &str) -> std::io::Result<()> {
    sesa_client::fsutil::write_keep_mode(path, text.as_bytes())
}

/// Backup next to the file, then an atomic replace that keeps mode and owner.
#[cfg(unix)]
fn write_config(path: &Path, text: &str) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path)?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let name = path.file_name().map_or_else(
        || "config.toml".into(),
        |n| n.to_string_lossy().into_owned(),
    );
    let backup = path.with_file_name(format!("{name}.sesa-backup-{stamp}"));
    std::fs::copy(path, &backup)?;
    sesa_client::fsutil::write_keep_mode(path, text.as_bytes())?;
    // `write_keep_mode` creates the file as the running user; give it back to the owner.
    let _ = std::os::unix::fs::chown(path, Some(meta.uid()), Some(meta.gid()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> Plan {
        Plan {
            jobs_dir: "/run/sesa-jobs".into(),
            agent_socket: "/run/sesa-jobs/agent.sock".into(),
            vault_socket: Some("/run/sesa-jobs/vault.sock".into()),
            bin_host: "/opt/sesa/bin/sesa".into(),
            gid: Some(990),
        }
    }

    const CFG: &str = r#"# global comment
concurrent = 4
check_interval = 0

[session_server]
  session_timeout = 1800

[[runners]]
  name = "docker-1"   # the main runner
  url = "https://gitlab.example.org"
  token = "dummy-runner-token"
  executor = "docker"
  [runners.docker]
    image = "alpine:3"
    privileged = false
    volumes = ["/cache"]   # cache

[[runners]]
  name = "shell-1"
  url = "https://gitlab.example.org"
  token = "dummy-runner-token-2"
  executor = "shell"
"#;

    #[test]
    fn edits_the_docker_runner_and_keeps_comments() {
        let e = edit_runner_config(CFG, &plan(), None).unwrap();
        assert!(e.text.contains("# global comment"));
        assert!(e.text.contains("# the main runner"));
        assert!(e.text.contains("# cache"));
        assert!(e.text.contains(r#""/cache""#));
        assert!(e.text.contains(r#""/run/sesa-jobs:/run/sesa-jobs:ro""#));
        assert!(
            e.text
                .contains(r#""/opt/sesa/bin/sesa:/usr/local/bin/sesa:ro""#)
        );
        assert!(e.text.contains(r#"group_add = ["990"]"#));
        assert!(
            e.text
                .contains(r#"environment = ["SESA_SOCKET=/run/sesa-jobs/agent.sock", "SESA_VAULT_SOCKET=/run/sesa-jobs/vault.sock"]"#),
            "{}",
            e.text
        );
        assert_eq!(e.changes.len(), 5, "{:?}", e.changes);
        assert_eq!(e.skipped.len(), 1);
        assert!(e.skipped[0].starts_with("shell-1"));
        // the shell runner is untouched, the result is valid TOML
        let doc: DocumentMut = e.text.parse().unwrap();
        let shell = &doc["runners"].as_array_of_tables().unwrap().get(1).unwrap();
        assert!(shell.get("docker").is_none() && shell.get("environment").is_none());
    }

    #[test]
    fn second_run_changes_nothing() {
        let first = edit_runner_config(CFG, &plan(), None).unwrap();
        let second = edit_runner_config(&first.text, &plan(), None).unwrap();
        assert!(second.changes.is_empty(), "{:?}", second.changes);
        assert_eq!(second.text, first.text);
    }

    #[test]
    fn creates_the_docker_table_and_filters_by_name() {
        let cfg = "[[runners]]\nname = \"a\"\nexecutor = \"docker\"\n[[runners]]\nname = \"b\"\nexecutor = \"docker\"\n";
        let mut p = plan();
        p.gid = None;
        p.vault_socket = None;
        let e = edit_runner_config(cfg, &p, Some("b")).unwrap();
        let doc: DocumentMut = e.text.parse().unwrap();
        let rs = doc["runners"].as_array_of_tables().unwrap();
        assert!(rs.get(0).unwrap().get("docker").is_none());
        assert!(rs.get(1).unwrap()["docker"]["volumes"].as_array().is_some());
        assert!(rs.get(1).unwrap()["docker"].get("group_add").is_none());
        let env = rs.get(1).unwrap()["environment"].as_array().unwrap();
        assert_eq!(env.len(), 1);
        assert!(edit_runner_config(cfg, &p, Some("nope")).is_err());
    }

    #[test]
    fn conflicts_leave_the_runner_alone() {
        let cfg = "[[runners]]\nname = \"a\"\nexecutor = \"docker\"\nenvironment = [\"SESA_SOCKET=/other.sock\"]\n[runners.docker]\nvolumes = [\"/x:/usr/local/bin/sesa\"]\n";
        let e = edit_runner_config(cfg, &plan(), None).unwrap();
        assert_eq!(e.text, cfg);
        assert!(e.changes.is_empty());
        assert_eq!(e.skipped.len(), 1, "{:?}", e.skipped);
        // a read-write mount of the right paths is kept but reported
        let rw = "[[runners]]\nname = \"a\"\nexecutor = \"docker\"\n[runners.docker]\nvolumes = [\"/run/sesa-jobs:/run/sesa-jobs\"]\n";
        let e = edit_runner_config(rw, &plan(), None).unwrap();
        assert!(e.warnings.iter().any(|w| w.contains("not read-only")));
        assert!(e.text.contains(r#""/run/sesa-jobs:/run/sesa-jobs""#));
        assert!(!e.text.contains("sesa-jobs:ro"));
    }

    #[test]
    fn bad_files_are_errors() {
        assert!(edit_runner_config("x = [", &plan(), None).is_err());
        assert!(edit_runner_config("concurrent = 1\n", &plan(), None).is_err());
    }

    #[test]
    fn diff_shows_changes_with_context() {
        let d = line_diff("a\nb\nc\nd\ne\n", "a\nb\nX\nd\ne\n");
        assert_eq!(d, "  b\n- c\n+ X\n  d\n");
        assert_eq!(line_diff("a\n", "a\n"), "");
        assert_eq!(line_diff("a\nb\n", "a\nb\nc\n"), "  b\n+ c\n");
    }

    #[test]
    fn snippets_have_the_token_and_the_right_paths() {
        let s = job_snippets(&plan(), "sesa", "gitlab");
        assert!(s.contains("--oidc-token-env SESA_ID_TOKEN"));
        assert!(s.contains("aud: sesa"));
        assert!(s.contains("VAULT_SERVER_URL = unix:///run/sesa-jobs/vault.sock"));
        assert!(s.contains("secrets:"));
        assert!(!s.contains("eyJ"));
        let mut p = plan();
        p.vault_socket = None;
        let s = job_snippets(&p, "sesa", "gitlab");
        assert!(!s.contains("secrets:") && !s.contains("VAULT_SERVER_URL"));
    }

    #[cfg(unix)]
    #[test]
    fn write_keeps_mode_and_leaves_a_backup() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("config.toml");
        std::fs::write(&f, CFG).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
        let e = edit_runner_config(CFG, &plan(), None).unwrap();
        write_config(&f, &e.text).unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), e.text);
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o640
        );
        let backups: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|d| d.ok())
            .filter(|d| d.file_name().to_string_lossy().contains("sesa-backup-"))
            .collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(std::fs::read_to_string(backups[0].path()).unwrap(), CFG);
        // no temp file is left behind
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn elf_static_or_dynamic() {
        let mut h = vec![0u8; 256];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = 2;
        h[5] = 1;
        h[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        h[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        h[0x38..0x3a].copy_from_slice(&2u16.to_le_bytes());
        h[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        h[120..124].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(is_dynamic_elf(&h), Some(false));
        h[120..124].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
        assert_eq!(is_dynamic_elf(&h), Some(true));
        assert_eq!(is_dynamic_elf(b"#!/bin/sh"), None);
    }
}
