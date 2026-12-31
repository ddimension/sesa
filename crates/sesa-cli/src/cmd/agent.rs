//! Agent commands: `pair`, `run`, `get`, `renew`, `my-grants`.

use std::fmt::Write as _;

use sesa_client::exec::{self, ExecCommand, ExecError, ExecResult, ExecSpec};
use sesa_client::{AccessOutcome, AccessParams, AgentKey, PairOutcome, SecretValue};
use sesa_core::ids::GrantId;
use sesa_core::model::AccessMode;
use tokio::io::AsyncWriteExt;

use super::print_json;
use crate::cli::{AccessArgs, GetArgs, GetFormat, PairArgs, RunArgs, SshArgs, Tok, TokenArg};
use crate::ctx::{
    CliError, Ctx, EXIT_DENIED, EXIT_OK, EXIT_PENDING, PRIVATE_FILE, Res, write_private,
};
use crate::fmt::{dotenv_quote, sh_quote, table, ts, ts_opt};
use crate::profile;

/// Creates the agent key (or bearer token) and waits until the pairing is approved.
pub async fn pair(ctx: &Ctx, a: PairArgs) -> Res<u8> {
    let key = if a.bearer {
        None
    } else {
        let path = match &a.key_file {
            Some(p) => p.clone(),
            None => sesa_client::agent_key::key_path(&ctx.config_dir(), &a.name)?,
        };
        if path.exists() && !a.force {
            return Err(CliError::err(format!("key file {} already exists", path.display()))
                .hint("use --force to replace it, or pick another --name / --key-file"));
        }
        Some((AgentKey::generate(), path))
    };
    let c = ctx.pairing_started(&a.name).await?;
    let (rid, code) = c
        .pair_start_scoped(
            &a.name,
            key.as_ref().map(|(k, _)| k.public_key_b64()),
            None,
            None,
            a.scope.clone(),
        )
        .await?;
    let how = if ctx.gui_only() {
        " in the sesa GUI".to_owned()
    } else {
        format!(" (`sesa approve`, or `sesa decide {rid} --approve`)")
    };
    eprintln!("Pairing request {rid}\nCode: {code}\nWaiting for approval{how}...");
    match c.pair_wait(rid).await? {
        PairOutcome::Denied { reason } => {
            Err(CliError::new(EXIT_DENIED, format!("pairing denied: {reason}")))
        }
        PairOutcome::Paired { agent_id, token } => {
            if let Some((k, path)) = key {
                k.with_agent_id(agent_id).save(&path)?;
                if ctx.json {
                    return print_json(
                        &serde_json::json!({"agent_id": agent_id, "auth": "ed25519", "key_file": path}),
                    );
                }
                println!(
                    "paired as agent {agent_id} (Ed25519); key saved to {} ({PRIVATE_FILE})",
                    path.display()
                );
                eprintln!(
                    "Use it with: --agent {} or --key-file {} or SESA_AGENT={}",
                    a.name,
                    path.display(),
                    a.name
                );
                return Ok(EXIT_OK);
            }
            let token = token.ok_or_else(|| {
                CliError::err("the daemon returned no bearer token for a --bearer pairing")
            })?;
            if a.print_token {
                if ctx.json {
                    return print_json(
                        &serde_json::json!({"agent_id": agent_id, "token": token.expose()}),
                    );
                }
                println!("{}", token.expose());
            } else {
                let path = a
                    .token_file
                    .clone()
                    .unwrap_or_else(|| sesa_client::default_token_file(&ctx.paths.config_file));
                write_private(&path, format!("{}\n", token.expose()).as_bytes())?;
                if ctx.json {
                    return print_json(
                        &serde_json::json!({"agent_id": agent_id, "token_file": path}),
                    );
                }
                println!(
                    "paired as agent {agent_id}; token saved to {} ({PRIVATE_FILE})",
                    path.display()
                );
                eprintln!("Use it with: --token-file {} or SESA_TOKEN_FILE", path.display());
            }
            Ok(EXIT_OK)
        }
    }
}

/// One part of the request as typed on the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PartSpec {
    /// An existing grant, by id.
    Grant(GrantId),
    /// A named item with the targets it fills.
    Item {
        /// Item reference as typed.
        item: String,
        /// `--map` text bound to the item.
        map: String,
    },
    /// Item-less targets (`DB_USER,DB_PASS`): the approver picks the item.
    Pick {
        /// `--map` text holding only target names.
        map: String,
    },
}

/// The request built from the command line and an optional profile.
struct Spec {
    /// One part per requested item or grant.
    parts: Vec<PartSpec>,
    /// Names of the `--file` targets.
    files: Vec<String>,
    /// Item-less requests: what the item is about.
    hint: Option<String>,
    /// Shown to the approver and audited.
    reason: String,
}

impl PartSpec {
    /// What this part asks for, used in messages.
    fn subject(&self) -> String {
        match self {
            Self::Grant(g) => format!("grant {g}"),
            Self::Item { item, .. } => item.clone(),
            Self::Pick { .. } => "an item to be picked by the approver".to_owned(),
        }
    }
}

impl Spec {
    /// What `sesa: requesting ...` names.
    fn subject(&self) -> String {
        if self.parts.is_empty() {
            return "approval of a capture-only command".to_owned();
        }
        self.parts.iter().map(PartSpec::subject).collect::<Vec<_>>().join(" + ")
    }

    /// The parts as wire parts.
    fn wire_parts(&self) -> Vec<sesa_client::AccessPart> {
        self.parts
            .iter()
            .map(|p| match p {
                PartSpec::Grant(g) => {
                    sesa_client::AccessPart { grant: Some(*g), ..Default::default() }
                }
                PartSpec::Item { item, map } => sesa_client::AccessPart {
                    item: Some(item.clone()),
                    mapping: map.clone(),
                    ..Default::default()
                },
                PartSpec::Pick { map } => sesa_client::AccessPart {
                    mapping: map.clone(),
                    hint: self.hint.clone(),
                    ..Default::default()
                },
            })
            .collect()
    }
}

/// The `--item` / `--map` / `--grant` tokens in command line order. Without a recorded order
/// (programmatic parsing) the i-th `--map` follows the i-th `--item`.
fn tokens(a: &AccessArgs) -> Vec<Tok> {
    if a.order.len() == a.item.len() + a.map.len() + a.grant.len() + a.secret.len() + a.file.len()
        && !a.order.is_empty()
    {
        return a.order.clone();
    }
    let mut v: Vec<Tok> = a.grant.iter().cloned().map(Tok::Grant).collect();
    for sid in &a.secret {
        v.push(Tok::Secret(sid.clone()));
        v.extend(a.map.first().cloned().map(Tok::Map));
    }
    for i in 0..a.item.len().max(a.map.len()) {
        v.extend(a.item.get(i).cloned().map(Tok::Item));
        v.extend(a.map.get(i).cloned().map(Tok::Map));
    }
    v.extend(a.file.iter().cloned().map(Tok::File));
    v
}

/// Merges profile and command line into the request parts; command line options win.
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of steps; splitting would only move state around"
)]
fn spec(ctx: &Ctx, a: &AccessArgs) -> Res<Spec> {
    let prof = a.profile.as_ref().map(|n| profile::load(&ctx.config_dir(), n)).transpose()?;
    let reason = if a.reason.is_empty() {
        prof.as_ref().and_then(|p| p.reason.clone()).unwrap_or_default()
    } else {
        a.reason.clone()
    };
    let mut toks = tokens(a);
    if let Some(p) = &prof {
        if toks.iter().any(|t| matches!(t, Tok::Grant(_))) {
            return Err(CliError::err(
                "--profile names item and mapping; do not combine it with --grant",
            ));
        }
        let has_item = toks.iter().any(|t| matches!(t, Tok::Item(_)));
        let has_map = toks.iter().any(|t| matches!(t, Tok::Map(_)));
        if !has_item {
            toks.insert(0, Tok::Item(p.item.clone()));
        }
        if !has_map {
            // Right behind the (first) item.
            let at =
                toks.iter().position(|t| matches!(t, Tok::Item(_))).map_or(toks.len(), |i| i + 1);
            toks.insert(at, Tok::Map(p.map.clone()));
        }
    }
    let mut parts: Vec<PartSpec> = Vec::new();
    let mut open: Option<(String, Option<String>)> = None;
    let flush = |open: &mut Option<(String, Option<String>)>, parts: &mut Vec<PartSpec>| match open
        .take()
    {
        Some((item, Some(map))) => {
            parts.push(PartSpec::Item { item, map });
            Ok(())
        }
        Some((item, None)) if item.starts_with("secret:") => {
            parts.push(PartSpec::Item { item, map: "SECRET".into() });
            Ok(())
        }
        Some((item, None)) => Err(CliError::err(format!(
            "--item {item} needs a --map (e.g. --map NAME=password) right after it"
        ))),
        None => Ok(()),
    };
    let mut files: Vec<String> = Vec::new();
    for t in toks {
        match t {
            Tok::Grant(g) => {
                flush(&mut open, &mut parts)?;
                let gid: GrantId = g
                    .trim()
                    .parse()
                    .map_err(|_| CliError::err("--grant needs a grant id (a UUID)"))?;
                parts.push(PartSpec::Grant(gid));
            }
            Tok::Item(i) => {
                flush(&mut open, &mut parts)?;
                open = Some((i, None));
            }
            Tok::Secret(id) => {
                flush(&mut open, &mut parts)?;
                let id = id.trim().strip_prefix("secret:").unwrap_or(id.trim());
                id.parse::<sesa_core::ids::SecretId>()
                    .map_err(|_| CliError::err("--secret needs a secret id (a UUID)"))?;
                open = Some((format!("secret:{id}"), None));
            }
            Tok::File(m) => {
                let targets = sesa_core::mapping::parse_targets(&m).map_err(|e| {
                    CliError::err(format!("invalid --file `{m}`: {e}"))
                        .hint("use --file NAME=selector, e.g. --file CERT=attachment:client.pem")
                })?;
                if targets.iter().any(|x| x.selector.is_none()) {
                    return Err(CliError::err(format!(
                        "--file `{m}` needs a selector (NAME=selector)"
                    )));
                }
                files.extend(targets.iter().map(|x| x.target.to_string()));
                match &mut open {
                    Some((_, slot @ None)) => *slot = Some(m),
                    Some((_, Some(existing))) => {
                        existing.push(',');
                        existing.push_str(&m);
                    }
                    None => match parts.last_mut() {
                        Some(PartSpec::Pick { map }) => {
                            map.push(',');
                            map.push_str(&m);
                        }
                        _ => parts.push(PartSpec::Pick { map: m }),
                    },
                }
            }
            Tok::Map(m) => {
                if let Some((_, slot @ None)) = &mut open {
                    *slot = Some(m);
                } else {
                    // No item in front of this --map: an item-less group.
                    flush(&mut open, &mut parts)?;
                    sesa_core::mapping::parse_targets(&m).map_err(|e| {
                    CliError::err(format!("--map without --item must list target names: {e}"))
                        .hint("e.g. --map DB_USER,DB_PASS or --map DB_PASS=password; or give --item")
                })?;
                    parts.push(PartSpec::Pick { map: m });
                }
            }
        }
    }
    flush(&mut open, &mut parts)?;
    if parts.is_empty() {
        return Err(CliError::err("--map (or --profile, or --grant) is required"));
    }
    if a.hint.is_some() && !parts.iter().any(|p| matches!(p, PartSpec::Pick { .. })) {
        return Err(CliError::err("--hint is only for requests without --item"));
    }
    Ok(Spec { parts, files, hint: a.hint.clone(), reason })
}

/// Result of requesting access.
enum Obtained {
    /// The released values, by target name.
    Values(Vec<(String, SecretValue)>),
    /// Exit code to end with; the reason has already been printed.
    Exit(u8),
}

/// Turns a rejected grant into an exit-3 error with a hint how to ask again.
fn rejected(code: sesa_core::policy::GrantRejection, reason: &str) -> CliError {
    CliError::new(
        EXIT_DENIED,
        format!("grant rejected ({}): {reason}", code.as_str()),
    )
    .hint("request access again: `sesa run --item ITEM --map MAP ...` or `sesa run --map TARGETS --hint WORDS ...`")
}

/// Requests the values of one item or grant, waiting for approval unless `no_wait`.
async fn obtain(ctx: &Ctx, a: &AccessArgs, mode: AccessMode, no_wait: bool) -> Res<Obtained> {
    let s = spec(ctx, a)?;
    if s.parts.len() != 1 {
        return Err(CliError::err(
            "`sesa get` takes one item or grant; use `sesa run` for several",
        ));
    }
    let c = ctx.agent(&a.token).await?;
    eprintln!("sesa: requesting {} (waiting for approval if needed)", s.subject());
    let (item, mapping, grant) = match &s.parts[0] {
        PartSpec::Grant(g) => (None, String::new(), Some(*g)),
        PartSpec::Item { item, map } => (Some(item.clone()), map.clone(), None),
        PartSpec::Pick { map } => (None, map.clone(), None),
    };
    let params = AccessParams {
        item,
        mapping,
        grant,
        hint: s.hint,
        reason: s.reason,
        mode,
        wait: !no_wait,
        command: None,
        dry_run: false,
        parts: Vec::new(),
        renders: Vec::new(),
    };
    let out = if no_wait { c.access(params).await? } else { c.access_blocking(params).await? };
    match out {
        AccessOutcome::Granted { values, .. } => Ok(Obtained::Values(values)),
        AccessOutcome::GrantRejected { code, reason } => Err(rejected(code, &reason)),
        AccessOutcome::Pending { request_id } => {
            if ctx.json {
                print_json(&serde_json::json!({"status": "pending", "request_id": request_id}))?;
            } else {
                println!("pending approval: request {request_id}");
                println!("{}", ctx.how_to_approve(request_id));
            }
            Ok(Obtained::Exit(EXIT_PENDING))
        }
        AccessOutcome::Denied { reason } => {
            let mut e = CliError::new(EXIT_DENIED, format!("access denied: {reason}"));
            if mode == AccessMode::Reveal && reason.to_lowercase().contains("reveal") {
                e = e.hint("revealing values is disabled by policy (allow_reveal = false in config.toml); prefer `sesa run`");
            }
            Err(e)
        }
    }
}

/// `NAME[=stdout|first-line|regex:RE]` of `--capture`.
fn parse_capture(c: &str, reason: &str) -> Res<exec::CaptureSpec> {
    let (name, how) = c.split_once('=').unwrap_or((c, "stdout"));
    let extract = match how {
        "stdout" => exec::Extract::Stdout,
        "first-line" | "first_line" => exec::Extract::FirstLine,
        h => match h.strip_prefix("regex:") {
            Some(re) => exec::Extract::Regex(re.to_owned()),
            None => {
                return Err(CliError::new(
                    2,
                    "--capture extract must be stdout, first-line or regex:RE",
                ));
            }
        },
    };
    let item = sesa_core::secret::NewItemSpec {
        name: name.trim().to_owned(),
        kind: sesa_core::secret::NewItemKind::Login,
        username: None,
        uris: vec![],
        notes: None,
        fields: vec![],
        hints: sesa_core::secret::PlacementHints::default(),
    };
    item.validate().map_err(|e| CliError::new(2, e.to_string()))?;
    Ok(exec::CaptureSpec {
        target: sesa_core::secret::SecretTarget::New { item, field: "password".into() },
        extract,
        purpose: reason.to_owned(),
    })
}

/// `sesa run`: runs a command with the granted secrets in its environment.
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of steps; splitting would only move state around"
)]
pub async fn run(ctx: &Ctx, a: RunArgs) -> Res<u8> {
    if let Err(m) = exec::check_not_nested() {
        return Err(CliError::new(2, m));
    }
    if a.vault || a.vault_tcp {
        return crate::cmd::vault_cmd::run_vault(ctx, &a).await;
    }
    let acc = &a.access;
    let capture_only = !a.capture.is_empty()
        && a.file.is_empty()
        && acc.item.is_empty()
        && acc.map.is_empty()
        && acc.grant.is_empty()
        && acc.secret.is_empty()
        && acc.profile.is_none();
    let captures =
        a.capture.iter().map(|c| parse_capture(c, &acc.reason)).collect::<Res<Vec<_>>>()?;
    let s = if capture_only {
        Spec { parts: Vec::new(), files: Vec::new(), hint: None, reason: acc.reason.clone() }
    } else {
        spec(ctx, &a.access)?
    };
    let renders = a
        .render
        .iter()
        .map(|r| sesa_render::RenderSpec::parse(r))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CliError::new(2, format!("invalid --render: {e}")))?;
    let command = ExecCommand::Argv(a.command.clone());
    // Fail on a refused command line before anything is requested.
    if !a.allow_argv_secret && exec::sshpass_password_argument(&command) {
        return Err(CliError::new(2, exec::SSHPASS_MSG)
            .hint("override with --allow-argv-secret if you accept the exposure"));
    }
    let c = ctx.agent(&a.access.token).await?;
    if c.ssh_exec_settings().refuse_in_run
        && let Some(p) = sesa_client::ssh_exec::refused_program(&command)
    {
        return Err(CliError::new(2, sesa_client::ssh_exec::refusal_message(p))
            .hint("use `sesa ssh [options] <host> -- <command>`"));
    }
    eprintln!("sesa: requesting {} (waiting for approval if needed)", s.subject());
    let mut es = if capture_only {
        ExecSpec::capture_only(s.reason.clone(), command)
    } else if s.parts.len() > 1 {
        ExecSpec::multi(s.wire_parts(), s.reason.clone(), command)
    } else {
        match &s.parts[0] {
            PartSpec::Grant(g) => ExecSpec::for_grant(*g, s.reason.clone(), command),
            PartSpec::Item { item, map } => {
                ExecSpec::new(item.clone(), map.clone(), s.reason.clone(), command)
            }
            PartSpec::Pick { map } => {
                ExecSpec::itemless(map.clone(), s.hint.clone(), s.reason.clone(), command)
            }
        }
    };
    es.mask = !a.no_mask;
    es.wait = !a.no_wait;
    // The OIDC token of a CI job must not reach the command it starts.
    es.env_remove_extra.extend(a.access.token.oidc_token_env.clone());
    es.pty = a.pty;
    es.render = renders;
    es.file_targets = s.files.clone();
    es.file_mode = a.file_mode.as_deref().and_then(sesa_render::files::FileMode::parse);
    es.file_max_reads = a.file_max_reads.max(1);
    if a.file_mode.as_deref() != Some("fifo") && a.file_max_reads != 1 {
        return Err(CliError::new(2, "--file-max-reads only applies to --file-mode fifo"));
    }
    es.allow_argv_secret = a.allow_argv_secret;
    if !captures.is_empty() {
        // Buffered output (masked, with the captured values), printed after the run.
        es.capture = true;
        es.capture_secrets = captures;
        if a.no_mask || a.pty {
            return Err(CliError::new(
                2,
                "--capture always masks the output; do not combine it with --no-mask or --pty",
            ));
        }
    }
    let res = exec::run_with_secrets(&c, es).await.map_err(|e| match e {
        ExecError::Spawn { .. } => CliError::new(e.spawn_exit_code().unwrap_or(126), e.to_string()),
        ExecError::Client(e) => e.into(),
        ExecError::Io(e) => e.into(),
        ExecError::Usage(m) => CliError::new(2, m),
    })?;
    match res {
        ExecResult::Ran(o) => {
            if !o.captured.is_empty() || o.capture_error.is_some() || capture_only {
                use std::io::Write as _;
                let _ = std::io::stdout().write_all(o.stdout.as_bytes());
                let _ = std::io::stderr().write_all(o.stderr.as_bytes());
                for c in &o.captured {
                    eprintln!(
                        "sesa: captured secret {} (grant {}, {})",
                        c.secret_id,
                        c.grant_id.map_or_else(|| "none".to_owned(), |g| g.to_string()),
                        crate::cmd::secret::status_name(c.status)
                    );
                }
                if let Some(e) = &o.capture_error {
                    eprintln!("sesa: capture failed: {e}");
                    return Ok(1);
                }
            }
            // The handle goes to stderr only: stdout belongs to the command.
            for w in &o.warnings {
                eprintln!("sesa: warning: {w}");
            }
            if !a.quiet {
                for g in &o.grants {
                    eprintln!("sesa: grant {}", g.grant_id);
                    if let Some(id) = &g.secret_id {
                        eprintln!("sesa: remember secret_id {id}");
                    }
                }
            }
            if !a.no_mask && o.unmasked_short > 0 {
                eprintln!(
                    "sesa: warning: {} value(s) shorter than {} characters are not masked in the output",
                    o.unmasked_short,
                    sesa_client::masker::MIN_LEN
                );
            }
            Ok(u8::try_from(o.exit_code & 0xff).unwrap_or(1))
        }
        ExecResult::Pending { request_id } => {
            if ctx.json {
                print_json(&serde_json::json!({"status": "pending", "request_id": request_id}))?;
            } else {
                println!("pending approval: request {request_id}");
                println!("{}", ctx.how_to_approve(request_id));
            }
            Ok(EXIT_PENDING)
        }
        ExecResult::GrantRejected { code, reason } => Err(rejected(code, &reason)),
        ExecResult::Denied { reason } => {
            Err(CliError::new(EXIT_DENIED, format!("access denied: {reason}")))
        }
    }
}

/// `--proxy` of `sesa ssh` / `sesa scp` (ADR 0047); the error never repeats the URL.
fn parse_proxy(url: Option<&str>) -> Result<Option<sesa_core::proxy::ProxyUrl>, CliError> {
    url.map(sesa_core::proxy::ProxyUrl::parse).transpose().map_err(|m| CliError::new(2, m))
}

/// `sesa ssh` (ADR 0038).
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of steps; splitting would only move state around"
)]
pub async fn ssh(ctx: &Ctx, a: SshArgs) -> Res<u8> {
    if let Err(m) = exec::check_not_nested() {
        return Err(CliError::new(2, m));
    }
    let acc = &a.access;
    let has_secrets = !acc.item.is_empty()
        || !acc.map.is_empty()
        || !acc.grant.is_empty()
        || !acc.secret.is_empty()
        || acc.profile.is_some();
    let s = if has_secrets {
        spec(ctx, acc)?
    } else {
        if acc.hint.is_some() {
            return Err(CliError::err("--hint is only for requests without --item"));
        }
        Spec { parts: Vec::new(), files: Vec::new(), hint: None, reason: acc.reason.clone() }
    };
    // a device session (ADR 0045): a built-in profile or a template file
    let session = match (&a.session, &a.session_template) {
        (Some(p), _) => Some(sesa_client::ssh_exec::SessionSource::Profile(p.clone())),
        (None, Some(f)) => {
            let json = std::fs::read_to_string(f).map_err(|e| {
                CliError::new(2, format!("cannot read --session-template {}: {e}", f.display()))
            })?;
            Some(sesa_client::ssh_exec::SessionSource::Template(json))
        }
        (None, None) => None,
    };
    if let Some(src) = &session {
        if has_secrets || !a.render.is_empty() {
            return Err(CliError::new(
                2,
                "--session takes no secrets and no --render: the commands are typed into the CLI of the device as they are",
            ));
        }
        sesa_client::ssh_exec::session_profile(src, &a.command).map_err(|m| CliError::new(2, m))?;
    }
    let remote = a.command.join(" ");
    let command = ExecCommand::Shell(remote.clone());
    let c = ctx.agent(&a.access.token).await?;
    eprintln!(
        "sesa: requesting approval of `{} {} ...` (waiting for approval if needed)",
        if session.is_some() {
            "ssh --session"
        } else if !a.su.is_empty() {
            "ssh --su"
        } else {
            "ssh"
        },
        a.host
    );
    let mut es = if s.parts.is_empty() {
        ExecSpec::capture_only(s.reason.clone(), command)
    } else if s.parts.len() > 1 {
        ExecSpec::multi(s.wire_parts(), s.reason.clone(), command)
    } else {
        match &s.parts[0] {
            PartSpec::Grant(g) => ExecSpec::for_grant(*g, s.reason.clone(), command),
            PartSpec::Item { item, map } => {
                ExecSpec::new(item.clone(), map.clone(), s.reason.clone(), command)
            }
            PartSpec::Pick { map } => {
                ExecSpec::itemless(map.clone(), s.hint.clone(), s.reason.clone(), command)
            }
        }
    };
    es.mask = !a.no_mask;
    es.wait = !a.no_wait;
    es.env_remove_extra.extend(a.access.token.oidc_token_env.clone());
    es.render = a
        .render
        .iter()
        .map(|r| sesa_render::RenderSpec::parse(r))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CliError::new(2, format!("invalid --render: {e}")))?;
    if es.render.iter().any(|r| r.target.is_some()) {
        return Err(CliError::new(
            2,
            "--render TEMPLATE:TARGET is not supported for ssh (the file lives in a private remote directory)",
        ));
    }
    let target = sesa_client::ssh_exec::SshTarget {
        host: a.host.clone(),
        user: a.user.clone(),
        port: a.port,
        key: a.key.clone(),
        jump: a.jump.clone(),
        proxy: parse_proxy(a.proxy.as_deref())?,
        forward_agent: a.forward_agent,
        shell: a.shell,
    };
    let res = match (session, a.su.as_slice()) {
        (Some(src), _) => {
            Box::pin(sesa_client::ssh_exec::ssh_session(&c, es, target, src, a.command.clone()))
                .await
        }
        (None, []) => Box::pin(sesa_client::ssh_exec::ssh_exec(&c, es, target, remote)).await,
        (None, su) => {
            Box::pin(sesa_client::ssh_exec::ssh_su_chain_exec(&c, es, target, su.to_vec(), remote))
                .await
        }
    }
    .map_err(|e| match e {
        ExecError::Spawn { .. } => CliError::new(e.spawn_exit_code().unwrap_or(126), e.to_string()),
        ExecError::Client(e) => e.into(),
        ExecError::Io(e) => e.into(),
        ExecError::Usage(m) => CliError::new(2, m),
    })?;
    match res {
        ExecResult::Ran(o) => {
            for w in &o.warnings {
                eprintln!("sesa: warning: {w}");
            }
            if !a.quiet {
                for g in &o.grants {
                    eprintln!("sesa: grant {}", g.grant_id);
                }
            }
            if !a.no_mask && o.unmasked_short > 0 {
                eprintln!(
                    "sesa: warning: {} value(s) shorter than {} characters are not masked in the output",
                    o.unmasked_short,
                    sesa_client::masker::MIN_LEN
                );
            }
            Ok(u8::try_from(o.exit_code & 0xff).unwrap_or(1))
        }
        ExecResult::Pending { request_id } => {
            if ctx.json {
                print_json(&serde_json::json!({"status": "pending", "request_id": request_id}))?;
            } else {
                println!("pending approval: request {request_id}");
                println!("{}", ctx.how_to_approve(request_id));
            }
            Ok(EXIT_PENDING)
        }
        ExecResult::GrantRejected { code, reason } => Err(rejected(code, &reason)),
        ExecResult::Denied { reason } => {
            Err(CliError::new(EXIT_DENIED, format!("access denied: {reason}")))
        }
    }
}

/// Project root for the local side of `sesa scp`. The root is the project of the working
/// directory; `SESA_PROJECT` (settable by the agent's own shell) may only name that same
/// project, never widen the confinement to another directory such as `~/.config`.
fn scp_project_root(
    explicit: Option<std::path::PathBuf>,
    cwd: Option<std::path::PathBuf>,
    home: Option<std::path::PathBuf>,
) -> Result<sesa_client::project::Detected, String> {
    use sesa_client::project::{RootInputs, detect_root};
    let by_cwd_dir = cwd.clone();
    let by_cwd =
        detect_root(&RootInputs { own_cwd: cwd, home: home.clone(), ..Default::default() });
    let Some(explicit) = explicit else {
        return by_cwd.map_err(|e| format!("local paths need a project directory: {e}"));
    };
    let by_env =
        detect_root(&RootInputs { explicit: Some(explicit.clone()), home, ..Default::default() })
            .map_err(|e| format!("local paths need a project directory: {e}"))?;
    // A working directory inside the SESA_PROJECT tree is that project even when git sees a
    // nested repository, a submodule or no repository at all, as long as the root is a paired
    // project (it has `.sesa/agent.toml`).
    let inside_paired = || {
        let cwd = sesa_platform::fs::canonicalize(by_cwd_dir.as_ref()?).ok()?;
        (cwd.starts_with(&by_env.root)
            && by_env
                .root
                .join(sesa_client::project::PROJECT_DIR)
                .join(sesa_client::project::PROJECT_FILE)
                .is_file())
        .then_some(())
    };
    match by_cwd {
        Ok(c) if c.root == by_env.root => Ok(by_env),
        _ if inside_paired().is_some() => Ok(by_env),
        _ => Err(format!(
            "SESA_PROJECT ({}) is not the project of the current directory; run `sesa scp` from inside that project (local paths are confined to the project of the working directory)",
            explicit.display()
        )),
    }
}

/// `sesa scp` (ADR 0038, X4).
pub async fn scp(ctx: &Ctx, a: crate::cli::ScpArgs) -> Res<u8> {
    use sesa_client::ssh_copy::{self, CopyRequest, LocalScope};
    if let Err(m) = exec::check_not_nested() {
        return Err(CliError::new(2, m));
    }
    let (mut target, direction, remote_path, local_path) =
        ssh_copy::parse_endpoints(&a.src, &a.dst).map_err(|m| CliError::new(2, m))?;
    target.user.clone_from(&a.user);
    target.port = a.port;
    target.key.clone_from(&a.key);
    target.jump.clone_from(&a.jump);
    target.proxy = parse_proxy(a.proxy.as_deref())?;
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let det = scp_project_root(
        env(sesa_client::project::ENV_PROJECT).map(std::path::PathBuf::from),
        std::env::current_dir().ok(),
        crate::ctx::home_dir_from(env),
    )
    .map_err(|m| CliError::new(2, m))?;
    let scope =
        LocalScope { root: det.root, workdir: std::env::current_dir().unwrap_or(det.workdir) };
    let c = ctx.agent(&a.token).await?;
    eprintln!("sesa: requesting approval of the transfer (waiting for approval if needed)");
    let mut es = ExecSpec::capture_only(a.reason.clone(), ExecCommand::Shell(String::new()));
    es.wait = !a.no_wait;
    es.env_remove_extra.extend(a.token.oidc_token_env.clone());
    let out = Box::pin(ssh_copy::ssh_copy(
        &c,
        es,
        &scope,
        CopyRequest {
            target,
            direction,
            local_path,
            remote_path,
            recursive: a.recursive,
            legacy_scp: a.legacy_scp,
        },
    ))
    .await
    .map_err(|e| match e {
        ExecError::Spawn { .. } => CliError::new(e.spawn_exit_code().unwrap_or(126), e.to_string()),
        ExecError::Client(e) => e.into(),
        ExecError::Io(e) => e.into(),
        ExecError::Usage(m) => CliError::new(2, m),
    })?;
    match out.result {
        ExecResult::Ran(o) => {
            // scp's own messages were already streamed to stderr
            for w in &o.warnings {
                eprintln!("sesa: {w}");
            }
            if o.exit_code == 0 {
                eprintln!(
                    "sesa: {} {} bytes",
                    if direction == ssh_copy::Direction::Upload {
                        "uploaded"
                    } else {
                        "downloaded"
                    },
                    out.bytes.unwrap_or(0)
                );
            }
            Ok(u8::try_from(o.exit_code & 0xff).unwrap_or(1))
        }
        ExecResult::Pending { request_id } => {
            if ctx.json {
                print_json(&serde_json::json!({"status": "pending", "request_id": request_id}))?;
            } else {
                println!("pending approval: request {request_id}");
                println!("{}", ctx.how_to_approve(request_id));
            }
            Ok(EXIT_PENDING)
        }
        ExecResult::GrantRejected { code, reason } => Err(rejected(code, &reason)),
        ExecResult::Denied { reason } => {
            Err(CliError::new(EXIT_DENIED, format!("access denied: {reason}")))
        }
    }
}

/// Formats released values for `sesa get`; the result contains the secrets in clear.
pub fn render_values(values: &[(String, SecretValue)], format: GetFormat) -> Res<String> {
    Ok(match format {
        GetFormat::Env => values.iter().fold(String::new(), |mut out, (k, v)| {
            let _ = writeln!(out, "{k}={}", sh_quote(v.expose()));
            out
        }),
        GetFormat::Dotenv => values.iter().fold(String::new(), |mut out, (k, v)| {
            let _ = writeln!(out, "{k}={}", dotenv_quote(v.expose()));
            out
        }),
        GetFormat::Json => {
            let m: serde_json::Map<String, serde_json::Value> = values
                .iter()
                .map(|(k, v)| (k.clone(), serde_json::Value::String(v.expose().to_owned())))
                .collect();
            format!("{}\n", serde_json::to_string_pretty(&m)?)
        }
    })
}

/// `sesa get`: writes secret values to stdout (needs a reveal grant).
pub async fn get(ctx: &Ctx, a: GetArgs) -> Res<u8> {
    let values = match obtain(ctx, &a.access, AccessMode::Reveal, a.no_wait).await? {
        Obtained::Values(v) => v,
        Obtained::Exit(c) => return Ok(c),
    };
    let format = if ctx.json { GetFormat::Json } else { a.format };
    let out = render_values(&values, format)?;
    let mut so = tokio::io::stdout();
    so.write_all(out.as_bytes()).await?;
    so.flush().await?;
    Ok(EXIT_OK)
}

/// `sesa renew`: extends the agent lease.
pub async fn renew(ctx: &Ctx, t: TokenArg) -> Res<u8> {
    let c = ctx.agent(&t).await?;
    let until = c.renew().await?;
    if ctx.json {
        return print_json(&serde_json::json!({"lease_expires_at": until}));
    }
    println!("lease extended until {}", ts(until));
    Ok(EXIT_OK)
}

/// `sesa my-grants`: lists the grants of this agent.
pub async fn my_grants(ctx: &Ctx, t: TokenArg) -> Res<u8> {
    let c = ctx.agent(&t).await?;
    let g = c.list_grants().await?;
    if ctx.json {
        return print_json(&g);
    }
    let mut rows = vec![vec![
        "GRANT".into(),
        "ITEM".into(),
        "TARGETS".into(),
        "STATUS".into(),
        "EXPIRES".into(),
        "OUTPUT".into(),
        "COMMAND".into(),
    ]];
    for h in &g {
        rows.push(vec![
            h.grant_id.to_string(),
            h.item.clone(),
            h.targets.join(","),
            h.status.to_string(),
            if h.once { "once".into() } else { ts_opt(h.expires_at) },
            h.output_mode.to_string(),
            h.command_scope().unwrap_or_else(|| "-".into()),
        ]);
    }
    print!("{}", table(&rows));
    Ok(EXIT_OK)
}

#[cfg(test)]
mod scp_root_tests {
    use super::scp_project_root;

    #[test]
    fn explicit_project_must_match_the_working_directory_project() {
        let t = tempfile::tempdir().unwrap();
        let base = sesa_platform::fs::canonicalize(t.path()).unwrap();
        let (p, other) = (base.join("proj"), base.join("other"));
        for d in [&p, &other] {
            std::fs::create_dir_all(d.join(".git")).unwrap();
        }
        std::fs::create_dir_all(p.join("src")).unwrap();
        // no SESA_PROJECT: the working directory decides
        let d = scp_project_root(None, Some(p.join("src")), None).unwrap();
        assert_eq!(d.root, p);
        // SESA_PROJECT naming the same project is fine
        assert!(scp_project_root(Some(p.clone()), Some(p.join("src")), None).is_ok());
        // SESA_PROJECT naming another directory is refused
        let e = scp_project_root(Some(other.clone()), Some(p.join("src")), None).unwrap_err();
        assert!(e.contains("SESA_PROJECT"), "{e}");
        // so is a working directory outside any project (home)
        assert!(scp_project_root(Some(p.clone()), Some(base.clone()), Some(base.clone())).is_err());
    }

    /// `SESA_PROJECT=/proj` with the working directory in a subdirectory that has its own `.git`
    /// (nested repository / submodule) or lies in a non-git project: fine when the root is paired.
    #[test]
    fn working_directory_inside_a_paired_project_is_accepted() {
        let t = tempfile::tempdir().unwrap();
        let base = sesa_platform::fs::canonicalize(t.path()).unwrap();
        let p = base.join("proj");
        let nested = p.join("vendor/lib");
        std::fs::create_dir_all(nested.join(".git")).unwrap();
        std::fs::create_dir_all(p.join("docs")).unwrap();
        // not paired: the nested repository is another project
        assert!(scp_project_root(Some(p.clone()), Some(nested.clone()), None).is_err());
        std::fs::create_dir_all(p.join(".sesa")).unwrap();
        std::fs::write(p.join(".sesa/agent.toml"), "").unwrap();
        for cwd in [&nested, &p.join("docs")] {
            let d = scp_project_root(Some(p.clone()), Some(cwd.clone()), None).unwrap();
            assert_eq!(d.root, p, "{}", cwd.display());
        }
        // a directory outside the root stays refused
        let other = base.join("other");
        std::fs::create_dir_all(other.join(".git")).unwrap();
        assert!(scp_project_root(Some(p.clone()), Some(other), None).is_err());
    }
}
