//! Agent commands: `pair`, `run`, `get`, `renew`, `my-grants`.

use sesa_client::exec::{self, ExecCommand, ExecError, ExecResult, ExecSpec};
use sesa_client::proto::ClientKind;
use sesa_client::{AccessOutcome, AccessParams, AgentKey, Client, PairOutcome, SecretValue};
use sesa_core::ids::GrantId;
use sesa_core::model::AccessMode;
use tokio::io::AsyncWriteExt;

use super::print_json;
use crate::cli::{AccessArgs, GetArgs, GetFormat, PairArgs, RunArgs, TokenArg};
use crate::ctx::{CliError, Ctx, EXIT_DENIED, EXIT_OK, EXIT_PENDING, Res, write_private};
use crate::fmt::{dotenv_quote, sh_quote, table, ts, ts_opt};
use crate::profile;

pub async fn pair(ctx: &Ctx, a: PairArgs) -> Res<u8> {
    let key = if a.bearer {
        None
    } else {
        let path = match &a.key_file {
            Some(p) => p.clone(),
            None => sesa_client::agent_key::key_path(&ctx.config_dir(), &a.name)?,
        };
        if path.exists() && !a.force {
            return Err(
                CliError::err(format!("key file {} already exists", path.display()))
                    .hint("use --force to replace it, or pick another --name / --key-file"),
            );
        }
        Some((AgentKey::generate(), path))
    };
    let c = Client::connect_pairing(&ctx.paths.socket, &a.name, ClientKind::Cli).await?;
    let (rid, code) = c
        .pair_start_with_key(&a.name, key.as_ref().map(|(k, _)| k.public_key_b64()))
        .await?;
    eprintln!(
        "Pairing request {rid}\nCode: {code}\nWaiting for approval (`sesa approve`, or `sesa decide {rid} --approve`)..."
    );
    match c.pair_wait(rid).await? {
        PairOutcome::Denied { reason } => Err(CliError::new(
            EXIT_DENIED,
            format!("pairing denied: {reason}"),
        )),
        PairOutcome::Paired { agent_id, token } => {
            if let Some((k, path)) = key {
                k.with_agent_id(agent_id).save(&path)?;
                if ctx.json {
                    return print_json(
                        &serde_json::json!({"agent_id": agent_id, "auth": "ed25519", "key_file": path}),
                    );
                }
                println!(
                    "paired as agent {agent_id} (Ed25519); key saved to {} (mode 0600)",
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
                    "paired as agent {agent_id}; token saved to {} (mode 0600)",
                    path.display()
                );
                eprintln!(
                    "Use it with: --token-file {} or SESA_TOKEN_FILE",
                    path.display()
                );
            }
            Ok(EXIT_OK)
        }
    }
}

struct Spec {
    /// `None` with a grant handle or for an item-less request.
    item: Option<String>,
    /// Mapping; for an item-less request the wanted targets.
    map: String,
    grant: Option<GrantId>,
    hint: Option<String>,
    reason: String,
}

impl Spec {
    /// What `sesa: requesting ...` names.
    fn subject(&self) -> String {
        match (&self.grant, &self.item) {
            (Some(g), _) => format!("grant {g}"),
            (None, Some(i)) => i.clone(),
            (None, None) => "an item to be picked by the approver".to_owned(),
        }
    }
}

fn spec(ctx: &Ctx, a: &AccessArgs) -> Res<Spec> {
    let prof = a
        .profile
        .as_ref()
        .map(|n| profile::load(&ctx.config_dir(), n))
        .transpose()?;
    let grant: Option<GrantId> = a
        .grant
        .as_deref()
        .map(|g| {
            g.trim()
                .parse()
                .map_err(|_| CliError::err("--grant needs a grant id (a UUID)"))
        })
        .transpose()?;
    let reason = if a.reason.is_empty() {
        prof.as_ref()
            .and_then(|p| p.reason.clone())
            .unwrap_or_default()
    } else {
        a.reason.clone()
    };
    if grant.is_some() {
        if a.item.is_some() || a.map.is_some() || a.profile.is_some() || a.hint.is_some() {
            return Err(CliError::err(
                "--grant names everything (item, fields, command pattern); do not combine it with --item/--map/--profile/--hint",
            ));
        }
        return Ok(Spec {
            item: None,
            map: String::new(),
            grant,
            hint: None,
            reason,
        });
    }
    let item = a
        .item
        .clone()
        .or_else(|| prof.as_ref().map(|p| p.item.clone()));
    let map = a
        .map
        .clone()
        .or_else(|| prof.as_ref().map(|p| p.map.clone()))
        .ok_or_else(|| CliError::err("--map (or --profile, or --grant) is required"))?;
    if item.is_none() {
        // Item-less: the map only names the wanted targets (and optional field hints).
        sesa_core::mapping::parse_targets(&map).map_err(|e| {
            CliError::err(format!("--map without --item must list target names: {e}"))
                .hint("e.g. --map DB_USER,DB_PASS or --map DB_PASS=password; or give --item")
        })?;
    } else if a.hint.is_some() {
        return Err(CliError::err("--hint is only for requests without --item"));
    }
    Ok(Spec {
        item,
        map,
        grant: None,
        hint: a.hint.clone(),
        reason,
    })
}

enum Obtained {
    Values(Vec<(String, SecretValue)>),
    Exit(u8),
}

fn rejected(code: sesa_core::policy::GrantRejection, reason: &str) -> CliError {
    CliError::new(
        EXIT_DENIED,
        format!("grant rejected ({}): {reason}", code.as_str()),
    )
    .hint("request access again: `sesa run --item ITEM --map MAP ...` or `sesa run --map TARGETS --hint WORDS ...`")
}

async fn obtain(ctx: &Ctx, a: &AccessArgs, mode: AccessMode, no_wait: bool) -> Res<Obtained> {
    let s = spec(ctx, a)?;
    let c = ctx.agent(&a.token).await?;
    eprintln!(
        "sesa: requesting {} (waiting for approval if needed)",
        s.subject()
    );
    let params = AccessParams {
        item: s.item,
        mapping: s.map,
        grant: s.grant,
        hint: s.hint,
        reason: s.reason,
        mode,
        wait: !no_wait,
        command: None,
        dry_run: false,
    };
    let out = if no_wait {
        c.access(params).await?
    } else {
        c.access_blocking(params).await?
    };
    match out {
        AccessOutcome::Granted { values, .. } => Ok(Obtained::Values(values)),
        AccessOutcome::GrantRejected { code, reason } => Err(rejected(code, &reason)),
        AccessOutcome::Pending { request_id } => {
            if ctx.json {
                print_json(&serde_json::json!({"status": "pending", "request_id": request_id}))?;
            } else {
                println!("pending approval: request {request_id}");
                println!("approve with `sesa approve` or `sesa decide {request_id} --approve`");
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

pub async fn run(ctx: &Ctx, a: RunArgs) -> Res<u8> {
    let s = spec(ctx, &a.access)?;
    let c = ctx.agent(&a.access.token).await?;
    eprintln!(
        "sesa: requesting {} (waiting for approval if needed)",
        s.subject()
    );
    let command = ExecCommand::Argv(a.command.clone());
    let mut es = match (s.grant, s.item) {
        (Some(g), _) => ExecSpec::for_grant(g, s.reason, command),
        (None, Some(item)) => ExecSpec::new(item, s.map, s.reason, command),
        (None, None) => ExecSpec::itemless(s.map, s.hint, s.reason, command),
    };
    es.mask = !a.no_mask;
    es.wait = !a.no_wait;
    let res = exec::run_with_secrets(&c, es).await.map_err(|e| match e {
        ExecError::Spawn { .. } => CliError::new(e.spawn_exit_code().unwrap_or(126), e.to_string()),
        ExecError::Client(e) => e.into(),
        ExecError::Io(e) => e.into(),
    })?;
    match res {
        ExecResult::Ran(o) => {
            // The handle goes to stderr only: stdout belongs to the command.
            if !a.quiet {
                eprintln!("sesa: grant {}", o.grant_id);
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
                println!("approve with `sesa approve` or `sesa decide {request_id} --approve`");
            }
            Ok(EXIT_PENDING)
        }
        ExecResult::GrantRejected { code, reason } => Err(rejected(code, &reason)),
        ExecResult::Denied { reason } => Err(CliError::new(
            EXIT_DENIED,
            format!("access denied: {reason}"),
        )),
    }
}

pub fn render_values(values: &[(String, SecretValue)], format: GetFormat) -> Res<String> {
    Ok(match format {
        GetFormat::Env => values
            .iter()
            .map(|(k, v)| format!("{k}={}\n", sh_quote(v.expose())))
            .collect(),
        GetFormat::Dotenv => values
            .iter()
            .map(|(k, v)| format!("{k}={}\n", dotenv_quote(v.expose())))
            .collect(),
        GetFormat::Json => {
            let m: serde_json::Map<String, serde_json::Value> = values
                .iter()
                .map(|(k, v)| (k.clone(), serde_json::Value::String(v.expose().to_owned())))
                .collect();
            format!("{}\n", serde_json::to_string_pretty(&m)?)
        }
    })
}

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

pub async fn renew(ctx: &Ctx, t: TokenArg) -> Res<u8> {
    let c = ctx.agent(&t).await?;
    let until = c.renew().await?;
    if ctx.json {
        return print_json(&serde_json::json!({"lease_expires_at": until}));
    }
    println!("lease extended until {}", ts(until));
    Ok(EXIT_OK)
}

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
            if h.once {
                "once".into()
            } else {
                ts_opt(h.expires_at)
            },
            h.output_mode.to_string(),
            h.command_pattern.clone().unwrap_or_else(|| "-".into()),
        ]);
    }
    print!("{}", table(&rows));
    Ok(EXIT_OK)
}
