//! `sesa oidc issuers|test` (ADR 0029): inspect the trusted OIDC issuers and check what a token
//! means, without creating anything. Neither command prints a token.

use std::io::Read as _;

use sesa_client::proto::{Request, Response, SecretValue};

use super::approve::clean;
use super::print_json;
use crate::cli::OidcCmd;
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::{table, ts};

pub async fn run(ctx: &Ctx, cmd: OidcCmd) -> Res<u8> {
    match cmd {
        OidcCmd::Issuers => issuers(ctx).await,
        OidcCmd::Test {
            issuer,
            token_file,
            token_env,
        } => test(ctx, issuer, token_file, token_env).await,
    }
}

async fn issuers(ctx: &Ctx) -> Res<u8> {
    let c = ctx.approver().await?;
    let Response::OidcIssuers {
        issuers,
        max_grant_secs,
    } = c.call(Request::OidcIssuers).await?
    else {
        return Err(CliError::err("unexpected answer"));
    };
    if ctx.json {
        return print_json(&serde_json::json!({
            "max_grant_secs": max_grant_secs,
            "issuers": issuers,
        }));
    }
    if issuers.is_empty() {
        println!("no OIDC issuer is configured (add an [[oidc.issuer]] entry to config.toml)");
        return Ok(EXIT_OK);
    }
    let mut rows = vec![vec![
        "NAME".into(),
        "ISSUER".into(),
        "AUDIENCES".into(),
        "ALGS".into(),
        "KEYS".into(),
        "IDENTITY".into(),
        "AGENTS".into(),
    ]];
    for i in &issuers {
        rows.push(vec![
            i.name.clone(),
            clean(&i.issuer),
            clean(&i.audiences.join(",")),
            i.allowed_algs.join(","),
            i.jwks_url
                .as_deref()
                .map_or_else(|| "discovery".to_owned(), clean),
            i.identity
                .as_deref()
                .map_or_else(|| "{project_path} or {sub}".to_owned(), clean),
            i.agents.to_string(),
        ]);
    }
    print!("{}", table(&rows));
    println!(
        "workload grants: at most {} ([oidc] max_grant)",
        sesa_core::duration::format_secs(max_grant_secs)
    );
    Ok(EXIT_OK)
}

async fn test(
    ctx: &Ctx,
    issuer: Option<String>,
    token_file: Option<std::path::PathBuf>,
    token_env: Option<String>,
) -> Res<u8> {
    let jwt = match (token_file, token_env) {
        (Some(p), _) if p.as_os_str() == "-" => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s)?;
            s
        }
        (Some(p), _) => std::fs::read_to_string(&p)
            .map_err(|e| CliError::err(format!("cannot read {}: {e}", p.display())))?,
        (None, Some(v)) => std::env::var(&v)
            .map_err(|_| CliError::err(format!("the environment variable {v} is not set")))?,
        (None, None) => {
            return Err(CliError::err(
                "give --token-file FILE (`-` = stdin) or --token-env VAR",
            ));
        }
    };
    let jwt = jwt.trim();
    if jwt.is_empty() {
        return Err(CliError::err("the token is empty"));
    }
    let c = ctx.approver().await?;
    let r = c
        .call(Request::OidcTest {
            issuer,
            jwt: SecretValue::new(jwt),
        })
        .await?;
    let Response::OidcTested { info } = r else {
        return Err(CliError::err(format!(
            "unexpected answer: {}",
            r.type_name()
        )));
    };
    if ctx.json {
        return print_json(&*info);
    }
    println!("token is valid for issuer {}", clean(&info.issuer));
    println!("  subject:   {}", clean(&info.subject));
    println!("  identity:  {}", clean(&info.identity));
    println!("  agent:     {}", clean(&info.agent_name));
    println!("  expires:   {}", ts(info.expires_at));
    match info.agent {
        Some(a) => println!("  paired as: {a}"),
        None => println!("  paired as: (not yet: the first request asks for an approval)"),
    }
    println!("  claims:");
    let width = info.claims.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    for (k, v) in &info.claims {
        println!("    {:width$}  {}", clean(k), clean(v));
    }
    if !info.proposed.is_empty() {
        println!(
            "  proposed constraints: {}",
            clean(&info.proposed.join("; "))
        );
    }
    Ok(EXIT_OK)
}
