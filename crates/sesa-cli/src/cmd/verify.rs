//! `sesa verify`: compare a candidate with a stored field without revealing it (ADR 0019).

use sesa_client::exec::ExecCommand;
use sesa_client::proto::{VerifyResult, VerifySource};
use sesa_client::verify::{Candidate, CommandCandidate, Extract};
use sesa_client::{VerifyOutcome, VerifyParams};
use sesa_core::ids::GrantId;
use tokio::io::AsyncReadExt;

use super::print_json;
use crate::cli::VerifyArgs;
use crate::ctx::{CliError, Ctx, EXIT_DENIED, EXIT_NO_MATCH, EXIT_OK, EXIT_PENDING, Res};

pub async fn run(ctx: &Ctx, a: VerifyArgs) -> Res<u8> {
    let extract = Extract::parse(&a.extract).map_err(CliError::err)?;
    let field = a.field.trim().to_owned();
    let attachment = field.starts_with("attachment:") || field.starts_with("attachment#");
    let grant = a
        .grant
        .as_deref()
        .map(|g| g.trim().parse::<GrantId>())
        .transpose()
        .map_err(|_| CliError::err("--grant must be a grant id"))?;
    if a.item.is_none() && grant.is_none() {
        return Err(CliError::err("give --item (or --grant) to compare with"));
    }
    if !a.candidate_command && !a.command.is_empty() {
        return Err(CliError::err(
            "a command after `--` needs --candidate-command",
        ));
    }
    let c = ctx.agent(&a.token).await?;
    let wait = !a.no_wait;
    let candidate: Candidate = if let Some(p) = &a.candidate_file {
        let root = project_root()?;
        let rel = relative_to_root(&root, p).ok_or_else(|| {
            CliError::err(format!(
                "--candidate-file {}: the file is outside the project directory {}",
                p.display(),
                root.display()
            ))
        })?;
        sesa_client::verify::from_project_file(&root, &rel, &extract, attachment)
            .map_err(|e| CliError::err(format!("--candidate-file {}: {e}", p.display())))?
    } else if a.candidate_stdin {
        let mut buf = Vec::new();
        tokio::io::stdin()
            .take(sesa_client::verify::MAX_EXTRACT_SOURCE_BYTES + 1)
            .read_to_end(&mut buf)
            .await?;
        if buf.len() as u64 > sesa_client::verify::MAX_EXTRACT_SOURCE_BYTES {
            return Err(CliError::err("the input on stdin is too large"));
        }
        if attachment {
            use base64::Engine as _;
            Candidate {
                value: sesa_client::SecretValue::new(
                    base64::engine::general_purpose::STANDARD.encode(&buf),
                ),
                binary: true,
                source: VerifySource::Stdin,
            }
        } else {
            let text = String::from_utf8(buf)
                .map_err(|_| CliError::err("the input on stdin is not valid UTF-8 text"))?;
            sesa_client::verify::from_text(&text, &extract, VerifySource::Stdin)
                .map_err(CliError::err)?
        }
    } else {
        if a.command.is_empty() {
            return Err(CliError::err(
                "--candidate-command needs a command after `--`",
            ));
        }
        match sesa_client::verify::from_command(
            &c,
            &ExecCommand::Argv(a.command.clone()),
            std::env::current_dir().ok(),
            &a.reason,
            &extract,
            attachment,
            wait,
            sesa_client::shell::from_config(&ctx.paths),
        )
        .await
        .map_err(|e| CliError::err(format!("--candidate-command: {e}")))?
        {
            CommandCandidate::Ready(c) => c,
            CommandCandidate::Pending { request_id } => return pending(ctx, request_id),
            CommandCandidate::Denied { reason } => return Err(denied(&reason)),
        }
    };
    let params = VerifyParams {
        item: a.item,
        grant,
        field,
        candidate: candidate.value,
        binary: candidate.binary,
        source: candidate.source,
        reason: a.reason,
        wait,
    };
    let out = if wait {
        c.verify_blocking(params).await?
    } else {
        c.verify(params).await?
    };
    match out {
        VerifyOutcome::Verified {
            result,
            grant_id,
            item_name,
            secret_id,
        } => {
            if ctx.json {
                print_json(&serde_json::json!({
                    "result": result.as_str(),
                    "grant_id": grant_id,
                    "secret_id": secret_id,
                    "item": item_name,
                }))?;
            } else {
                println!("{}", result.as_str());
                if let Some(s) = &secret_id {
                    eprintln!("remember: secret_id {s}");
                }
            }
            Ok(if result == VerifyResult::Match {
                EXIT_OK
            } else {
                EXIT_NO_MATCH
            })
        }
        VerifyOutcome::Pending { request_id } => pending(ctx, request_id),
        VerifyOutcome::Denied { reason } => Err(denied(&reason)),
    }
}

fn pending(ctx: &Ctx, request_id: sesa_core::ids::RequestId) -> Res<u8> {
    if ctx.json {
        print_json(&serde_json::json!({"status": "pending", "request_id": request_id}))?;
    } else {
        println!("pending approval: request {request_id}");
        println!("approve with `sesa approve` or `sesa decide {request_id} --approve`");
    }
    Ok(EXIT_PENDING)
}

fn denied(reason: &str) -> CliError {
    CliError::new(EXIT_DENIED, format!("denied: {reason}"))
}

/// The agent's project root: `SESA_PROJECT`, else the git root of the working directory
/// (same detection as `sesa mcp --agent auto`); `$HOME` and `/` are refused.
fn project_root() -> Res<std::path::PathBuf> {
    use sesa_client::project::{self, RootInputs};
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    project::detect_root(&RootInputs {
        explicit: env(project::ENV_PROJECT).map(std::path::PathBuf::from),
        own_cwd: std::env::current_dir().ok(),
        home: crate::ctx::home_dir_from(env),
        ..Default::default()
    })
    .map(|d| d.root)
    .map_err(|e| CliError::err(format!("--candidate-file needs a project directory: {e}")))
}

/// `path` (relative to the working directory or absolute) as a path relative to `root`;
/// `None` when it lies outside. Symlinks and `..` are checked again by the reader.
fn relative_to_root(root: &std::path::Path, path: &std::path::Path) -> Option<String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let abs = sesa_platform::fs::canonicalize(&abs).unwrap_or(abs);
    let rel = abs.strip_prefix(root).ok()?;
    if rel
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    Some(rel.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outside_paths_are_refused() {
        let t = tempfile::tempdir().unwrap();
        let base = sesa_platform::fs::canonicalize(t.path()).unwrap();
        let root = base.join("proj");
        std::fs::create_dir_all(root.join("a")).unwrap();
        assert_eq!(
            relative_to_root(&root, &root.join("a").join(".env")),
            Some(std::path::Path::new("a").join(".env").display().to_string())
        );
        assert!(relative_to_root(&root, &base.join("passwd")).is_none());
        assert!(relative_to_root(&root, &root.join("..").join("x")).is_none());
    }
}
