//! `sesa doctor [--hub NAME | --all-hubs] [--json]`: the checks live in `sesa_client::doctor`.

use sesa_client::doctor::{self, Check, Opts, Status};

use super::print_json;
use crate::ctx::{Ctx, EXIT_ERROR, EXIT_OK, Res};

pub async fn run(ctx: &Ctx, all_hubs: bool) -> Res<u8> {
    let mut opts = Opts::new(ctx.paths.clone());
    opts.hub = ctx.hub.clone();
    opts.all_hubs = all_hubs;
    let checks = doctor::run(opts).await;
    let passed = doctor::passed(&checks);
    if ctx.json {
        print_json(&serde_json::json!({ "passed": passed, "checks": checks }))?;
    } else {
        print!(
            "{}",
            render(
                &checks,
                console::Term::stdout().features().colors_supported()
            )
        );
    }
    Ok(if passed { EXIT_OK } else { EXIT_ERROR })
}

fn label(s: Status, color: bool) -> String {
    let text = format!("{:<4}", s.as_str());
    if !color {
        return format!("[{text}]");
    }
    let st = console::style(text);
    let st = match s {
        Status::Ok => st.green(),
        Status::Info => st.cyan(),
        Status::Warn => st.yellow(),
        Status::Fail => st.red().bold(),
    };
    format!("[{st}]")
}

/// One line per check, then the facts and the fix indented below it.
pub(crate) fn render(checks: &[Check], color: bool) -> String {
    let mut out = String::new();
    for c in checks {
        out.push_str(&format!(
            "{} {:<22} {}\n",
            label(c.status, color),
            c.id,
            c.title
        ));
        for l in c.detail.lines() {
            out.push_str(&format!("       {l}\n"));
        }
        if let Some(f) = &c.fix
            && c.status != Status::Ok
        {
            out.push_str(&format!("       -> {f}\n"));
        }
    }
    let n = |s: Status| checks.iter().filter(|c| c.status == s).count();
    out.push_str(&format!(
        "\n{} ok, {} info, {} warn, {} fail\n",
        n(Status::Ok),
        n(Status::Info),
        n(Status::Warn),
        n(Status::Fail)
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_lines_details_and_summary() {
        let v = vec![
            Check::ok("bin.sesa", "fine"),
            Check::warn("daemon.version", "old")
                .detail("a\nb")
                .fix("restart"),
            Check::fail("daemon.exe", "gone").fix("restart sesad"),
        ];
        let t = render(&v, false);
        assert!(t.contains("[ok  ] bin.sesa"));
        assert!(t.contains("[warn] daemon.version"));
        assert!(t.contains("       a\n       b\n       -> restart\n"));
        assert!(t.contains("1 ok, 0 info, 1 warn, 1 fail"));
    }
}
