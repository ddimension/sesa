//! `sesa integrate devcontainer|compose` (ADR 0031): print the snippets that give a local
//! container access to the desktop daemon. Nothing is written: `devcontainer.json` is JSONC
//! (comments), and a merge that loses the user's comments is worse than a paste.

use super::remote::probe::BUNDLE_DIR;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::cli::{ComposeArgs, DevcontainerArgs};
use crate::ctx::{Ctx, EXIT_OK, Res};

/// Where the socket appears in the container.
pub const CONTAINER_SOCKET: &str = "/run/sesa/sesad.sock";
/// Where the static `sesa` binary appears in the container.
pub const CONTAINER_BIN: &str = "/usr/local/bin/sesa";

/// What the snippets mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Host path of what is mounted at [`CONTAINER_SOCKET`] (the socket, or with `--mount-dir`
    /// its directory).
    pub socket_host: String,
    /// The socket's directory is mounted instead of the socket.
    pub mount_dir: bool,
    /// Host path of the static `sesa` binary.
    pub bin_host: String,
    /// The binary exists and is a static executable (only checked, never required).
    pub bin_note: Option<String>,
}

/// `path` with the user's runtime and home directories replaced by `${localEnv:...}` (devcontainer)
/// or `${...}` (compose), so the snippet stays valid in a shared repository.
fn portable(path: &Path, style: Style) -> String {
    let var = |name: &str| match style {
        Style::Devcontainer => format!("${{localEnv:{name}}}"),
        Style::Compose => format!("${{{name}}}"),
    };
    for (env, name) in [("XDG_RUNTIME_DIR", "XDG_RUNTIME_DIR"), ("HOME", "HOME")] {
        if let Some(base) = std::env::var_os(env).map(PathBuf::from)
            && base.is_absolute()
            && let Ok(rest) = path.strip_prefix(&base)
        {
            return format!("{}/{}", var(name), rest.display());
        }
    }
    path.display().to_string()
}

/// Which file format the snippet is for.
#[derive(Clone, Copy)]
enum Style {
    /// `devcontainer.json`
    Devcontainer,
    /// Docker Compose
    Compose,
}

/// Host paths the snippet mounts, and notes about the binary.
fn plan(ctx: &Ctx, sesa_bin: Option<&Path>, mount_dir: bool, style: Style) -> Plan {
    let sock = &ctx.paths.socket;
    let host = if mount_dir { sock.parent().unwrap_or(sock).to_path_buf() } else { sock.clone() };
    let bin = sesa_bin.map(Path::to_path_buf).or_else(|| {
        super::remote::probe::source_candidates(None)
            .into_iter()
            .filter(|d| super::remote::probe::check_source_dir(d).is_ok())
            .map(|d| d.join("sesa"))
            .find(|f| f.is_file())
    });
    let bin_path = bin.clone().unwrap_or_else(|| {
        std::env::var_os("HOME").map_or_else(
            || PathBuf::from("/opt/sesa/bin/sesa"),
            |h| PathBuf::from(h).join(".local/share/sesa/remote").join(BUNDLE_DIR).join("sesa"),
        )
    });
    let bin_note = match std::fs::File::open(&bin_path).and_then(|mut f| {
        use std::io::Read;
        let mut b = vec![0u8; 8192];
        let n = f.read(&mut b)?;
        b.truncate(n);
        Ok(b)
    }) {
        Ok(h) => match super::gitlab_runner::is_dynamic_elf(&h) {
            Some(false) => None,
            Some(true) => Some(format!(
                "{} is dynamically linked; container images need the static build ({BUNDLE_DIR})",
                bin_path.display()
            )),
            None => Some(format!("{} is not a Linux ELF64 executable", bin_path.display())),
        },
        Err(_) => Some(format!(
            "{} does not exist; install the static sesa build (`scripts/install.sh` puts it in ~/.local/share/sesa/remote/{BUNDLE_DIR}/) or pass --sesa-bin",
            bin_path.display()
        )),
    };
    Plan {
        socket_host: portable(&host, style),
        mount_dir,
        bin_host: portable(&bin_path, style),
        bin_note,
    }
}

/// The text of `sesa integrate devcontainer`.
pub fn devcontainer_text(p: &Plan, existing: Option<&Path>) -> String {
    let sock_mount = if p.mount_dir {
        format!("source={},target=/run/sesa,type=bind,readonly", p.socket_host)
    } else {
        format!("source={},target={CONTAINER_SOCKET},type=bind,readonly", p.socket_host)
    };
    let where_ = match existing {
        Some(f) => format!("Merge this into {} (comments there stay as they are):", f.display()),
        None => "Put this into .devcontainer/devcontainer.json (there is none yet):".to_owned(),
    };
    let mut o = String::new();
    o.push_str(&where_);
    let _ = write!(
        o,
        r#"

{{
  // sesa: tools and agents in this devcontainer use the sesad of your desktop.
  "mounts": [
    "{sock_mount}",
    "source={bin},target={CONTAINER_BIN},type=bind,readonly"
  ],
  "containerEnv": {{ "SESA_SOCKET": "{CONTAINER_SOCKET}" }},
  // The daemon accepts only its own uid: the container user must get your uid (Linux only).
  "updateRemoteUserUID": true
  // "remoteUser": "vscode"   // the non-root user of the image; with root inside, sesad drops the connection
}}

"#,
        bin = p.bin_host
    );
    o.push_str(
        "Use it:\n\
  - In the devcontainer terminal: `sesa run -- <command>` injects approved secrets into that command only\n    (recommended: nothing is stored in the container, the environment or the image).\n\
  - Agents: register the MCP server inside the container, e.g. `claude mcp add sesa -- sesa mcp --agent auto`\n    (any MCP client: command `sesa`, arguments `mcp --agent auto`).\n\
  - Approvals show the container (name, image, devcontainer folder) and the host path of the project;\n    you can bind a grant to the devcontainer folder, the compose service or the image.\n\
  - After a restart of sesad the single-socket mount points to the old socket: rebuild/restart the container\n    (or use --mount-dir, which mounts the whole sesa runtime directory, a wider exposure: it also holds the\n    ssh-agent and Vault API sockets when enabled).\n",
    );
    if let Some(n) = &p.bin_note {
        let _ = write!(o, "\nWarning: {n}\n");
    }
    o
}

/// The text of `sesa integrate compose`.
pub fn compose_text(p: &Plan, service: &str) -> String {
    let sock = if p.mount_dir {
        format!("{}:/run/sesa:ro", p.socket_host)
    } else {
        format!("{}:{CONTAINER_SOCKET}:ro", p.socket_host)
    };
    let mut o = String::new();
    let _ = write!(
        o,
        r#"# docker-compose.sesa.yml: give the service `{service}` access to the sesad of your desktop.
# Use it with: docker compose -f docker-compose.yml -f docker-compose.sesa.yml up
# The daemon accepts only your own uid: export it first (bash does not export UID):
#   export UID GID=$(id -g)
services:
  {service}:
    user: "${{UID}}:${{GID}}"
    environment:
      SESA_SOCKET: {CONTAINER_SOCKET}
    volumes:
      - {sock}
      - {bin}:{CONTAINER_BIN}:ro
"#,
        bin = p.bin_host
    );
    o.push_str(
        "\nRecommended: do NOT put secrets into `environment:` or an .env file. Two ways to get them in per command:\n\
  - from inside the container: `docker compose exec {service} sesa run -- <command>` (the secret exists only in that command)\n\
  - from the host: `sesa run -- docker compose run --rm {service} <command>` injects into the `docker compose` process;\n    the variables reach the container only if the service lists them (`environment: [DB_PASS]` without a value).\n\
Rootless podman: `podman compose` / `podman run --userns=keep-id --user $(id -u):$(id -g)` keeps your uid.\n\
After a restart of sesad restart the container (the single-socket mount points to the old socket), or use --mount-dir.\n"
            .replace("{service}", service)
            .as_str(),
    );
    if let Some(n) = &p.bin_note {
        let _ = write!(o, "\nWarning: {n}\n");
    }
    o
}

/// `sesa integrate devcontainer`: prints a snippet, writes nothing.
#[expect(clippy::unnecessary_wraps, reason = "same signature as the other command handlers")]
pub fn devcontainer(ctx: &Ctx, a: &DevcontainerArgs) -> Res<u8> {
    let p = plan(ctx, a.sesa_bin.as_deref(), a.mount_dir, Style::Devcontainer);
    let existing =
        [a.dir.join(".devcontainer/devcontainer.json"), a.dir.join(".devcontainer.json")]
            .into_iter()
            .find(|f| f.is_file());
    print!("{}", devcontainer_text(&p, existing.as_deref()));
    Ok(EXIT_OK)
}

/// `sesa integrate compose`: prints an override file, writes nothing.
#[expect(clippy::unnecessary_wraps, reason = "same signature as the other command handlers")]
pub fn compose(ctx: &Ctx, a: &ComposeArgs) -> Res<u8> {
    let p = plan(ctx, a.sesa_bin.as_deref(), a.mount_dir, Style::Compose);
    print!("{}", compose_text(&p, a.service.as_deref().unwrap_or("app")));
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> Plan {
        Plan {
            socket_host: "${localEnv:XDG_RUNTIME_DIR}/sesa/sesad.sock".into(),
            mount_dir: false,
            bin_host: "${localEnv:HOME}/.local/share/sesa/remote/linux-x86_64-musl/sesa".into(),
            bin_note: None,
        }
    }

    #[test]
    fn devcontainer_snippet_has_the_pieces() {
        let s = devcontainer_text(&plan(), None);
        for want in [
            "source=${localEnv:XDG_RUNTIME_DIR}/sesa/sesad.sock,target=/run/sesa/sesad.sock,type=bind,readonly",
            "target=/usr/local/bin/sesa,type=bind,readonly",
            "\"SESA_SOCKET\": \"/run/sesa/sesad.sock\"",
            "\"updateRemoteUserUID\": true",
            "sesa mcp --agent auto",
            "sesa run --",
        ] {
            assert!(s.contains(want), "{want}\n{s}");
        }
        let with_file =
            devcontainer_text(&plan(), Some(Path::new(".devcontainer/devcontainer.json")));
        assert!(with_file.contains("Merge this into .devcontainer/devcontainer.json"));
        let mut d = plan();
        d.mount_dir = true;
        d.socket_host = "${localEnv:XDG_RUNTIME_DIR}/sesa".into();
        assert!(devcontainer_text(&d, None).contains("target=/run/sesa,type=bind,readonly"));
    }

    #[test]
    fn compose_snippet_recommends_per_command_injection() {
        let s = compose_text(&plan_compose(), "web");
        assert!(s.contains("  web:\n    user: \"${UID}:${GID}\""), "{s}");
        assert!(s.contains("SESA_SOCKET: /run/sesa/sesad.sock"));
        assert!(s.contains("sesa/sesad.sock:/run/sesa/sesad.sock:ro"));
        assert!(s.contains("sesa run -- docker compose run --rm web"));
        assert!(s.contains("do NOT put secrets into `environment:`"));
        assert!(s.contains("docker compose exec web sesa run --"));
    }

    fn plan_compose() -> Plan {
        Plan {
            socket_host: "${XDG_RUNTIME_DIR}/sesa/sesad.sock".into(),
            bin_host: "${HOME}/.local/share/sesa/remote/linux-x86_64-musl/sesa".into(),
            ..plan()
        }
    }

    #[test]
    fn paths_become_portable() {
        // SAFETY of the environment: the test only reads variables set by the harness.
        if let Some(h) = std::env::var_os("HOME") {
            let p = Path::new(&h).join(".local/x");
            assert_eq!(portable(&p, Style::Devcontainer), "${localEnv:HOME}/.local/x");
            assert_eq!(portable(&p, Style::Compose), "${HOME}/.local/x");
        }
        assert_eq!(portable(Path::new("/opt/sesa/sesa"), Style::Compose), "/opt/sesa/sesa");
    }
}
