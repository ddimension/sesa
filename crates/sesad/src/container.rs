//! Callers in local containers (ADR 0031): detection through the cgroup of the peer process,
//! details through the container CLI the user already has, path translation, and the audit of
//! connections that fail the same-uid rule.
//!
//! The daemon never talks to the runtime socket and never needs it: `docker inspect` /
//! `podman inspect` run as the daemon's own user with a short timeout. Everything the CLI
//! reports is metadata chosen by whoever started the container (the same user): it scopes grants,
//! it is not a security boundary against that user.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Deserialize;
use sesa_core::config::{ContainerInspect, ContainersConfig};
use sesa_core::container::{
    ContainerInfo, ContainerMount, ContainerRuntime, container_from_cgroup_text,
};
use sesa_core::model::{AuditKind, CallerContext};
use sesa_ipc::peer::PeerCred;
use tokio::io::AsyncReadExt;

use crate::Inner;

/// How long the container CLI may take.
pub const INSPECT_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a successful inspect is reused.
pub const CACHE_TTL: Duration = Duration::from_secs(300);
/// How long a failed inspect is remembered (the CLI may just be starting up).
pub const NEGATIVE_TTL: Duration = Duration::from_secs(30);
/// Entries kept in the cache.
pub const CACHE_MAX: usize = 256;
/// Output of the CLI that is read at most (mounts and labels of one container).
const MAX_OUTPUT: usize = 256 * 1024;
/// Same-uid rejections of one container are audited at most this often.
const UID_AUDIT_EVERY: Duration = Duration::from_secs(60);

/// Details of a container that the CLI reported.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Details {
    /// Container name.
    pub name: Option<String>,
    /// Image reference.
    pub image: Option<String>,
    /// Image id.
    pub image_id: Option<String>,
    /// Compose project label.
    pub compose_project: Option<String>,
    /// Compose service label.
    pub compose_service: Option<String>,
    /// Host folder of the devcontainer.
    pub devcontainer_folder: Option<String>,
    /// Mounts, for path translation.
    pub mounts: Vec<ContainerMount>,
}

/// Container detection and inspect cache of a daemon.
pub struct Containers {
    /// Where `<pid>/cgroup` is read (`/proc`; a directory with fake entries in tests).
    pub(crate) proc_root: PathBuf,
    /// Inspect result by container id with the time of the lookup; `None` is a cached miss.
    cache: Mutex<HashMap<String, (Instant, Option<Details>)>>,
    /// Last audited uid rejection per container.
    uid_audited: Mutex<HashMap<String, Instant>>,
}

impl std::fmt::Debug for Containers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Containers").field("proc_root", &self.proc_root).finish_non_exhaustive()
    }
}

impl Containers {
    /// Containers with an empty cache; `proc_root` is normally `/proc`.
    #[must_use]
    pub fn new(proc_root: PathBuf) -> Self {
        Self {
            proc_root,
            cache: Mutex::new(HashMap::new()),
            uid_audited: Mutex::new(HashMap::new()),
        }
    }

    /// Runtime and id of the container the process runs in, if its cgroup path says so.
    pub fn detect(&self, pid: u32) -> Option<(ContainerRuntime, String)> {
        if pid == 0 {
            return None;
        }
        let text =
            std::fs::read_to_string(self.proc_root.join(pid.to_string()).join("cgroup")).ok()?;
        container_from_cgroup_text(&text)
    }

    /// The container info of `(runtime, id)`: id and runtime, plus the CLI's details unless
    /// inspect is off or fails.
    pub async fn info(
        &self,
        cfg: &ContainersConfig,
        rt: ContainerRuntime,
        id: &str,
    ) -> ContainerInfo {
        let mut info = ContainerInfo::bare(id, rt);
        if cfg.inspect == ContainerInspect::Off {
            return info;
        }
        let Some(cli) = cli_for(cfg, rt) else {
            return info;
        };
        let key = format!("{rt}:{id}");
        let cached = {
            let c = self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            c.get(&key).and_then(|(at, d)| {
                let ttl = if d.is_some() { CACHE_TTL } else { NEGATIVE_TTL };
                (at.elapsed() < ttl).then(|| d.clone())
            })
        };
        let details = if let Some(d) = cached {
            d
        } else {
            let d = inspect(&cli, id).await;
            if d.is_none() {
                tracing::debug!(container = id, "container inspect failed or timed out");
            }
            self.remember(key, d.clone());
            d
        };
        if let Some(d) = details {
            info.inspected = true;
            info.name = d.name;
            info.image = d.image;
            info.image_id = d.image_id;
            info.compose_project = d.compose_project;
            info.compose_service = d.compose_service;
            info.devcontainer_folder = d.devcontainer_folder;
            info.mounts = d.mounts;
        }
        info
    }

    /// Caches a result, evicting expired entries when full.
    fn remember(&self, key: String, d: Option<Details>) {
        let mut c = self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if c.len() >= CACHE_MAX && !c.contains_key(&key) {
            c.retain(|_, (at, v)| {
                at.elapsed() < if v.is_some() { CACHE_TTL } else { NEGATIVE_TTL }
            });
            if c.len() >= CACHE_MAX
                && let Some(oldest) =
                    c.iter().min_by_key(|(_, (at, _))| *at).map(|(k, _)| k.clone())
            {
                c.remove(&oldest);
            }
        }
        c.insert(key, (Instant::now(), d));
    }

    /// True if a uid rejection of container `id` should be audited now (once a minute each).
    fn should_audit_uid(&self, id: &str) -> bool {
        let mut m = self.uid_audited.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if m.len() > CACHE_MAX {
            m.retain(|_, at| at.elapsed() < UID_AUDIT_EVERY);
        }
        match m.get(id) {
            Some(at) if at.elapsed() < UID_AUDIT_EVERY => false,
            _ => {
                m.insert(id.to_owned(), Instant::now());
                true
            }
        }
    }
}

/// The CLI to run for a container of `rt`: the configured one, else the runtime's own name from
/// `PATH`. Runtimes without a user CLI (containerd, CRI-O, unknown) have none.
fn cli_for(cfg: &ContainersConfig, rt: ContainerRuntime) -> Option<PathBuf> {
    cfg.runtime_cli.clone().or_else(|| rt.cli_name().map(PathBuf::from))
}

/// Makes `ctx` the context of a caller that may run in a container: attaches the container and
/// replaces the in-container `cwd` by the host path (none if no mount covers it) and drops the
/// in-container `anchor_exe`, so neither can match a host binding.
pub async fn apply(inner: &Inner, ctx: &mut CallerContext) {
    let Some((rt, id)) = inner.containers.detect(ctx.pid) else {
        return;
    };
    let cfg = inner.cfg();
    let mut info = inner.containers.info(&cfg.containers, rt, &id).await;
    info.cwd_inside = ctx.cwd.take();
    ctx.cwd = info.cwd_inside.as_deref().and_then(|c| info.translate(c));
    info.anchor_exe_inside = ctx.anchor_exe.take();
    ctx.container = Some(info);
}

/// Relay caller: the container id the relay reported (unverified; nothing is inspected).
#[must_use]
pub fn reported(id: &str) -> ContainerInfo {
    let mut c =
        ContainerInfo::bare(id.chars().take(12).collect::<String>(), ContainerRuntime::Unknown);
    c.reported = true;
    c
}

impl Inner {
    /// A connection with another uid than the daemon's was dropped. If it comes from a
    /// container, say why (log and audit, no values), because the client only sees a closed
    /// connection.
    pub(crate) fn reject_other_uid(&self, peer: &PeerCred, listener: &str) {
        if let Some((rt, id)) = self.containers.detect(peer.pid) {
            tracing::warn!(
                container = %id, uid = peer.uid, own_uid = self.own_uid,
                "{listener}: rejecting a connection from container {id} ({rt}): its process runs as uid {} but the daemon as uid {}; run the container with --user $(id -u):$(id -g) (podman rootless: --userns=keep-id, devcontainer: updateRemoteUserUID)",
                peer.uid, self.own_uid
            );
            if self.containers.should_audit_uid(&id) {
                let mut ev = self.ev(AuditKind::ContainerUidRejected);
                ev.detail = Some(format!(
                    "{listener}: container {id} ({rt}), uid {} but the daemon runs as {}; start the container with the daemon's uid (docker run --user $(id -u):$(id -g), podman --userns=keep-id, devcontainer updateRemoteUserUID)",
                    peer.uid, self.own_uid
                ));
                self.audit.record(ev);
            }
        } else {
            tracing::warn!(
                uid = peer.uid,
                "{listener}: rejecting a connection from a different uid"
            );
        }
    }
}

// ---- the container CLI ----

/// The parts of a container runtime's inspect answer that are used.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Inspect {
    /// Container name with leading slash.
    #[serde(rename = "Name")]
    name: Option<String>,
    /// Image id (docker: `sha256:...`, podman: the bare hex id).
    #[serde(rename = "Image")]
    image: Option<String>,
    /// Creation settings.
    #[serde(rename = "Config")]
    config: InspectConfig,
    /// Mounts.
    #[serde(rename = "Mounts")]
    mounts: Vec<InspectMount>,
}

/// `Config` object of inspect.
#[derive(Deserialize, Default)]
#[serde(default)]
struct InspectConfig {
    /// Image reference as given.
    #[serde(rename = "Image")]
    image: Option<String>,
    /// Container labels.
    #[serde(rename = "Labels")]
    labels: Option<HashMap<String, String>>,
}

/// One entry of `Mounts`.
#[derive(Deserialize, Default)]
#[serde(default)]
struct InspectMount {
    /// Mount type, such as `bind`.
    #[serde(rename = "Type")]
    kind: Option<String>,
    /// Host path.
    #[serde(rename = "Source")]
    source: Option<String>,
    /// Path in the container.
    #[serde(rename = "Destination")]
    destination: Option<String>,
}

/// The fields the daemon needs, selected by the CLI itself so the environment variables of the
/// container (which may hold secrets) are never even printed.
const FORMAT: &str = r#"{"Name":{{json .Name}},"Image":{{json .Image}},"Config":{"Image":{{json .Config.Image}},"Labels":{{json .Config.Labels}}},"Mounts":{{json .Mounts}}}"#;

/// A container label without control characters, cut to 256 characters; `None` if empty.
#[expect(clippy::ref_option, reason = "private helper; the callers hold an `Option`")]
fn label(labels: &Option<HashMap<String, String>>, key: &str) -> Option<String> {
    labels
        .as_ref()
        .and_then(|l| l.get(key))
        .map(|v| v.chars().filter(|c| !c.is_control()).take(256).collect::<String>())
        .filter(|v| !v.is_empty())
}

/// Strips control characters and truncates to `max` characters.
fn clean(v: Option<String>, max: usize) -> Option<String> {
    v.map(|s| s.chars().filter(|c| !c.is_control()).take(max).collect::<String>())
        .filter(|s| !s.is_empty())
}

/// Parses the JSON of `inspect` (one object, or the array the CLI prints without `--format`).
#[must_use]
pub fn parse_inspect(out: &[u8]) -> Option<Details> {
    let v: serde_json::Value = serde_json::from_slice(out).ok()?;
    let one = match v {
        serde_json::Value::Array(mut a) if !a.is_empty() => a.swap_remove(0),
        o @ serde_json::Value::Object(_) => o,
        _ => return None,
    };
    let i: Inspect = serde_json::from_value(one).ok()?;
    let image_id = clean(i.image, 80).map(|d| {
        if d.len() == 64 && d.chars().all(|c| c.is_ascii_hexdigit()) {
            format!("sha256:{d}")
        } else {
            d
        }
    });
    Some(Details {
        name: clean(i.name, 128).map(|n| n.trim_start_matches('/').to_owned()),
        image: clean(i.config.image, 256),
        image_id,
        compose_project: label(&i.config.labels, "com.docker.compose.project"),
        compose_service: label(&i.config.labels, "com.docker.compose.service"),
        devcontainer_folder: label(&i.config.labels, "devcontainer.local_folder"),
        mounts: i
            .mounts
            .into_iter()
            .filter(|m| m.kind.as_deref() == Some("bind"))
            .filter_map(|m| {
                let (s, d) = (PathBuf::from(m.source?), PathBuf::from(m.destination?));
                (s.is_absolute() && d.is_absolute())
                    .then_some(ContainerMount { source: s, destination: d })
            })
            .take(128)
            .collect(),
    })
}

/// Runs `<cli> inspect --type container --format ... <id>` with a timeout. `None` if the CLI is
/// missing, fails, times out or prints something else.
async fn inspect(cli: &Path, id: &str) -> Option<Details> {
    let mut cmd = tokio::process::Command::new(cli);
    crate::os::no_window(&mut cmd);
    cmd.args(["inspect", "--type", "container", "--format", FORMAT, id])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let mut child = sesa_platform::process::spawning(|| cmd.spawn()).ok()?;
    let mut stdout = child.stdout.take()?;
    let run = async {
        let mut buf = Vec::new();
        (&mut stdout).take(MAX_OUTPUT as u64 + 1).read_to_end(&mut buf).await.ok()?;
        let status = child.wait().await.ok()?;
        (status.success() && buf.len() <= MAX_OUTPUT).then_some(buf)
    };
    let out = tokio::time::timeout(INSPECT_TIMEOUT, run).await.ok()??;
    parse_inspect(&out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOCKER: &str = r#"[{"Id":"0123456789abcdef","Name":"/shop-web-1","Image":"sha256:aabbccdd00112233445566778899aabbccddeeff00112233445566778899aabb",
      "Config":{"Image":"ghcr.io/acme/app:1.2","Env":["TOKEN=must-not-be-read"],"Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"web","devcontainer.local_folder":"/home/u/projects/shop"}},
      "Mounts":[{"Type":"bind","Source":"/home/u/projects/shop","Destination":"/workspaces/shop","RW":true},{"Type":"volume","Source":"/var/lib/docker/volumes/x/_data","Destination":"/data"},{"Type":"bind","Source":"relative","Destination":"/x"}]}]"#;

    #[test]
    fn parses_docker_inspect() {
        let d = parse_inspect(DOCKER.as_bytes()).unwrap();
        assert_eq!(d.name.as_deref(), Some("shop-web-1"));
        assert_eq!(d.image.as_deref(), Some("ghcr.io/acme/app:1.2"));
        assert!(d.image_id.as_deref().unwrap().starts_with("sha256:aabb"));
        assert_eq!(d.compose_project.as_deref(), Some("shop"));
        assert_eq!(d.compose_service.as_deref(), Some("web"));
        assert_eq!(d.devcontainer_folder.as_deref(), Some("/home/u/projects/shop"));
        // bind mounts with absolute paths only (Linux paths: not absolute on Windows, where
        // containers are not detected anyway)
        #[cfg(unix)]
        assert_eq!(
            d.mounts,
            vec![ContainerMount {
                source: "/home/u/projects/shop".into(),
                destination: "/workspaces/shop".into()
            }]
        );
    }

    #[test]
    fn parses_the_selected_format_and_podman_ids() {
        let id = "a".repeat(64);
        let j = format!(
            r#"{{"Name":"web","Image":"{id}","Config":{{"Image":"docker.io/library/nginx:latest","Labels":null}},"Mounts":[]}}"#
        );
        let d = parse_inspect(j.as_bytes()).unwrap();
        assert_eq!(d.image_id, Some(format!("sha256:{id}")));
        assert_eq!(d.name.as_deref(), Some("web"));
        assert!(d.compose_service.is_none() && d.mounts.is_empty());
        assert!(parse_inspect(b"not json").is_none());
        assert!(parse_inspect(b"[]").is_none());
        assert!(parse_inspect(b"3").is_none());
    }

    #[test]
    fn detection_reads_the_cgroup_of_the_process() {
        let dir = tempfile::tempdir().unwrap();
        let id = "0123456789abcdef".repeat(4);
        std::fs::create_dir_all(dir.path().join("42")).unwrap();
        std::fs::write(
            dir.path().join("42/cgroup"),
            format!("0::/system.slice/docker-{id}.scope\n"),
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("43")).unwrap();
        std::fs::write(dir.path().join("43/cgroup"), "0::/user.slice/session-1.scope\n").unwrap();
        let c = Containers::new(dir.path().to_owned());
        assert_eq!(c.detect(42), Some((ContainerRuntime::Docker, "0123456789ab".to_owned())));
        assert_eq!(c.detect(43), None);
        assert_eq!(c.detect(44), None);
        assert_eq!(c.detect(0), None);
    }

    #[test]
    fn cache_is_bounded_and_uid_audit_is_rate_limited() {
        let c = Containers::new("/nonexistent".into());
        for i in 0..CACHE_MAX + 20 {
            c.remember(format!("docker:{i}"), None);
        }
        assert!(c.cache.lock().unwrap().len() <= CACHE_MAX);
        assert!(c.should_audit_uid("aaa"));
        assert!(!c.should_audit_uid("aaa"));
        assert!(c.should_audit_uid("bbb"));
    }

    #[test]
    fn cli_choice() {
        let mut cfg = ContainersConfig::default();
        assert_eq!(cli_for(&cfg, ContainerRuntime::Docker), Some("docker".into()));
        assert_eq!(cli_for(&cfg, ContainerRuntime::Podman), Some("podman".into()));
        assert_eq!(cli_for(&cfg, ContainerRuntime::Crio), None);
        assert_eq!(cli_for(&cfg, ContainerRuntime::Unknown), None);
        cfg.runtime_cli = Some("/opt/bin/docker".into());
        assert_eq!(cli_for(&cfg, ContainerRuntime::Crio), Some("/opt/bin/docker".into()));
    }
}
