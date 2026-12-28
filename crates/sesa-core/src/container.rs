//! Containers as callers (ADR 0031): what the daemon knows about the container a local caller
//! runs in, the translation of in-container paths to host paths, and the container binding of
//! grants and agents.
//!
//! The container id and runtime come from the kernel (`/proc/<pid>/cgroup`). Everything else
//! (name, image, compose labels, mounts) comes from the container CLI of the same user
//! (`docker inspect`): it is convenience and scoping, not a security boundary against that user
//! (anyone who can start a container can choose its image name and labels).

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::glob_match;

/// Container runtime, as far as the cgroup path of the process tells.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerRuntime {
    /// Docker Engine.
    Docker,
    /// Podman.
    Podman,
    /// containerd.
    Containerd,
    /// CRI-O.
    Crio,
    /// Container of an unrecognized runtime.
    #[default]
    Unknown,
}

impl ContainerRuntime {
    /// The lower-case runtime name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::Containerd => "containerd",
            Self::Crio => "crio",
            Self::Unknown => "unknown",
        }
    }

    /// The container CLI that can inspect containers of this runtime (`docker`, `podman`);
    /// `None` for runtimes without a user CLI (containerd, CRI-O, unknown).
    #[must_use]
    pub const fn cli_name(self) -> Option<&'static str> {
        match self {
            Self::Docker => Some("docker"),
            Self::Podman => Some("podman"),
            _ => None,
        }
    }
}

impl fmt::Display for ContainerRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A bind mount of a container (host path to path inside the container). Used to translate
/// paths, never shown in full.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerMount {
    /// Path on the host.
    pub source: PathBuf,
    /// Path inside the container.
    pub destination: PathBuf,
}

/// The container a caller runs in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerInfo {
    /// First 12 hex characters of the container id.
    pub id: String,
    /// Runtime taken from the cgroup path.
    pub runtime: ContainerRuntime,
    /// True if the details below come from the container CLI. False: id and runtime only
    /// ("details unavailable": inspect is off, failed or the runtime has no CLI).
    #[serde(default)]
    pub inspected: bool,
    /// True if a relay reported the container (remote caller): unverified like all relay data,
    /// and only the id is known.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reported: bool,
    /// Container name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Image reference as configured, e.g. `ghcr.io/x/y:1.2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Image digest (`sha256:...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    /// Compose project label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_project: Option<String>,
    /// Compose service label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_service: Option<String>,
    /// Label `devcontainer.local_folder`: the project folder on the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devcontainer_folder: Option<String>,
    /// Bind mounts (host source, container destination).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<ContainerMount>,
    /// Working directory of the caller as seen inside the container (the original of
    /// `CallerContext::cwd`, which holds the host path or nothing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd_inside: Option<PathBuf>,
    /// Anchor executable inside the container (the original of the cleared
    /// `CallerContext::anchor_exe`): it never matches a host binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_exe_inside: Option<PathBuf>,
}

impl ContainerInfo {
    /// Id and runtime only.
    pub fn bare(id: impl Into<String>, runtime: ContainerRuntime) -> Self {
        Self { id: id.into(), runtime, ..Self::default() }
    }

    /// Host path of `p` (a path inside the container) through the bind mount with the longest
    /// matching destination. `None` if no mount covers it: the path exists only inside the
    /// container and must not be compared with host paths.
    #[cfg(not(windows))]
    #[must_use]
    pub fn translate(&self, p: &Path) -> Option<PathBuf> {
        if !p.is_absolute() {
            return None;
        }
        let m = self
            .mounts
            .iter()
            .filter(|m| m.destination.is_absolute() && m.source.is_absolute())
            .filter(|m| p.starts_with(&m.destination))
            .max_by_key(|m| m.destination.components().count())?;
        let rest = p.strip_prefix(&m.destination).ok()?;
        // `..` must not climb out of the mounted directory.
        if rest.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
            return None;
        }
        if rest.as_os_str().is_empty() {
            return Some(m.source.clone());
        }
        Some(m.source.join(rest))
    }

    /// Container paths are Linux paths, whatever the host of this process is: they are compared
    /// component by component on the text. The mount source is a path of the container host,
    /// either a Linux path (reported by a relay) or a Windows path (Docker Desktop).
    #[cfg(windows)]
    #[must_use]
    pub fn translate(&self, p: &Path) -> Option<PathBuf> {
        fn parts(p: &Path) -> Option<Vec<&str>> {
            let s = p.to_str()?.strip_prefix('/')?;
            Some(s.split('/').filter(|c| !c.is_empty() && *c != ".").collect())
        }
        let linux = |p: &Path| p.to_str().is_some_and(|s| s.starts_with('/'));
        let path = parts(p)?;
        let (m, depth) = self
            .mounts
            .iter()
            .filter(|m| linux(&m.source) || m.source.is_absolute())
            .filter_map(|m| {
                let d = parts(&m.destination)?;
                path.starts_with(&d).then_some((m, d.len()))
            })
            .max_by_key(|(_, depth)| *depth)?;
        let rest = &path[depth..];
        // `..` must not climb out of the mounted directory (nor may a Windows separator).
        if rest.iter().any(|c| *c == ".." || c.contains('\\')) {
            return None;
        }
        if rest.is_empty() {
            return Some(m.source.clone());
        }
        if linux(&m.source) {
            let src = m.source.to_str()?.trim_end_matches('/');
            return Some(PathBuf::from(format!("{src}/{}", rest.join("/"))));
        }
        let mut out = m.source.clone();
        out.extend(rest);
        Some(out)
    }

    /// Short single-line text for approval prompts and audit (no mounts).
    #[must_use]
    pub fn summary(&self) -> String {
        use std::fmt::Write as _;
        let mut s = format!("container {} ({})", self.id, self.runtime);
        if let Some(n) = &self.name {
            let _ = write!(s, " name={n}");
        }
        if let Some(i) = &self.image {
            let _ = write!(s, " image={i}");
        }
        if let Some(c) = &self.compose_service {
            match &self.compose_project {
                Some(p) => {
                    let _ = write!(s, " compose={p}/{c}");
                }
                None => {
                    let _ = write!(s, " compose-service={c}");
                }
            }
        }
        if let Some(d) = &self.devcontainer_folder {
            let _ = write!(s, " devcontainer={d}");
        }
        if self.reported {
            s.push_str(" [reported]");
        } else if !self.inspected {
            s.push_str(" [details unavailable]");
        }
        s
    }

    /// Image reference without the tag or digest (`ghcr.io/x/y:1.2` becomes `ghcr.io/x/y`);
    /// a registry port (`host:5000/y`) is kept.
    pub fn image_without_tag(&self) -> Option<String> {
        self.image.as_deref().and_then(strip_tag)
    }

    /// The binding offered by default to an approver: the compose service (with its project),
    /// else the devcontainer folder, else the image without its tag. `None` if nothing is
    /// known (inspect unavailable) or the container was only reported.
    #[must_use]
    pub fn suggested_binding(&self) -> Option<ContainerBinding> {
        self.compose_binding()
            .or_else(|| self.devcontainer_binding())
            .or_else(|| self.image_binding())
    }

    /// Binding to the compose service (and project) of the container.
    #[must_use]
    pub fn compose_binding(&self) -> Option<ContainerBinding> {
        self.compose_service.as_ref().map(|s| ContainerBinding {
            compose_project: self.compose_project.clone(),
            compose_service: Some(s.clone()),
            ..Default::default()
        })
    }

    /// Binding to the devcontainer folder of the container.
    #[must_use]
    pub fn devcontainer_binding(&self) -> Option<ContainerBinding> {
        self.devcontainer_folder.as_ref().map(|d| ContainerBinding {
            devcontainer_folder: Some(d.clone()),
            ..Default::default()
        })
    }

    /// Binding to the image (any tag; see [`ContainerBinding::matches`]).
    #[must_use]
    pub fn image_binding(&self) -> Option<ContainerBinding> {
        self.image_without_tag().map(|i| ContainerBinding { image: Some(i), ..Default::default() })
    }
}

/// Image reference without tag and digest, if it had either.
fn strip_tag(img: &str) -> Option<String> {
    let img = img.split('@').next().unwrap_or(img);
    let (head, last) = img.rsplit_once('/').unwrap_or(("", img));
    let last = last.split(':').next().unwrap_or(last);
    let out = if head.is_empty() { last.to_owned() } else { format!("{head}/{last}") };
    (!out.is_empty()).then_some(out)
}

/// Restriction of a grant or agent to callers in a matching container. Every set field must
/// match; an attribute that is unknown (inspect unavailable, reported container) does not
/// match. A non-container caller never matches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerBinding {
    /// Glob (`*`, `?`) over the image reference as configured, or over the reference without
    /// its tag and digest (`ghcr.io/x/y` matches `ghcr.io/x/y:1.2`; `ghcr.io/x/y:1.2` pins the
    /// tag).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Exact image digest (`sha256:...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    /// Exact compose project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_project: Option<String>,
    /// Exact compose service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_service: Option<String>,
    /// Exact devcontainer folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devcontainer_folder: Option<String>,
}

/// True if nothing is required or `have` equals it.
#[expect(clippy::ref_option, reason = "compares two optional fields as they are")]
fn eq_opt(want: &Option<String>, have: &Option<String>) -> bool {
    want.as_ref().is_none_or(|w| have.as_ref().is_some_and(|h| h == w))
}

/// Digest part of an image reference.
fn digest(s: &str) -> &str {
    s.strip_prefix("sha256:").unwrap_or(s)
}

impl ContainerBinding {
    /// True if the binding requires nothing.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.image.is_none()
            && self.image_id.is_none()
            && self.compose_project.is_none()
            && self.compose_service.is_none()
            && self.devcontainer_folder.is_none()
    }

    /// `Some(self)` unless nothing is set (an empty binding is no binding).
    #[must_use]
    pub fn normalized(self) -> Option<Self> {
        let clean = |v: Option<String>| v.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
        let b = Self {
            image: clean(self.image),
            image_id: clean(self.image_id),
            compose_project: clean(self.compose_project),
            compose_service: clean(self.compose_service),
            devcontainer_folder: clean(self.devcontainer_folder),
        };
        (!b.is_empty()).then_some(b)
    }

    /// True if `c` satisfies every set field.
    #[must_use]
    pub fn matches(&self, c: &ContainerInfo) -> bool {
        self.image.as_ref().is_none_or(|p| {
            c.image.as_ref().is_some_and(|i| {
                glob_match(p, i) || strip_tag(i).is_some_and(|base| glob_match(p, &base))
            })
        }) && self.image_id.as_ref().is_none_or(|d| {
            c.image_id.as_ref().is_some_and(|h| digest(h).eq_ignore_ascii_case(digest(d)))
        }) && eq_opt(&self.compose_project, &c.compose_project)
            && eq_opt(&self.compose_service, &c.compose_service)
            && eq_opt(&self.devcontainer_folder, &c.devcontainer_folder)
    }

    /// Single-line rendering (`image=ghcr.io/x/* compose=proj/web`); also the text of the grant
    /// mirror line (`container:`), see [`ContainerBinding::parse_line`].
    #[must_use]
    pub fn to_line(&self) -> String {
        let mut parts = Vec::new();
        let mut add = |k: &str, v: &Option<String>| {
            if let Some(v) = v {
                parts.push(format!("{k}={}", escape(v)));
            }
        };
        add("image", &self.image);
        add("image_id", &self.image_id);
        add("compose_project", &self.compose_project);
        add("compose_service", &self.compose_service);
        add("devcontainer", &self.devcontainer_folder);
        parts.join(" ")
    }

    /// Parses [`ContainerBinding::to_line`]; unknown keys are ignored (forward compatible),
    /// `None` if nothing known is set.
    #[must_use]
    pub fn parse_line(s: &str) -> Option<Self> {
        let mut b = Self::default();
        for tok in split_tokens(s) {
            let Some((k, v)) = tok.split_once('=') else {
                continue;
            };
            let v = unescape(v);
            match k {
                "image" => b.image = Some(v),
                "image_id" => b.image_id = Some(v),
                "compose_project" => b.compose_project = Some(v),
                "compose_service" => b.compose_service = Some(v),
                "devcontainer" => b.devcontainer_folder = Some(v),
                _ => {}
            }
        }
        b.normalized()
    }
}

/// Percent-escapes whitespace, `%` and control characters so a value is one token.
fn escape(v: &str) -> String {
    use std::fmt::Write as _;
    let mut o = String::with_capacity(v.len());
    for c in v.chars() {
        if c == '%' || c.is_whitespace() || c.is_control() {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                let _ = write!(o, "%{b:02X}");
            }
        } else {
            o.push(c);
        }
    }
    o
}

/// Decodes [`escape`] output.
fn unescape(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Some(h) = v.get(i + 1..i + 3)
            && let Ok(x) = u8::from_str_radix(h, 16)
        {
            out.push(x);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Splits a binding line into `key=value` tokens.
fn split_tokens(s: &str) -> impl Iterator<Item = &str> {
    s.split_whitespace()
}

/// Container runtime and id (the 12 leading hex characters) from the text of
/// `/proc/<pid>/cgroup`: the segments `docker-<id>.scope`, `/docker/<id>`,
/// `cri-containerd-<id>.scope`, `crio-<id>.scope` and `libpod-<id>.scope`. A bare 64-hex
/// segment under another directory is a container of an unknown runtime. Only what the kernel
/// tells; no runtime socket is involved.
#[must_use]
pub fn container_from_cgroup_text(text: &str) -> Option<(ContainerRuntime, String)> {
    for line in text.lines() {
        let path = line.splitn(3, ':').nth(2)?;
        let mut prev = "";
        for seg in path.split('/') {
            let seg_ns = seg.strip_suffix(".scope").unwrap_or(seg);
            let (rt, id) = [
                ("docker-", ContainerRuntime::Docker),
                ("libpod-", ContainerRuntime::Podman),
                ("cri-containerd-", ContainerRuntime::Containerd),
                ("crio-", ContainerRuntime::Crio),
            ]
            .iter()
            .find_map(|(p, rt)| seg_ns.strip_prefix(p).map(|id| (*rt, id)))
            .unwrap_or_else(|| {
                let rt = if prev == "docker" {
                    ContainerRuntime::Docker
                } else {
                    ContainerRuntime::Unknown
                };
                (rt, seg_ns)
            });
            if id.len() == 64 && id.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some((rt, id[..12].to_ascii_lowercase()));
            }
            prev = seg;
        }
    }
    None
}

/// Container id (12 hex characters) from the text of `/proc/<pid>/cgroup`.
#[must_use]
pub fn container_from_cgroup(text: &str) -> Option<String> {
    container_from_cgroup_text(text).map(|(_, id)| id)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn container_ids_from_cgroup_paths() {
        for line in [
            format!("0::/system.slice/docker-{ID}.scope"),
            format!("12:cpu,cpuacct:/docker/{ID}"),
            format!("0::/kubepods/burstable/pod1/cri-containerd-{ID}.scope"),
            format!("0::/machine.slice/libpod-{ID}.scope/container"),
            format!("0::/system.slice/crio-{ID}.scope"),
            format!("0::/kubepods/{ID}"),
        ] {
            assert_eq!(container_from_cgroup(&line).as_deref(), Some("0123456789ab"), "{line}");
        }
        for line in [
            "0::/user.slice/user-1000.slice/session-3.scope",
            "0::/system.slice/gitlab-runner.service",
            "0::/",
            "garbage",
            "",
        ] {
            assert_eq!(container_from_cgroup(line), None, "{line}");
        }
    }

    #[test]
    fn runtime_from_cgroup_paths() {
        use ContainerRuntime::*;
        let rt = |l: String| container_from_cgroup_text(&l).unwrap().0;
        assert_eq!(rt(format!("0::/system.slice/docker-{ID}.scope")), Docker);
        assert_eq!(rt(format!("12:cpu:/docker/{ID}")), Docker);
        assert_eq!(
            rt(format!(
                "0::/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-{ID}.scope/container"
            )),
            Podman
        );
        assert_eq!(rt(format!("0::/x/cri-containerd-{ID}.scope")), Containerd);
        assert_eq!(rt(format!("0::/x/crio-{ID}.scope")), Crio);
        assert_eq!(rt(format!("0::/x/{ID}")), Unknown);
        // the conmon monitor of podman is not the container
        assert!(container_from_cgroup_text(&format!("0::/x/libpod-conmon-{ID}.scope")).is_none());
    }

    fn info() -> ContainerInfo {
        ContainerInfo {
            id: "0123456789ab".into(),
            runtime: ContainerRuntime::Docker,
            inspected: true,
            image: Some("ghcr.io/acme/app:1.2".into()),
            image_id: Some("sha256:AABB".into()),
            compose_project: Some("shop".into()),
            compose_service: Some("web".into()),
            devcontainer_folder: Some("/home/u/p".into()),
            mounts: vec![
                ContainerMount {
                    source: "/home/u/projects".into(),
                    destination: "/workspaces".into(),
                },
                ContainerMount {
                    source: "/home/u/projects/special".into(),
                    destination: "/workspaces/proj".into(),
                },
                ContainerMount { source: "/data".into(), destination: "/srv".into() },
            ],
            ..ContainerInfo::default()
        }
    }

    #[test]
    fn translate_uses_the_longest_destination() {
        let c = info();
        let t = |p: &str| c.translate(Path::new(p));
        assert_eq!(t("/workspaces/proj/src"), Some("/home/u/projects/special/src".into()));
        assert_eq!(t("/workspaces/other"), Some("/home/u/projects/other".into()));
        assert_eq!(t("/workspaces/proj"), Some("/home/u/projects/special".into()));
        assert_eq!(t("/srv"), Some("/data".into()));
        // an exact mount point gives the source without a trailing slash
        assert_eq!(t("/srv").unwrap().to_str(), Some("/data"));
        // component-wise: /workspaces2 is not below /workspaces
        assert_eq!(t("/workspaces2/x"), None);
        // no mapping: container-internal, even if the path looks like a host path
        assert_eq!(t("/home/u/projects/x"), None);
        assert_eq!(t("/tmp"), None);
        assert_eq!(t("relative"), None);
        assert_eq!(t("/workspaces/../etc"), None);
        assert_eq!(
            ContainerInfo::bare("a", ContainerRuntime::Docker).translate(Path::new("/x")),
            None
        );
    }

    #[test]
    fn binding_matches_every_set_field() {
        let c = info();
        let b = |f: fn(&mut ContainerBinding)| {
            let mut b = ContainerBinding::default();
            f(&mut b);
            b
        };
        assert!(ContainerBinding::default().matches(&c));
        assert!(b(|b| b.image = Some("ghcr.io/acme/*".into())).matches(&c));
        assert!(b(|b| b.image = Some("ghcr.io/acme/app:1.2".into())).matches(&c));
        // without a tag the binding matches every tag; with a tag it pins it
        assert!(b(|b| b.image = Some("ghcr.io/acme/app".into())).matches(&c));
        assert!(!b(|b| b.image = Some("ghcr.io/acme/app:2.0".into())).matches(&c));
        assert!(!b(|b| b.image = Some("ghcr.io/acme/ap".into())).matches(&c));
        assert!(!b(|b| b.image = Some("ghcr.io/other/*".into())).matches(&c));
        assert!(b(|b| b.image_id = Some("sha256:aabb".into())).matches(&c));
        assert!(b(|b| b.image_id = Some("aabb".into())).matches(&c));
        assert!(!b(|b| b.image_id = Some("sha256:ccdd".into())).matches(&c));
        assert!(b(|b| b.compose_service = Some("web".into())).matches(&c));
        assert!(!b(|b| b.compose_service = Some("db".into())).matches(&c));
        assert!(!b(|b| b.compose_project = Some("other".into())).matches(&c));
        assert!(b(|b| b.devcontainer_folder = Some("/home/u/p".into())).matches(&c));
        assert!(!b(|b| b.devcontainer_folder = Some("/home/u/q".into())).matches(&c));
        // all fields together
        let all = ContainerBinding {
            image: Some("ghcr.io/acme/*".into()),
            image_id: None,
            compose_project: Some("shop".into()),
            compose_service: Some("web".into()),
            devcontainer_folder: None,
        };
        assert!(all.matches(&c));
        let mut other = c.clone();
        other.compose_service = Some("worker".into());
        assert!(!all.matches(&other));
    }

    #[test]
    fn unknown_attributes_do_not_match() {
        let bare = ContainerInfo::bare("0123456789ab", ContainerRuntime::Docker);
        for b in [
            ContainerBinding { image: Some("*".into()), ..Default::default() },
            ContainerBinding { image_id: Some("sha256:aa".into()), ..Default::default() },
            ContainerBinding { compose_project: Some("p".into()), ..Default::default() },
            ContainerBinding { compose_service: Some("s".into()), ..Default::default() },
            ContainerBinding { devcontainer_folder: Some("/x".into()), ..Default::default() },
        ] {
            assert!(!b.matches(&bare), "{b:?}");
        }
    }

    #[test]
    fn line_round_trip() {
        let b = ContainerBinding {
            image: Some("ghcr.io/acme/*".into()),
            image_id: Some("sha256:aabb".into()),
            compose_project: Some("my shop".into()),
            compose_service: Some("web".into()),
            devcontainer_folder: Some("/home/u/with space/100%".into()),
        };
        let line = b.to_line();
        assert!(!line.contains("my shop"));
        assert_eq!(ContainerBinding::parse_line(&line), Some(b));
        // unknown keys are ignored, nothing known = no binding
        assert_eq!(
            ContainerBinding::parse_line("image=a/* future=1"),
            Some(ContainerBinding { image: Some("a/*".into()), ..Default::default() })
        );
        assert_eq!(ContainerBinding::parse_line("future=1"), None);
        assert_eq!(ContainerBinding::parse_line(""), None);
    }

    #[test]
    fn image_without_tag() {
        let mut c = ContainerInfo::default();
        for (i, want) in [
            ("ghcr.io/x/y:1.2", "ghcr.io/x/y"),
            ("nginx", "nginx"),
            ("nginx:latest", "nginx"),
            ("localhost:5000/app:2", "localhost:5000/app"),
            ("localhost:5000/app", "localhost:5000/app"),
            ("x/y@sha256:abc", "x/y"),
            ("x/y:1@sha256:abc", "x/y"),
        ] {
            c.image = Some(i.into());
            assert_eq!(c.image_without_tag().as_deref(), Some(want), "{i}");
        }
        c.image = None;
        assert_eq!(c.image_without_tag(), None);
    }

    #[test]
    fn suggested_binding_prefers_compose_then_devcontainer_then_image() {
        let c = info();
        assert_eq!(
            c.suggested_binding(),
            Some(ContainerBinding {
                compose_project: Some("shop".into()),
                compose_service: Some("web".into()),
                ..Default::default()
            })
        );
        let mut d = c.clone();
        d.compose_service = None;
        assert_eq!(
            d.suggested_binding().unwrap().devcontainer_folder.as_deref(),
            Some("/home/u/p")
        );
        d.devcontainer_folder = None;
        assert_eq!(d.suggested_binding().unwrap().image.as_deref(), Some("ghcr.io/acme/app"));
        // every suggestion matches the container it was made from
        for b in [c.compose_binding(), c.devcontainer_binding(), c.image_binding()] {
            assert!(b.unwrap().matches(&c));
        }
        d.image = None;
        assert_eq!(d.suggested_binding(), None);
        assert_eq!(ContainerInfo::bare("a", ContainerRuntime::Docker).suggested_binding(), None);
    }

    #[test]
    fn serde_is_additive() {
        let c = ContainerInfo::bare("0123456789ab", ContainerRuntime::Podman);
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"id": "0123456789ab", "runtime": "podman", "inspected": false})
        );
        let back: ContainerInfo =
            serde_json::from_value(serde_json::json!({"id": "x", "runtime": "docker"})).unwrap();
        assert_eq!(back.runtime, ContainerRuntime::Docker);
        assert!(!back.inspected);
    }
}
