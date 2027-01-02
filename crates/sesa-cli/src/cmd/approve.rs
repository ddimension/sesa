//! `sesa approve`: interactive approver loop on the terminal.

use std::collections::{HashSet, VecDeque};
use std::fmt::Write as _;
use std::io::IsTerminal;
use std::time::{Duration, Instant};

use console::{Key, Term};
use dialoguer::{Confirm, Input, Select};
use sesa_client::proto::{
    CandidatesKind, Event, GrantHandle, ListedItem, PendingApproval, PendingKind, PendingPart,
    TargetHint,
};
use sesa_client::{Client, DecideParams, REPROMPT_NOTE};
use sesa_core::duration::{GrantDuration, format_secs, parse_renew};
use sesa_core::ids::{GrantId, RequestId};
use sesa_core::item_ref::ItemKey;
use sesa_core::mapping::{Mapping, env_slug};
use sesa_core::model::{AccessMode, OutputMode};
use sesa_core::policy::ApprovalReason;
use sesa_core::selector::FieldSelector;
use tokio::sync::broadcast::{Receiver, error::TryRecvError};

use super::approver::{mapping_names, why_text};
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};
use crate::fmt::ts;
use crate::picker::{choose_fields, choose_item, item_reference, name_targets, selectors_of};

/// Keys are ignored for this long after a request is shown (protects against type-ahead).
pub const DEBOUNCE: Duration = Duration::from_secs(1);
/// Grant durations offered by the menu.
const DURATIONS: [&str; 8] = ["once", "15m", "1h", "8h", "1d", "7d", "30d", "unlimited"];

/// The decision being edited for one request.
#[derive(Clone)]
pub struct State {
    /// Validity of the grant.
    pub duration: GrantDuration,
    /// Agent lease renewal interval in seconds.
    pub renew: u64,
    /// Field mapping, if the request has one.
    pub mapping: Option<Mapping>,
    /// What the agent may see of the output.
    pub output: OutputMode,
    /// Glob that binds the grant to matching commands.
    pub command_pattern: Option<String>,
    /// Extend this existing grant instead of creating a new one.
    pub extend: Option<GrantId>,
    /// Item chosen for an item-less request: `(reference, display name)`.
    pub picked: Option<(String, String)>,
    /// Further items picked for the remaining targets of an item-less request:
    /// `(reference, display name, mapping)`.
    pub more: Vec<(String, String, Mapping)>,
    /// Items a login pick lists first.
    pub preferred: Vec<uuid::Uuid>,
    /// Editable values of a send request (`None` for other requests).
    pub send: Option<super::share::SendEdit>,
    /// Relay pairing: trust level of the relay (default shared, ADR 0018).
    pub relay_trust: sesa_core::model::RelayTrust,
    /// Requests through a relay: set the trust override of the requesting agent with this
    /// decision (`[u]`, ADR 0033); `None` = unchanged.
    pub remote_trust: Option<sesa_core::model::RelayTrust>,
    /// Claim constraints of a workload's grant (ADR 0029): proposed from the token, editable.
    pub claims: Vec<sesa_core::oidc::ClaimConstraint>,
    /// Container binding of new grants (and of a new agent) for a caller in a local container
    /// (ADR 0031): proposed from the container (compose service, else devcontainer folder, else
    /// image), `[i]` changes it.
    pub container: Option<sesa_core::container::ContainerBinding>,
    /// What the approver changed by hand (so automatic follow-ups never overwrite it).
    pub edits: Edits,
}

/// Bookkeeping of the approver's own choices.
#[derive(Clone, Default)]
pub struct Edits {
    /// The agent's own renew interval when it is known; an unchanged value is not sent.
    pub renew_orig: Option<u64>,
    /// The renew interval was set with `[r]`.
    pub renew_set: bool,
    /// The command pattern was set with `[c]`.
    pub pattern_set: bool,
    /// The duration was set with `[t]`.
    pub duration_set: bool,
    /// Pattern / duration before an extension was selected (restored when going back to "new").
    pub pre_extend: Option<(Option<String>, GrantDuration)>,
}

/// The duration an extension preselects (the daemon replaces the expiry, it cannot keep it):
/// the smallest offered duration that covers the grant's remaining lifetime; `once` stays
/// `once`, unlimited stays unlimited (mirror of `extensionDuration` in the GUI).
/// A shared-relay `limit` (ADR 0018) caps the result: nothing longer than the limit is offered.
pub fn extension_duration(
    g: &GrantHandle,
    now: chrono::DateTime<chrono::Utc>,
    limit: Option<u64>,
) -> GrantDuration {
    if g.once {
        return GrantDuration::Once;
    }
    let clamp = |secs: u64| GrantDuration::For(limit.map_or(secs, |m| secs.min(m)));
    let Some(exp) = g.expires_at else {
        return limit.map_or(GrantDuration::Unlimited, GrantDuration::For);
    };
    let left = (exp - now).num_seconds().max(0).cast_unsigned();
    for secs in [900, 3600, 8 * 3600, 86400, 7 * 86400, 30 * 86400] {
        if secs >= left {
            return clamp(secs);
        }
    }
    clamp(30 * 86400)
}

/// Selects the grant to extend (`None` = a new grant) and applies the follow-ups that were not
/// set by hand: the grant's own duration class, and its pattern when that covers the command;
/// going back to "new" restores what was there before. A pattern set with `[c]` stays.
pub fn apply_extend(
    st: &mut State,
    existing: &[GrantHandle],
    command: Option<&str>,
    new: Option<GrantId>,
    limit: Option<u64>,
) {
    let grant = new.and_then(|id| existing.iter().find(|g| g.grant_id == id));
    if st.extend.is_none() && grant.is_some() && st.edits.pre_extend.is_none() {
        st.edits.pre_extend = Some((st.command_pattern.clone(), st.duration));
    }
    st.extend = grant.map(|g| g.grant_id);
    match grant {
        Some(g) => {
            if !st.edits.duration_set {
                st.duration = extension_duration(g, chrono::Utc::now(), limit);
            }
            if !st.edits.pattern_set {
                let before = st.edits.pre_extend.as_ref().and_then(|(p, _)| p.clone());
                st.command_pattern =
                    if keep_covers(g, command) { g.command_pattern.clone() } else { before };
            }
        }
        None => {
            if let Some((pat, dur)) = st.edits.pre_extend.take() {
                if !st.edits.pattern_set {
                    st.command_pattern = pat;
                }
                if !st.edits.duration_set {
                    st.duration = dur;
                }
            }
        }
    }
}

/// "Keep the grant's pattern" is possible: it covers the command (an unbound grant only for
/// commands that are not ssh/scp strings, which an unbound grant never serves). Never for a grant
/// bound to one exact command: an extension drops that binding.
fn keep_covers(g: &GrantHandle, command: Option<&str>) -> bool {
    if g.command_exact.is_some() {
        return false;
    }
    let Some(cmd) = command.map(str::trim).filter(|c| !c.is_empty()) else {
        return false;
    };
    match g.command_pattern.as_deref() {
        Some(pat) => sesa_core::model::command_pattern_match(pat, cmd),
        None => !sesa_core::model::is_ssh_command_string(cmd),
    }
}

/// The renew interval to send with the decision: a pairing always sends it; otherwise only a
/// value the approver set with `[r]` that differs from the agent's own (an unknown interval is
/// never overwritten by the 1h default shown).
fn renew_to_send(p: &PendingApproval, st: &State) -> Option<u64> {
    let pairing = matches!(p.kind, PendingKind::Pairing { .. });
    ((pairing || st.edits.renew_set) && Some(st.renew) != st.edits.renew_orig).then_some(st.renew)
}

/// The lines that describe a passkey request.
fn passkey_lines(i: &sesa_client::proto::PasskeyInfo) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "Passkey:  {} (relying party {})", clean(&i.origin), clean(&i.rp_id));
    let _ = writeln!(
        o,
        "User:     {}",
        i.user_name.as_deref().map_or_else(|| "(not stored)".to_owned(), clean)
    );
    if i.operation == sesa_client::proto::PasskeyOperation::Create {
        let _ = writeln!(
            o,
            "Store in: {}{}",
            clean(&i.item_name),
            if i.new_item { "  (new login item, lands in the sesa inbox)" } else { "" }
        );
    }
    o
}

/// Why `[a]` is refused: an unsafe "exactly" (wildcards, several lines, too long) or an ssh/scp
/// string needs a pattern chosen with `[c]` as soon as the approval is remembered (or replaces
/// a grant's pattern); otherwise the default would silently become "any command".
fn pattern_needed(p: &PendingApproval, st: &State, existing: &[GrantHandle]) -> bool {
    let Some(cmd) = (match &p.kind {
        PendingKind::Access { command: Some(c), ssh: None, why, .. }
            if !matches!(why, ApprovalReason::LeaseExpired | ApprovalReason::ConfirmUse) =>
        {
            Some(c.trim())
        }
        // a login pick (ssh key / password choice) creates no grant: the pattern has no effect
        PendingKind::PickItem { login: true, .. } => None,
        PendingKind::PickItem { command: Some(c), .. }
        | PendingKind::Multi { command: Some(c), .. } => Some(c.trim()),
        _ => None,
    }) else {
        return false;
    };
    if cmd.is_empty() || st.edits.pattern_set {
        return false;
    }
    let ssh_string = sesa_core::model::is_ssh_command_string(cmd);
    if exact_issue(cmd).is_none() && !(ssh_string && st.command_pattern.is_none()) {
        return false;
    }
    if let Some(g) = st.extend.and_then(|id| existing.iter().find(|g| g.grant_id == id))
        && keep_covers(g, Some(cmd))
        && st.command_pattern == g.command_pattern
    {
        return false;
    }
    // Once needs no pattern, also for ssh/scp strings: the daemon binds it to the exact command
    st.duration != GrantDuration::Once || st.extend.is_some()
}

/// True when this approval, sent without a pattern, is bound to exactly the requested command:
/// a new `once` grant for an ssh/scp string.
fn binds_exactly(st: &State, command: Option<&str>) -> bool {
    st.command_pattern.is_none()
        && st.extend.is_none()
        && st.duration == GrantDuration::Once
        && command.is_some_and(|c| sesa_core::model::is_ssh_command_string(c.trim()))
}

/// Grant limit of a request through a shared relay (`None` = no limit). A workload (CI job
/// with an OIDC token) is limited by `[oidc] max_grant` instead (ADR 0029): the default is
/// offered, the daemon enforces the configured value.
fn shared_limit(c: &sesa_core::model::CallerContext) -> Option<u64> {
    if c.oidc.is_some() {
        return Some(sesa_core::oidc::DEFAULT_MAX_GRANT_SECS);
    }
    c.relay.as_ref().filter(|r| r.is_shared()).map(|r| r.shared_max_secs.unwrap_or(0))
}

/// The binding options of a caller's container, in the order `[i]` cycles through them (compose
/// service, devcontainer folder, image); none when the container is unknown or only reported.
pub fn container_options(
    c: &sesa_core::model::CallerContext,
) -> Vec<sesa_core::container::ContainerBinding> {
    match c.container.as_ref().filter(|k| !k.reported) {
        Some(k) => [k.compose_binding(), k.devcontainer_binding(), k.image_binding()]
            .into_iter()
            .flatten()
            .collect(),
        None => Vec::new(),
    }
}

/// The next choice of `[i]`: after the last option comes "no binding", then the first again.
pub fn next_container_choice(
    opts: &[sesa_core::container::ContainerBinding],
    cur: Option<&sesa_core::container::ContainerBinding>,
) -> Option<sesa_core::container::ContainerBinding> {
    match cur.and_then(|c| opts.iter().position(|o| o == c)) {
        Some(i) => opts.get(i + 1).cloned(),
        None => opts.first().cloned(),
    }
}

/// Container block of a request: runtime, name, image, compose, devcontainer, path translation
/// and the binding that new grants get.
#[expect(clippy::many_single_char_names, reason = "short-lived local names")]
fn render_container(o: &mut String, c: &sesa_core::model::CallerContext, st: &State, offer: bool) {
    let Some(k) = &c.container else { return };
    if k.reported {
        let _ = writeln!(
            o,
            "Container: {} (cgroup of the caller, reported by relay, unverified)",
            clean(&k.id)
        );
        return;
    }
    let _ = writeln!(
        o,
        "Container: {} ({}){}",
        clean(&k.id),
        k.runtime,
        k.name.as_deref().map_or_default(|n| format!(" name {}", clean(n)))
    );
    if k.inspected {
        if let Some(i) = &k.image {
            let _ = writeln!(
                o,
                "  image:   {}{}",
                clean(i),
                k.image_id.as_deref().map_or_default(|d| format!(
                    "  ({})",
                    clean(&d.chars().take(19).collect::<String>())
                ))
            );
        }
        if let Some(s) = &k.compose_service {
            let _ = writeln!(
                o,
                "  compose: project {} service {}",
                clean(k.compose_project.as_deref().unwrap_or("?")),
                clean(s)
            );
        }
        if let Some(d) = &k.devcontainer_folder {
            let _ = writeln!(o, "  devcontainer: {}", clean(d));
        }
    } else {
        o.push_str(
            "  details unavailable (container CLI not usable or `[containers] inspect = off`): grants cannot be bound to the image or compose service\n",
        );
    }
    match (&k.cwd_inside, &c.cwd) {
        (Some(i), Some(h)) if i != h => {
            let _ = writeln!(
                o,
                "  dir:     {} -> {} (container path -> host path)",
                clean(&i.display().to_string()),
                clean(&h.display().to_string())
            );
        }
        (Some(i), None) => {
            let _ = writeln!(
                o,
                "  dir:     {} (container-internal: no bind mount maps it to the host, so no directory binding matches)",
                clean(&i.display().to_string())
            );
        }
        _ => {}
    }
    if offer && !container_options(c).is_empty() {
        let _ = write!(
            o,
            "Bind to:  {}   ([i] change)\n          new grants work only from a matching container\n",
            st.container
                .as_ref()
                .map_or_else(|| "(no container binding)".to_owned(), |b| clean(&b.to_line()))
        );
    }
}

/// Claims of a workload's OIDC token as a table, and the constraints of its grant.
fn render_oidc(o: &mut String, c: &sesa_core::model::CallerContext, st: &State, grant: bool) {
    let Some(w) = &c.oidc else { return };
    let _ = writeln!(
        o,
        "Workload: {} (issuer {}, validated OIDC token, expires {})",
        clean(&w.agent_name()),
        clean(&w.issuer),
        ts(w.exp)
    );
    let rows = w.display_rows();
    let width = rows.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    for (k, v) in &rows {
        let _ = writeln!(o, "  {:width$}  {}", clean(k), clean(v));
    }
    if grant {
        let _ = write!(
            o,
            "Claims:   {}   ([k] edit)\n          the grant works only for tokens whose claims match all of these\n",
            if st.claims.is_empty() {
                "(no constraint: any token of this identity)".to_owned()
            } else {
                clean(&sesa_core::oidc::constraints_text(&st.claims))
            }
        );
    }
}

/// Lines describing a docker / git credential-helper request (metadata only).
fn helper_lines(i: &sesa_client::proto::HelperInfo) -> String {
    let mut o = String::new();
    if i.helper == sesa_client::proto::HelperKind::Vault {
        let mut o = String::new();
        let _ = writeln!(
            o,
            "Vault API: read {} (values go to the requesting tool, e.g. terraform)",
            clean(&i.target)
        );
        if !i.process_chain.is_empty() {
            let _ = writeln!(
                o,
                "Process:  {}",
                i.process_chain.iter().map(|p| clean(p)).collect::<Vec<_>>().join(" < ")
            );
        }
        let _ = writeln!(o, "Command:  {}", clean(&i.command));
        o.push_str("The value goes to the tool process through the Vault API, never to an agent or model.\n");
        return o;
    }
    let (what, target) = match i.helper {
        sesa_client::proto::HelperKind::Vault => unreachable!("handled above"),
        sesa_client::proto::HelperKind::Docker => ("docker registry login", clean(&i.target)),
        sesa_client::proto::HelperKind::Git => (
            "git credential",
            format!(
                "{}://{}{}",
                clean(i.protocol.as_deref().unwrap_or("https")),
                clean(&i.target),
                i.path.as_deref().map_or_default(|p| format!("/{}", clean(p)))
            ),
        ),
    };
    let _ = writeln!(o, "Helper:   {what} for {target}");
    if !i.process_chain.is_empty() {
        let _ = writeln!(
            o,
            "Process:  {}",
            i.process_chain.iter().map(|p| clean(p)).collect::<Vec<_>>().join(" < ")
        );
    }
    let _ = writeln!(o, "Command:  {}", clean(&i.command));
    o.push_str("The value goes to the docker/git process only, never to an agent.\n");
    o
}

/// Lines describing an ssh signature request (metadata only).
fn ssh_lines(i: &sesa_client::proto::SshSignInfo) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "SSH key:  {}  {}  {}",
        clean(&i.key_name),
        clean(&i.key_type),
        clean(&i.fingerprint)
    );
    let host = match (&i.host, &i.host_key) {
        (Some(h), Some(k)) if i.host_reported => {
            format!("{}  (reported by relay, unverified; host key {})", clean(h), clean(k))
        }
        (Some(h), Some(k)) => format!("{}  (host key {})", clean(h), clean(k)),
        (None, Some(k)) => format!("unknown name  (host key {})", clean(k)),
        _ => "unknown (no session-bind: not an ssh login)".to_owned(),
    };
    let _ = writeln!(o, "Host:     {host}");
    if let Some(r) = &i.remote {
        let _ = writeln!(
            o,
            "Remote:   requested on {} through a relay (process chain and host name are reported by the relay)",
            clean(r)
        );
    }
    if let Some(via) = &i.forwarded_via {
        let who = if i.forwarded_via_verified {
            clean(via)
        } else {
            format!("{} (reported by the client, not verified)", clean(via))
        };
        let remember = if i.host_key.is_some() {
            format!(
                "a remembered approval stays bound to that host and the onward host key (pattern \"ssh-sign-fwd {} <host> <host key>\")",
                clean(via)
            )
        } else {
            "without an onward host key this signature can only be approved once".to_owned()
        };
        let _ = writeln!(
            o,
            "Forwarded: YES - via {who}{}: sesa's agent was forwarded there by an ssh_exec with forward_agent; the approval of that command did not cover this signature, and {remember}",
            i.forwarded_route.as_deref().map_or_default(|r| format!(" (route {})", clean(r))),
        );
    } else if i.forwarded == Some(true) {
        o.push_str("Forwarded: YES - the agent connection is forwarded (ssh -A)\n");
    }
    let what = match (i.data_kind.as_str(), &i.user, &i.namespace) {
        ("ssh_userauth", Some(u), _) => format!("ssh login as {}", clean(u)),
        ("sshsig", _, Some(n)) => format!("signature, namespace \"{}\"", clean(n)),
        _ => "unknown data".to_owned(),
    };
    let _ = writeln!(o, "Signs:    {what}");
    if !i.process_chain.is_empty() {
        let _ = writeln!(
            o,
            "Process:  {}",
            i.process_chain.iter().map(|p| clean(p)).collect::<Vec<_>>().join(" < ")
        );
    }
    if i.host_reported
        && let Some(k) = &i.host_key
    {
        let _ = writeln!(
            o,
            "Host name is reported by the relay (unverified): a remembered grant without --command-pattern is bound to the host key (\"ssh-sign * {}\"). A name pattern is trusted only if you set it yourself.",
            clean(k)
        );
    }
    let _ = writeln!(
        o,
        "Host pattern for a remembered grant matches \"{}\" (e.g. \"ssh-sign *.example.org *\").",
        clean(&i.command)
    );
    o
}

/// Replaces control characters (terminal escape injection by an agent-supplied string).
pub fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// Caller block of a request that came through a relay: the data is reported by the relay,
/// not verified by the daemon.
fn render_remote_caller(o: &mut String, c: &sesa_core::model::CallerContext) {
    let host = c.host.as_deref().unwrap_or("unknown");
    let _ = writeln!(o, "Host:     REMOTE: {}", clean(host));
    if let Some(r) = &c.relay {
        let _ = writeln!(o, "Via:      relay user {} (paired relay)", clean(&r.relay_user));
    }
    if let Some(r) = &c.relay {
        let _ = writeln!(o, "Trust:    {}", crate::fmt::relay_trust_label(r.trust));
        if r.trust_override {
            // replaces the closing newline of the line above
            o.pop();
            o.push_str(" (agent override)\n");
        }
        if r.is_shared() {
            let _ = write!(
                o,
                "WARNING:  shared remote account: other users of {}@{} can use this connection.\n          Only `once` or up to {} is offered; the grant is bound to this host.\n",
                clean(&r.relay_user),
                clean(host),
                crate::fmt::secs_label(r.shared_max_secs.unwrap_or(0)),
            );
        }
        if let Some(route) = &r.route {
            let _ = writeln!(
                o,
                "Route:    desktop {}, forward {}, mapped by {}, sshd session pid {}, client {} (reported by relay, unverified)",
                clean(route.desktop_id.as_deref().unwrap_or("?")),
                clean(route.forward.as_deref().unwrap_or("?")),
                clean(route.mapping.as_deref().unwrap_or("?")),
                route.sshd_pid.map_or_else(|| "none".to_owned(), |p| p.to_string()),
                clean(route.client_addr.as_deref().unwrap_or("unknown")),
            );
            if let Some(c) = &route.container {
                let _ = writeln!(
                    o,
                    "Container: {} (cgroup of the caller, reported by relay, unverified){}",
                    clean(c),
                    if route.listener.as_deref() == Some("jobs") {
                        "; came in on the jobs socket"
                    } else {
                        ""
                    }
                );
            }
        }
    }
    o.push_str("Caller:   reported by relay (unverified)\n");
    let anchor = c
        .anchor_label
        .clone()
        .or_else(|| c.anchor_exe.as_ref().map(|e| e.display().to_string()))
        .unwrap_or_else(|| "unknown".into());
    let _ = writeln!(o, "Anchor:   {}", clean(&anchor));
    let _ = writeln!(
        o,
        "Process:  {} (pid {}, uid {})",
        clean(&c.exe.as_ref().map_or_else(|| "unknown".into(), |e| e.display().to_string())),
        c.pid,
        c.uid
    );
    let _ = writeln!(
        o,
        "Dir:      {}",
        clean(&c.cwd.as_ref().map_or_else(|| "unknown".into(), |e| e.display().to_string()))
    );
    if let Some(r) = &c.relay {
        if let Some(p) = &r.project {
            let _ = writeln!(o, "Project:  {}", clean(&p.display().to_string()));
        }
        for (i, p) in r.chain.iter().enumerate().skip(1).take(6) {
            let _ = writeln!(
                o,
                "  parent {}: {} (pid {})",
                i,
                clean(p.exe.as_deref().unwrap_or("?")),
                p.pid
            );
        }
    }
    o.push_str("New grants and the agent are bound to this host by default.\n");
}

/// The full text of one approval request; request-supplied strings are sanitized.
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of steps; splitting would only move state around"
)]
pub fn render_request(p: &PendingApproval, st: &State, item: Option<&ListedItem>) -> String {
    let mut o = String::new();
    let _ = write!(o, "\n=== Approval request {} (expires {}) ===\n", p.id, ts(p.expires_at));
    let _ = writeln!(
        o,
        "Agent:    {} ({})",
        clean(&p.agent_name),
        match &p.kind {
            PendingKind::Access { agent_id, .. }
            | PendingKind::PickItem { agent_id, .. }
            | PendingKind::Multi { agent_id, .. }
            | PendingKind::CaptureCommand { agent_id, .. }
            | PendingKind::Send { agent_id, .. } => agent_id.to_string(),
            PendingKind::Pairing { .. } => "new, not yet paired".into(),
        }
    );
    let c = &p.caller;
    if c.remote {
        render_remote_caller(&mut o, c);
        if c.oidc.is_none()
            && c.relay.is_some()
            && !matches!(&p.kind, PendingKind::Pairing { relay: Some(_), .. })
        {
            let _ = writeln!(
                o,
                "Remote agent trust: {}  ([u] changes: personal = single-user account, every user of that remote account who can read the agent's token can use its grants)",
                st.remote_trust.map_or_else(
                    || "unchanged".to_owned(),
                    |t| format!("set {t} with this decision")
                )
            );
        }
    } else {
        let anchor = c
            .anchor_label
            .clone()
            .or_else(|| c.anchor_exe.as_ref().map(|e| e.display().to_string()))
            .unwrap_or_else(|| "unknown".into());
        let _ = writeln!(o, "Anchor:   {}", clean(&anchor));
        let _ = writeln!(
            o,
            "Caller:   {} (pid {}, uid {})",
            clean(&c.exe.as_ref().map_or_else(|| "unknown".into(), |e| e.display().to_string())),
            c.pid,
            c.uid
        );
        let _ = writeln!(
            o,
            "Dir:      {}",
            clean(&c.cwd.as_ref().map_or_else(|| "unknown".into(), |e| e.display().to_string()))
        );
        let _ = writeln!(o, "Host:     {}", clean(c.host.as_deref().unwrap_or("unknown")));
        render_container(&mut o, c, st, true);
    }
    render_oidc(&mut o, c, st, !matches!(p.kind, PendingKind::Pairing { .. }));
    match &p.kind {
        PendingKind::Pairing {
            code,
            project,
            agent_type,
            proposed_scope,
            proposed_unresolved,
            relay,
            fingerprint,
            workload,
        } => {
            if let Some(w) = workload {
                let _ = writeln!(
                    o,
                    "WORKLOAD PAIRING: a CI job proved the identity {} of the issuer {} with an OIDC token. No secret is stored for it; every request needs a fresh token. You approve grants for it afterwards (bound to claims).",
                    clean(&w.identity),
                    clean(&w.issuer)
                );
            }
            if let Some(r) = relay {
                let _ = write!(
                    o,
                    "RELAY PAIRING: host {} user {} machine {} (self-reported)\nKey fingerprint: {} (compare with `sesa relay status` on that host)\nA relay forwards agent requests from that host to this daemon; it is never an approver.\n",
                    clean(&r.host),
                    clean(&r.user),
                    clean(&r.machine_id),
                    clean(fingerprint.as_deref().unwrap_or("unknown"))
                );
                let _ = write!(
                    o,
                    "Trust level: {}  ([t] switches)\n  shared   = other users of that remote account can use this connection: requests through it get only `once` or short grants bound to that host (default)\n  personal = only you use that remote account: grants work as for a local agent\n",
                    st.relay_trust
                );
            }
            if let Some(pr) = project {
                let _ = writeln!(
                    o,
                    "Pairing request: {} ({}) for project {}",
                    clean(&p.agent_name),
                    clean(agent_type.as_deref().unwrap_or("agent")),
                    clean(&pr.display().to_string())
                );
            }
            let _ = writeln!(
                o,
                "Request:  pair a new agent, code {code} (must match the agent's output)"
            );
            let _ = writeln!(o, "Renew interval: {}", format_secs(st.renew));
            if !proposed_scope.is_empty() || !proposed_unresolved.is_empty() {
                o.push_str("Proposed search scope (applied when approved; edit later with `sesa agents scope`, or approve headless with --scope / --no-scope):\n");
                for e in proposed_scope {
                    let _ = writeln!(o, "  {}", clean(&e.display));
                }
                for u in proposed_unresolved {
                    let _ = writeln!(o, "  {} (could not be resolved, ignored)", clean(u));
                }
            }
            o.push_str(if relay.is_some() {
                "\n[a] approve   [d] deny (default)   [t] trust level   [r] renew interval   [q] quit\n"
            } else {
                "\n[a] approve   [d] deny (default)   [r] renew interval   [q] quit\n"
            });
        }
        PendingKind::Send { .. } => {
            if let Some(e) = &st.send {
                o.push_str(&super::share::render_send(&p.kind, e));
            }
        }
        PendingKind::CaptureCommand { command, reason, passkey: Some(pk), .. } => {
            o.push_str(
                "Request:  register a new passkey (the private key never leaves the daemon)\n",
            );
            o.push_str(&passkey_lines(pk));
            let _ = writeln!(o, "Command:  {}", clean(command));
            let _ = writeln!(o, "Reason:   {}", clean(reason));
            o.push_str("A registration is approved once; it is never remembered.\n");
            o.push_str("\n[a] approve   [d] deny (default)   [q] quit\n");
        }
        PendingKind::CaptureCommand { command, cwd, captures, reason, context, .. } => {
            if captures.is_empty() {
                o.push_str("Request:  run a command OUTSIDE the agent's sandbox (no secret is injected, nothing is stored)\n");
            } else {
                o.push_str("Request:  run a command OUTSIDE the agent's sandbox and store its output as new secrets (no secret is injected)\n");
            }
            let _ = writeln!(o, "Command:  {}", clean(command));
            o.push_str(&su_line(command));
            if let Some(c) = context {
                let _ = writeln!(o, "Context:  {}", clean(c));
            }
            let _ = writeln!(
                o,
                "Run in:   {}",
                clean(&cwd.as_ref().map_or_else(|| "unknown".into(), |e| e.display().to_string()))
            );
            let _ = writeln!(o, "Captures: {} ({})", captures.len(), clean(&captures.join(", ")));
            let _ = writeln!(o, "Reason:   {}", clean(reason));
            let _ = writeln!(
                o,
                "Duration: {}   Renew interval: {}",
                st.duration,
                format_secs(st.renew)
            );
            let _ = writeln!(
                o,
                "Command pattern: {}",
                st.command_pattern
                    .as_deref()
                    .map_or_else(|| "(this exact command)".to_owned(), clean)
            );
            o.push_str("Once approves only this run; any longer duration remembers the command pattern (an `exec` grant: never grants secret access).\n");
            o.push_str("\n[a] approve   [d] deny (default)   [t] duration (once = this run only)   [c] command pattern   [r] renew interval   [q] quit\n");
        }
        PendingKind::Access {
            item: iref,
            item_display,
            mapping,
            reason,
            mode,
            why,
            command,
            grant,
            existing_grants,
            renders,
            ssh,
            helper,
            outside_scope,
            verify,
            confirm_use,
            context,
            passkey,
            ..
        } => {
            let name = item_display.clone().unwrap_or_else(|| iref.to_string());
            if *outside_scope {
                o.push_str(
                    "WARNING:  outside the agent's search scope - approve only if you expect this\n",
                );
            }
            let acct = item.map_or_default(|i| format!("  [account {}]", i.account));
            let rep = if item.is_some_and(|i| i.item.reprompt) {
                "  (master password re-prompt item)"
            } else {
                ""
            };
            let _ = writeln!(o, "Item:     {}{acct}{rep}", clean(&name));
            if let Some(i) = ssh {
                o.push_str(&ssh_lines(i));
            }
            if let Some(i) = helper {
                o.push_str(&helper_lines(i));
            }
            if let Some(i) = passkey {
                o.push_str(&passkey_lines(i));
            }
            let m = st.mapping.as_ref().unwrap_or(mapping);
            let _ = writeln!(
                o,
                "Mapping:  {}{}",
                mapping_names(m),
                if st.mapping.is_some() { "   (edited)" } else { "" }
            );
            if let Some(v) = verify {
                o.push_str("Mode:     compare only - the value is not revealed\n");
                let _ = writeln!(
                    o,
                    "Compare:  field {} with a candidate from {}",
                    clean(&v.field),
                    match &v.source {
                        sesa_client::proto::VerifySource::File { path } =>
                            format!("file {}", clean(path)),
                        sesa_client::proto::VerifySource::Command { command } =>
                            format!("the output of `{}`", clean(command)),
                        sesa_client::proto::VerifySource::Stdin => "standard input".to_owned(),
                        sesa_client::proto::VerifySource::Literal =>
                            "a value supplied by the agent (it went through the model)".to_owned(),
                    }
                );
                if v.many_compares {
                    o.push_str("WARNING:  many compares within the hour - repeated compares can be used to guess a value\n");
                }
            } else if ssh.is_some() {
                o.push_str("Mode:     ssh signature (the private key never leaves the daemon)\n");
            } else if passkey.is_some() {
                o.push_str("Mode:     passkey sign-in (signs one challenge; the private key never leaves the daemon)\n");
            } else if *mode == AccessMode::Reveal {
                o.push_str("Mode:     REVEAL - the agent receives the plain values!\n");
            } else {
                o.push_str("Mode:     exec (values go into a child process)\n");
            }
            let _ = writeln!(o, "Reason:   {}", clean(reason));
            match command {
                Some(c) => {
                    let _ = writeln!(o, "Command:  {}", clean(c));
                    o.push_str(&su_line(c));
                }
                None => o.push_str("Command:  (not given)\n"),
            }
            if let Some(c) = context {
                let _ = writeln!(o, "Context:  {}", clean(c));
            }
            if let Some(why_not) = exact_problem(p) {
                let _ = writeln!(
                    o,
                    "Note:     this command {why_not}: it is approved once by default; give a pattern with [c] to remember it"
                );
            }
            o.push_str(&renders_line(renders));
            let _ = writeln!(o, "Why:      {}", why_text(*why));
            if let Some(g) = grant {
                let _ = writeln!(o, "Handle:   the agent used grant {g}");
            }
            if let Some(ci) = confirm_use {
                let _ = writeln!(
                    o,
                    "Confirm:  use grant {} now? ({})",
                    ci.grant_id,
                    match ci.reason {
                        sesa_core::item_policy::ConfirmReason::ItemPolicy =>
                            "the item asks for a confirmation of every use",
                        sesa_core::item_policy::ConfirmReason::GrantFlag =>
                            "the grant asks for a confirmation of every use",
                    }
                );
            }
            if *why != ApprovalReason::LeaseExpired
                && *why != ApprovalReason::ConfirmUse
                && !existing_grants.is_empty()
            {
                o.push_str("Existing grants of this agent on the item (an approval creates a new grant unless you extend one):\n");
                for g in existing_grants {
                    let _ = writeln!(o, "  - {}", describe_grant(g));
                }
                match st.extend {
                    Some(id) => {
                        let _ = writeln!(o, "Will:      EXTEND grant {id}");
                        let _ = writeln!(
                            o,
                            "Duration:  REPLACES the grant's duration with: {}",
                            st.duration
                        );
                        if let Some(old) = existing_grants.iter().find(|g| g.grant_id == id)
                            && (old.command_exact.is_some()
                                || old.command_pattern != st.command_pattern)
                        {
                            let show = |x: Option<String>| {
                                x.map_or_else(|| "any command".to_owned(), |c| clean(&c))
                            };
                            let _ = writeln!(
                                o,
                                "Pattern:   REPLACES the grant's pattern: {} -> {}",
                                show(old.command_scope()),
                                show(st.command_pattern.clone())
                            );
                        }
                    }
                    None => o.push_str("Will:      create a NEW grant\n"),
                }
            }
            if *why == ApprovalReason::ConfirmUse {
                o.push_str("\n[a] allow once   [d] deny (default)   [q] quit\n");
            } else if *why == ApprovalReason::LeaseExpired {
                let _ = writeln!(o, "Renew interval: {}", format_secs(st.renew));
                o.push_str(
                    "\n[a] renew lease   [d] deny (default)   [r] renew interval   [q] quit\n",
                );
            } else {
                let _ = writeln!(
                    o,
                    "Duration: {}   Renew interval: {}",
                    st.duration,
                    format_secs(st.renew)
                );
                let _ = writeln!(
                    o,
                    "Output:   {}   Command pattern: {}",
                    st.output,
                    st.command_pattern.as_deref().map_or_else(
                        || {
                            if binds_exactly(st, command.as_deref()) {
                                "(exactly this request, once)".to_owned()
                            } else if ssh.is_some() {
                                "(any host)".to_owned()
                            } else {
                                "(any command)".to_owned()
                            }
                        },
                        clean
                    )
                );
                let extend_key =
                    if existing_grants.is_empty() { "" } else { "   [x] extend a grant" };
                let approve_label = match st
                    .extend
                    .and_then(|id| existing_grants.iter().find(|g| g.grant_id == id))
                {
                    Some(old) if old.command_pattern != st.command_pattern => {
                        format!("approve (extend grant, {}, replaces pattern)", st.duration)
                    }
                    Some(_) => format!("approve (extend grant, {})", st.duration),
                    None => "approve".to_owned(),
                };
                let _ = write!(
                    o,
                    "\n[a] {approve_label}   [d] deny (default)   [e] edit mapping   [t] duration   [o] output mode   [c] command pattern{extend_key}   [r] renew interval   [q] quit\n"
                );
            }
        }
        PendingKind::PickItem {
            targets,
            hint,
            uri,
            candidates,
            reason,
            mode,
            command,
            renders,
            helper,
            not_found,
            stale_id,
            context,
            login,
            candidates_kind,
            ..
        } => {
            if let Some(i) = helper {
                o.push_str(&helper_lines(i));
            }
            o.push_str(&renders_line(renders));
            if let Some(c) = context {
                let _ = writeln!(o, "sesa:     {}", clean(c));
            }
            if let Some(n) = not_found {
                if *stale_id {
                    let _ = writeln!(
                        o,
                        "NOT FOUND: the remembered id {} is no longer valid; pick the replacement",
                        clean(n)
                    );
                } else {
                    let _ = writeln!(
                        o,
                        "NOT FOUND: the agent asked for \"{}\"; pick the item it means",
                        clean(n)
                    );
                }
            }
            o.push_str(&request_line(
                uri.as_deref(),
                candidates.len(),
                *candidates_kind,
                *login,
                not_found.is_some(),
            ));
            let _ = writeln!(
                o,
                "Targets:  {}",
                targets
                    .iter()
                    .map(|t| match &t.selector {
                        Some(s) => format!("{} (suggested field: {})", t.target, clean(s)),
                        None => t.target.clone(),
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if let Some(h) = hint {
                let _ = writeln!(o, "Hint:     {}", clean(h));
            }
            if *mode == AccessMode::Reveal {
                o.push_str("Mode:     REVEAL - the agent receives the plain values!\n");
            } else {
                o.push_str("Mode:     exec (values go into a child process)\n");
            }
            let _ = writeln!(o, "Reason:   {}", clean(reason));
            match command {
                Some(c) => {
                    let _ = writeln!(o, "Command:  {}", clean(c));
                    o.push_str(&su_line(c));
                }
                None => o.push_str("Command:  (not given)\n"),
            }
            o.push_str(&picked_lines(st, targets));
            if *login {
                // no grant is made: duration, output and pattern have no effect
                o.push_str(
                    "\n[p] pick item and fields   [a] approve   [d] deny (default)   [q] quit\n",
                );
            } else {
                o.push_str(&settings_lines(st));
                o.push_str("\n[p] pick item and fields   [a] approve   [d] deny (default)   [t] duration   [o] output mode   [c] command pattern   [r] renew interval   [q] quit\n");
            }
        }
        PendingKind::Multi {
            parts,
            pick_targets,
            hint,
            reason,
            mode,
            command,
            renders,
            context,
            ..
        } => {
            let _ = writeln!(
                o,
                "Request:  {} parts in one request (one decision for all)",
                parts.len() + usize::from(!pick_targets.is_empty())
            );
            for (i, part) in parts.iter().enumerate() {
                let name = part.item_display.clone().unwrap_or_else(|| part.item.to_string());
                let _ = writeln!(
                    o,
                    "  {}. {} [{}]  {}",
                    i + 1,
                    clean(&name),
                    mapping_names(&part.mapping),
                    match part.why {
                        None => "already covered by an existing grant".to_owned(),
                        Some(w) => format!("needs approval: {}", why_text(w)),
                    }
                );
            }
            if !pick_targets.is_empty() {
                let _ = writeln!(
                    o,
                    "  {}. item-less targets: {}",
                    parts.len() + 1,
                    pick_targets
                        .iter()
                        .map(|t| match &t.selector {
                            Some(s) => format!("{} (suggested field: {})", t.target, clean(s)),
                            None => t.target.clone(),
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                if let Some(h) = hint {
                    let _ = writeln!(o, "     Hint: {}", clean(h));
                }
            }
            if *mode == AccessMode::Reveal {
                o.push_str("Mode:     REVEAL - the agent receives the plain values!\n");
            } else {
                o.push_str("Mode:     exec (values go into a child process)\n");
            }
            let _ = writeln!(o, "Reason:   {}", clean(reason));
            match command {
                Some(c) => {
                    let _ = writeln!(o, "Command:  {}", clean(c));
                    o.push_str(&su_line(c));
                }
                None => o.push_str("Command:  (not given)\n"),
            }
            if let Some(c) = context {
                let _ = writeln!(o, "Context:  {}", clean(c));
            }
            o.push_str(&renders_line(renders));
            if !pick_targets.is_empty() {
                o.push_str(&picked_lines(st, pick_targets));
            }
            o.push_str(&settings_lines(st));
            let pick_key = if pick_targets.is_empty() { "" } else { "   [p] pick item and fields" };
            let _ = write!(
                o,
                "\n[a] approve all   [d] deny (default){pick_key}   [t] duration   [o] output mode   [c] command pattern   [r] renew interval   [q] quit\n"
            );
        }
    }
    // Advisory review (summary, fit, findings, deep review) goes right above the key line.
    let block = review_block(p);
    if !block.is_empty() {
        let at = o.rfind("\n\n[").map_or(o.len(), |i| i + 1);
        o.insert_str(at, &block);
    }
    if p.deep_available
        && p.deep_state != sesa_client::proto::ReviewState::Running
        && let Some(i) = o.rfind("[q] quit")
    {
        o.insert_str(i, "[v] deep review   ");
    }
    o
}

/// The review of a request: the model's summary and fit, one line per finding with its
/// evidence, the narrower hint, and the deep review when there is one. Empty without any of
/// it. Advisory only (ADR 0037); the text is sanitized again for the terminal.
pub fn review_block(p: &PendingApproval) -> String {
    use sesa_client::proto::ReviewState;
    let running = p.review_state == ReviewState::Running;
    let deep_running = p.deep_state == ReviewState::Running;
    if p.findings.is_empty() && p.review.is_none() && !running && p.deep.is_none() && !deep_running
    {
        return String::new();
    }
    let mut o = String::from("Review (advisory, never decides):\n");
    if let Some(r) = &p.review {
        o.push_str(&detail_lines(r, &[]));
    }
    for f in &p.findings {
        o.push_str(&finding_lines(f));
    }
    if running {
        // The prompt does not redraw: results of the model that arrive later show up when
        // the request is shown again (`sesa pending`, or the next `sesa approve`).
        o.push_str("  local model reviewing... (its result may follow; see `sesa pending`)\n");
    }
    if deep_running {
        o.push_str("  deep review running...\n");
    }
    if let Some(d) = &p.deep {
        let _ = writeln!(o, "Deep review ({}):", clean(d.model.as_deref().unwrap_or("model")));
        o.push_str(&detail_lines(d, &d.findings));
    }
    o
}

/// Summary, fit and narrower hint of a model review, then `findings` (a deep review's own).
fn detail_lines(
    r: &sesa_client::proto::ReviewDetail,
    findings: &[sesa_client::proto::ReviewFinding],
) -> String {
    use sesa_client::proto::ReviewFit;
    let mut o = String::new();
    if let Some(t) = &r.summary {
        let _ = writeln!(o, "  Summary: {}", clean(t));
    }
    if let Some(f) = r.fit {
        let name = match f {
            ReviewFit::Match => "match",
            ReviewFit::Partial => "partial",
            ReviewFit::Mismatch => "MISMATCH",
        };
        match &r.fit_reason {
            Some(t) => {
                let _ = writeln!(o, "  Fit:     {name} - {}", clean(t));
            }
            None => {
                let _ = writeln!(o, "  Fit:     {name}");
            }
        }
    }
    for f in findings {
        o.push_str(&finding_lines(f));
    }
    if let Some(t) = &r.narrower {
        let _ = writeln!(o, "  Narrower: {}", clean(t));
    }
    if r.dropped > 0 {
        let _ = writeln!(
            o,
            "  ({} model finding(s) dropped: quoted text not in the request)",
            r.dropped
        );
    }
    o
}

/// The finding line and, when the model quoted evidence, an indented quote line.
fn finding_lines(f: &sesa_client::proto::ReviewFinding) -> String {
    let mut o = format!("  {}\n", finding_line(f));
    if let Some(e) = &f.evidence {
        let _ = writeln!(o, "      > {}", clean(e));
    }
    o
}

/// `! high network_exfil: message` (`[llm]` marks a finding of the language model; `[llm,
/// unverified]` one that quoted no evidence).
pub fn finding_line(f: &sesa_client::proto::ReviewFinding) -> String {
    use sesa_client::proto::{ReviewSeverity, ReviewSource};
    let sev = match f.severity {
        ReviewSeverity::High => "high",
        ReviewSeverity::Warn => "warn",
        ReviewSeverity::Info => "info",
    };
    let src = match (f.source, f.evidence.is_some()) {
        (ReviewSource::Rules, _) => "",
        (ReviewSource::Llm, true) => " [llm]",
        (ReviewSource::Llm, false) => " [llm, no evidence]",
    };
    format!("! {sev} {}{src}: {}", clean(&f.code), clean(&f.message))
}

/// `Renders:  N file(s): names` (template names only), empty without renders.
fn renders_line(renders: &[String]) -> String {
    if renders.is_empty() {
        String::new()
    } else {
        format!(
            "Renders:  {} file(s): {}\n",
            renders.len(),
            renders.iter().map(|r| clean(r)).collect::<Vec<_>>().join(", ")
        )
    }
}

/// The items picked so far and the targets still open.
fn picked_lines(st: &State, targets: &[TargetHint]) -> String {
    let mut o = String::new();
    match (&st.picked, &st.mapping) {
        (Some((_, name)), Some(m)) => {
            let _ = writeln!(o, "Picked:   {} -> {}", clean(name), mapping_names(m));
        }
        _ => o.push_str("Picked:   (nothing yet: press [p])\n"),
    }
    for (_, name, m) in &st.more {
        let _ = writeln!(o, "Picked:   {} -> {}", clean(name), mapping_names(m));
    }
    let open = open_targets(st, targets);
    if st.picked.is_some() && !open.is_empty() {
        let _ = writeln!(
            o,
            "Open:     {} (press [p] to pick another item for them)",
            open.iter().map(|t| t.target.clone()).collect::<Vec<_>>().join(", ")
        );
    }
    o
}

/// Summary of the editable settings.
fn settings_lines(st: &State) -> String {
    format!(
        "Duration: {}   Renew interval: {}\nOutput:   {}   Command pattern: {}\n",
        st.duration,
        format_secs(st.renew),
        st.output,
        st.command_pattern.as_deref().map_or_else(|| "(any command)".to_owned(), clean)
    )
}

/// Targets of an item-less request that no picked item covers yet.
fn open_targets<'a>(st: &State, targets: &'a [TargetHint]) -> Vec<&'a TargetHint> {
    let mapped: HashSet<String> = st
        .mapping
        .iter()
        .chain(st.more.iter().map(|(_, _, m)| m))
        .flat_map(|m| m.entries().iter().map(|e| e.target.to_string()))
        .collect();
    targets.iter().filter(|t| !mapped.contains(&t.target)).collect()
}

/// The groups of a decision: `[(reference, mapping)]`; `None` when nothing was picked.
fn picked_groups(st: &State) -> Option<Vec<(String, String)>> {
    let (r, _) = st.picked.as_ref()?;
    let m = st.mapping.as_ref()?;
    let mut v = vec![(r.clone(), m.to_string())];
    v.extend(st.more.iter().map(|(r, _, m)| (r.clone(), m.to_string())));
    Some(v)
}

/// One line about an existing grant for the approver (names and settings only).
pub fn describe_grant(g: &GrantHandle) -> String {
    format!(
        "{}  [{}]  {}  output {}  cmd {}",
        g.grant_id,
        g.mapping.replace('=', "<-"),
        if g.once {
            "once".to_owned()
        } else {
            g.expires_at.map_or_else(|| "unlimited".to_owned(), ts)
        },
        g.output_mode,
        g.command_scope().map_or_else(|| "any".to_owned(), |c| clean(&c))
    )
}

/// Index of the selector that fits `target` best: the agent's hint, else the conventional
/// suffix (`*_USER` -> username, `*_PASS` -> password, ...).
pub fn default_selector(
    target: &str,
    hint: Option<&str>,
    available: &[FieldSelector],
) -> Option<usize> {
    if let Some(h) = hint.and_then(|h| h.parse::<FieldSelector>().ok())
        && let Some(i) = available.iter().position(|a| *a == h)
    {
        return Some(i);
    }
    let up = target.to_ascii_uppercase();
    available.iter().position(|sel| {
        sesa_core::mapping::auto_target("", sel).is_ok_and(|suffix| {
            let suffix = suffix.as_str();
            !suffix.is_empty() && (up == suffix || up.ends_with(&format!("_{suffix}")))
        })
    })
}

/// Items matching the hint words first (stable otherwise).
pub fn order_by_hint(items: &[ListedItem], hint: Option<&str>) -> Vec<ListedItem> {
    let words: Vec<String> =
        hint.unwrap_or_default().split_whitespace().map(str::to_lowercase).collect();
    let score = |li: &ListedItem| {
        let n = li.item.name.to_lowercase();
        words.iter().filter(|w| n.contains(w.as_str())).count()
    };
    let mut v = items.to_vec();
    // Items inside the search scope first, the hint's matches first within each group.
    v.sort_by_key(|li| (li.outside_scope, std::cmp::Reverse(score(li))));
    v
}

/// Maps the requested targets to (non-empty) fields of the item, with suggestions. With
/// several targets each can also be left to another item (at least one must be mapped here).
fn map_targets(
    item: &sesa_client::ItemSummary,
    targets: &[&TargetHint],
) -> Res<sesa_core::mapping::Mapping> {
    use sesa_core::mapping::{EnvName, MappingEntry};
    let mut available = selectors_of(item);
    // The passkey field is only offered to a passkey request.
    if !targets.iter().any(|t| t.selector.as_deref() == Some("passkey")) {
        available.retain(|s| *s != sesa_core::selector::FieldSelector::Passkey);
    }
    if available.is_empty() {
        return Err(CliError::err(format!("item `{}` has no selectable fields", item.name)));
    }
    let mut labels: Vec<String> = available.iter().map(ToString::to_string).collect();
    let skippable = targets.len() > 1;
    if skippable {
        labels.push("(not from this item: pick another item for it)".to_owned());
    }
    let mut entries = Vec::new();
    for t in targets {
        let default = default_selector(&t.target, t.selector.as_deref(), &available).unwrap_or(0);
        let i = Select::new()
            .with_prompt(format!("Field for {}", clean(&t.target)))
            .items(&labels)
            .default(default)
            .interact()?;
        if i >= available.len() {
            continue;
        }
        entries.push(MappingEntry {
            target: EnvName::new(&t.target)?,
            selector: available[i].clone(),
        });
    }
    if entries.is_empty() {
        return Err(CliError::err("no target was mapped to a field of this item"));
    }
    Ok(Mapping::new(entries)?)
}

/// The item-less targets and the hint of a pending request.
fn pick_info(k: &PendingKind) -> Option<(&[TargetHint], Option<&str>)> {
    match k {
        PendingKind::PickItem { targets, hint, .. } => Some((targets, hint.as_deref())),
        PendingKind::Multi { pick_targets, hint, .. } if !pick_targets.is_empty() => {
            Some((pick_targets, hint.as_deref()))
        }
        _ => None,
    }
}

/// Picks an item (fuzzy search, the hint's matches first) and maps targets. Picking again
/// while targets are still open maps them from another item; once everything is mapped a new
/// pick starts over.
async fn pick_item(
    c: &Client,
    p: &PendingApproval,
    items: &[ListedItem],
    st: &mut State,
) -> Res<()> {
    let Some((targets, hint)) = pick_info(&p.kind) else {
        return Ok(());
    };
    let continuing = st.picked.is_some() && !open_targets(st, targets).is_empty();
    if !continuing {
        st.picked = None;
        st.mapping = None;
        st.more.clear();
    }
    let remaining: Vec<&TargetHint> =
        if continuing { open_targets(st, targets) } else { targets.iter().collect() };
    let mut ordered = order_by_hint(items, hint);
    ordered.sort_by_key(|li| !st.preferred.contains(&li.item.id));
    let li = &ordered[choose_item(&ordered)?];
    if li.outside_scope
        && !dialoguer::Confirm::new()
            .with_prompt(format!(
                "\"{}\" is outside the agent's search scope. Use it anyway?",
                clean(&li.item.name)
            ))
            .default(false)
            .interact()?
    {
        return Ok(());
    }
    let mapping = map_targets(&li.item, &remaining)?;
    let instance = c
        .status()
        .await
        .ok()
        .and_then(|a| a.into_iter().find(|s| s.account == li.account))
        .map(|s| s.instance);
    let reference = item_reference(li, instance.as_ref());
    // The name is only displayed ("Picked:"), so it carries the re-prompt tag.
    let tag = if li.item.reprompt { "  (master password re-prompt item)" } else { "" };
    let name = format!("{}{tag}", li.item.name);
    if continuing {
        st.more.push((reference, name, mapping));
    } else {
        st.picked = Some((reference, name));
        st.mapping = Some(mapping);
    }
    Ok(())
}

/// Choose which existing grant to extend (or none).
fn pick_extend(existing: &[GrantHandle], current: Option<GrantId>) -> Res<Option<GrantId>> {
    let mut labels = vec!["create a NEW grant (default)".to_owned()];
    labels.extend(existing.iter().map(|g| format!("extend {}", describe_grant(g))));
    let default =
        current.and_then(|c| existing.iter().position(|g| g.grant_id == c)).map_or(0, |i| i + 1);
    let i = Select::new().with_prompt("Approve as").items(&labels).default(default).interact()?;
    Ok(if i == 0 { None } else { Some(existing[i - 1].grant_id) })
}

/// Approving is the confirmation for master password re-prompt items: the note the daemon
/// requires, if one of `items` is such an item.
fn reprompt_note<'a>(items: impl IntoIterator<Item = &'a ListedItem>) -> Option<String> {
    items.into_iter().any(|i| i.item.reprompt).then(|| REPROMPT_NOTE.into())
}

/// The listed items of the parts of a multi-part request that need approval (matched by name).
fn part_items<'a>(
    items: &'a [ListedItem],
    parts: &'a [PendingPart],
) -> impl Iterator<Item = &'a ListedItem> {
    parts.iter().filter(|x| x.why.is_some()).flat_map(|part| {
        items.iter().filter(|li| part.item_display.as_deref() == Some(li.item.name.as_str()))
    })
}

/// Tags the re-prompt items among the parts of a multi-part request that need approval.
fn reprompt_part_lines(p: &PendingApproval, items: &[ListedItem]) -> String {
    let PendingKind::Multi { parts, .. } = &p.kind else {
        return String::new();
    };
    let mut o = String::new();
    for li in part_items(items, parts).filter(|i| i.item.reprompt) {
        let _ = writeln!(o, "Item:     {}  (master password re-prompt item)", clean(&li.item.name));
    }
    o
}

/// Looks up the listed item the request refers to.
fn find_item<'a>(items: &'a [ListedItem], p: &PendingApproval) -> Option<&'a ListedItem> {
    let PendingKind::Access { item, item_display, .. } = &p.kind else {
        return None;
    };
    items.iter().find(|li| {
        let key = match &item.item {
            ItemKey::Id(u) => li.item.id == *u,
            ItemKey::Name(n) => {
                li.item.name == *n || item_display.as_deref() == Some(li.item.name.as_str())
            }
        };
        key && item.account.as_ref().is_none_or(|a| a == &li.account)
    })
}

/// Next key press after the debounce time, `None` if the terminal cannot be read.
fn read_key_debounced(shown: Instant) -> Option<Key> {
    let term = Term::stderr();
    loop {
        match term.read_key() {
            Ok(k) if shown.elapsed() < DEBOUNCE => drop(k),
            Ok(k) => return Some(k),
            Err(_) => return None,
        }
    }
}

/// What the approver loop does after one request.
enum Flow {
    /// Continue with the next request.
    Next,
    /// Leave the approver.
    Quit,
}

/// Asks for a grant duration, capped by `limit` seconds on a shared relay.
fn pick_duration(limit: Option<u64>) -> Res<GrantDuration> {
    // A shared relay (ADR 0018) offers `once` and the durations within the limit only.
    let items: Vec<&str> = DURATIONS
        .iter()
        .copied()
        .filter(|d| match (limit, d.parse::<GrantDuration>()) {
            (None, _) | (Some(_), Ok(GrantDuration::Once)) => true,
            (Some(max), Ok(GrantDuration::For(s))) => s <= max,
            _ => false,
        })
        .collect();
    let i = Select::new()
        .with_prompt("Grant duration")
        .items(&items)
        .default(if limit.is_some() { 0 } else { 2 })
        .interact()?;
    if items[i] == "unlimited" {
        let typed: String = Input::new()
            .with_prompt("Unlimited access. Type \"unlimited\" to confirm")
            .allow_empty(true)
            .interact_text()?;
        if typed.trim() != "unlimited" {
            return Err(CliError::err("not confirmed"));
        }
    }
    Ok(items[i].parse()?)
}

/// Asks what the agent may see of the output.
fn pick_output() -> Res<OutputMode> {
    const MODES: [(&str, OutputMode); 3] = [
        ("masked (agent sees masked output)", OutputMode::Masked),
        ("exit-code-only (agent sees only the exit code)", OutputMode::ExitCodeOnly),
        ("none (agent sees only success/failure)", OutputMode::None),
    ];
    let i = Select::new()
        .with_prompt("Output the agent may see")
        .items(MODES.iter().map(|m| m.0))
        .default(0)
        .interact()?;
    Ok(MODES[i].1)
}

/// The "Runs as" line of an `ssh-su` approval string (ADR 0038, S1): empty for other strings.
fn su_line(command: &str) -> String {
    match sesa_core::model::ssh_su_info(command) {
        Some(i) if i.chain.len() > 1 => {
            // a chain: every step with its password source
            let mut steps = vec![i.ssh_user.as_deref().map_or("ssh user".to_owned(), clean)];
            steps.extend(i.chain.iter().map(|(u, pw)| {
                format!(
                    "{} ({})",
                    clean(u),
                    if *pw { "su password from the vault" } else { "no password" }
                )
            }));
            format!(
                "Runs as:  {} via a chain of {} su steps on {}\nSu chain: {} -> command\n",
                clean(&i.su_user),
                i.chain.len(),
                clean(&i.host),
                steps.join(" -> ")
            )
        }
        Some(i) => format!(
            "Runs as:  {} via su on {}{}; {}\n",
            clean(&i.su_user),
            clean(&i.host),
            i.ssh_user
                .as_deref()
                .map_or_else(String::new, |u| format!(" (ssh login as {})", clean(u))),
            if i.su_password {
                "su password from the vault"
            } else {
                "no su password in the vault"
            }
        ),
        // a device session (ADR 0045) has its own lines
        None => session_lines(command),
    }
}

/// What a manual choice of an ssh login does, for menus and messages.
pub fn repick_label(r: sesa_client::proto::Repick) -> String {
    use sesa_client::proto::RepickWhat as W;
    let host = r.hop.map_or_else(
        || "the destination".to_owned(),
        |h| format!("jump host {}", u16::from(h) + 1),
    );
    match r.what {
        W::Key => format!("pick another SSH key for {host}"),
        W::Password => format!("pick another password login for {host}"),
        W::LocalAgent => format!("use the caller's own ssh-agent for {host}"),
        W::SuPassword => "pick the item with the su password".to_owned(),
        W::EnablePassword => "pick the item with the enable password".to_owned(),
    }
}

/// Parses `--repick WHAT [--hop N]` (`N` counts from 1).
pub fn parse_repick(what: &str, hop: Option<u8>) -> Result<sesa_client::proto::Repick, String> {
    use sesa_client::proto::RepickWhat as W;
    let what = match what {
        "key" => W::Key,
        "password" => W::Password,
        "agent" | "local-agent" | "local_agent" => W::LocalAgent,
        "su-password" | "su_password" | "su" => W::SuPassword,
        "enable-password" | "enable_password" | "enable" => W::EnablePassword,
        other => {
            return Err(format!(
                "unknown --repick `{other}`: use key, password, agent, su-password or enable-password"
            ));
        }
    };
    let hop = match hop {
        None => None,
        Some(0) => return Err("--hop counts from 1 (the first jump host)".to_owned()),
        Some(_) if matches!(what, W::SuPassword | W::EnablePassword) => {
            return Err("--hop is for key, password and agent".to_owned());
        }
        Some(n) => Some(n - 1),
    };
    Ok(sesa_client::proto::Repick { what, hop })
}

/// The line that offers the manual choice of the login in the interactive approver; empty when
/// the request offers none.
fn repick_line(p: &PendingApproval) -> String {
    if p.repick.is_empty() {
        String::new()
    } else {
        "[l] choose another login (SSH key, password login, ssh-agent, su or enable password): the request is asked again with it\n".to_owned()
    }
}

/// Asks which login to choose again and withdraws the request for it. False when nothing was
/// chosen.
async fn choose_repick(client: &Client, pending: &PendingApproval) -> Res<bool> {
    let mut labels: Vec<String> = pending.repick.iter().map(|r| repick_label(*r)).collect();
    labels.push("(back)".to_owned());
    let chosen = Select::new().with_prompt("Choose again").items(&labels).default(0).interact()?;
    let Some(repick) = pending.repick.get(chosen) else {
        return Ok(false);
    };
    match client.decide_repick(pending.id, *repick).await {
        Ok(()) => {
            println!("-> withdrawn: {}; the request comes back after the choice", labels[chosen]);
            Ok(true)
        }
        Err(err) => {
            println!("-> not applied: {err}");
            Ok(false)
        }
    }
}

/// The lines of an `ssh-session` approval string (ADR 0045): profile or template, where the
/// enable password comes from, and every command on its own numbered line. Empty for other
/// strings.
fn session_lines(command: &str) -> String {
    let Some(i) = sesa_core::model::ssh_session_info(command) else {
        return String::new();
    };
    let mut out = format!(
        "Session:  CLI of the device {}{} with {}; {}\n",
        clean(&i.host),
        i.ssh_user.as_deref().map_or_else(String::new, |u| format!(" (ssh login as {})", clean(u))),
        match (&i.profile, &i.template) {
            (Some(p), _) => format!("the built-in profile {}", clean(p)),
            (None, Some(h)) => format!(
                "a TEMPLATE written by the agent (sha256 {}; its content is in the context below)",
                clean(h)
            ),
            (None, None) => "an unknown profile".to_owned(),
        },
        if i.enable_password {
            "enable password from the vault"
        } else {
            "no enable password from the vault"
        }
    );
    for (n, c) in i.commands.iter().enumerate() {
        let _ = writeln!(out, "  {:>3}. {}", n + 1, clean(c));
    }
    out
}

/// Suggested patterns for a command line: exact, "this host" (ssh/scp only), or its first word
/// followed by ` *`.
pub fn pattern_suggestions(command: &str) -> Vec<String> {
    let c = command.trim();
    let mut v = Vec::new();
    // "Exactly" only when the command is safe as its own pattern (the glob has no escaping).
    if exact_issue(c).is_none() {
        v.push(c.to_owned());
    }
    // passkey strings (ADR 0046): the only wider scope is every origin of the relying party
    if sesa_core::model::is_passkey_command(c) {
        if sesa_core::model::is_passkey_get_command(c)
            && let Some(rp) = c.split(' ').nth(1)
        {
            v.push(format!("{} {rp} *", sesa_core::model::PASSKEY_GET_VERB));
        }
        return v;
    }
    // ssh / scp approvals: everything on this host (ADR 0038)
    v.extend(sesa_core::model::ssh_host_pattern(c));
    // `ssh *` / `scp-up *` / `scp-down *` would cover every host, key, login and command.
    let ssh_like = sesa_core::model::is_ssh_command_string(c);
    if let Some((first, _)) = c.split_once(' ')
        && !ssh_like
    {
        v.push(format!("{first} *"));
    }
    v
}

/// Why `command` cannot be used as its own ("exactly") pattern: the glob has no escaping, so
/// `*` / `?` would be wildcards; the daemon accepts single-line patterns up to 512 bytes.
pub fn exact_issue(command: &str) -> Option<&'static str> {
    let c = command.trim();
    if c.is_empty() {
        None
    } else if sesa_core::model::without_proxy_redaction(c).contains(['*', '?']) {
        Some("contains wildcard characters (* or ?)")
    } else if c.contains(['\n', '\r']) {
        Some("has several lines")
    } else if c.len() > 512 {
        Some("is longer than 512 bytes")
    } else {
        None
    }
}

/// The command of a grant-making request that cannot be remembered "exactly" (and why).
fn exact_problem(p: &PendingApproval) -> Option<&'static str> {
    match &p.kind {
        PendingKind::Access { command: Some(c), ssh: None, why, .. }
            if !matches!(why, ApprovalReason::LeaseExpired | ApprovalReason::ConfirmUse) =>
        {
            exact_issue(c)
        }
        PendingKind::PickItem { command: Some(c), .. }
        | PendingKind::Multi { command: Some(c), .. } => exact_issue(c),
        _ => None,
    }
}

/// Preselected command pattern: a request that carries a command is limited to exactly that
/// command (the GUI does the same) when that is safe (`exact_issue`); without a command, for ssh
/// signatures or for an unsafe command, any command (the caller then defaults to `once`).
fn default_command_pattern(p: &PendingApproval) -> Option<String> {
    match &p.kind {
        PendingKind::Access { command, ssh: None, .. }
        | PendingKind::PickItem { command, .. }
        | PendingKind::Multi { command, .. } => command
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty() && exact_issue(c).is_none())
            .map(|c| sesa_core::model::ssh_host_pattern(c).unwrap_or_else(|| c.to_owned())),
        _ => None,
    }
}

/// Asks for the command glob the grant is bound to.
fn pick_pattern(command: Option<&str>, current: Option<&str>, first: &str) -> Res<Option<String>> {
    // An unbound grant never serves ssh/scp strings: "any command" is not offered for them.
    let no_any = command.is_some_and(|c| {
        let c = c.trim();
        sesa_core::model::is_ssh_command_string(c) || sesa_core::model::is_passkey_command(c)
    });
    let mut items = if no_any { vec![] } else { vec![first.to_owned()] };
    let sugg = command.map_or_default(pattern_suggestions);
    items.extend(sugg.iter().cloned());
    items.push("custom glob...".to_owned());
    // The current pattern is preselected when it is one of the suggestions.
    let off = usize::from(!no_any);
    let default = current.and_then(|c| sugg.iter().position(|s| s == c)).map_or(0, |i| i + off);
    let i = Select::new()
        .with_prompt("Allow only commands matching")
        .items(&items)
        .default(default)
        .interact()?;
    if !no_any && i == 0 {
        Ok(None)
    } else if i == items.len() - 1 {
        let s: String = Input::new()
            .with_prompt("Glob (* any, ? one character) over the whole command line")
            .with_initial_text(current.unwrap_or_default())
            .interact_text()?;
        let pat = s.trim().to_owned();
        if no_any && pat.is_empty() {
            return Err(CliError::err("an ssh/scp approval needs a host or command pattern"));
        }
        // The daemon refuses a pattern that does not cover the command itself.
        if let Some(c) = command.map(str::trim).filter(|c| !c.is_empty() && !pat.is_empty())
            && !sesa_core::model::command_pattern_match(&pat, c)
        {
            return Err(CliError::err("the pattern does not cover the requested command"));
        }
        Ok(Some(pat).filter(|s| !s.is_empty()))
    } else {
        Ok(Some(sugg[i - off].clone()))
    }
}

/// The `Request:` line of an item-less request: only a daemon that says what the candidates are
/// gets them called matches.
fn request_line(
    uri: Option<&str>,
    offered: usize,
    kind: Option<CandidatesKind>,
    login: bool,
    not_found: bool,
) -> String {
    let what = match kind {
        Some(CandidatesKind::UriMatches) if login => "login item(s) match the URI (listed first)",
        Some(CandidatesKind::UriMatches) => "item(s) match",
        Some(CandidatesKind::SameName) => "item(s) have this name",
        Some(CandidatesKind::Passkey) => "item(s) have a passkey for it",
        Some(CandidatesKind::SshKeys) => "SSH key(s) suggested (listed first)",
        None => "item(s) offered",
    };
    let choice = match (login, offered) {
        (_, 0) => "",
        (true, _) => "; any item can be picked",
        (false, _) => "; only these are offered, deny if the right one is missing",
    };
    match uri {
        Some(u) if offered == 0 => {
            format!("Request:  URI {}: no item matches; you pick one\n", clean(u))
        }
        Some(u) => format!("Request:  URI {}: {offered} {what}{choice}\n", clean(u)),
        None if offered > 0 => format!("Request:  {offered} {what}{choice}\n"),
        None if not_found => "Request:  the item was not found; you pick it\n".to_owned(),
        None => "Request:  item-less: the agent does not know the item; you pick it\n".to_owned(),
    }
}

/// Shows one request and handles keys until it is decided or skipped.
#[expect(
    clippy::too_many_lines,
    reason = "linear sequence of steps; splitting would only move state around"
)]
async fn decide_one(c: &Client, mut p: PendingApproval) -> Res<Flow> {
    // Items outside the search scope of an agent that warns about it are flagged (listed last).
    let scope_of = match &p.kind {
        PendingKind::PickItem { agent_id, .. } | PendingKind::Multi { agent_id, .. } => c
            .list_agents()
            .await
            .ok()
            .and_then(|a| a.into_iter().find(|x| x.id == *agent_id))
            .filter(|a| a.restrict_requests)
            .map(|a| a.id),
        _ => None,
    };
    let mut items = c.list_items_scoped(None, scope_of).await.unwrap_or_default();
    // sesa's host inventory notes hold no credential: never offered for a pick.
    if matches!(&p.kind, PendingKind::PickItem { .. } | PendingKind::Multi { .. }) {
        items.retain(|li| !li.item.is_host_inventory());
    }
    // Offered candidates limit the choice, except for a login pick where they are listed first.
    let mut preferred = Vec::new();
    if let PendingKind::PickItem { candidates, login, .. } = &p.kind {
        if *login {
            let mut matching = items.clone();
            crate::picker::restrict_to_candidates(&mut matching, candidates);
            if !candidates.is_empty() {
                preferred = matching.iter().map(|li| li.item.id).collect();
            }
        } else {
            crate::picker::restrict_to_candidates(&mut items, candidates);
        }
    }
    let item = find_item(&items, &p).cloned();
    // A lease renewal and a light use confirmation (I1) need no grant settings.
    let renewing = matches!(
        &p.kind,
        PendingKind::Access { why: ApprovalReason::LeaseExpired | ApprovalReason::ConfirmUse, .. }
    );
    let renew = match &p.kind {
        PendingKind::Access { agent_id, .. }
        | PendingKind::PickItem { agent_id, .. }
        | PendingKind::Multi { agent_id, .. }
        | PendingKind::CaptureCommand { agent_id, .. }
        | PendingKind::Send { agent_id, .. } => c
            .list_agents()
            .await
            .ok()
            .and_then(|a| a.into_iter().find(|x| x.id == *agent_id))
            .map(|a| a.renew_interval_secs),
        PendingKind::Pairing { .. } => None,
    };
    let is_capture = matches!(&p.kind, PendingKind::CaptureCommand { .. });
    let mut st = State {
        // A capture-only command is approved for this run only unless the approver chooses more.
        duration: if is_capture || shared_limit(&p.caller).is_some() || exact_problem(&p).is_some()
        {
            GrantDuration::Once
        } else {
            GrantDuration::For(3600)
        },
        renew: renew.unwrap_or(3600),
        mapping: None,
        output: OutputMode::Masked,
        command_pattern: default_command_pattern(&p),
        // A command that the handle's grant does not cover: offer to extend that very grant.
        extend: match &p.kind {
            PendingKind::Access {
                why: ApprovalReason::CommandNotCovered,
                grant: Some(g),
                existing_grants,
                ..
            } if existing_grants.iter().any(|e| e.grant_id == *g) => Some(*g),
            _ => None,
        },
        picked: None,
        more: Vec::new(),
        preferred,
        send: super::share::SendEdit::from_kind(&p.kind),
        relay_trust: sesa_core::model::RelayTrust::Shared,
        remote_trust: None,
        claims: p
            .caller
            .oidc
            .as_ref()
            .map_or_default(|o| sesa_core::oidc::proposed_constraints(&o.claims)),
        container: if p.caller.remote {
            None
        } else {
            p.caller
                .container
                .as_ref()
                .filter(|k| !k.reported)
                .and_then(sesa_core::container::ContainerInfo::suggested_binding)
        },
        edits: Edits { renew_orig: renew, ..Edits::default() },
    };
    // An extension that is preselected (a handle's grant that does not cover the command)
    // starts with that grant's duration class and pattern.
    if let (Some(g), PendingKind::Access { existing_grants, command, .. }) = (st.extend, &p.kind) {
        apply_extend(
            &mut st,
            existing_grants,
            command.as_deref(),
            Some(g),
            shared_limit(&p.caller),
        );
    }
    eprint!("\x07");
    loop {
        print!(
            "{}{}{}",
            render_request(&p, &st, item.as_ref()),
            reprompt_part_lines(&p, &items),
            repick_line(&p)
        );
        let shown = Instant::now();
        let Some(key) = read_key_debounced(shown) else {
            return Ok(Flow::Quit);
        };
        if let (
            Some(edit),
            PendingKind::Send { max_expiry_secs, max_access_cap, url_to_agent, .. },
        ) = (st.send.as_mut(), &p.kind)
        {
            match key {
                Key::Char('q') | Key::CtrlC => return Ok(Flow::Quit),
                Key::Char('d' | 'D') | Key::Enter | Key::Escape => {
                    send(c, DecideParams::deny(p.id)).await;
                    return Ok(Flow::Next);
                }
                Key::Char('m' | 'M') => {
                    if let Err(e) = super::share::prompt_max_access(edit, *max_access_cap) {
                        eprintln!("{}", e.msg);
                    }
                }
                Key::Char('t' | 'T') => {
                    if let Err(e) = super::share::prompt_expiry(edit, *max_expiry_secs) {
                        eprintln!("{}", e.msg);
                    }
                }
                Key::Char('w' | 'W') => edit.password = !edit.password,
                Key::Char('v' | 'V') => {
                    if *url_to_agent {
                        // Only a downgrade: agent -> approver.
                        edit.deliver = sesa_client::proto::SendDeliver::Approver;
                    }
                }
                Key::Char('a' | 'A') => {
                    let decision = edit.decision(&p.kind);
                    match super::share::approve_send(c, p.id, decision).await {
                        Ok(done) => {
                            println!("-> approved");
                            print!("{}", super::share::render_approved(&done));
                            super::share::pause_after_result();
                        }
                        Err(e) => println!("-> not applied: {}", e.msg),
                    }
                    return Ok(Flow::Next);
                }
                _ => {}
            }
            continue;
        }
        let is_access = matches!(
            p.kind,
            PendingKind::Access { .. } | PendingKind::PickItem { .. } | PendingKind::Multi { .. }
        );
        let login_pick = matches!(p.kind, PendingKind::PickItem { login: true, .. });
        // A passkey request has a fixed field; a registration only "approve" or "deny".
        let passkey_get = matches!(&p.kind, PendingKind::Access { passkey: Some(_), .. });
        let passkey_create =
            matches!(&p.kind, PendingKind::CaptureCommand { passkey: Some(_), .. });
        match key {
            Key::Char('t' | 'T' | 'c' | 'C' | 'r' | 'R') if passkey_create => {}
            Key::Char('e' | 'E') if passkey_get => {}
            Key::Char('q') | Key::CtrlC => return Ok(Flow::Quit),
            Key::Char('d' | 'D') | Key::Enter | Key::Escape => {
                send(c, DecideParams::deny(p.id)).await;
                return Ok(Flow::Next);
            }
            Key::Char('l' | 'L') if !p.repick.is_empty() => {
                if choose_repick(c, &p).await? {
                    return Ok(Flow::Next);
                }
            }
            Key::Char('v' | 'V')
                if p.deep_available && p.deep_state != sesa_client::proto::ReviewState::Running =>
            {
                if !deep_review(c, &mut p).await {
                    return Ok(Flow::Next);
                }
            }
            Key::Char('r' | 'R') => {
                let s: String = Input::new()
                    .with_prompt("Renewal interval (e.g. 15m, 1h, 1d)")
                    .with_initial_text(format_secs(st.renew))
                    .interact_text()?;
                match parse_renew(&s) {
                    Ok(v) => {
                        st.renew = v;
                        st.edits.renew_set = true;
                    }
                    Err(e) => eprintln!("{e}"),
                }
            }
            Key::Char('t' | 'T') if (is_access && !renewing && !login_pick) || is_capture => {
                match pick_duration(shared_limit(&p.caller)) {
                    Ok(d) => {
                        st.duration = d;
                        st.edits.duration_set = true;
                    }
                    Err(e) => eprintln!("{}", e.msg),
                }
            }
            Key::Char('t' | 'T')
                if matches!(&p.kind, PendingKind::Pairing { relay: Some(_), .. }) =>
            {
                use sesa_core::model::RelayTrust;
                st.relay_trust = if st.relay_trust == RelayTrust::Shared {
                    RelayTrust::Personal
                } else {
                    RelayTrust::Shared
                };
            }
            Key::Char('u' | 'U')
                if p.caller.relay.is_some()
                    && p.caller.oidc.is_none()
                    && !matches!(&p.kind, PendingKind::Pairing { relay: Some(_), .. }) =>
            {
                use sesa_core::model::RelayTrust;
                st.remote_trust = match st.remote_trust {
                    None => Some(RelayTrust::Personal),
                    Some(RelayTrust::Personal) => Some(RelayTrust::Shared),
                    Some(RelayTrust::Shared) => None,
                };
            }
            Key::Char('k' | 'K')
                if p.caller.oidc.is_some()
                    && !renewing
                    && !matches!(p.kind, PendingKind::Pairing { .. }) =>
            {
                let cur = sesa_core::oidc::constraints_text(&st.claims).replace("; ", " ");
                let s: String = Input::new()
                    .with_prompt(
                        "Claim constraints (claim=pattern, `*` and `?` match; space separated)",
                    )
                    .with_initial_text(cur)
                    .allow_empty(true)
                    .interact_text()?;
                let items: Vec<&str> = s.split_whitespace().collect();
                match sesa_core::oidc::parse_constraints(&items) {
                    Ok(v) => st.claims = v,
                    Err(e) => eprintln!("{e}"),
                }
            }
            Key::Char('i' | 'I')
                if !renewing && !p.caller.remote && !container_options(&p.caller).is_empty() =>
            {
                st.container =
                    next_container_choice(&container_options(&p.caller), st.container.as_ref());
            }
            Key::Char('o' | 'O') if is_access && !renewing && !login_pick => match pick_output() {
                Ok(m) => st.output = m,
                Err(e) => eprintln!("{}", e.msg),
            },
            Key::Char('c' | 'C') if (is_access && !renewing && !login_pick) || is_capture => {
                let cmd = match &p.kind {
                    PendingKind::CaptureCommand { command, .. } => Some(command.clone()),
                    PendingKind::Access { command, .. }
                    | PendingKind::PickItem { command, .. }
                    | PendingKind::Multi { command, .. } => command.clone(),
                    PendingKind::Pairing { .. } | PendingKind::Send { .. } => None,
                };
                let first =
                    if is_capture { "this exact command" } else { "any command (no restriction)" };
                match pick_pattern(cmd.as_deref(), st.command_pattern.as_deref(), first) {
                    Ok(v) => {
                        st.command_pattern = v;
                        st.edits.pattern_set = true;
                    }
                    Err(e) => eprintln!("{}", e.msg),
                }
            }
            Key::Char('e' | 'E') if is_access && !renewing => {
                if let Err(e) = edit_mapping(&p, item.as_ref(), &mut st) {
                    eprintln!("{}", e.msg);
                }
            }
            Key::Char('p' | 'P') if pick_info(&p.kind).is_some() => {
                if let Err(e) = pick_item(c, &p, &items, &mut st).await {
                    eprintln!("{}", e.msg);
                }
            }
            Key::Char('x' | 'X') if !renewing => {
                if let PendingKind::Access { existing_grants, .. } = &p.kind
                    && !existing_grants.is_empty()
                {
                    match pick_extend(existing_grants, st.extend) {
                        Ok(v) => {
                            let cmd = match &p.kind {
                                PendingKind::Access { command, .. } => command.as_deref(),
                                _ => None,
                            };
                            apply_extend(&mut st, existing_grants, cmd, v, shared_limit(&p.caller));
                        }
                        Err(e) => eprintln!("{}", e.msg),
                    }
                }
            }
            Key::Char('a' | 'A') => {
                let mut d = DecideParams::deny(p.id);
                d.approve = true;
                // Only a changed interval is sent: the agent keeps the value it has.
                // (a pairing has no agent yet: its interval is always sent).
                d.renew_secs = renew_to_send(&p, &st);
                if let PendingKind::Access { existing_grants, .. } = &p.kind
                    && pattern_needed(&p, &st, existing_grants)
                {
                    eprintln!(
                        "This command cannot be remembered as it is (wildcards, several lines, too long, or an ssh/scp command that needs a host pattern): choose the allowed commands with [c] first."
                    );
                    continue;
                }
                if matches!(&p.kind, PendingKind::PickItem { .. } | PendingKind::Multi { .. })
                    && pattern_needed(&p, &st, &[])
                {
                    eprintln!(
                        "This command cannot be remembered as it is (wildcards, several lines, too long, or an ssh/scp command that needs a host pattern): choose the allowed commands with [c] first."
                    );
                    continue;
                }
                if matches!(&p.kind, PendingKind::Pairing { relay: Some(_), .. }) {
                    d.relay_trust = Some(st.relay_trust);
                }
                d.remote_trust = st.remote_trust;
                if p.caller.oidc.is_some()
                    && !renewing
                    && !matches!(p.kind, PendingKind::Pairing { .. })
                {
                    d.bindings = Some(sesa_core::model::Bindings {
                        claims: st.claims.clone(),
                        ..Default::default()
                    });
                }
                if st.container.is_some() && !renewing && !p.caller.remote {
                    d.bindings
                        .get_or_insert_with(Default::default)
                        .container
                        .clone_from(&st.container);
                }
                if let Some((targets, _)) = pick_info(&p.kind) {
                    if st.picked.is_none() || !open_targets(&st, targets).is_empty() {
                        if let Err(e) = pick_item(c, &p, &items, &mut st).await {
                            eprintln!("{}", e.msg);
                        }
                        if st.picked.is_none() || !open_targets(&st, targets).is_empty() {
                            eprintln!("not every target has an item yet: press [p] to pick");
                            continue;
                        }
                    }
                    let Some(groups) = picked_groups(&st) else {
                        continue;
                    };
                    if groups.len() == 1 {
                        d.item = Some(groups[0].0.clone());
                        d.mapping = Some(groups[0].1.clone());
                    } else {
                        d.groups = groups
                            .iter()
                            .map(|(r, m)| sesa_client::PickGroup {
                                item: r.clone(),
                                mapping: m.clone(),
                            })
                            .collect();
                    }
                    d.duration = st.duration;
                    d.output_mode = Some(st.output);
                    d.command_pattern = st.command_pattern.clone();
                    let reveal = matches!(
                        &p.kind,
                        PendingKind::PickItem { mode: AccessMode::Reveal, .. }
                            | PendingKind::Multi { mode: AccessMode::Reveal, .. }
                    );
                    if reveal
                        && !Confirm::new()
                            .with_prompt("This reveals the plain values to the agent. Approve?")
                            .default(false)
                            .interact()?
                    {
                        continue;
                    }
                    let picked = groups.iter().filter_map(|(r, _)| {
                        items.iter().find(|li| {
                            r.parse::<sesa_core::item_ref::ItemRefInput>().is_ok_and(|x| {
                                matches!(&x.item, ItemKey::Id(u) if *u == li.item.id)
                                    && x.account.as_ref().is_none_or(|a| a == &li.account)
                            })
                        })
                    });
                    let parts = match &p.kind {
                        PendingKind::Multi { parts, .. } => parts.as_slice(),
                        _ => &[],
                    };
                    d.note = reprompt_note(picked.chain(part_items(&items, parts)));
                    send(c, d).await;
                    return Ok(Flow::Next);
                }
                if let PendingKind::Multi { parts, mode, .. } = &p.kind {
                    d.duration = st.duration;
                    d.output_mode = Some(st.output);
                    d.command_pattern = st.command_pattern.clone();
                    if *mode == AccessMode::Reveal
                        && !Confirm::new()
                            .with_prompt("This reveals the plain values to the agent. Approve?")
                            .default(false)
                            .interact()?
                    {
                        continue;
                    }
                    d.note = reprompt_note(part_items(&items, parts));
                    send(c, d).await;
                    return Ok(Flow::Next);
                }
                if is_capture {
                    d.duration = st.duration;
                    d.command_pattern = st.command_pattern.clone();
                }
                if let PendingKind::Access { mode, .. } = &p.kind {
                    if !renewing {
                        d.duration = st.duration;
                        d.mapping = st.mapping.as_ref().map(ToString::to_string);
                        d.output_mode = Some(st.output);
                        d.command_pattern = st.command_pattern.clone();
                        d.extend_grant = st.extend;
                    }
                    if *mode == AccessMode::Reveal
                        && !Confirm::new()
                            .with_prompt("This reveals the plain values to the agent. Approve?")
                            .default(false)
                            .interact()?
                    {
                        continue;
                    }
                    if !renewing {
                        d.note = reprompt_note(item.as_ref());
                    }
                }
                send(c, d).await;
                return Ok(Flow::Next);
            }
            _ => {}
        }
    }
}

/// Lets the approver change the field mapping of an access request.
fn edit_mapping(p: &PendingApproval, item: Option<&ListedItem>, st: &mut State) -> Res<()> {
    let PendingKind::Access { mapping, item_display, ssh, .. } = &p.kind else {
        return Ok(());
    };
    if ssh.is_some() {
        println!("The fields of an ssh signature request cannot be edited.");
        return Ok(());
    }
    let current = st.mapping.as_ref().unwrap_or(mapping);
    let prefix = item_display.clone().unwrap_or_default();
    let new = if let Some(li) = item {
        let pre: Vec<_> = current.selectors().cloned().collect();
        let chosen = choose_fields(&li.item, &pre)?;
        name_targets(&prefix, &chosen, Some(current))?
    } else {
        let s: String = Input::new()
            .with_prompt("Mapping")
            .with_initial_text(current.to_string())
            .interact_text()?;
        Mapping::parse_with_prefix(&s, Some(&env_slug(&prefix)))?
    };
    st.mapping = Some(new);
    Ok(())
}

/// Asks for the deep review of `p`, waits for the result (the prompt does not redraw on its
/// own) and stores it in `p`. `false` when the request is gone (decided elsewhere).
async fn deep_review(c: &Client, p: &mut PendingApproval) -> bool {
    use sesa_client::proto::ReviewState;
    if let Err(e) = c.review_deep(p.id).await {
        println!("-> deep review not started: {e}");
        return true;
    }
    println!("deep review running (a larger model can take a minute)...");
    // a little over the largest allowed `deep_timeout` (2m)
    let deadline = Instant::now() + Duration::from_secs(135);
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        match c.list_pending().await {
            Ok(list) => {
                if let Some(q) = list.into_iter().find(|q| q.id == p.id) {
                    let done = q.deep_state != ReviewState::Running;
                    *p = q;
                    if done {
                        return true;
                    }
                } else {
                    println!("-> the request was decided elsewhere");
                    return false;
                }
            }
            Err(e) => {
                println!("-> could not read the result: {e}");
                return true;
            }
        }
        if Instant::now() > deadline {
            println!("-> still running; see `sesa pending` later");
            return true;
        }
    }
}

/// Sends a decision and prints whether it was applied.
async fn send(c: &Client, d: DecideParams) {
    let approve = d.approve;
    match c.decide(d).await {
        Ok(()) => println!("{}", if approve { "-> approved" } else { "-> denied" }),
        Err(e) => println!("-> not applied: {e}"),
    }
}

/// Processes queued daemon events without waiting.
fn drain(
    rx: &mut Receiver<Event>,
    queue: &mut VecDeque<PendingApproval>,
    seen: &mut HashSet<RequestId>,
    done: &mut HashSet<RequestId>,
) -> Res<()> {
    loop {
        match rx.try_recv() {
            Ok(ev) => absorb(ev, queue, seen, done),
            Err(TryRecvError::Empty) => return Ok(()),
            Err(TryRecvError::Lagged(_)) => {}
            Err(TryRecvError::Closed) => {
                return Err(CliError::err("connection to the daemon closed"));
            }
        }
    }
}

/// Applies one daemon event to the request queue.
fn absorb(
    ev: Event,
    queue: &mut VecDeque<PendingApproval>,
    seen: &mut HashSet<RequestId>,
    done: &mut HashSet<RequestId>,
) {
    match ev {
        Event::NewApprovalRequest { pending } if seen.insert(pending.id) => {
            queue.push_back(*pending);
        }
        // the local model review finished: queued requests carry its findings
        Event::ApprovalUpdated { pending } => {
            if let Some(q) = queue.iter_mut().find(|q| q.id == pending.id) {
                *q = *pending;
            }
        }
        Event::ApprovalResolved { request_id, .. } => {
            done.insert(request_id);
        }
        _ => {}
    }
}

/// Interactive approver: shows requests as they arrive until quit.
pub async fn run(ctx: &Ctx) -> Res<u8> {
    if ctx.json || !std::io::stdin().is_terminal() || !Term::stderr().is_term() {
        return Err(CliError::err("`sesa approve` needs a terminal")
            .hint("headless: `sesa pending` and `sesa decide <id> --approve|--deny`"));
    }
    let c = ctx.approver().await?;
    let mut rx = c.subscribe().await?;
    let mut queue: VecDeque<PendingApproval> = VecDeque::new();
    let mut seen = HashSet::new();
    let mut done = HashSet::new();
    for p in c.list_pending().await? {
        if seen.insert(p.id) {
            queue.push_back(p);
        }
    }
    println!("sesa approver: waiting for requests (Ctrl-C or q to quit)");
    loop {
        drain(&mut rx, &mut queue, &mut seen, &mut done)?;
        let Some(p) = queue.pop_front() else {
            tokio::select! {
                ev = rx.recv() => match ev {
                    Ok(ev) => absorb(ev, &mut queue, &mut seen, &mut done),
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => return Err(CliError::err("connection to the daemon closed")),
                },
                _ = tokio::signal::ctrl_c() => return Ok(EXIT_OK),
            }
            continue;
        };
        if done.contains(&p.id) {
            continue;
        }
        // show the latest findings (the local model may have answered while it was queued)
        let p = match c.list_pending().await {
            Ok(l) => l.into_iter().find(|x| x.id == p.id).unwrap_or(p),
            Err(_) => p,
        };
        if let Flow::Quit = decide_one(&c, p).await? {
            return Ok(EXIT_OK);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use sesa_core::ids::AgentId;
    use sesa_core::model::CallerContext;

    fn pending(reason: &str) -> PendingApproval {
        PendingApproval {
            id: RequestId::new(),
            agent_name: "agent\x1b[2J".into(),
            caller: CallerContext {
                pid: 42,
                uid: 1000,
                exe: Some("/usr/bin/sesa".into()),
                cwd: Some("/work/proj".into()),
                anchor_exe: Some("/usr/bin/claude".into()),
                anchor_label: Some("claude-code".into()),
                host: Some("laptop".into()),
                remote: true,
                relay: None,
                oidc: None,
                container: None,
            },
            created_at: Utc::now(),
            expires_at: Utc::now(),
            kind: PendingKind::Access {
                agent_id: AgentId::new(),
                item: "demo-login".parse().unwrap(),
                item_display: Some("demo-login".into()),
                mapping: "DB_PASS=password,U=username".parse().unwrap(),
                reason: reason.into(),
                mode: AccessMode::Reveal,
                why: ApprovalReason::NoGrant,
                command: Some("psql -c 'select 1'".into()),
                grant: None,
                existing_grants: vec![],
                renders: vec![],
                ssh: None,
                helper: None,
                outside_scope: false,
                verify: None,
                confirm_use: None,
                context: None,
                passkey: None,
            },
            findings: Vec::new(),
            review_state: sesa_client::proto::ReviewState::default(),
            review: None,
            deep_available: false,
            deep_state: sesa_client::proto::ReviewState::default(),
            deep: None,
            repick: Vec::new(),
        }
    }

    fn state() -> State {
        State {
            duration: GrantDuration::For(3600),
            renew: 3600,
            mapping: None,
            output: OutputMode::Masked,
            command_pattern: None,
            extend: None,
            edits: Edits::default(),
            picked: None,
            more: Vec::new(),
            preferred: Vec::new(),
            send: None,
            relay_trust: sesa_core::model::RelayTrust::Shared,
            claims: Vec::new(),
            container: None,
            remote_trust: None,
        }
    }

    fn handle(id: GrantId, map: &str, cmd: Option<&str>) -> GrantHandle {
        GrantHandle {
            grant_id: id,
            item: "demo".into(),
            item_name: "demo-login".into(),
            targets: vec![],
            mapping: map.into(),
            expires_at: None,
            once: false,
            status: sesa_core::model::GrantStatus::Active,
            output_mode: OutputMode::ExitCodeOnly,
            command_pattern: cmd.map(str::to_owned),
            command_exact: None,
            lease_expires_at: None,
            kind: sesa_core::model::GrantKind::default(),
            secret_id: None,
        }
    }

    fn in_container() -> PendingApproval {
        use sesa_core::container::{ContainerInfo, ContainerRuntime};
        let mut p = pending("r");
        p.caller.remote = false;
        p.caller.cwd = Some("/home/u/projects/proj".into());
        p.caller.container = Some(ContainerInfo {
            id: "0123456789ab".into(),
            runtime: ContainerRuntime::Docker,
            inspected: true,
            name: Some("shop-web-1".into()),
            image: Some("ghcr.io/acme/app:1.2".into()),
            compose_project: Some("shop".into()),
            compose_service: Some("web\x1b[2J".into()),
            devcontainer_folder: Some("/home/u/projects/proj".into()),
            cwd_inside: Some("/workspaces/proj".into()),
            ..Default::default()
        });
        p
    }

    #[test]
    fn container_block_shows_details_translation_and_binding() {
        let p = in_container();
        let mut st = state();
        st.container = p.caller.container.as_ref().unwrap().suggested_binding();
        let s = render_request(&p, &st, None);
        assert!(s.contains("Container: 0123456789ab (docker) name shop-web-1"), "{s}");
        assert!(s.contains("image:   ghcr.io/acme/app:1.2"), "{s}");
        assert!(s.contains("project shop service web?[2J"), "{s}");
        assert!(s.contains("/workspaces/proj -> /home/u/projects/proj"), "{s}");
        assert!(s.contains("Bind to:  compose_project=shop compose_service=web%1B[2J"), "{s}");
        assert!(!s.contains('\x1b'));
        // [i] cycles compose -> devcontainer -> image -> none -> compose
        let opts = container_options(&p.caller);
        assert_eq!(opts.len(), 3);
        let mut cur = st.container.clone();
        let mut seen = Vec::new();
        for _ in 0..4 {
            cur = next_container_choice(&opts, cur.as_ref());
            seen.push(cur.clone());
        }
        assert_eq!(seen[0], Some(opts[1].clone()));
        assert_eq!(seen[1], Some(opts[2].clone()));
        assert_eq!(seen[2], None);
        assert_eq!(seen[3], Some(opts[0].clone()));
    }

    #[test]
    fn container_without_details_or_mapping_says_so() {
        let mut p = in_container();
        let k = p.caller.container.as_mut().unwrap();
        *k = sesa_core::container::ContainerInfo::bare(
            "0123456789ab",
            sesa_core::container::ContainerRuntime::Podman,
        );
        k.cwd_inside = Some("/home/u/x".into());
        p.caller.cwd = None;
        let s = render_request(&p, &state(), None);
        assert!(s.contains("details unavailable"), "{s}");
        assert!(s.contains("container-internal"), "{s}");
        assert!(!s.contains("Bind to:"), "{s}");
        assert_eq!(container_options(&p.caller).len(), 0);
    }

    #[test]
    fn existing_grants_and_extend_are_shown() {
        let mut p = pending("r");
        let g = GrantId::new();
        if let PendingKind::Access { existing_grants, grant, why, .. } = &mut p.kind {
            *existing_grants = vec![handle(g, "A=password", Some("npm *"))];
            *grant = Some(g);
            *why = ApprovalReason::CommandNotCovered;
        }
        let mut st = state();
        let s = render_request(&p, &st, None);
        assert!(s.contains(&g.to_string()) && s.contains("cmd npm *"), "{s}");
        assert!(s.contains("create a NEW grant") && s.contains("[x] extend a grant"));
        assert!(s.contains(&format!("the agent used grant {g}")));
        st.extend = Some(g);
        assert!(render_request(&p, &st, None).contains(&format!("EXTEND grant {g}")));
    }

    fn set_command(p: &mut PendingApproval, c: &str) {
        if let PendingKind::Access { command, .. } = &mut p.kind {
            *command = Some(c.into());
        }
    }

    #[test]
    fn extension_keeps_the_grants_duration_class() {
        let now = Utc::now();
        let mut g = handle(GrantId::new(), "A=password", None);
        g.once = true;
        assert_eq!(extension_duration(&g, now, None), GrantDuration::Once);
        g.once = false;
        assert_eq!(extension_duration(&g, now, None), GrantDuration::Unlimited);
        g.expires_at = Some(now + chrono::Duration::minutes(10));
        assert_eq!(extension_duration(&g, now, None), GrantDuration::For(900));
        g.expires_at = Some(now + chrono::Duration::days(3));
        assert_eq!(extension_duration(&g, now, None), GrantDuration::For(7 * 86400));
        g.expires_at = Some(now - chrono::Duration::days(3));
        assert_eq!(extension_duration(&g, now, None), GrantDuration::For(900));
    }

    #[test]
    fn extending_follows_duration_and_pattern_unless_set_by_hand() {
        let mut p = pending("r");
        set_command(&mut p, "psql -c 'select 1'");
        let g1 = GrantId::new();
        let mut h = handle(g1, "A=password", Some("psql *"));
        h.expires_at = Some(Utc::now() + chrono::Duration::days(2));
        let existing = vec![h];
        let cmd = Some("psql -c 'select 1'");
        let mut st = state();
        st.command_pattern = Some("psql -c 'select 1'".into());
        st.duration = GrantDuration::For(3600);
        apply_extend(&mut st, &existing, cmd, Some(g1), None);
        assert_eq!(st.duration, GrantDuration::For(86400 * 7));
        assert_eq!(st.command_pattern.as_deref(), Some("psql *"));
        // back to "new": the previous values return
        apply_extend(&mut st, &existing, cmd, None, None);
        assert_eq!(st.duration, GrantDuration::For(3600));
        assert_eq!(st.command_pattern.as_deref(), Some("psql -c 'select 1'"));
        // a pattern set with [c] is never overwritten
        st.command_pattern = Some("psql -c *".into());
        st.edits.pattern_set = true;
        apply_extend(&mut st, &existing, cmd, Some(g1), None);
        assert_eq!(st.command_pattern.as_deref(), Some("psql -c *"));
        apply_extend(&mut st, &existing, cmd, None, None);
        assert_eq!(st.command_pattern.as_deref(), Some("psql -c *"));
        // a grant whose pattern does not cover the command keeps the earlier choice
        let other = GrantId::new();
        let existing2 = vec![handle(other, "A=password", Some("npm *"))];
        let mut st = state();
        st.command_pattern = Some("psql -c 'select 1'".into());
        apply_extend(&mut st, &existing2, cmd, Some(other), None);
        assert_eq!(st.command_pattern.as_deref(), Some("psql -c 'select 1'"));
    }

    #[test]
    fn extension_duration_respects_the_shared_limit() {
        let now = Utc::now();
        let mut g = handle(GrantId::new(), "A=password", None);
        g.once = false;
        assert_eq!(
            extension_duration(&g, now, Some(3600)),
            GrantDuration::For(3600),
            "unlimited is capped"
        );
        g.expires_at = Some(now + chrono::Duration::days(3));
        assert_eq!(extension_duration(&g, now, Some(900)), GrantDuration::For(900));
        assert_eq!(extension_duration(&g, now, Some(30 * 86400)), GrantDuration::For(7 * 86400));
    }

    #[test]
    fn renew_interval_is_sent_only_when_set_or_pairing() {
        let p = pending("r");
        let mut st = state();
        st.edits.renew_orig = None; // the agent's interval is unknown
        assert_eq!(renew_to_send(&p, &st), None, "the 1h default is not sent");
        st.edits.renew_set = true;
        st.renew = 7200;
        assert_eq!(renew_to_send(&p, &st), Some(7200));
        st.edits.renew_orig = Some(7200);
        assert_eq!(renew_to_send(&p, &st), None, "unchanged");
    }

    #[test]
    fn login_pick_needs_no_pattern() {
        let mut p = pending("r");
        p.kind = PendingKind::PickItem {
            agent_id: sesa_core::ids::AgentId::new(),
            targets: vec![],
            hint: None,
            uri: None,
            candidates: vec![],
            reason: "r".into(),
            mode: AccessMode::Exec,
            command: Some("ssh web1 ls /var/log/*.gz".into()),
            needs_item_pick: true,
            renders: vec![],
            helper: None,
            not_found: None,
            stale_id: false,
            login: true,
            context: None,
            candidates_kind: None,
        };
        let st = state();
        assert!(!pattern_needed(&p, &st, &[]));
        let s = render_request(&p, &st, None);
        assert!(!s.contains("[c] command pattern"), "{s}");
        if let PendingKind::PickItem { login, .. } = &mut p.kind {
            *login = false;
        }
        assert!(pattern_needed(&p, &st, &[]));
    }

    #[test]
    fn unsafe_command_needs_a_pattern_before_it_is_remembered() {
        let mut p = pending("r");
        set_command(&mut p, "echo *");
        let mut st = state();
        st.duration = GrantDuration::Once;
        assert!(!pattern_needed(&p, &st, &[]), "once stays possible");
        st.duration = GrantDuration::For(3600);
        assert!(pattern_needed(&p, &st, &[]));
        st.edits.pattern_set = true;
        assert!(!pattern_needed(&p, &st, &[]));
        // a safe command is fine
        set_command(&mut p, "echo hi");
        st.edits.pattern_set = false;
        assert!(!pattern_needed(&p, &st, &[]));
        // an extension replaces the pattern: needed even for once, unless the grant's covers it
        set_command(&mut p, "echo *");
        let g = GrantId::new();
        let existing = vec![handle(g, "A=password", Some("echo *"))];
        let mut st = state();
        st.duration = GrantDuration::Once;
        st.extend = Some(g);
        st.command_pattern = Some("echo *".into());
        assert!(!pattern_needed(&p, &st, &existing), "keeps the covering pattern");
        st.command_pattern = None;
        assert!(pattern_needed(&p, &st, &existing));
    }

    #[test]
    fn ssh_strings_never_get_an_unbound_approval() {
        let mut p = pending("r");
        set_command(&mut p, "ssh web1 uptime");
        let mut st = state();
        st.duration = GrantDuration::Once;
        st.command_pattern = None;
        assert!(!pattern_needed(&p, &st, &[]), "once: the daemon binds the exact command");
        assert!(binds_exactly(&st, Some("ssh web1 uptime")));
        assert!(!binds_exactly(&st, Some("psql x")));
        st.duration = GrantDuration::For(3600);
        assert!(pattern_needed(&p, &st, &[]), "remembered: an unbound grant is never served");
        st.command_pattern = Some("ssh web1 *".into());
        assert!(!pattern_needed(&p, &st, &[]));
        assert_eq!(
            default_command_pattern(&p).as_deref(),
            Some("ssh web1 *"),
            "this host by default"
        );
        // keep: an unbound grant cannot be kept for an ssh string
        let g = |pat: Option<&str>| handle(GrantId::new(), "A=password", pat);
        assert!(!keep_covers(&g(None), Some("ssh web1 uptime")));
        assert!(keep_covers(&g(None), Some("psql x")));
        assert!(keep_covers(&g(Some("ssh web1 *")), Some("ssh web1 uptime")));
        assert!(!keep_covers(&g(Some("ssh web* *")), Some("ssh webroot@evil x")));
        let mut exact = g(None);
        exact.command_exact = Some("ssh web1 uptime".into());
        assert!(!keep_covers(&exact, Some("ssh web1 uptime")), "an extension drops the binding");
    }

    #[test]
    fn request_line_calls_only_real_matches_matches() {
        use CandidatesKind::{SameName, UriMatches};
        let uri = Some("ssh://web1:22");
        let none = request_line(uri, 0, None, true, false);
        assert!(none.contains("no item matches") && !none.contains("only these"), "{none}");
        let login = request_line(uri, 2, Some(UriMatches), true, false);
        assert!(login.contains("2 login item(s) match") && login.contains("any item"), "{login}");
        let restricted = request_line(uri, 2, Some(UriMatches), false, false);
        assert!(restricted.contains("deny if the right one is missing"), "{restricted}");
        assert!(request_line(None, 2, Some(SameName), false, false).contains("have this name"));
        assert!(request_line(None, 0, None, false, true).contains("not found"));
    }

    #[test]
    fn pick_item_request_renders_targets_and_hint() {
        let mut p = pending("migrate\x1b[2J");
        p.kind = PendingKind::PickItem {
            agent_id: sesa_core::ids::AgentId::new(),
            targets: vec![
                TargetHint { target: "NB_USER".into(), selector: None },
                TargetHint { target: "NB_PASS".into(), selector: Some("password".into()) },
            ],
            hint: Some("netbox".into()),
            uri: None,
            candidates: vec![],
            reason: "migrate".into(),
            mode: AccessMode::Exec,
            command: Some("curl x".into()),
            needs_item_pick: true,
            renders: vec![],
            helper: None,
            not_found: None,
            stale_id: false,
            login: false,
            context: None,
            candidates_kind: None,
        };
        let mut st = state();
        let s = render_request(&p, &st, None);
        for want in [
            "item-less",
            "NB_USER",
            "NB_PASS (suggested field: password)",
            "Hint:     netbox",
            "Command:  curl x",
            "(nothing yet: press [p])",
            "[p] pick item and fields",
        ] {
            assert!(s.contains(want), "missing `{want}` in\n{s}");
        }
        assert!(!s.contains('\x1b'));
        st.picked = Some(("vw://home/alice/x".into(), "Netbox".into()));
        st.mapping = Some("NB_USER=username,NB_PASS=password".parse().unwrap());
        let s = render_request(&p, &st, None);
        assert!(s.contains("Picked:   Netbox -> NB_USER<-username, NB_PASS<-password"), "{s}");
    }

    #[test]
    fn target_suggestions_follow_hint_then_convention() {
        let avail = vec![
            FieldSelector::Username,
            FieldSelector::Password,
            FieldSelector::Totp,
            FieldSelector::Custom("api key".into()),
        ];
        assert_eq!(default_selector("DB_PASS", None, &avail), Some(1));
        assert_eq!(default_selector("DB_USER", None, &avail), Some(0));
        assert_eq!(default_selector("TOTP", None, &avail), Some(2));
        assert_eq!(default_selector("X", Some("password"), &avail), Some(1));
        // a hint for a field the item does not have falls back to the convention
        assert_eq!(default_selector("DB_USER", Some("notes"), &avail), Some(0));
        assert_eq!(default_selector("SOMETHING", None, &avail), None);
    }

    #[test]
    fn items_matching_the_hint_come_first() {
        use sesa_backend::{ItemKind, ItemSummary};
        let mk = |name: &str| ListedItem {
            account: "a".into(),
            item: ItemSummary {
                id: uuid::Uuid::new_v4(),
                name: name.into(),
                scope: sesa_core::item_ref::VaultScope::Personal,
                kind: ItemKind::Login,
                fields: vec![],
                reprompt: false,
                writable: true,
                revision: Utc::now(),
            },
            outside_scope: false,
            confirm_always: false,
        };
        let items = vec![mk("gitlab"), mk("NetBox admin"), mk("netbox api"), mk("other")];
        let o = order_by_hint(&items, Some("netbox admin"));
        assert_eq!(o[0].item.name, "NetBox admin");
        assert_eq!(o[1].item.name, "netbox api");
        assert_eq!(o[2].item.name, "gitlab");
        assert_eq!(order_by_hint(&items, None)[0].item.name, "gitlab");
        // Items outside the search scope come last, whatever the hint says.
        let mut flagged = items.clone();
        flagged[1].outside_scope = true;
        let o = order_by_hint(&flagged, Some("netbox admin"));
        assert_eq!(o[0].item.name, "netbox api");
        assert_eq!(o.last().unwrap().item.name, "NetBox admin");
    }

    #[test]
    fn compare_only_and_scope_warning_are_rendered() {
        let mut p = pending("check drift");
        if let PendingKind::Access { mode, outside_scope, verify, .. } = &mut p.kind {
            *mode = AccessMode::Verify;
            *outside_scope = true;
            *verify = Some(Box::new(sesa_client::proto::VerifyInfo {
                field: "password".into(),
                source: sesa_client::proto::VerifySource::File {
                    path: "deploy/.env\x1b[2J".into(),
                },
                many_compares: true,
            }));
        }
        let s = render_request(&p, &state(), None);
        for want in [
            "outside the agent's search scope",
            "compare only - the value is not revealed",
            "field password with a candidate from file deploy/.env",
            "many compares",
        ] {
            assert!(s.contains(want), "missing `{want}` in\n{s}");
        }
        assert!(!s.contains('\x1b'));
    }

    #[test]
    fn review_findings_are_listed_above_the_keys() {
        use sesa_client::proto::{ReviewFinding, ReviewSeverity, ReviewSource};
        let mut p = pending("r");
        let plain = render_request(&p, &state(), None);
        assert!(!plain.contains("Review"), "{plain}");
        p.findings = vec![
            ReviewFinding {
                source: ReviewSource::Rules,
                severity: ReviewSeverity::High,
                code: "network_exfil".into(),
                message: "curl can send data\x1b[2J".into(),
                evidence: None,
            },
            ReviewFinding {
                source: ReviewSource::Llm,
                severity: ReviewSeverity::Info,
                code: "x".into(),
                message: "m".into(),
                evidence: None,
            },
        ];
        let s = render_request(&p, &state(), None);
        let review = s.find("Review (advisory").expect("block");
        let keys = s.find("[a] approve").expect("keys");
        assert!(review < keys, "{s}");
        assert!(s.contains("! high network_exfil: curl can send data?[2J"), "{s}");
        assert!(s.contains("! info x [llm, no evidence]: m"), "{s}");
        assert!(!s.contains('\x1b'));
    }

    #[test]
    fn running_model_review_is_announced() {
        use sesa_client::proto::ReviewState;
        let mut p = pending("r");
        p.review_state = ReviewState::Running;
        let s = render_request(&p, &state(), None);
        assert!(s.contains("Review (advisory"), "{s}");
        assert!(s.contains("local model reviewing..."), "{s}");
        p.review_state = ReviewState::Done;
        assert!(!render_request(&p, &state(), None).contains("Review"));
    }

    #[test]
    fn model_summary_fit_evidence_and_deep_review_are_rendered() {
        use sesa_client::proto::{
            ReviewDetail, ReviewFinding, ReviewFit, ReviewSeverity, ReviewSource, ReviewState,
        };
        let mut p = pending("r");
        p.review_state = ReviewState::Done;
        p.review = Some(ReviewDetail {
            summary: Some("Runs psql\x1b[2J on this host.".into()),
            fit: Some(ReviewFit::Mismatch),
            fit_reason: Some("no migration in the command".into()),
            narrower: Some("drop the password".into()),
            dropped: 1,
            ..Default::default()
        });
        p.findings = vec![ReviewFinding {
            source: ReviewSource::Llm,
            severity: ReviewSeverity::Warn,
            code: "read_only".into(),
            message: "only a select".into(),
            evidence: Some("select 1".into()),
        }];
        let s = render_request(&p, &state(), None);
        assert!(s.contains("Summary: Runs psql?[2J on this host."), "{s}");
        assert!(s.contains("Fit:     MISMATCH - no migration"), "{s}");
        assert!(s.contains("! warn read_only [llm]: only a select"), "{s}");
        assert!(s.contains("> select 1"), "{s}");
        assert!(s.contains("Narrower: drop the password"), "{s}");
        assert!(s.contains("1 model finding(s) dropped"), "{s}");
        assert!(!s.contains("[v] deep review"), "{s}");
        assert!(!s.contains('\x1b'));
        p.deep_available = true;
        assert!(render_request(&p, &state(), None).contains("[v] deep review   [q] quit"));
        p.deep_state = ReviewState::Running;
        let s = render_request(&p, &state(), None);
        assert!(s.contains("deep review running") && !s.contains("[v] deep review"), "{s}");
        p.deep_state = ReviewState::Done;
        p.deep = Some(ReviewDetail {
            model: Some("big".into()),
            summary: Some("Thorough.".into()),
            findings: vec![ReviewFinding {
                source: ReviewSource::Llm,
                severity: ReviewSeverity::High,
                code: "leak".into(),
                message: "m".into(),
                evidence: None,
            }],
            ..Default::default()
        });
        let s = render_request(&p, &state(), None);
        assert!(s.contains("Deep review (big):"), "{s}");
        assert!(s.contains("Summary: Thorough."), "{s}");
        assert!(s.contains("! high leak [llm, no evidence]: m"), "{s}");
    }

    #[test]
    fn not_found_pick_names_the_term() {
        let mut p = pending("r");
        p.kind = PendingKind::PickItem {
            agent_id: sesa_core::ids::AgentId::new(),
            targets: vec![TargetHint { target: "TOKEN".into(), selector: Some("password".into()) }],
            hint: Some("netbox".into()),
            uri: None,
            candidates: vec![],
            reason: "r".into(),
            mode: AccessMode::Exec,
            command: None,
            needs_item_pick: true,
            renders: vec![],
            helper: None,
            not_found: Some("vw://h/a/0000".into()),
            stale_id: true,
            login: false,
            context: None,
            candidates_kind: None,
        };
        let s = render_request(&p, &state(), None);
        assert!(s.contains("remembered id vw://h/a/0000 is no longer valid"), "{s}");
        assert!(s.contains("the item was not found; you pick it"), "{s}");
    }

    #[test]
    fn rendering_shows_context_names_only_and_sanitizes() {
        let st = State {
            duration: GrantDuration::For(3600),
            renew: 3600,
            mapping: None,
            output: OutputMode::ExitCodeOnly,
            command_pattern: Some("psql *".into()),
            extend: None,
            edits: Edits::default(),
            picked: None,
            more: Vec::new(),
            preferred: Vec::new(),
            send: None,
            relay_trust: sesa_core::model::RelayTrust::Shared,
            claims: Vec::new(),
            container: None,
            remote_trust: None,
        };
        let s = render_request(&pending("deploy\nnow"), &st, None);
        for want in [
            "claude-code",
            "/usr/bin/sesa",
            "/work/proj",
            "laptop",
            "REMOTE: laptop",
            "reported by relay (unverified)",
            "demo-login",
            "DB_PASS<-password",
            "U<-username",
            "REVEAL",
            "no grant",
            "Duration: 1h",
            "Command:  psql -c 'select 1'",
            "Output:   exit-code-only",
            "Command pattern: psql *",
        ] {
            assert!(s.contains(want), "missing `{want}` in\n{s}");
        }
        assert!(!s.contains('\x1b'), "control characters must be stripped");
        assert!(s.contains("deploy?now"));
    }

    #[test]
    fn remote_caller_block_marks_everything_unverified() {
        use sesa_core::model::{RemoteCaller, ReportedProcess};
        let mut p = pending("r");
        p.caller.relay = Some(RemoteCaller {
            relay_id: AgentId::new(),
            relay_host: "laptop".into(),
            relay_user: "ci".into(),
            chain: vec![
                ReportedProcess { pid: 42, exe: Some("/usr/bin/sesa".into()), cmdline: vec![] },
                ReportedProcess { pid: 41, exe: Some("/usr/bin/claude".into()), cmdline: vec![] },
            ],
            project: Some("/work/proj".into()),
            route: None,
            trust: None,
            shared_max_secs: None,
            trust_override: false,
        });
        let s = render_request(&p, &state(), None);
        for want in [
            "Host:     REMOTE: laptop",
            "relay user ci",
            "Caller:   reported by relay (unverified)",
            "parent 1: /usr/bin/claude (pid 41)",
            "Project:  /work/proj",
            "bound to this host by default",
        ] {
            assert!(s.contains(want), "missing `{want}` in\n{s}");
        }
        // A local caller carries no remote wording.
        p.caller.remote = false;
        p.caller.relay = None;
        let s = render_request(&p, &state(), None);
        assert!(!s.contains("REMOTE") && !s.contains("unverified"), "{s}");
    }

    #[test]
    fn relay_pairing_shows_host_and_fingerprint() {
        let mut p = pending("r");
        p.caller.remote = false;
        p.kind = PendingKind::Pairing {
            code: "ABC234".into(),
            project: None,
            agent_type: Some("relay".into()),
            proposed_scope: Vec::new(),
            proposed_unresolved: Vec::new(),
            relay: Some(sesa_core::model::RelayInfo {
                trust: None,
                host: "build-1".into(),
                user: "ci".into(),
                machine_id: "m1".into(),
            }),
            fingerprint: Some("SHA256:abc".into()),
            workload: None,
        };
        let s = render_request(&p, &state(), None);
        assert!(s.contains("RELAY PAIRING: host build-1 user ci"), "{s}");
        assert!(s.contains("SHA256:abc"), "{s}");
    }

    #[test]
    fn pairing_shows_project_and_type() {
        let st = State {
            duration: GrantDuration::Once,
            renew: 3600,
            mapping: None,
            output: OutputMode::Masked,
            command_pattern: None,
            extend: None,
            edits: Edits::default(),
            picked: None,
            more: Vec::new(),
            preferred: Vec::new(),
            send: None,
            relay_trust: sesa_core::model::RelayTrust::Shared,
            claims: Vec::new(),
            container: None,
            remote_trust: None,
        };
        let mut p = pending("r");
        p.agent_name = "codex@web".into();
        p.kind = PendingKind::Pairing {
            code: "ABC234".into(),
            project: Some("/work/web".into()),
            agent_type: Some("codex".into()),
            proposed_scope: Vec::new(),
            proposed_unresolved: Vec::new(),
            relay: None,
            fingerprint: None,
            workload: None,
        };
        let s = render_request(&p, &st, None);
        assert!(s.contains("Pairing request: codex@web (codex) for project /work/web"), "{s}");
        assert!(s.contains("Anchor:") && s.contains("ABC234"));
    }

    #[test]
    fn lease_renewal_prompt_has_no_duration() {
        let mut p = pending("r");
        if let PendingKind::Access { why, .. } = &mut p.kind {
            *why = ApprovalReason::LeaseExpired;
        }
        let st = State {
            duration: GrantDuration::Once,
            renew: 900,
            mapping: None,
            output: OutputMode::Masked,
            command_pattern: None,
            extend: None,
            edits: Edits::default(),
            picked: None,
            more: Vec::new(),
            preferred: Vec::new(),
            send: None,
            relay_trust: sesa_core::model::RelayTrust::Shared,
            claims: Vec::new(),
            container: None,
            remote_trust: None,
        };
        let s = render_request(&p, &st, None);
        assert!(s.contains("renew lease") && !s.contains("[t] duration"));
        assert!(s.contains("15m"));
    }

    #[test]
    fn command_pattern_defaults_to_exactly_the_command() {
        let mut p = pending("r");
        if let PendingKind::Access { command, .. } = &mut p.kind {
            *command = Some(" psql -c 'select 1' ".into());
        }
        assert_eq!(default_command_pattern(&p).as_deref(), Some("psql -c 'select 1'"));
        if let PendingKind::Access { command, .. } = &mut p.kind {
            *command = None;
        }
        assert_eq!(default_command_pattern(&p), None);
    }

    #[test]
    fn pattern_suggestions_exact_and_first_word() {
        assert_eq!(pattern_suggestions("npm run build"), ["npm run build", "npm *"]);
        assert_eq!(pattern_suggestions("ls"), ["ls"]);
    }

    #[test]
    fn exact_is_not_offered_for_wildcards_multiline_or_long_commands() {
        let wild = "psql -c 'select * from users'";
        assert_eq!(pattern_suggestions(wild), ["psql *"]);
        assert!(exact_issue(wild).is_some());
        assert!(exact_issue("ls ?").is_some());
        assert!(exact_issue("a\nb").is_some());
        assert!(exact_issue(&"x".repeat(513)).is_some());
        assert!(exact_issue(&"x".repeat(512)).is_none());
        assert!(exact_issue("psql -c 'select 1'").is_none());
        let mut p = pending("x");
        if let PendingKind::Access { command, .. } = &mut p.kind {
            *command = Some(wild.into());
        }
        assert_eq!(default_command_pattern(&p), None);
        assert!(exact_problem(&p).is_some());
    }

    #[test]
    fn pattern_suggestions_offer_this_host_for_ssh() {
        assert_eq!(
            pattern_suggestions("ssh -i SHA256:abc web1 uptime"),
            ["ssh -i SHA256:abc web1 uptime", "ssh -i SHA256:abc web1 *"]
        );
        assert_eq!(
            pattern_suggestions("scp-down db1:/a /b"),
            ["scp-down db1:/a /b", "scp-down db1:*"]
        );
        // ssh-su: exact and "this host" (host, ssh user and su user), never a first-word `ssh-su *`
        assert_eq!(
            pattern_suggestions("ssh-su deploy@web1 --su root systemctl restart x"),
            ["ssh-su deploy@web1 --su root systemctl restart x", "ssh-su deploy@web1 --su root *"]
        );
    }

    #[test]
    fn pattern_suggestions_for_passkeys_stay_within_the_relying_party() {
        let get = "passkey-get example.org https://sso.example.org";
        assert_eq!(pattern_suggestions(get), [get, "passkey-get example.org *"]);
        let create = "passkey-create example.org https://sso.example.org demo";
        assert_eq!(pattern_suggestions(create), [create]);
    }

    #[test]
    fn su_line_shows_every_step_of_a_chain() {
        let id = "0b0e7c64-0000-4000-8000-000000000001";
        let l = su_line(&format!(
            "ssh-su technik@db1 --su root --su-password {id} --su postgres psql -l"
        ));
        assert_eq!(
            l,
            "Runs as:  postgres via a chain of 2 su steps on db1\nSu chain: technik -> root (su password from the vault) -> postgres (no password) -> command\n"
        );
        let l = su_line("ssh-su db1 --su root --su postgres psql -l");
        assert!(l.contains("Su chain: ssh user -> root (no password) -> postgres (no password)"));
        assert!(!l.contains(id));
    }

    #[test]
    fn repick_choices_are_parsed_and_labelled() {
        use sesa_client::proto::{Repick, RepickWhat as W};
        for (what, hop, want) in [
            ("key", None, Repick { what: W::Key, hop: None }),
            ("password", Some(1), Repick { what: W::Password, hop: Some(0) }),
            ("agent", Some(3), Repick { what: W::LocalAgent, hop: Some(2) }),
            ("su-password", None, Repick { what: W::SuPassword, hop: None }),
            ("enable-password", None, Repick { what: W::EnablePassword, hop: None }),
        ] {
            assert_eq!(parse_repick(what, hop), Ok(want), "{what}");
        }
        for (what, hop) in [("sudo", None), ("key", Some(0)), ("su-password", Some(1)), ("", None)]
        {
            assert!(parse_repick(what, hop).is_err(), "{what} {hop:?}");
        }
        assert_eq!(
            repick_label(Repick { what: W::Password, hop: None }),
            "pick another password login for the destination"
        );
        assert_eq!(
            repick_label(Repick { what: W::Key, hop: Some(0) }),
            "pick another SSH key for jump host 1"
        );
        let mut p = pending("x");
        assert_eq!(repick_line(&p), "");
        p.repick = vec![Repick { what: W::Key, hop: None }];
        assert!(repick_line(&p).starts_with("[l] choose another login"));
    }

    #[test]
    fn session_lines_name_profile_enable_password_and_every_command() {
        let h = "a".repeat(64);
        assert_eq!(
            session_lines(
                "ssh-session ops@sw1 --profile cisco-ios --enable-password 0b0e7c64-0000-4000-8000-000000000001 -- show version ; show clock"
            ),
            "Session:  CLI of the device sw1 (ssh login as ops) with the built-in profile cisco-ios; enable password from the vault\n    1. show version\n    2. show clock\n"
        );
        let t = session_lines(&format!("ssh-session sw1 --template {h} -- show version"));
        assert!(t.contains("TEMPLATE written by the agent") && t.contains(&h), "{t}");
        assert!(t.contains("no enable password from the vault"), "{t}");
        assert_eq!(session_lines("ssh sw1 show version"), "");
        // exact and "this host", never a first-word pattern
        let c = "ssh-session sw1 --profile cisco-ios -- show version";
        assert_eq!(pattern_suggestions(c), [c, "ssh-session sw1 --profile cisco-ios -- *"]);
    }

    #[test]
    fn su_line_names_the_su_user_the_ssh_user_and_the_password_source() {
        assert_eq!(
            su_line(
                "ssh-su deploy@web1 --su root --su-password 0b0e7c64-0000-4000-8000-000000000001 id"
            ),
            "Runs as:  root via su on web1 (ssh login as deploy); su password from the vault\n"
        );
        assert_eq!(
            su_line("ssh-su web1 --su postgres id"),
            "Runs as:  postgres via su on web1; no su password in the vault\n"
        );
        assert_eq!(su_line("ssh web1 id"), "");
    }

    #[test]
    fn events_are_deduplicated() {
        let mut q = VecDeque::new();
        let (mut seen, mut done) = (HashSet::new(), HashSet::new());
        let p = pending("x");
        let ev = || Event::NewApprovalRequest { pending: Box::new(p.clone()) };
        absorb(ev(), &mut q, &mut seen, &mut done);
        absorb(ev(), &mut q, &mut seen, &mut done);
        assert_eq!(q.len(), 1);
        absorb(
            Event::ApprovalResolved {
                request_id: p.id,
                outcome: sesa_client::proto::ApprovalOutcome::Denied,
            },
            &mut q,
            &mut seen,
            &mut done,
        );
        assert!(done.contains(&p.id));
    }
}
