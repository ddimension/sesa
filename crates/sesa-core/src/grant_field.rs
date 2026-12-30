//! Grant mirror fields in Vaultwarden items: one text field per grant, named
//! `agent_<name>_<grant uuid>`, whose value starts with `format: sesa/1` (older versions wrote
//! one field per agent and item, `agent_<name>_<agent uuid>`, with one block per grant, and no
//! format line: *legacy v0*, still read and migrated on the next write). See
//! `docs/grant-field-format.md`.

use std::fmt;

use chrono::{DateTime, FixedOffset, Utc};

use crate::GRANT_FIELD_PREFIX;
use crate::duration::{format_secs, parse_secs};
use crate::ids::{AgentId, GrantId};
use crate::model::{Agent, Grant, GrantStatus};
use uuid::Uuid;

/// Maximum length of the normalized display name in the field name.
pub const MAX_NAME_LEN: usize = 32;
/// Timestamps keep their offset so people can read them in local time.
const TIME_FORMAT: &str = "%Y-%m-%d %H:%M%:z";

/// First line of every field written by sesa (`format: sesa/1`).
pub const FORMAT_LINE: &str = "format: sesa/1";
/// Value of the `format` key.
pub const FORMAT_VALUE: &str = "sesa/1";
/// Highest format major version this build reads and writes.
pub const SUPPORTED_MAJOR: u32 = 1;
/// Longest field value (characters) the mirror writes; Bitwarden limits custom field values
/// to about 5,000 encrypted characters. Long `reason` texts are truncated with an ellipsis.
pub const MAX_VALUE_CHARS: usize = 4_400;

/// Format version of a sesa-written text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextFormat {
    /// No `format:` line: written by an older version (v0), accepted.
    Legacy,
    /// `format: sesa/1`.
    Current,
    /// A major version this build does not know (the raw value). Never treated as a
    /// revocation, never rewritten.
    Unsupported(String),
}

/// Reads the format line (the first non-blank line) of a field text.
pub fn text_format(text: &str) -> TextFormat {
    let Some(first) = text.lines().map(str::trim).find(|l| !l.is_empty()) else {
        return TextFormat::Legacy;
    };
    let Some((k, v)) = first.split_once(':') else {
        return TextFormat::Legacy;
    };
    if k.trim() != "format" {
        return TextFormat::Legacy;
    }
    let v = v.trim();
    let major = v
        .strip_prefix("sesa/")
        .and_then(|r| r.split('.').next())
        .and_then(|m| m.parse::<u32>().ok());
    match major {
        Some(SUPPORTED_MAJOR) => TextFormat::Current,
        _ => TextFormat::Unsupported(v.to_owned()),
    }
}

/// Keys written by sesa in this order; every other key is preserved after them.
const KNOWN_KEYS: [&str; 21] = [
    "format",
    "grant",
    "agent",
    "agent_name",
    "reason",
    "fields",
    "granted",
    "expires",
    "renew",
    "auth",
    "output",
    "command",
    "confirm",
    "claims",
    "container",
    "last_renew",
    "last_access",
    "project",
    "updated",
    "host",
    "status",
];

/// Error parsing a mirror field.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrantFieldError {
    /// Line without a `key: value` form.
    #[error("line without `key: value` form: `{0}`")]
    MalformedLine(String),
    /// Required key is absent.
    #[error("missing key `{0}`")]
    Missing(&'static str),
    /// Required key has an unreadable value.
    #[error("invalid value for `{0}`")]
    Invalid(&'static str),
}

/// Normalizes a display name: lowercase, anything but `[a-z0-9-]` becomes `-`, runs collapse,
/// edges trimmed, at most [`MAX_NAME_LEN`] characters. Empty results become `agent`.
pub fn normalize_name(display_name: &str) -> String {
    let mut out = String::new();
    for c in display_name.chars().flat_map(char::to_lowercase) {
        let c = if c.is_ascii_lowercase() || c.is_ascii_digit() { c } else { '-' };
        if c != '-' || !out.ends_with('-') {
            out.push(c);
        }
    }
    let mut t = out.trim_matches('-').to_owned();
    t.truncate(MAX_NAME_LEN); // ASCII only at this point
    let t = t.trim_end_matches('-');
    if t.is_empty() { "agent".to_owned() } else { t.to_owned() }
}

/// Legacy (v0) field name of an agent: `agent_<name>_<agent uuid>`.
#[must_use]
pub fn field_name(display_name: &str, agent_id: AgentId) -> String {
    format!("{GRANT_FIELD_PREFIX}{}_{agent_id}", normalize_name(display_name))
}

/// Field name of a grant: `agent_<name>_<grant uuid>`.
#[must_use]
pub fn grant_field_name(display_name: &str, grant_id: GrantId) -> String {
    format!("{GRANT_FIELD_PREFIX}{}_{grant_id}", normalize_name(display_name))
}

/// Splits `agent_<name>_<uuid>` into the name and the UUID suffix (a grant id in the current
/// format, an agent id in the legacy one; the content tells which, see [`classify_field`]).
#[must_use]
pub fn parse_field_suffix(field: &str) -> Option<(String, Uuid)> {
    let rest = field.strip_prefix(GRANT_FIELD_PREFIX)?;
    let (name, id) = rest.rsplit_once('_')?;
    if name.is_empty() {
        return None;
    }
    Some((name.to_owned(), Uuid::parse_str(id).ok()?))
}

/// What an `agent_*` field of an item is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldClass {
    /// Current format: exactly one grant whose id is the name suffix.
    PerGrant {
        /// Grant id from the field name.
        grant: GrantId,
        /// Owning agent, if the content names one.
        agent: Option<AgentId>,
    },
    /// Legacy v0: one field per agent (suffix = agent id), possibly several blocks.
    Legacy {
        /// Agent id from the field name.
        agent: AgentId,
    },
    /// Unknown format version or malformed; never a revocation, never rewritten.
    Unreadable,
    /// Not a sesa grant field name.
    Foreign,
}

/// Classifies a field by name and content.
#[must_use]
pub fn classify_field(name: &str, value: &str) -> FieldClass {
    let Some((_, suffix)) = parse_field_suffix(name) else {
        return FieldClass::Foreign;
    };
    match text_format(value) {
        TextFormat::Unsupported(_) => FieldClass::Unreadable,
        TextFormat::Legacy => FieldClass::Legacy { agent: AgentId::from_uuid(suffix) },
        TextFormat::Current => {
            let Ok(doc) = GrantFieldDoc::parse(value) else {
                return FieldClass::Unreadable;
            };
            match doc.blocks() {
                [b] if b.get("grant").and_then(|g| g.parse::<GrantId>().ok())
                    == Some(GrantId::from_uuid(suffix)) =>
                {
                    FieldClass::PerGrant {
                        grant: GrantId::from_uuid(suffix),
                        agent: b.get("agent").and_then(|a| a.parse().ok()),
                    }
                }
                _ => FieldClass::Unreadable,
            }
        }
    }
}

/// Splits a field name into the normalized name and the agent id.
#[must_use]
pub fn parse_field_name(field: &str) -> Option<(String, AgentId)> {
    let rest = field.strip_prefix(GRANT_FIELD_PREFIX)?;
    let (name, id) = rest.rsplit_once('_')?;
    if name.is_empty() {
        return None;
    }
    Some((name.to_owned(), id.parse().ok()?))
}

/// Renders a timestamp in the given offset.
#[must_use]
pub fn format_time(t: DateTime<Utc>, offset: FixedOffset) -> String {
    t.with_timezone(&offset).format(TIME_FORMAT).to_string()
}

/// Parses [`format_time`] output into UTC.
#[must_use]
pub fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_str(s.trim(), TIME_FORMAT).ok().map(|d| d.with_timezone(&Utc))
}

/// Ordered `key: value` lines. Unknown keys are preserved in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantFieldValue {
    /// `(key, value)` pairs in file order.
    lines: Vec<(String, String)>,
}

/// Keeps a value on one line so it cannot inject further keys.
fn single_line(s: &str) -> String {
    s.split(['\n', '\r']).map(str::trim).filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" ")
}

impl GrantFieldValue {
    /// Value of a key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.lines.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    /// Replaces the value of `key` in place or appends it. Newlines in values become spaces.
    pub fn set(&mut self, key: &str, value: &str) {
        let v = single_line(value);
        match self.lines.iter_mut().find(|(k, _)| k == key) {
            Some(l) => l.1 = v,
            None => self.lines.push((key.to_owned(), v)),
        }
    }

    /// Drops a key.
    pub fn remove(&mut self, key: &str) {
        self.lines.retain(|(k, _)| k != key);
    }

    /// Sets the `format`, `agent` and `agent_name` lines (identity of the owning agent).
    pub fn stamp(&mut self, agent: &Agent) {
        self.set("format", FORMAT_VALUE);
        self.set("agent", &agent.id.to_string());
        self.set("agent_name", &agent.display_name);
    }

    /// Known keys first in canonical order, then all other keys in their original order.
    pub fn normalize(&mut self) {
        let mut lines = std::mem::take(&mut self.lines);
        let mut out = Vec::with_capacity(lines.len());
        for k in KNOWN_KEYS {
            if let Some(i) = lines.iter().position(|(x, _)| x == k) {
                out.push(lines.remove(i));
            }
        }
        out.extend(lines);
        self.lines = out;
    }

    /// Shortens long values (`reason` first, then `command`, `project`, `fields`) with an
    /// ellipsis until the rendered text has at most `max` characters. The local database keeps
    /// the full texts.
    pub fn fit(&mut self, max: usize) {
        for key in ["reason", "command", "project", "fields"] {
            let len = self.to_string().chars().count();
            if len <= max {
                return;
            }
            let excess = len - max;
            if let Some((_, v)) = self.lines.iter_mut().find(|(k, _)| k == key) {
                let vl = v.chars().count();
                let keep = vl.saturating_sub(excess + 1);
                if keep == 0 {
                    *v = String::new();
                } else {
                    *v = v.chars().take(keep).collect::<String>() + "…";
                }
            }
        }
    }

    /// All lines in order.
    #[must_use]
    pub fn lines(&self) -> &[(String, String)] {
        &self.lines
    }

    /// Parses the text of a field. Blank lines are skipped; the first colon splits.
    ///
    /// # Errors
    ///
    /// A malformed line.
    pub fn parse(text: &str) -> Result<Self, GrantFieldError> {
        let mut lines = Vec::new();
        for l in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let (k, v) =
                l.split_once(':').ok_or_else(|| GrantFieldError::MalformedLine(l.to_owned()))?;
            lines.push((k.trim().to_owned(), v.trim().to_owned()));
        }
        Ok(Self { lines })
    }

    /// Writes the current state of `input` into the known keys, keeping unknown keys.
    pub fn apply(&mut self, input: &MirrorInput<'_>) {
        let (g, a, off) = (input.grant, input.agent, input.offset);
        self.set("grant", &g.id.to_string());
        self.set("reason", &g.reason);
        self.set("fields", &g.mapping.to_string());
        self.set("granted", &format!("{} by {}", format_time(g.granted_at, off), g.granted_by));
        let expires = match (g.expires_at, g.once) {
            (Some(e), _) => format_time(e, off),
            (None, true) => "once".to_owned(),
            (None, false) => "unlimited".to_owned(),
        };
        self.set("expires", &expires);
        self.set("renew", &format_secs(a.renew_interval_secs));
        self.set("auth", a.auth.label());
        self.set("output", g.output_mode.as_str());
        // one line: the mirror is line based, so an exact command is shown shortened
        match g.command_scope() {
            Some(c) => self.set("command", &c),
            None => self.remove("command"),
        }
        if g.confirm_each_use {
            self.set("confirm", "each_use");
        } else {
            self.remove("confirm");
        }
        if g.bindings.claims.is_empty() {
            self.remove("claims");
        } else {
            self.set("claims", &crate::oidc::constraints_text(&g.bindings.claims));
        }
        match g.bindings.container.as_ref().filter(|c| !c.is_empty()) {
            Some(c) => self.set("container", &c.to_line()),
            None => self.remove("container"),
        }
        if let Some(t) = input.last_renew {
            self.set("last_renew", &format_time(t, off));
        }
        if let Some(t) = g.last_access_at {
            let ctx = input.last_access_ctx.map_or_default(|c| format!(" ({c})"));
            self.set("last_access", &format!("{}{ctx}", format_time(t, off)));
        }
        match &a.project {
            Some(p) => self.set("project", &p.display().to_string()),
            None => self.remove("project"),
        }
        if let Some(h) = input.host {
            self.set("host", h);
        }
        self.set("status", &g.status.to_string());
        self.stamp(a);
        self.normalize();
        self.fit(MAX_VALUE_CHARS);
    }

    /// Records an approver edit: `updated: <time> by <who>`.
    pub fn set_updated(&mut self, at: DateTime<Utc>, by: &str, offset: FixedOffset) {
        self.set("updated", &format!("{} by {by}", format_time(at, offset)));
    }

    /// Builds a fresh value from a grant.
    #[must_use]
    pub fn from_grant(input: &MirrorInput<'_>) -> Self {
        let mut v = Self::default();
        v.apply(input);
        v
    }

    /// Reads the fields relevant for revocation detection.
    ///
    /// # Errors
    ///
    /// Missing or invalid required keys.
    pub fn view(&self) -> Result<MirrorView, GrantFieldError> {
        let req = |k: &'static str| self.get(k).ok_or(GrantFieldError::Missing(k));
        let grant_id = req("grant")?.parse().map_err(|_| GrantFieldError::Invalid("grant"))?;
        let status = match req("status")? {
            "active" => MirrorStatus::Active,
            "revoked" => MirrorStatus::Revoked,
            "expired" => MirrorStatus::Expired,
            "consumed" => MirrorStatus::Consumed,
            other => MirrorStatus::Other(other.to_owned()),
        };
        let expires = match req("expires")? {
            "unlimited" => MirrorExpiry::Unlimited,
            "once" => MirrorExpiry::Once,
            t => MirrorExpiry::At(parse_time(t).ok_or(GrantFieldError::Invalid("expires"))?),
        };
        let renew_secs =
            parse_secs(req("renew")?).map_err(|_| GrantFieldError::Invalid("renew"))?;
        Ok(MirrorView { grant_id, status, expires, fields: req("fields")?.to_owned(), renew_secs })
    }
}

impl fmt::Display for GrantFieldValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, (k, v)) in self.lines.iter().enumerate() {
            if i > 0 {
                f.write_str("\n")?;
            }
            write!(f, "{k}: {v}")?;
        }
        Ok(())
    }
}

/// Maximum number of finished (revoked, expired, consumed) blocks kept in a field besides the
/// active ones.
pub const MAX_FINISHED_BLOCKS: usize = 5;

/// The whole text of an `agent_<name>_<uuid>` field: one block per grant of the agent on the
/// item. Blocks are separated by a blank line and each starts with `grant: <id>`. A field
/// written before multiple grants existed holds a single block and parses unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantFieldDoc {
    /// One entry per grant.
    blocks: Vec<GrantFieldValue>,
}

impl GrantFieldDoc {
    /// Parses the field text. A new block starts at every `grant:` line (blank lines are
    /// separators only, so a deleted blank line does not merge two blocks); lines before the
    /// first `grant:` line form a block of their own.
    ///
    /// # Errors
    ///
    /// A malformed line.
    pub fn parse(text: &str) -> Result<Self, GrantFieldError> {
        let mut blocks: Vec<GrantFieldValue> = Vec::new();
        for l in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let (k, v) =
                l.split_once(':').ok_or_else(|| GrantFieldError::MalformedLine(l.to_owned()))?;
            let (k, v) = (k.trim(), v.trim());
            let has_grant = |b: &GrantFieldValue| b.lines.iter().any(|(x, _)| x == "grant");
            if blocks.is_empty() || (k == "grant" && blocks.last().is_some_and(has_grant)) {
                blocks.push(GrantFieldValue::default());
            }
            if let Some(b) = blocks.last_mut() {
                b.lines.push((k.to_owned(), v.to_owned()));
            }
        }
        Ok(Self { blocks })
    }

    /// Blocks in file order.
    #[must_use]
    pub fn blocks(&self) -> &[GrantFieldValue] {
        &self.blocks
    }

    /// True if the field holds no block.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Grant id of a block, if readable.
    pub(crate) fn id_of(b: &GrantFieldValue) -> Option<GrantId> {
        b.get("grant").and_then(|g| g.parse().ok())
    }

    /// The block of grant `id`.
    #[must_use]
    pub fn block(&self, id: GrantId) -> Option<&GrantFieldValue> {
        self.blocks.iter().find(|b| Self::id_of(b) == Some(id))
    }

    /// The block of grant `id`, created (empty, at the end) if missing.
    pub fn block_mut(&mut self, id: GrantId) -> &mut GrantFieldValue {
        let i = if let Some(i) = self.blocks.iter().position(|b| Self::id_of(b) == Some(id)) {
            i
        } else {
            self.blocks.push(GrantFieldValue::default());
            self.blocks.len() - 1
        };
        &mut self.blocks[i]
    }

    /// Removes the block of grant `id`; true if there was one.
    pub fn remove_block(&mut self, id: GrantId) -> bool {
        let n = self.blocks.len();
        self.blocks.retain(|b| Self::id_of(b) != Some(id));
        self.blocks.len() != n
    }

    /// Drops the oldest finished blocks beyond [`MAX_FINISHED_BLOCKS`]; `keep` is never dropped.
    pub fn prune_finished(&mut self, keep: GrantId) {
        let finished = |b: &GrantFieldValue| {
            matches!(b.get("status"), Some("revoked" | "expired" | "consumed"))
        };
        let total =
            self.blocks.iter().filter(|b| finished(b) && Self::id_of(b) != Some(keep)).count();
        let mut drop = total.saturating_sub(MAX_FINISHED_BLOCKS);
        self.blocks.retain(|b| {
            if drop > 0 && finished(b) && Self::id_of(b) != Some(keep) {
                drop -= 1;
                false
            } else {
                true
            }
        });
    }
}

impl fmt::Display for GrantFieldDoc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.blocks.iter().enumerate() {
            if i > 0 {
                f.write_str("\n\n")?;
            }
            write!(f, "{b}")?;
        }
        Ok(())
    }
}

/// Everything needed to render a grant into a mirror field.
#[derive(Debug)]
pub struct MirrorInput<'a> {
    /// Grant to render.
    pub grant: &'a Grant,
    /// Agent that holds it.
    pub agent: &'a Agent,
    /// Host name of the request.
    pub host: Option<&'a str>,
    /// Local UTC offset used for all timestamps.
    pub offset: FixedOffset,
    /// Last lease renewal.
    pub last_renew: Option<DateTime<Utc>>,
    /// e.g. `claude-code, ~/projects/x`.
    pub last_access_ctx: Option<&'a str>,
}

/// Grant state as written in the field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirrorStatus {
    /// In force.
    Active,
    /// Revoked.
    Revoked,
    /// Past its expiry.
    Expired,
    /// One-time grant already used.
    Consumed,
    /// Unrecognized text (someone edited the field).
    Other(String),
}

/// Expiry as written in the field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirrorExpiry {
    /// No expiry.
    Unlimited,
    /// Single use.
    Once,
    /// Expires at this instant.
    At(DateTime<Utc>),
}

/// Parsed view of a mirror field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorView {
    /// Grant the block belongs to.
    pub grant_id: GrantId,
    /// State of the grant.
    pub status: MirrorStatus,
    /// Expiry.
    pub expires: MirrorExpiry,
    /// Granted fields.
    pub fields: String,
    /// Renewal interval in seconds.
    pub renew_secs: u64,
}

/// Outcome of comparing a grant with the agent fields currently in the vault item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirrorCheck {
    /// Field/block present and not revoked.
    Intact,
    /// The field of the grant was deleted (a revocation of this grant). For a legacy field:
    /// the whole per-agent field was deleted (a revocation of all grants in it).
    FieldMissing,
    /// Legacy only: the block of this grant was deleted from the per-agent field.
    BlockMissing,
    /// `status: revoked` was set (a revocation).
    StatusRevoked,
    /// The field could not be parsed or has an unknown format version; do not revoke,
    /// surface a warning.
    Unreadable,
}

impl MirrorCheck {
    /// True if the local grant must be revoked.
    #[must_use]
    pub const fn is_revocation(&self) -> bool {
        matches!(self, Self::FieldMissing | Self::BlockMissing | Self::StatusRevoked)
    }
}

/// Judges one block of an agent field.
fn status_check(block: &GrantFieldValue) -> MirrorCheck {
    match block.view() {
        Err(_) => MirrorCheck::Unreadable,
        Ok(v) if v.status == MirrorStatus::Revoked => MirrorCheck::StatusRevoked,
        Ok(_) => MirrorCheck::Intact,
    }
}

/// Detects reverse-direction revocation of `grant` from the item's `agent_*` fields
/// (`(name, value)` pairs as returned by the backend).
///
/// The grant's own field (`agent_<name>_<grant id>`) wins; otherwise a legacy per-agent field
/// (`agent_<name>_<agent id>`, no format line) is searched for the grant's block. The stored
/// name may carry an older display name; only the UUID suffix and the content are authoritative.
pub fn check_mirror(grant: &Grant, agent: &Agent, fields: &[(String, String)]) -> MirrorCheck {
    let with_suffix =
        |u: Uuid| fields.iter().find(|(n, _)| parse_field_suffix(n).is_some_and(|(_, s)| s == u));
    if let Some((n, v)) = with_suffix(grant.id.as_uuid()) {
        return match classify_field(n, v) {
            FieldClass::PerGrant { .. } => match GrantFieldDoc::parse(v) {
                Ok(doc) => doc.blocks().first().map_or(MirrorCheck::Unreadable, status_check),
                Err(_) => MirrorCheck::Unreadable,
            },
            _ => MirrorCheck::Unreadable,
        };
    }
    let Some((n, value)) = with_suffix(agent.id.as_uuid()) else {
        return MirrorCheck::FieldMissing;
    };
    if !matches!(classify_field(n, value), FieldClass::Legacy { .. }) {
        return MirrorCheck::Unreadable;
    }
    let Ok(doc) = GrantFieldDoc::parse(value) else {
        return MirrorCheck::Unreadable;
    };
    let Some(block) = doc.block(grant.id) else {
        // A field in which no block has a readable `grant:` line at all is garbage, not a
        // deliberate deletion of this block.
        return if doc.blocks().iter().any(|b| b.view().is_ok()) {
            MirrorCheck::BlockMissing
        } else {
            MirrorCheck::Unreadable
        };
    };
    status_check(block)
}

/// The blocks of a legacy per-agent field as ready-to-write per-grant values (identity lines
/// added, unknown keys kept). Blocks without a readable `grant:` id are dropped.
#[must_use]
pub fn split_legacy(doc: &GrantFieldDoc, agent: &Agent) -> Vec<(GrantId, GrantFieldValue)> {
    doc.blocks()
        .iter()
        .filter_map(|b| {
            let id = GrantFieldDoc::id_of(b)?;
            let mut v = b.clone();
            v.stamp(agent);
            v.normalize();
            Some((id, v))
        })
        .collect()
}

/// Names of finished (revoked, expired, consumed) current-format grant fields of `agent` beyond
/// the [`MAX_FINISHED_BLOCKS`] newest (by `granted`); `keep` is never listed.
pub fn finished_to_prune(
    fields: &[(String, String)],
    agent: AgentId,
    keep: GrantId,
) -> Vec<String> {
    let mut finished: Vec<(Option<DateTime<Utc>>, String)> = Vec::new();
    for (n, v) in fields {
        let FieldClass::PerGrant { grant, agent: a } = classify_field(n, v) else {
            continue;
        };
        if grant == keep || a != Some(agent) {
            continue;
        }
        let Ok(doc) = GrantFieldDoc::parse(v) else {
            continue;
        };
        let Some(b) = doc.blocks().first() else {
            continue;
        };
        if matches!(b.get("status"), Some("revoked" | "expired" | "consumed")) {
            let at = b.get("granted").and_then(|g| g.split(" by ").next()).and_then(parse_time);
            finished.push((at, n.clone()));
        }
    }
    finished.sort();
    let drop = finished.len().saturating_sub(MAX_FINISHED_BLOCKS);
    finished.into_iter().take(drop).map(|(_, n)| n).collect()
}

impl From<GrantStatus> for MirrorStatus {
    fn from(s: GrantStatus) -> Self {
        match s {
            GrantStatus::Active => Self::Active,
            GrantStatus::Revoked => Self::Revoked,
            GrantStatus::Expired => Self::Expired,
            GrantStatus::Consumed => Self::Consumed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::testutil::*;

    #[test]
    fn name_normalization() {
        for (i, o) in [
            ("Claude Code", "claude-code"),
            ("  --Foo__Bar!! ", "foo-bar"),
            ("Ünï", "n"),
            ("", "agent"),
            ("!!!", "agent"),
            ("a-b", "a-b"),
            (&"x".repeat(40), &"x".repeat(32)),
            ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa b", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ] {
            assert_eq!(normalize_name(i), o, "{i}");
        }
    }

    #[test]
    fn field_name_roundtrip() {
        let id = AgentId::new();
        let f = field_name("Claude Code", id);
        assert_eq!(f, format!("agent_claude-code_{id}"));
        assert_eq!(parse_field_name(&f), Some(("claude-code".into(), id)));
        assert_eq!(parse_field_name("agent_x_notauuid"), None);
        assert_eq!(parse_field_name("other_x_1"), None);
        assert_eq!(parse_field_name(&format!("agent__{id}")), None);
        assert_eq!(parse_field_name("agent_"), None);
    }

    #[test]
    fn value_parse_and_unknown_keys() {
        let mut v = GrantFieldValue::parse("grant: x\nweird: a: b\n\nstatus: active").unwrap();
        assert_eq!(v.get("weird"), Some("a: b"));
        v.set("status", "revoked");
        v.set("reason", "line1\nline2\r\nline3");
        assert_eq!(
            v.to_string(),
            "grant: x\nweird: a: b\nstatus: revoked\nreason: line1 line2 line3"
        );
        assert!(GrantFieldValue::parse("no colon").is_err());
        v.remove("weird");
        assert_eq!(v.get("weird"), None);
    }

    fn fixture() -> (Agent, Grant, FixedOffset) {
        let a = agent(5);
        let mut g = grant(&a, "DB_USER=username, DB_PASS=password");
        g.reason = "Migrate\nthe DB".into();
        g.last_access_at = Some(t(1));
        (a, g, FixedOffset::east_opt(3600).unwrap())
    }

    #[test]
    fn project_line_only_when_set() {
        let (mut a, g, off) = fixture();
        let mk = |a: &Agent| {
            GrantFieldValue::from_grant(&MirrorInput {
                grant: &g,
                agent: a,
                host: None,
                offset: off,
                last_renew: None,
                last_access_ctx: None,
            })
        };
        assert_eq!(mk(&a).get("project"), None);
        a.project = Some("/home/u/web".into());
        let v = mk(&a);
        assert_eq!(v.get("project"), Some("/home/u/web"));
        assert_eq!(GrantFieldValue::parse(&v.to_string()).unwrap(), v);
    }

    #[test]
    fn grant_to_value_and_back() {
        let (a, g, off) = fixture();
        let input = MirrorInput {
            grant: &g,
            agent: &a,
            host: Some("laptop-av"),
            offset: off,
            last_renew: Some(t(1)),
            last_access_ctx: Some("claude-code, ~/x"),
        };
        let v = GrantFieldValue::from_grant(&input);
        let text = v.to_string();
        assert!(text.contains("reason: Migrate the DB"));
        assert!(text.contains("fields: DB_USER=username, DB_PASS=password"));
        assert!(text.contains("renew: 1h"));
        assert!(text.contains("host: laptop-av"));
        assert!(text.contains("output: masked"));
        assert!(text.contains("auth: bearer"));
        assert!(!text.contains("command:"));
        assert!(
            text.contains(&format!("granted: {} by andre@laptop", format_time(g.granted_at, off)))
        );
        assert!(text.contains("(claude-code, ~/x)"));
        let back = GrantFieldValue::parse(&text).unwrap();
        assert_eq!(back, v);
        let view = back.view().unwrap();
        assert_eq!(view.grant_id, g.id);
        assert_eq!(view.status, MirrorStatus::Active);
        assert_eq!(view.expires, MirrorExpiry::At(g.expires_at.unwrap()));
        assert_eq!(view.renew_secs, 3600);
        assert_eq!(view.fields, "DB_USER=username, DB_PASS=password");
    }

    #[test]
    fn updated_line_roundtrip() {
        let (a, g, off) = fixture();
        let mut v = GrantFieldValue::from_grant(&MirrorInput {
            grant: &g,
            agent: &a,
            host: None,
            offset: off,
            last_renew: None,
            last_access_ctx: None,
        });
        assert_eq!(v.get("updated"), None);
        v.set_updated(t(5), "approver", off);
        assert_eq!(
            v.get("updated"),
            Some(format!("{} by approver", format_time(t(5), off)).as_str())
        );
        let back = GrantFieldValue::parse(&v.to_string()).unwrap();
        assert_eq!(back, v);
        assert!(back.view().is_ok());
        // a later apply keeps the line
        let mut v2 = back.clone();
        v2.set("reason", "x");
        assert!(v2.get("updated").is_some());
    }

    #[test]
    fn output_and_command_lines() {
        fn mk<'a>(g: &'a Grant, a: &'a Agent, off: FixedOffset) -> MirrorInput<'a> {
            MirrorInput {
                grant: g,
                agent: a,
                host: None,
                offset: off,
                last_renew: None,
                last_access_ctx: None,
            }
        }
        let (a, mut g, off) = fixture();
        g.output_mode = crate::model::OutputMode::ExitCodeOnly;
        g.command_pattern = Some("psql -c *".into());
        let mut v = GrantFieldValue::from_grant(&mk(&g, &a, off));
        assert_eq!(v.get("output"), Some("exit-code-only"));
        assert_eq!(v.get("command"), Some("psql -c *"));
        let back = GrantFieldValue::parse(&v.to_string()).unwrap();
        assert_eq!(back, v);
        g.command_pattern = None;
        v.apply(&mk(&g, &a, off));
        assert_eq!(v.get("command"), None);
    }

    #[test]
    fn confirm_line_roundtrip() {
        fn mk<'a>(g: &'a Grant, a: &'a Agent, off: FixedOffset) -> MirrorInput<'a> {
            MirrorInput {
                grant: g,
                agent: a,
                host: None,
                offset: off,
                last_renew: None,
                last_access_ctx: None,
            }
        }
        let (a, mut g, off) = fixture();
        let mut v = GrantFieldValue::from_grant(&mk(&g, &a, off));
        assert_eq!(v.get("confirm"), None);
        g.confirm_each_use = true;
        v.apply(&mk(&g, &a, off));
        assert_eq!(v.get("confirm"), Some("each_use"));
        let text = v.to_string();
        // canonical position: after `command` / `output`, before `status`
        let (ci, si) = (text.find("confirm:").unwrap(), text.find("status:").unwrap());
        assert!(ci < si);
        assert_eq!(GrantFieldValue::parse(&text).unwrap(), v);
        g.confirm_each_use = false;
        v.apply(&mk(&g, &a, off));
        assert_eq!(v.get("confirm"), None);
    }

    #[test]
    fn expiry_variants_and_status() {
        let (a, mut g, off) = fixture();
        let mk = |g: &Grant| {
            GrantFieldValue::from_grant(&MirrorInput {
                grant: g,
                agent: &a,
                host: None,
                offset: off,
                last_renew: None,
                last_access_ctx: None,
            })
        };
        g.expires_at = None;
        assert_eq!(mk(&g).view().unwrap().expires, MirrorExpiry::Unlimited);
        g.once = true;
        assert_eq!(mk(&g).view().unwrap().expires, MirrorExpiry::Once);
        g.status = GrantStatus::Revoked;
        assert_eq!(mk(&g).view().unwrap().status, MirrorStatus::Revoked);
        assert_eq!(MirrorStatus::from(GrantStatus::Consumed), MirrorStatus::Consumed);
    }

    #[test]
    fn time_format() {
        let off = FixedOffset::east_opt(3600).unwrap();
        let s = format_time(t(0), off);
        assert_eq!(s.len(), 22);
        assert!(s.ends_with("+01:00"));
        assert_eq!(parse_time(&s), Some(t(0)));
        assert_eq!(parse_time("garbage"), None);
    }

    fn block_text(a: &Agent, g: &Grant, off: FixedOffset) -> GrantFieldValue {
        GrantFieldValue::from_grant(&MirrorInput {
            grant: g,
            agent: a,
            host: None,
            offset: off,
            last_renew: None,
            last_access_ctx: None,
        })
    }

    /// A block as an old version (v0) wrote it: no format and identity lines.
    fn legacy_block(a: &Agent, g: &Grant, off: FixedOffset) -> GrantFieldValue {
        let mut v = block_text(a, g, off);
        for k in ["format", "agent", "agent_name"] {
            v.remove(k);
        }
        v
    }

    #[test]
    fn revocation_detection() {
        let (a, g, off) = fixture();
        let name = field_name(&a.display_name, a.id);
        let mk = |g: &Grant| legacy_block(&a, g, off).to_string();
        let ok = vec![(name.clone(), mk(&g))];
        assert_eq!(check_mirror(&g, &a, &ok), MirrorCheck::Intact);
        assert_eq!(check_mirror(&g, &a, &[]), MirrorCheck::FieldMissing);
        let unrelated = vec![
            ("agent_other_x".to_owned(), "grant: 1".to_owned()),
            ("api".to_owned(), "v".to_owned()),
        ];
        assert!(check_mirror(&g, &a, &unrelated).is_revocation());
        let mut edited = g.clone();
        edited.status = GrantStatus::Revoked;
        let rev = vec![(name.clone(), mk(&edited))];
        assert_eq!(check_mirror(&g, &a, &rev), MirrorCheck::StatusRevoked);
        let bad = vec![(name.clone(), "garbage".to_owned())];
        assert_eq!(check_mirror(&g, &a, &bad), MirrorCheck::Unreadable);
        let bad2 = vec![(name.clone(), "foo: bar".to_owned())];
        assert_eq!(check_mirror(&g, &a, &bad2), MirrorCheck::Unreadable);
        assert!(!MirrorCheck::Unreadable.is_revocation());
        // another grant's block only: this block was deleted
        let mut other = g.clone();
        other.id = GrantId::new();
        let only_other = vec![(name, mk(&other))];
        assert_eq!(check_mirror(&g, &a, &only_other), MirrorCheck::BlockMissing);
        assert!(MirrorCheck::BlockMissing.is_revocation());
    }

    #[test]
    fn multi_block_roundtrip_and_per_block_revocation() {
        let (a, g1, off) = fixture();
        let mut g2 = g1.clone();
        g2.id = GrantId::new();
        g2.command_pattern = Some("psql *".into());
        let mut g3 = g1.clone();
        g3.id = GrantId::new();
        let mut doc = GrantFieldDoc::default();
        for g in [&g1, &g2, &g3] {
            let b = doc.block_mut(g.id);
            *b = legacy_block(&a, g, off);
        }
        let text = doc.to_string();
        // blocks are separated by a blank line and each starts with its grant line
        assert_eq!(text.matches("\n\ngrant: ").count(), 2, "{text}");
        assert!(text.starts_with(&format!("grant: {}", g1.id)));
        assert_eq!(GrantFieldDoc::parse(&text).unwrap(), doc);
        // a lost blank line does not merge blocks
        let squeezed = text.replace("\n\n", "\n");
        assert_eq!(GrantFieldDoc::parse(&squeezed).unwrap().blocks().len(), 3);
        let name = field_name(&a.display_name, a.id);
        let check = |g: &Grant, text: &str| check_mirror(g, &a, &[(name.clone(), text.to_owned())]);
        for g in [&g1, &g2, &g3] {
            assert_eq!(check(g, &text), MirrorCheck::Intact);
        }
        // revoke the middle block by hand: only that grant is affected
        let mut d = GrantFieldDoc::parse(&text).unwrap();
        d.block_mut(g2.id).set("status", "revoked");
        let t2 = d.to_string();
        assert_eq!(check(&g1, &t2), MirrorCheck::Intact);
        assert_eq!(check(&g2, &t2), MirrorCheck::StatusRevoked);
        assert_eq!(check(&g3, &t2), MirrorCheck::Intact);
        // deleting a block revokes only that grant
        let mut d = GrantFieldDoc::parse(&text).unwrap();
        assert!(d.remove_block(g1.id));
        let t3 = d.to_string();
        assert_eq!(check(&g1, &t3), MirrorCheck::BlockMissing);
        assert_eq!(check(&g2, &t3), MirrorCheck::Intact);
        assert_eq!(check(&g3, &t3), MirrorCheck::Intact);
    }

    #[test]
    fn old_single_block_content_parses() {
        let (a, g, off) = fixture();
        let old = block_text(&a, &g, off).to_string();
        let doc = GrantFieldDoc::parse(&old).unwrap();
        assert_eq!(doc.blocks().len(), 1);
        assert!(doc.block(g.id).is_some());
        assert_eq!(doc.to_string(), old);
        assert!(GrantFieldDoc::parse("").unwrap().is_empty());
    }

    #[test]
    fn finished_blocks_are_pruned() {
        let (a, g, off) = fixture();
        let mut doc = GrantFieldDoc::default();
        let mut ids = Vec::new();
        for _ in 0..(MAX_FINISHED_BLOCKS + 3) {
            let mut x = g.clone();
            x.id = GrantId::new();
            x.status = GrantStatus::Revoked;
            doc.block_mut(x.id).apply(&MirrorInput {
                grant: &x,
                agent: &a,
                host: None,
                offset: off,
                last_renew: None,
                last_access_ctx: None,
            });
            ids.push(x.id);
        }
        doc.block_mut(g.id).apply(&MirrorInput {
            grant: &g,
            agent: &a,
            host: None,
            offset: off,
            last_renew: None,
            last_access_ctx: None,
        });
        doc.prune_finished(g.id);
        assert_eq!(doc.blocks().len(), MAX_FINISHED_BLOCKS + 1);
        assert!(doc.block(g.id).is_some());
        assert!(doc.block(ids[0]).is_none());
        assert!(doc.block(*ids.last().unwrap()).is_some());
    }
}

#[cfg(test)]
mod format_tests {
    use super::*;
    use crate::model::testutil::*;

    fn off() -> FixedOffset {
        FixedOffset::east_opt(3600).unwrap()
    }

    fn value(a: &Agent, g: &Grant) -> GrantFieldValue {
        GrantFieldValue::from_grant(&MirrorInput {
            grant: g,
            agent: a,
            host: Some("h"),
            offset: off(),
            last_renew: None,
            last_access_ctx: None,
        })
    }

    #[test]
    fn grant_field_name_uses_grant_id_and_roundtrips() {
        let a = agent(5);
        let g = grant(&a, "A=password");
        let n = grant_field_name(&a.display_name, g.id);
        assert_eq!(n, format!("agent_claude-code_{}", g.id));
        assert_eq!(parse_field_suffix(&n), Some(("claude-code".into(), g.id.as_uuid())));
        let v = value(&a, &g).to_string();
        assert!(v.starts_with("format: sesa/1\ngrant: "), "{v}");
        assert!(v.contains(&format!("\nagent: {}\n", a.id)));
        assert!(v.contains("\nagent_name: Claude Code\n"));
        assert_eq!(classify_field(&n, &v), FieldClass::PerGrant { grant: g.id, agent: Some(a.id) });
        // roundtrip through parse
        assert_eq!(GrantFieldValue::parse(&v).unwrap().to_string(), v);
    }

    #[test]
    fn classify_legacy_and_ambiguous_names() {
        let a = agent(5);
        let g = grant(&a, "A=password");
        let legacy_name = field_name(&a.display_name, a.id);
        let mut lv = value(&a, &g);
        for k in ["format", "agent", "agent_name"] {
            lv.remove(k);
        }
        assert_eq!(
            classify_field(&legacy_name, &lv.to_string()),
            FieldClass::Legacy { agent: a.id }
        );
        // same name shape, but the content says per-grant -> the suffix must match the grant
        let wrong = value(&a, &g).to_string();
        assert_eq!(classify_field(&legacy_name, &wrong), FieldClass::Unreadable);
        assert_eq!(classify_field("api_key", "x"), FieldClass::Foreign);
    }

    #[test]
    fn per_grant_revoke_is_exact() {
        let a = agent(5);
        let g1 = grant(&a, "A=password");
        let mut g2 = g1.clone();
        g2.id = GrantId::new();
        let f = |g: &Grant| (grant_field_name(&a.display_name, g.id), value(&a, g).to_string());
        let (f1, f2) = (f(&g1), f(&g2));
        let both = vec![f1.clone(), f2.clone()];
        assert_eq!(check_mirror(&g1, &a, &both), MirrorCheck::Intact);
        assert_eq!(check_mirror(&g2, &a, &both), MirrorCheck::Intact);
        // deleting the field of g1 revokes only g1
        let only2 = vec![f2.clone()];
        assert_eq!(check_mirror(&g1, &a, &only2), MirrorCheck::FieldMissing);
        assert_eq!(check_mirror(&g2, &a, &only2), MirrorCheck::Intact);
        // status: revoked in one field
        let mut r = GrantFieldValue::parse(&f1.1).unwrap();
        r.set("status", "revoked");
        let edited = vec![(f1.0.clone(), r.to_string()), f2];
        assert_eq!(check_mirror(&g1, &a, &edited), MirrorCheck::StatusRevoked);
        assert_eq!(check_mirror(&g2, &a, &edited), MirrorCheck::Intact);
        // a renamed field (older display name) still matches by suffix
        let renamed = vec![(format!("agent_old-name_{}", g1.id), f1.1)];
        assert_eq!(check_mirror(&g1, &a, &renamed), MirrorCheck::Intact);
    }

    #[test]
    fn legacy_multi_block_is_read_and_split() {
        let a = agent(5);
        let g1 = grant(&a, "A=password");
        let mut g2 = g1.clone();
        g2.id = GrantId::new();
        let mut doc = GrantFieldDoc::default();
        for g in [&g1, &g2] {
            let mut v = value(&a, g);
            for k in ["format", "agent", "agent_name"] {
                v.remove(k);
            }
            v.set("note", "human added");
            *doc.block_mut(g.id) = v;
        }
        let name = field_name(&a.display_name, a.id);
        let fields = vec![(name.clone(), doc.to_string())];
        assert_eq!(check_mirror(&g1, &a, &fields), MirrorCheck::Intact);
        assert_eq!(check_mirror(&g2, &a, &fields), MirrorCheck::Intact);
        // deleting the legacy field revokes all grants in it
        assert_eq!(check_mirror(&g1, &a, &[]), MirrorCheck::FieldMissing);
        let parts = split_legacy(&GrantFieldDoc::parse(&doc.to_string()).unwrap(), &a);
        assert_eq!(parts.len(), 2);
        for (id, v) in &parts {
            let t = v.to_string();
            assert!(t.starts_with("format: sesa/1\ngrant: "), "{t}");
            assert!(t.contains(&format!("\nagent: {}\n", a.id)));
            // the unknown key survives, after the known keys
            assert!(t.ends_with("note: human added"), "{t}");
            let n = grant_field_name(&a.display_name, *id);
            assert!(matches!(classify_field(&n, &t), FieldClass::PerGrant { .. }));
        }
    }

    #[test]
    fn unknown_keys_survive_rewrite_in_order() {
        let a = agent(5);
        let mut g = grant(&a, "A=password");
        let mut v = value(&a, &g);
        v.set("zeta", "1");
        v.set("alpha", "2");
        let mut text = v.to_string();
        // a human puts a key in the middle
        text = text.replace("status: active", "note: hello\nstatus: active");
        let mut parsed = GrantFieldValue::parse(&text).unwrap();
        g.status = GrantStatus::Revoked;
        parsed.apply(&MirrorInput {
            grant: &g,
            agent: &a,
            host: Some("h"),
            offset: off(),
            last_renew: None,
            last_access_ctx: None,
        });
        let out = parsed.to_string();
        assert!(out.contains("status: revoked"));
        let tail: Vec<&str> = out.lines().rev().take(3).collect();
        assert_eq!(tail, ["alpha: 2", "zeta: 1", "note: hello"]);
        // known keys come first
        assert!(out.find("status:").unwrap() < out.find("note:").unwrap());
    }

    #[test]
    fn container_binding_line_round_trip() {
        let a = agent(5);
        let mut g = grant(&a, "A=password");
        assert!(value(&a, &g).get("container").is_none());
        g.bindings.container = Some(crate::container::ContainerBinding {
            image: Some("ghcr.io/acme/*".into()),
            compose_service: Some("web".into()),
            devcontainer_folder: Some("/home/u/my proj".into()),
            ..Default::default()
        });
        let v = value(&a, &g);
        let line = v.get("container").unwrap().to_owned();
        assert_eq!(crate::container::ContainerBinding::parse_line(&line), g.bindings.container);
        // the text still parses and the revocation view is unaffected by the new line
        let parsed = GrantFieldValue::parse(&v.to_string()).unwrap();
        assert_eq!(parsed.get("container"), Some(line.as_str()));
        assert!(parsed.view().is_ok());
        // an older reader keeps unknown lines; removing the binding removes the line
        g.bindings.container = None;
        let mut again = parsed;
        again.apply(&MirrorInput {
            grant: &g,
            agent: &a,
            host: None,
            offset: off(),
            last_renew: None,
            last_access_ctx: None,
        });
        assert!(again.get("container").is_none());
    }

    #[test]
    fn size_cap_truncates_reason_only_in_the_mirror() {
        let a = agent(5);
        let mut g = grant(&a, "A=password");
        g.reason = "x".repeat(20_000);
        let v = value(&a, &g);
        let t = v.to_string();
        assert!(t.chars().count() <= MAX_VALUE_CHARS, "{}", t.chars().count());
        const { assert!(MAX_VALUE_CHARS < 4_500) };
        assert!(v.get("reason").unwrap().ends_with('…'));
        assert_eq!(g.reason.len(), 20_000, "the grant keeps the full reason");
        // still readable
        assert!(GrantFieldValue::parse(&t).unwrap().view().is_ok());
        // a short reason is untouched
        g.reason = "short".into();
        assert_eq!(value(&a, &g).get("reason"), Some("short"));
    }

    #[test]
    fn format_versions() {
        assert_eq!(text_format("grant: x"), TextFormat::Legacy);
        assert_eq!(text_format(""), TextFormat::Legacy);
        assert_eq!(text_format("format: sesa/1\ngrant: x"), TextFormat::Current);
        assert_eq!(text_format("format: sesa/1.4\ngrant: x"), TextFormat::Current);
        assert!(matches!(text_format("format: sesa/2\ngrant: x"), TextFormat::Unsupported(_)));
        assert!(matches!(text_format("format: other\n"), TextFormat::Unsupported(_)));
        // an unknown major version is never a revocation
        let a = agent(5);
        let g = grant(&a, "A=password");
        let n = grant_field_name(&a.display_name, g.id);
        let newer = value(&a, &g).to_string().replace("sesa/1", "sesa/2");
        assert_eq!(check_mirror(&g, &a, &[(n.clone(), newer.clone())]), MirrorCheck::Unreadable);
        assert_eq!(classify_field(&n, &newer), FieldClass::Unreadable);
        let ln = field_name(&a.display_name, a.id);
        assert_eq!(check_mirror(&g, &a, &[(ln, newer)]), MirrorCheck::Unreadable);
    }

    #[test]
    fn finished_fields_beyond_five_are_listed_for_pruning() {
        let a = agent(5);
        let keep = grant(&a, "A=password");
        let mut fields = Vec::new();
        let mut oldest = None;
        for i in 0..(MAX_FINISHED_BLOCKS + 2) {
            let mut x = keep.clone();
            x.id = GrantId::new();
            x.status = GrantStatus::Revoked;
            x.granted_at = t(i64::try_from(i).unwrap());
            let n = grant_field_name(&a.display_name, x.id);
            if i == 0 {
                oldest = Some(n.clone());
            }
            fields.push((n, value(&a, &x).to_string()));
        }
        let mut active = keep.clone();
        active.id = GrantId::new();
        fields.push((grant_field_name(&a.display_name, active.id), value(&a, &active).to_string()));
        let drop = finished_to_prune(&fields, a.id, keep.id);
        assert_eq!(drop.len(), 2);
        assert!(drop.contains(&oldest.unwrap()));
    }
}
