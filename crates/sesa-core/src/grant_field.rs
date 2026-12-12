//! Grant mirror field in Vaultwarden items (`agent_<name>_<uuid>`); see
//! `docs/grant-field-format.md`.

use std::fmt;

use chrono::{DateTime, FixedOffset, Utc};

use crate::GRANT_FIELD_PREFIX;
use crate::duration::{format_secs, parse_secs};
use crate::ids::{AgentId, GrantId};
use crate::model::{Agent, Grant, GrantStatus};

/// Maximum length of the normalized display name in the field name.
pub const MAX_NAME_LEN: usize = 32;
const TIME_FORMAT: &str = "%Y-%m-%d %H:%M%:z";

/// Error parsing a mirror field.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrantFieldError {
    #[error("line without `key: value` form: `{0}`")]
    MalformedLine(String),
    #[error("missing key `{0}`")]
    Missing(&'static str),
    #[error("invalid value for `{0}`")]
    Invalid(&'static str),
}

/// Normalizes a display name: lowercase, anything but `[a-z0-9-]` becomes `-`, runs collapse,
/// edges trimmed, at most [`MAX_NAME_LEN`] characters. Empty results become `agent`.
pub fn normalize_name(display_name: &str) -> String {
    let mut out = String::new();
    for c in display_name.chars().flat_map(char::to_lowercase) {
        let c = if c.is_ascii_lowercase() || c.is_ascii_digit() {
            c
        } else {
            '-'
        };
        if c != '-' || !out.ends_with('-') {
            out.push(c);
        }
    }
    let mut t = out.trim_matches('-').to_owned();
    t.truncate(MAX_NAME_LEN); // ASCII only at this point
    let t = t.trim_end_matches('-');
    if t.is_empty() {
        "agent".to_owned()
    } else {
        t.to_owned()
    }
}

/// Field name for an agent: `agent_<name>_<uuid>`.
pub fn field_name(display_name: &str, agent_id: AgentId) -> String {
    format!(
        "{GRANT_FIELD_PREFIX}{}_{agent_id}",
        normalize_name(display_name)
    )
}

/// Splits a field name into the normalized name and the agent id.
pub fn parse_field_name(field: &str) -> Option<(String, AgentId)> {
    let rest = field.strip_prefix(GRANT_FIELD_PREFIX)?;
    let (name, id) = rest.rsplit_once('_')?;
    if name.is_empty() {
        return None;
    }
    Some((name.to_owned(), id.parse().ok()?))
}

pub fn format_time(t: DateTime<Utc>, offset: FixedOffset) -> String {
    t.with_timezone(&offset).format(TIME_FORMAT).to_string()
}

pub fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_str(s.trim(), TIME_FORMAT)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

/// Ordered `key: value` lines. Unknown keys are preserved in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantFieldValue {
    lines: Vec<(String, String)>,
}

fn single_line(s: &str) -> String {
    s.split(['\n', '\r'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

impl GrantFieldValue {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.lines
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Replaces the value of `key` in place or appends it. Newlines in values become spaces.
    pub fn set(&mut self, key: &str, value: &str) {
        let v = single_line(value);
        match self.lines.iter_mut().find(|(k, _)| k == key) {
            Some(l) => l.1 = v,
            None => self.lines.push((key.to_owned(), v)),
        }
    }

    pub fn remove(&mut self, key: &str) {
        self.lines.retain(|(k, _)| k != key);
    }

    pub fn lines(&self) -> &[(String, String)] {
        &self.lines
    }

    /// Parses the text of a field. Blank lines are skipped; the first colon splits.
    pub fn parse(text: &str) -> Result<Self, GrantFieldError> {
        let mut lines = Vec::new();
        for l in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let (k, v) = l
                .split_once(':')
                .ok_or_else(|| GrantFieldError::MalformedLine(l.to_owned()))?;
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
        self.set(
            "granted",
            &format!("{} by {}", format_time(g.granted_at, off), g.granted_by),
        );
        let expires = match (g.expires_at, g.once) {
            (Some(e), _) => format_time(e, off),
            (None, true) => "once".to_owned(),
            (None, false) => "unlimited".to_owned(),
        };
        self.set("expires", &expires);
        self.set("renew", &format_secs(a.renew_interval_secs));
        self.set("auth", a.auth.label());
        self.set("output", g.output_mode.as_str());
        match &g.command_pattern {
            Some(c) => self.set("command", c),
            None => self.remove("command"),
        }
        if let Some(t) = input.last_renew {
            self.set("last_renew", &format_time(t, off));
        }
        if let Some(t) = g.last_access_at {
            let ctx = input
                .last_access_ctx
                .map(|c| format!(" ({c})"))
                .unwrap_or_default();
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
    }

    /// Records an approver edit: `updated: <time> by <who>`.
    pub fn set_updated(&mut self, at: DateTime<Utc>, by: &str, offset: FixedOffset) {
        self.set("updated", &format!("{} by {by}", format_time(at, offset)));
    }

    /// Builds a fresh value from a grant.
    pub fn from_grant(input: &MirrorInput<'_>) -> Self {
        let mut v = Self::default();
        v.apply(input);
        v
    }

    /// Reads the fields relevant for revocation detection.
    pub fn view(&self) -> Result<MirrorView, GrantFieldError> {
        let req = |k: &'static str| self.get(k).ok_or(GrantFieldError::Missing(k));
        let grant_id = req("grant")?
            .parse()
            .map_err(|_| GrantFieldError::Invalid("grant"))?;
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
        Ok(MirrorView {
            grant_id,
            status,
            expires,
            fields: req("fields")?.to_owned(),
            renew_secs,
        })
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
    blocks: Vec<GrantFieldValue>,
}

impl GrantFieldDoc {
    /// Parses the field text. A new block starts at every `grant:` line (blank lines are
    /// separators only, so a deleted blank line does not merge two blocks); lines before the
    /// first `grant:` line form a block of their own.
    pub fn parse(text: &str) -> Result<Self, GrantFieldError> {
        let mut blocks: Vec<GrantFieldValue> = Vec::new();
        for l in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let (k, v) = l
                .split_once(':')
                .ok_or_else(|| GrantFieldError::MalformedLine(l.to_owned()))?;
            let (k, v) = (k.trim(), v.trim());
            if k == "grant" || blocks.is_empty() {
                blocks.push(GrantFieldValue::default());
            }
            if let Some(b) = blocks.last_mut() {
                b.lines.push((k.to_owned(), v.to_owned()));
            }
        }
        Ok(Self { blocks })
    }

    pub fn blocks(&self) -> &[GrantFieldValue] {
        &self.blocks
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    fn id_of(b: &GrantFieldValue) -> Option<GrantId> {
        b.get("grant").and_then(|g| g.parse().ok())
    }

    /// The block of grant `id`.
    pub fn block(&self, id: GrantId) -> Option<&GrantFieldValue> {
        self.blocks.iter().find(|b| Self::id_of(b) == Some(id))
    }

    /// The block of grant `id`, created (empty, at the end) if missing.
    pub fn block_mut(&mut self, id: GrantId) -> &mut GrantFieldValue {
        let i = match self.blocks.iter().position(|b| Self::id_of(b) == Some(id)) {
            Some(i) => i,
            None => {
                self.blocks.push(GrantFieldValue::default());
                self.blocks.len() - 1
            }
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
        let total = self
            .blocks
            .iter()
            .filter(|b| finished(b) && Self::id_of(b) != Some(keep))
            .count();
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
pub struct MirrorInput<'a> {
    pub grant: &'a Grant,
    pub agent: &'a Agent,
    pub host: Option<&'a str>,
    /// Local UTC offset used for all timestamps.
    pub offset: FixedOffset,
    pub last_renew: Option<DateTime<Utc>>,
    /// e.g. `claude-code, ~/projects/x`.
    pub last_access_ctx: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirrorStatus {
    Active,
    Revoked,
    Expired,
    Consumed,
    /// Unrecognized text (someone edited the field).
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirrorExpiry {
    Unlimited,
    Once,
    At(DateTime<Utc>),
}

/// Parsed view of a mirror field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorView {
    pub grant_id: GrantId,
    pub status: MirrorStatus,
    pub expires: MirrorExpiry,
    pub fields: String,
    pub renew_secs: u64,
}

/// Outcome of comparing a grant with the agent fields currently in the vault item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirrorCheck {
    /// Block present and not revoked.
    Intact,
    /// The whole field of the agent was deleted (a revocation of all its grants on the item).
    FieldMissing,
    /// The block of this grant was deleted from the field (a revocation of this grant).
    BlockMissing,
    /// `status: revoked` was set in the block (a revocation).
    StatusRevoked,
    /// The field could not be parsed; do not revoke, surface a warning.
    Unreadable,
}

impl MirrorCheck {
    /// True if the local grant must be revoked.
    pub fn is_revocation(&self) -> bool {
        matches!(
            self,
            Self::FieldMissing | Self::BlockMissing | Self::StatusRevoked
        )
    }
}

/// Detects reverse-direction revocation of `grant` from the item's `agent_*` fields
/// (`(name, value)` pairs as returned by the backend).
pub fn check_mirror(grant: &Grant, agent: &Agent, fields: &[(String, String)]) -> MirrorCheck {
    // The stored name may carry an older display name; the agent id is authoritative.
    let found = fields
        .iter()
        .find(|(n, _)| parse_field_name(n).is_some_and(|(_, id)| id == agent.id));
    let Some((_, value)) = found else {
        return MirrorCheck::FieldMissing;
    };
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
    match block.view() {
        Err(_) => MirrorCheck::Unreadable,
        Ok(v) if v.status == MirrorStatus::Revoked => MirrorCheck::StatusRevoked,
        Ok(_) => MirrorCheck::Intact,
    }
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
            (
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa b",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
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
        assert!(text.contains(&format!(
            "granted: {} by andre@laptop",
            format_time(g.granted_at, off)
        )));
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
        let (a, mut g, off) = fixture();
        g.output_mode = crate::model::OutputMode::ExitCodeOnly;
        g.command_pattern = Some("psql -c *".into());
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
        assert_eq!(
            MirrorStatus::from(GrantStatus::Consumed),
            MirrorStatus::Consumed
        );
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

    #[test]
    fn revocation_detection() {
        let (a, g, off) = fixture();
        let name = field_name(&a.display_name, a.id);
        let mk = |g: &Grant| block_text(&a, g, off).to_string();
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
            doc.block_mut(g.id).apply(&MirrorInput {
                grant: g,
                agent: &a,
                host: Some("h"),
                offset: off,
                last_renew: None,
                last_access_ctx: None,
            });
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
