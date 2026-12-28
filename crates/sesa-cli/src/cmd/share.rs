//! Sharing via Bitwarden Send (P2.12, ADR 0015): `sesa share` (agent), `sesa sends list|revoke`
//! (approver) and the approver side of a pending send request (view, edit, approve).
//!
//! The URL and the password of a Send are printed only on the approver's terminal (stdout) and
//! never logged. The agent never receives a password.

use std::fmt::Write as _;

use secrecy::ExposeSecret;
use sesa_client::proto::{PendingKind, SendDecision, SendDeliver, SendInfo, SendKind, SendState};
use sesa_client::{Client, SendApproved, ShareOutcome, ShareParams};
use sesa_core::duration::{format_secs, parse_secs};

use super::approve::clean;
use super::print_json;
use crate::cli::{DeliverArg, SendLimitArgs, SendsCmd, ShareArgs};
use crate::ctx::{CliError, Ctx, EXIT_DENIED, EXIT_OK, EXIT_PENDING, Res};
use crate::fmt::{table, ts};

/// Warning shown with every send request.
pub const SEND_WARNING: &str =
    "This creates a link that anyone with the URL can open. The value leaves your vault.";

// ---------------------------------------------------------------------------------------------
// Agent: `sesa share`

/// Builds the request from the command line.
///
/// # Errors
///
/// Invalid combination or value of the options.
pub fn share_params(a: &ShareArgs) -> Res<ShareParams> {
    let fields: Vec<String> =
        a.field.iter().map(|f| f.trim().to_owned()).filter(|f| !f.is_empty()).collect();
    if fields.is_empty() == a.attachment.is_none() {
        return Err(CliError::err(
            "give --field SELECTOR (repeatable) or --attachment NAME, not both",
        ));
    }
    if a.max_access == Some(0) {
        return Err(CliError::err("--max-access must be at least 1"));
    }
    let expires_in_secs = match a.expires.as_deref() {
        None => None,
        Some(e) => match parse_secs(e)? {
            0 => return Err(CliError::err("--expires must be greater than 0")),
            n => Some(n),
        },
    };
    let hide_email = if a.hide_email {
        Some(true)
    } else if a.show_email {
        Some(false)
    } else {
        None
    };
    Ok(ShareParams {
        item: a.item.clone(),
        fields,
        attachment: a.attachment.clone(),
        recipient_hint: a.recipient.clone().unwrap_or_default(),
        reason: a.reason.clone(),
        max_access_count: a.max_access,
        expires_in_secs,
        password_protect: a.password,
        hide_email,
        deliver: a.deliver.map(DeliverArg::into_proto),
        wait: !a.no_wait,
    })
}

/// `sesa share`: asks for a Send, which a human has to approve.
pub async fn share(ctx: &Ctx, a: ShareArgs) -> Res<u8> {
    let params = share_params(&a)?;
    let c = ctx.agent(&a.token).await?;
    if !ctx.json {
        eprintln!("sesa: requesting a Send (waiting for the approval of a human)");
    }
    let out = if a.no_wait {
        c.share_via_send(params).await?
    } else {
        c.share_via_send_blocking(params).await?
    };
    match out {
        ShareOutcome::Shared {
            send_id,
            url,
            expires_at,
            max_access_count,
            password_protected,
            deliver,
        } => {
            if ctx.json {
                let mut v = serde_json::json!({
                    "status": "shared",
                    "send_id": send_id,
                    "expires_at": expires_at,
                    "max_access_count": max_access_count,
                    "password_protected": password_protected,
                    "deliver": deliver.as_str(),
                });
                if let Some(u) = &url {
                    v["url"] = serde_json::json!(u.expose_secret());
                }
                return print_json(&v);
            }
            println!("send_id:  {send_id}");
            println!("expires:  {}", ts(expires_at));
            println!("max:      {max_access_count} access(es)");
            println!(
                "password: {}",
                if password_protected {
                    "protected (the approver has the password)"
                } else {
                    "none"
                }
            );
            println!("deliver:  {}", deliver.as_str());
            match url {
                Some(u) => {
                    println!("url:      {}", u.expose_secret());
                    eprintln!(
                        "sesa: the URL contains the key: link + key = access. Hand it only to the intended recipient."
                    );
                }
                None => eprintln!(
                    "sesa: the approver received the link and forwards it; you only have the send id."
                ),
            }
            Ok(EXIT_OK)
        }
        ShareOutcome::Pending { request_id } => {
            if ctx.json {
                print_json(&serde_json::json!({"status": "pending", "request_id": request_id}))?;
            } else {
                println!("pending approval: request {request_id}");
                println!(
                    "{}",
                    if ctx.gui_only() {
                        "approve it in the sesa GUI"
                    } else {
                        "approve with `sesa approve`"
                    }
                );
            }
            Ok(EXIT_PENDING)
        }
        ShareOutcome::Denied { reason } => {
            Err(CliError::new(EXIT_DENIED, format!("sharing denied: {reason}")))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Approver: `sesa sends list|revoke`

/// `sesa sends`: lists or revokes the Sends created through sesa.
pub async fn sends(ctx: &Ctx, cmd: Option<SendsCmd>) -> Res<u8> {
    match cmd.unwrap_or(SendsCmd::List) {
        SendsCmd::List => list(ctx).await,
        SendsCmd::Revoke { id } => {
            let c = ctx.approver().await?;
            c.revoke_send(&id).await?;
            if ctx.json {
                return print_json(&serde_json::json!({"revoked": id}));
            }
            println!("revoked Send {id} (the link no longer works)");
            Ok(EXIT_OK)
        }
    }
}

/// `sesa sends list`.
async fn list(ctx: &Ctx) -> Res<u8> {
    let c = ctx.approver().await?;
    let sends = c.list_sends().await?;
    if ctx.json {
        return print_json(&sends);
    }
    if sends.is_empty() {
        println!("no Sends");
        return Ok(EXIT_OK);
    }
    print!("{}", sends_table(&sends));
    Ok(EXIT_OK)
}

/// Kind name for output.
pub const fn kind_name(k: SendKind) -> &'static str {
    match k {
        SendKind::Text => "text",
        SendKind::File => "file",
    }
}

/// State name for output.
pub const fn state_name(s: SendState) -> &'static str {
    match s {
        SendState::Active => "active",
        SendState::Expired => "expired",
        SendState::Exhausted => "exhausted",
        SendState::Revoked => "revoked",
        SendState::Gone => "gone",
    }
}

/// Table of Sends.
pub fn sends_table(sends: &[SendInfo]) -> String {
    let mut rows = vec![vec![
        "ID".into(),
        "ITEM".into(),
        "KIND".into(),
        "FIELDS".into(),
        "RECIPIENT".into(),
        "EXPIRES".into(),
        "ACCESSES".into(),
        "PASSWORD".into(),
        "STATE".into(),
        "AGENT".into(),
    ]];
    for s in sends {
        rows.push(vec![
            s.id.clone(),
            clean(&s.item),
            kind_name(s.kind).into(),
            clean(&s.fields.join(",")),
            clean(&s.recipient_hint),
            ts(s.expires_at),
            format!(
                "{}/{}",
                s.access_count.map_or_else(|| "?".to_owned(), |n| n.to_string()),
                s.max_access_count
            ),
            if s.password_protected { "yes" } else { "no" }.into(),
            state_name(s.state).into(),
            clean(&s.agent_name),
        ]);
    }
    table(&rows)
}

// ---------------------------------------------------------------------------------------------
// Approver: pending send request

/// What the approver may change before approving.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendEdit {
    /// Allowed number of downloads.
    pub max_access: u32,
    /// Lifetime in seconds.
    pub expires_secs: u64,
    /// Protect with a password.
    pub password: bool,
    /// Who gets the link.
    pub deliver: SendDeliver,
}

impl SendEdit {
    /// Editable limits of a send request, `None` for other requests.
    pub const fn from_kind(k: &PendingKind) -> Option<Self> {
        match k {
            PendingKind::Send {
                max_access_count,
                expires_in_secs,
                password_protect,
                deliver,
                ..
            } => Some(Self {
                max_access: *max_access_count,
                expires_secs: *expires_in_secs,
                password: *password_protect,
                deliver: *deliver,
            }),
            _ => None,
        }
    }

    /// The decision: only values that differ from the request are sent.
    pub fn decision(&self, k: &PendingKind) -> SendDecision {
        let Some(orig) = Self::from_kind(k) else {
            return SendDecision::default();
        };
        SendDecision {
            max_access_count: (self.max_access != orig.max_access).then_some(self.max_access),
            expires_in_secs: (self.expires_secs != orig.expires_secs).then_some(self.expires_secs),
            password_protect: (self.password != orig.password).then_some(self.password),
            hide_email: None,
            deliver: (self.deliver != orig.deliver).then_some(self.deliver),
        }
    }
}

/// Validates an expiry text against the policy maximum of the request.
pub fn check_expiry(text: &str, max_expiry_secs: u64) -> Res<u64> {
    let n = parse_secs(text)?;
    if n == 0 {
        return Err(CliError::err("the expiry must be greater than 0"));
    }
    if n > max_expiry_secs {
        return Err(CliError::err(format!(
            "the expiry exceeds the policy maximum ({})",
            format_secs(max_expiry_secs)
        )));
    }
    Ok(n)
}

/// Checks the download count against the policy limit.
pub fn check_max_access(n: u32, cap: u32) -> Res<u32> {
    if n == 0 || n > cap {
        return Err(CliError::err(format!("max access must be between 1 and {cap} (policy)")));
    }
    Ok(n)
}

/// Flags of the non-interactive path applied to the request values.
pub fn edit_from_flags(k: &PendingKind, f: &SendLimitArgs) -> Res<SendEdit> {
    let PendingKind::Send { max_expiry_secs, max_access_cap, .. } = k else {
        return Err(CliError::err("not a send request"));
    };
    let mut e = SendEdit::from_kind(k).ok_or_else(|| CliError::err("not a send request"))?;
    if let Some(n) = f.max_access {
        e.max_access = check_max_access(n, *max_access_cap)?;
    }
    if let Some(x) = &f.expires {
        e.expires_secs = check_expiry(x, *max_expiry_secs)?;
    }
    if f.password {
        e.password = true;
    }
    if f.no_password {
        e.password = false;
    }
    if let Some(d) = f.deliver {
        let d = d.into_proto();
        if d == SendDeliver::Agent && e.deliver != SendDeliver::Agent {
            return Err(CliError::err(
                "the delivery can only be downgraded to the approver, never upgraded to the agent",
            ));
        }
        e.deliver = d;
    }
    Ok(e)
}

/// True when any send-only flag is set.
pub const fn has_send_flags(f: &SendLimitArgs) -> bool {
    f.max_access.is_some()
        || f.expires.is_some()
        || f.password
        || f.no_password
        || f.deliver.is_some()
}

/// Request body shown to the approver (no values; the warning always appears).
pub fn render_send(k: &PendingKind, e: &SendEdit) -> String {
    let PendingKind::Send {
        item_display,
        fields,
        attachment,
        recipient_hint,
        reason,
        max_expiry_secs,
        max_access_cap,
        url_to_agent,
        outside_scope,
        ..
    } = k
    else {
        return String::new();
    };
    let mut o = String::new();
    if *outside_scope {
        o.push_str(
            "WARNING:  outside the agent's search scope - approve only if you expect this\n",
        );
    }
    o.push_str("Request:  SHARE a secret with a third party through a Bitwarden Send link\n");
    let _ = writeln!(o, "Item:     {}", clean(item_display));
    match attachment {
        Some(a) => {
            let _ = writeln!(
                o,
                "Attachment: {}{}",
                clean(&a.name),
                a.size.map_or_else(String::new, |s| format!(" ({s} bytes)"))
            );
        }
        None => {
            let _ = writeln!(o, "Fields:   {}", clean(&fields.join(", ")));
        }
    }
    let _ = writeln!(
        o,
        "Recipient: {}",
        if recipient_hint.trim().is_empty() {
            "(not given)".to_owned()
        } else {
            clean(recipient_hint)
        }
    );
    let _ = writeln!(o, "Reason:   {}", clean(reason));
    let _ = writeln!(
        o,
        "Limits:   max {} access(es) (policy max {}), expires in {} (policy max {})",
        e.max_access,
        max_access_cap,
        format_secs(e.expires_secs),
        format_secs(*max_expiry_secs)
    );
    let _ = writeln!(
        o,
        "Password: {}",
        if e.password { "yes (generated; shown only to you)" } else { "no" }
    );
    let _ = writeln!(
        o,
        "Delivery: {}{}",
        match e.deliver {
            SendDeliver::Agent => "the URL also goes to the agent",
            SendDeliver::Approver => "only you receive the URL (you forward it)",
        },
        if *url_to_agent && e.deliver == SendDeliver::Agent {
            " (you can downgrade this)"
        } else {
            ""
        }
    );
    let _ = write!(o, "\nWARNING: {SEND_WARNING}\n");
    o.push_str("\n[a] approve (creates the Send)   [d] deny (default)   [m] max access   [t] expiry   [w] password on/off   [v] deliver to approver only   [q] quit\n");
    o
}

/// Approves the request, then prints the URL and the password on the approver's terminal.
pub async fn approve_send(
    c: &Client,
    request_id: sesa_core::ids::RequestId,
    decision: SendDecision,
) -> Res<SendApproved> {
    Ok(c.decide_send(request_id, decision).await?)
}

/// Text for the approver after the Send was created (URL last, for copying).
pub fn render_approved(a: &SendApproved) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "Send created: id {}, expires {}, max {} access(es), deliver {}",
        a.send.id,
        ts(a.send.expires_at),
        a.send.max_access_count,
        a.send.deliver.as_str()
    );
    o.push_str("link + key = access: whoever has the URL can open the secret.\n");
    if let Some(p) = &a.password {
        let _ = writeln!(
            o,
            "Password: {}   (give the password to the recipient on a separate channel)",
            p.expose_secret()
        );
    }
    o.push_str("URL (give it to the recipient):\n");
    o.push_str(a.url.expose_secret());
    o.push('\n');
    o
}

/// Headless output (stdout).
pub fn print_approved(a: &SendApproved, json: bool) -> Res<u8> {
    if json {
        return print_json(&serde_json::json!({
            "approved": true,
            "send_id": a.send.id,
            "expires_at": a.send.expires_at,
            "max_access_count": a.send.max_access_count,
            "password_protected": a.send.password_protected,
            "deliver": a.send.deliver.as_str(),
            "url": a.url.expose_secret(),
            "password": a.password.as_ref().map(|p| p.expose_secret().to_owned()),
        }));
    }
    print!("{}", render_approved(a));
    Ok(EXIT_OK)
}

/// Interactive prompts for the editable values.
pub fn prompt_max_access(e: &mut SendEdit, cap: u32) -> Res<()> {
    let s: String = dialoguer::Input::new()
        .with_prompt(format!("Maximum number of accesses (1-{cap})"))
        .with_initial_text(e.max_access.to_string())
        .interact_text()?;
    let n = s.trim().parse::<u32>().map_err(|_| CliError::err("not a number"))?;
    e.max_access = check_max_access(n, cap)?;
    Ok(())
}

/// Asks for a new lifetime.
pub fn prompt_expiry(e: &mut SendEdit, max_secs: u64) -> Res<()> {
    let s: String = dialoguer::Input::new()
        .with_prompt(format!("Expires in (e.g. 1h, 24h, 2d; at most {})", format_secs(max_secs)))
        .with_initial_text(format_secs(e.expires_secs))
        .interact_text()?;
    e.expires_secs = check_expiry(&s, max_secs)?;
    Ok(())
}

/// Interactive result display: the output scrolls with the terminal, so wait for the approver.
pub fn pause_after_result() {
    let _: Result<String, _> = dialoguer::Input::new()
        .with_prompt("Press Enter when you have copied the link")
        .allow_empty(true)
        .interact_text();
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesa_client::proto::SendAttachmentInfo;
    use sesa_core::ids::AgentId;

    fn kind(deliver: SendDeliver, att: bool) -> PendingKind {
        PendingKind::Send {
            agent_id: AgentId::new(),
            item: "demo".parse().unwrap(),
            item_display: "Demo login".into(),
            fields: if att { vec![] } else { vec!["Password".into(), "field:token".into()] },
            attachment: att
                .then(|| SendAttachmentInfo { name: "cert.pem".into(), size: Some(2048) }),
            recipient_hint: "Alice at ACME".into(),
            reason: "handover".into(),
            max_access_count: 1,
            expires_in_secs: 86_400,
            password_protect: false,
            hide_email: true,
            deliver,
            max_expiry_secs: 7 * 86_400,
            max_access_cap: 10,
            url_to_agent: deliver == SendDeliver::Agent,
            outside_scope: false,
        }
    }

    #[test]
    fn render_shows_everything_and_the_warning() {
        let k = kind(SendDeliver::Agent, false);
        let e = SendEdit::from_kind(&k).unwrap();
        let r = render_send(&k, &e);
        for w in [
            "Demo login",
            "Password, field:token",
            "Alice at ACME",
            "handover",
            "max 1 access",
            "1d",
            "Password: no",
            "also goes to the agent",
            SEND_WARNING,
        ] {
            assert!(r.contains(w), "{w}\n{r}");
        }
        let k = kind(SendDeliver::Approver, true);
        let r = render_send(&k, &SendEdit::from_kind(&k).unwrap());
        assert!(r.contains("cert.pem (2048 bytes)"));
        assert!(r.contains("only you receive the URL"));
    }

    #[test]
    fn decision_contains_only_changes() {
        let k = kind(SendDeliver::Agent, false);
        let mut e = SendEdit::from_kind(&k).unwrap();
        assert_eq!(e.decision(&k), SendDecision::default());
        e.max_access = 3;
        e.password = true;
        e.deliver = SendDeliver::Approver;
        let d = e.decision(&k);
        assert_eq!(d.max_access_count, Some(3));
        assert_eq!(d.password_protect, Some(true));
        assert_eq!(d.deliver, Some(SendDeliver::Approver));
        assert_eq!(d.expires_in_secs, None);
    }

    #[test]
    fn expiry_and_access_limits() {
        assert_eq!(check_expiry("2d", 7 * 86_400).unwrap(), 172_800);
        assert!(check_expiry("8d", 7 * 86_400).is_err());
        assert!(check_expiry("0s", 100).is_err());
        assert!(check_expiry("soon", 100).is_err());
        assert_eq!(check_max_access(10, 10).unwrap(), 10);
        assert!(check_max_access(0, 10).is_err());
        assert!(check_max_access(11, 10).is_err());
    }

    #[test]
    fn flags_edit_and_never_upgrade() {
        let k = kind(SendDeliver::Approver, false);
        let f = SendLimitArgs {
            max_access: Some(2),
            expires: Some("12h".into()),
            password: true,
            ..Default::default()
        };
        let e = edit_from_flags(&k, &f).unwrap();
        assert_eq!((e.max_access, e.expires_secs, e.password), (2, 43_200, true));
        let up = SendLimitArgs { deliver: Some(DeliverArg::Agent), ..Default::default() };
        assert!(edit_from_flags(&k, &up).is_err());
        let k = kind(SendDeliver::Agent, false);
        let down = SendLimitArgs { deliver: Some(DeliverArg::Approver), ..Default::default() };
        assert_eq!(edit_from_flags(&k, &down).unwrap().deliver, SendDeliver::Approver);
        let too_much = SendLimitArgs { max_access: Some(50), ..Default::default() };
        assert!(edit_from_flags(&k, &too_much).is_err());
        assert!(has_send_flags(&down) && !has_send_flags(&SendLimitArgs::default()));
    }

    #[test]
    fn approved_text_ends_with_the_url() {
        use secrecy::SecretString;
        let info = SendInfo {
            id: "s1".into(),
            agent_id: AgentId::new(),
            agent_name: "a".into(),
            account: sesa_core::ids::AccountId::new("acc"),
            item: "Demo".into(),
            fields: vec![],
            kind: SendKind::Text,
            recipient_hint: String::new(),
            reason: String::new(),
            created_at: chrono::Utc::now(),
            expires_at: chrono::Utc::now(),
            max_access_count: 1,
            access_count: None,
            password_protected: true,
            deliver: SendDeliver::Approver,
            state: SendState::Active,
        };
        let a = SendApproved {
            send: info,
            url: SecretString::from("https://v.example/#/send/x/y".to_owned()),
            password: Some(SecretString::from("one-two-three-four".to_owned())),
        };
        let t = render_approved(&a);
        assert!(t.contains("separate channel"));
        assert!(t.contains("one-two-three-four"));
        assert_eq!(t.lines().last(), Some("https://v.example/#/send/x/y"));
    }
}
