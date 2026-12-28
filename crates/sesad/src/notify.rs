//! Notifications of a hub about pending approvals (ADR 0028): ntfy and/or a webhook, outbound
//! HTTPS only.
//!
//! The task listens for `NewApprovalRequest`, coalesces events with
//! [`sesa_core::hub::Debounce`] (one message per window, a minimum interval between messages)
//! and tells what is pending right now. `detail = "minimal"` sends the count only; `names` adds
//! agent and item names (the same names the approval prompt shows). Never values, never URLs of
//! other systems, never the token (read from a file for every message).

use std::sync::Arc;
use std::time::{Duration, Instant};

use sesa_core::config::{HubNotify, NotifyDetail};
use sesa_core::hub::{Debounce, NotifyItem, notify_text};
use sesa_core::model::AuditKind;
use sesa_ipc::proto::{Event, PendingApproval, PendingKind};
use tokio::sync::broadcast::error::RecvError;

use crate::Inner;

/// Agent and item names of a pending request (what its prompt shows).
fn item_of(p: &PendingApproval) -> NotifyItem {
    let item = match &p.kind {
        PendingKind::Access { item_display, item, .. } => {
            item_display.clone().unwrap_or_else(|| item.to_string())
        }
        PendingKind::PickItem { hint, .. } => {
            hint.clone().unwrap_or_else(|| "(item to pick)".into())
        }
        PendingKind::Multi { .. } => "(several items)".into(),
        PendingKind::CaptureCommand { .. } => "(command)".into(),
        PendingKind::Send { item_display, .. } => item_display.clone(),
        PendingKind::Pairing { .. } => "(pairing)".into(),
        #[expect(
            unreachable_patterns,
            reason = "keeps a fallback text although every variant has its own arm today"
        )]
        _ => "(request)".into(),
    };
    NotifyItem { agent: p.agent_name.clone(), item }
}

/// Reads the first line of the token file, per message.
fn token(n: &HubNotify) -> Result<Option<String>, String> {
    let Some(f) = &n.token_file else {
        return Ok(None);
    };
    let t = std::fs::read_to_string(f).map_err(|e| format!("token_file unreadable: {e}"))?;
    let t = t.lines().next().unwrap_or("").trim().to_owned();
    if t.is_empty() || t.chars().any(|c| c.is_control() || c == ' ') {
        return Err("token_file has no usable token".into());
    }
    Ok(Some(t))
}

/// Printable ASCII only (an HTTP header value).
fn ascii(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).collect()
}

/// Posts one message to a channel.
#[expect(clippy::too_many_arguments, reason = "the parts of one message for either channel format")]
async fn post(
    client: &reqwest::Client,
    channel: &str,
    url: &str,
    token: Option<&str>,
    title: &str,
    body: &str,
    items: Option<&[NotifyItem]>,
    pending: usize,
    hub: &str,
) -> Result<(), String> {
    let mut rb = client.post(url);
    if let Some(t) = token {
        rb = rb.bearer_auth(t);
    }
    rb = if channel == "ntfy" {
        rb.header("Title", ascii(title)).header("Tags", "lock").body(body.to_owned())
    } else {
        let mut doc = serde_json::json!({
            "event": "approvals_pending",
            "hub": hub,
            "pending": pending,
            "message": body,
        });
        if let Some(items) = items {
            doc["items"] = items
                .iter()
                .map(|i| serde_json::json!({"agent": i.agent, "item": i.item}))
                .collect();
        }
        rb.json(&doc)
    };
    let r = rb.send().await.map_err(|e| {
        // reqwest's own text is only "error sending request": add the cause chain (no URL)
        let e = e.without_url();
        let mut m = e.to_string();
        let mut src = std::error::Error::source(&e);
        while let Some(s) = src {
            m.push_str(": ");
            m.push_str(&s.to_string());
            src = s.source();
        }
        m
    })?;
    if r.status().is_success() { Ok(()) } else { Err(format!("HTTP {}", r.status().as_u16())) }
}

/// Sends one notification for what is pending now. Returns true if something was sent.
async fn send_now(inner: &Arc<Inner>) -> bool {
    let cfg = inner.cfg();
    let Some(n) = cfg.hub_notify().cloned() else {
        return false;
    };
    let pending: Vec<NotifyItem> = inner.broker.list().iter().map(item_of).collect();
    if pending.is_empty() {
        return false;
    }
    let hub = inner.hostname.clone().unwrap_or_else(|| "hub".to_owned());
    let (title, body) = notify_text(&hub, &pending, n.detail);
    let token = match token(&n) {
        Ok(t) => t,
        Err(e) => {
            let mut ev = inner.ev(AuditKind::HubNotifyFailed);
            ev.detail = Some(format!("channel=all error={e}"));
            inner.audit.record(ev);
            return false;
        }
    };
    let tls = match sesa_core::tls::http_client_config() {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("notify: cannot build the HTTP client: {e}");
            return false;
        }
    };
    let client = match reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("notify: cannot build the HTTP client: {e}");
            return false;
        }
    };
    let names = (n.detail == NotifyDetail::Names).then_some(pending.as_slice());
    let mut sent = Vec::new();
    for (channel, url) in [("ntfy", &n.ntfy_url), ("webhook", &n.webhook_url)] {
        let Some(url) = url else { continue };
        match post(
            &client,
            channel,
            url,
            token.as_deref(),
            &title,
            &body,
            names,
            pending.len(),
            &hub,
        )
        .await
        {
            Ok(()) => sent.push(channel),
            Err(e) => {
                let mut ev = inner.ev(AuditKind::HubNotifyFailed);
                ev.detail = Some(format!("channel={channel} error={e}"));
                inner.audit.record(ev);
            }
        }
    }
    if sent.is_empty() {
        return false;
    }
    let mut ev = inner.ev(AuditKind::HubNotifySent);
    ev.detail = Some(format!(
        "channels={} pending={} detail={}",
        sent.join(","),
        pending.len(),
        if names.is_some() { "names" } else { "minimal" }
    ));
    inner.audit.record(ev);
    true
}

/// Collects events and sends debounced notifications.
async fn run(inner: Arc<Inner>) {
    let t = &inner.hub.tunables;
    let mut deb = Debounce::new(t.notify_window, t.notify_min_interval);
    let mut rx = inner.events.subscribe();
    let origin = Instant::now();
    loop {
        let wait = deb.wait(origin.elapsed());
        tokio::select! {
            ev = rx.recv() => match ev {
                Ok(Event::NewApprovalRequest { .. }) | Err(RecvError::Lagged(_)) => {
                    deb.event(origin.elapsed());
                }
                Ok(_) => {}
                Err(RecvError::Closed) => break,
            },
            () = tokio::time::sleep(wait.unwrap_or_default()), if wait.is_some() => {
                send_now(&inner).await;
                deb.sent(origin.elapsed());
            }
        }
    }
}

impl Inner {
    /// Starts or stops the notification task according to the configuration.
    pub(crate) fn notifier_reconcile(self: &Arc<Self>) {
        let cfg = self.cfg();
        let on = (self.hub.flag || cfg.is_hub()) && cfg.hub_notify().is_some();
        let mut g = self.hub.notifier.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match (on, g.is_some()) {
            (true, false) => *g = Some(tokio::spawn(run(self.clone()))),
            (false, true) => {
                if let Some(t) = g.take() {
                    t.abort();
                }
            }
            _ => {}
        }
    }
}
