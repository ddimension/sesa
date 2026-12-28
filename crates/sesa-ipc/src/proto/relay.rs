//! Relay handshake types (ADR 0016): a relay on a remote host forwards agent connections to the
//! daemon on the user's machine and vouches for the connection with a signed [`RelayHello`].

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use sesa_core::model::{RemoteCaller, ReportedProcess, ReportedRoute};
use sha2::{Digest, Sha256};

/// Domain separator of the relay proof.
pub const RELAY_DOMAIN: &[u8] = b"sesa-relay-v1";
/// Longest chain the daemon accepts from a relay.
pub const MAX_RELAY_CHAIN: usize = 16;

/// One process of the reported caller chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayProc {
    /// Process id on the relay host.
    pub pid: u32,
    /// Executable path.
    #[serde(default)]
    pub exe: Option<String>,
    /// Command line arguments.
    #[serde(default)]
    pub cmdline: Vec<String>,
}

/// The local peer of the relay as the relay saw it (unverified by the daemon).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPeer {
    /// Process id.
    pub pid: u32,
    /// User id.
    pub uid: u32,
    /// Executable path.
    #[serde(default)]
    pub exe: Option<String>,
    /// Command line arguments.
    #[serde(default)]
    pub cmdline: Vec<String>,
    /// Working directory.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Process chain, innermost first (the first entry is the peer itself).
    #[serde(default)]
    pub chain: Vec<RelayProc>,
    /// Project root found by walking up from `cwd` (`.sesa/agent.toml` or `.git`).
    #[serde(default)]
    pub project: Option<String>,
}

/// First part of the handshake of a forwarded connection; signed by the relay key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayHello {
    /// Host name of the relay.
    pub relay_host: String,
    /// User the relay runs as.
    pub relay_user: String,
    /// Machine id of the relay host.
    pub relay_machine_id: String,
    /// Inode of the relay's local listening socket: agents sign their Ed25519 challenge over
    /// this inode (the socket they connected to), not over the daemon's socket.
    pub relay_socket_inode: u64,
    /// The connecting process.
    pub peer: RelayPeer,
    /// How the relay mapped the connection to this desktop (ADR 0018); reported, unverified.
    /// Absent from older relays. Not serialized when empty so that the signed bytes of an old
    /// relay's hello stay identical after the daemon parsed and re-serialized them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<ReportedRoute>,
}

impl RelayHello {
    /// Canonical bytes covered by the signature (struct field order is fixed).
    #[must_use]
    pub fn canonical(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Basic sanity limits so a (compromised) relay cannot flood audit/approval texts.
    ///
    /// # Errors
    /// With the reason if a reported value is empty, too long or has control characters.
    pub fn validate(&self) -> Result<(), String> {
        let bad_text = |s: &str| s.is_empty() || s.len() > 255 || s.chars().any(char::is_control);
        if bad_text(&self.relay_host) || bad_text(&self.relay_user) {
            return Err("invalid relay host or user".into());
        }
        if self.peer.chain.len() > MAX_RELAY_CHAIN || self.peer.cmdline.len() > 256 {
            return Err("reported process chain too long".into());
        }
        if let Some(r) = &self.route {
            let long = |o: &Option<String>| {
                o.as_deref().is_some_and(|s| s.len() > 512 || s.chars().any(char::is_control))
            };
            let bad_container = r.container.as_deref().is_some_and(|c| {
                c.is_empty() || c.len() > 64 || !c.chars().all(|ch| ch.is_ascii_hexdigit())
            });
            if long(&r.forward)
                || long(&r.desktop_id)
                || long(&r.mapping)
                || long(&r.client_addr)
                || long(&r.listener)
                || bad_container
            {
                return Err("invalid reported route".into());
            }
        }
        Ok(())
    }

    /// Caller facts for approval prompts and audit; everything is marked remote.
    pub fn remote_caller(&self, relay_id: sesa_core::ids::AgentId) -> RemoteCaller {
        RemoteCaller {
            relay_id,
            relay_host: self.relay_host.clone(),
            relay_user: self.relay_user.clone(),
            chain: self
                .peer
                .chain
                .iter()
                .map(|p| ReportedProcess {
                    pid: p.pid,
                    exe: p.exe.clone(),
                    cmdline: p.cmdline.clone(),
                })
                .collect(),
            project: self.peer.project.as_ref().map(Into::into),
            route: self.route.clone(),
            trust: None,
            shared_max_secs: None,
            trust_override: false,
        }
    }
}

/// Message signed by the relay: `"sesa-relay-v1" || challenge || len(hello) (u32 BE) || hello`.
///
/// Unlike [`super::auth_message`] it does not contain the daemon's socket inode: the relay
/// reaches the daemon through a forwarded socket whose inode differs from the daemon's.
#[must_use]
pub fn relay_message(challenge: &[u8], hello: &RelayHello) -> Vec<u8> {
    let body = hello.canonical();
    let mut m = Vec::with_capacity(RELAY_DOMAIN.len() + challenge.len() + 4 + body.len());
    m.extend_from_slice(RELAY_DOMAIN);
    m.extend_from_slice(challenge);
    m.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes());
    m.extend_from_slice(&body);
    m
}

/// `SHA256:<base64>` fingerprint of a base64 Ed25519 public key (what the approver compares
/// with the output of `sesa relay status` on the remote host).
#[must_use]
pub fn key_fingerprint(public_key_b64: &str) -> String {
    let raw = B64.decode(public_key_b64).unwrap_or_default();
    let d = Sha256::digest(&raw);
    format!("SHA256:{}", B64.encode(d).trim_end_matches('='))
}

/// Host name, user and machine id of this machine (what a relay reports about itself).
pub fn local_identity(host_override: Option<&str>) -> (String, String, String) {
    use sesa_platform::user;
    let host = host_override
        .map(str::to_owned)
        .or_else(user::host_name)
        .unwrap_or_else(|| "unknown-host".to_owned());
    let name = user::user_name().unwrap_or_else(|| format!("uid{}", user::current_uid()));
    let machine = user::machine_id().unwrap_or_else(|| "unknown".to_owned());
    (host, name, machine)
}
