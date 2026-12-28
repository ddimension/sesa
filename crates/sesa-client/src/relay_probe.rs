//! Relay-side probes of a forward (ADR 0018): which desktop answers behind it and which trust
//! level the laptop assigned to this relay's pairing. Used by `sesa relay status`.

use std::path::Path;
use std::time::Duration;

use sesa_core::model::RelayTrust;
use sesa_ipc::proto::{
    ClientAuth, ClientHello, ClientKind, ClientProof, HelloReply, PROTOCOL_VERSION, RelayHello,
    RelayPeer, Role, read_frame, write_frame,
};
use sesa_ipc::transport::LocalStream;

use crate::agent_key::AgentKey;
use crate::client::Client;

/// A dead forward must not hang the caller.
const TIMEOUT: Duration = Duration::from_secs(5);

/// `(desktop id, name)` of the daemon behind a forward; `None` if nothing sesa answers.
pub async fn desktop_of(forward: &Path) -> Option<(String, String)> {
    let c =
        tokio::time::timeout(TIMEOUT, Client::connect_pairing(forward, "relay", ClientKind::Relay))
            .await
            .ok()?
            .ok()?;
    tokio::time::timeout(TIMEOUT, c.desktop_info())
        .await
        .ok()?
        .ok()
        .filter(|(id, _)| sesa_ipc::forward::valid_desktop_id(id))
}

/// Result of a relay handshake without a forwarded agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// The laptop accepted the key. `legacy` = the pairing predates trust levels.
    Accepted {
        /// Trust level of the pairing.
        trust: RelayTrust,
        /// Paired without a trust level.
        legacy: bool,
    },
    /// The laptop refused (revoked or unknown key).
    Refused,
    /// No usable answer (forward down, daemon not running, timeout).
    Unreachable,
}

/// Performs the relay handshake with `key` over `forward` and closes the connection.
pub async fn probe(forward: &Path, key: &AgentKey, identity: (String, String, String)) -> Probe {
    let Some(relay_id) = key.agent_id() else {
        return Probe::Refused;
    };
    let hello = RelayHello {
        relay_host: identity.0,
        relay_user: identity.1,
        relay_machine_id: identity.2,
        relay_socket_inode: 0,
        peer: RelayPeer {
            pid: std::process::id(),
            uid: 0,
            exe: None,
            cmdline: Vec::new(),
            cwd: None,
            chain: Vec::new(),
            project: None,
        },
        route: None,
    };
    let step = async {
        let mut s = LocalStream::connect(forward).await.ok()?;
        write_frame(
            &mut s,
            &ClientHello {
                features: Vec::new(),
                version: PROTOCOL_VERSION,
                client: ClientKind::Relay,
                auth: ClientAuth::Relay { relay_id, hello: hello.clone() },
                hints: None,
            },
        )
        .await
        .ok()?;
        let mut reply: HelloReply = read_frame(&mut s).await.ok()?;
        if let HelloReply::Challenge { challenge, .. } = &reply {
            let signature = key.sign_relay(challenge, &hello).ok()?;
            write_frame(&mut s, &ClientProof { signature }).await.ok()?;
            reply = read_frame(&mut s).await.ok()?;
        }
        Some(match reply {
            HelloReply::Accepted(h) if matches!(h.role, Role::Relay { .. }) => Probe::Accepted {
                trust: h.relay_trust.unwrap_or(RelayTrust::Personal),
                legacy: h.relay_trust_legacy,
            },
            HelloReply::Rejected { .. } => Probe::Refused,
            _ => Probe::Unreachable,
        })
    };
    tokio::time::timeout(TIMEOUT, step).await.ok().flatten().unwrap_or(Probe::Unreachable)
}
