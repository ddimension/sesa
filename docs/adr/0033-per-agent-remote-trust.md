# ADR 0033: Per-agent trust override for remote agents

Status: accepted (v0.2.3); amends [ADR 0018](0018-multi-desktop-relay-and-trust.md); builds on [ADR 0016](0016-ssh-relay.md) and [ADR 0029](0029-oidc-workload-identity.md)

## Context

[ADR 0018](0018-multi-desktop-relay-and-trust.md) sets the trust level per relay pairing: `shared` (default) limits every request through that relay to `once` or `[relay] shared_max_grant` and to grants bound to the relay host, `personal` does not. The level belongs to the whole relay, so one remote account that is used by one person only, but also hosts a build user or an unknown second agent, has to be raised as a whole to get normal grants for the agent that is known to be single-user. The other direction (one agent on a personal relay that should stay limited) was not possible either.

## Decision

- **`Agent.remote_trust: Option<RelayTrust>`** (serde default, omitted when `None`). It applies to requests of that agent that arrive through a relay. `None` = the trust level of the relay.
- **Effective trust** of a remote caller is the agent override when set, else the relay trust. The daemon computes it from its own records only (`Inner::refresh_relay_trust(caller, agent)`), on every request, so a change applies to open connections. `RemoteCaller.trust` carries the effective level; the new `RemoteCaller.trust_override` (omitted when false) says that it comes from the agent, for the approval window and `sesa approve` ("(agent override)").
- **The shared limit follows the effective trust.** `Grant::usable_by`, `check_shared_choice` (approval), `shared_limit_for_host` (creating and editing grants with a host binding) take the agent into account. An agent marked `personal` is not limited on a shared relay, an agent marked `shared` is limited on a personal relay; every other agent through the same relay keeps the relay's level. A host binding that names no relay host is not touched by an override. Workloads (OIDC) keep their own limit ([ADR 0029](0029-oidc-workload-identity.md)).
- **Who can set it:** approvers only, with the presence rules of `--relay-trust` ([ADR 0023](0023-approver-presence.md)). `Request::SetRemoteTrust { agent_id, trust }` (`trust: None` = inherit; refused for relay records, which have their own level) is not allowed for agent, helper, pairing, relay, ssh-agent or Vault API connections. `Request::Decide.remote_trust` sets it together with an approval of a request through a relay: for a pairing on the new agent, for an access or capture request on the requesting agent; it is applied after the approval succeeded and, for the duration check of that decision, already counts. A relay pairing itself does not take it (the relay has `--relay-trust`).
- **Interfaces:** approval window checkbox "Trust this remote agent (single-user account)" with the warning that every user of that remote account who can read the agent's token can use its grants (`Decide.remote_trust = personal`); `sesa approve` key `u`; `sesa decide <id> --approve --remote-trust personal|shared`; Agents page button "Remote trust" (inherit / personal / shared, pill "personal (override)"); `sesa agents set <agent> --remote-trust inherit|personal|shared`; `sesa agents` column REMOTE TRUST; `AgentInfo.remote_trust`.
- **Audit:** `agent_remote_trust_changed` with `old -> new` (`inherit` = none) and the agent id.
- Protocol additions are additive (v2): `Agent.remote_trust`, `AgentInfo.remote_trust`, `RemoteCaller.trust_override`, `Decide.remote_trust`, `Request::SetRemoteTrust`.

## Alternatives rejected

- **Raising the relay to `personal`:** loses the limit for every other user and agent of that account.
- **Trusting by caller process or user name through the relay:** reported data, unverified; the override binds to the agent identity the daemon itself issued (token or key).
- **A per-grant exemption from the shared limit:** needs a decision per grant and does not cover the approval of the first request.
- **Letting the remote agent or the relay ask for it:** a trust level is a decision of the approver, like the relay level.

## Consequences

A single-user remote account can keep its shared relay (so unknown agents stay limited) while its own agent works with normal grants. The remaining risk is stated in the warning: the token of the marked agent is as good as the account, so anybody who can read it can use its grants (still bound to the relay host unless the approver widened it). The override does not survive removing the agent; it is not copied to other agents. Vault API and ssh-agent connections through a relay have no agent identity and keep using the relay's level.
