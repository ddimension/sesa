# ADR 0012: ssh-agent served by sesad

Status: accepted (P2.10)

## Context

Users keep SSH keys as SSH-key items in Vaultwarden and want `ssh`, `git` signing and `ssh-keygen -Y sign` to use them with the same control as every other secret: approval per use, durations, revocation, audit, and visibility of who asks (including AI agents that run `ssh`). A classic ssh-agent holds keys until they are removed and signs for any process of the user without asking.

## Decision

- **Second socket, own protocol subset.** `sesad` optionally serves the OpenSSH agent protocol (draft-miller-ssh-agent) on `ssh-agent.sock` in the directory of `sesad.sock` (`$XDG_RUNTIME_DIR/sesa/`, directory 0700, socket 0600; different uid dropped). Config `[ssh_agent] enabled = false` (default), `socket`, `expose`, `keys`, `known_hosts`; started, restarted and stopped on SIGHUP and `sesa ssh-agent enable|disable`. Implemented in `sesad::sshagent` (`wire`, `keys`, `known_hosts`) without an agent framework. Supported: `REQUEST_IDENTITIES`, `SIGN_REQUEST` (ed25519; `rsa-sha2-256`/`rsa-sha2-512` by flags, legacy SHA-1 `ssh-rsa` refused; ECDSA nistp256/nistp384), extensions `session-bind@openssh.com` and `query`. Add/remove/lock/unlock/smartcard messages answer `FAILURE`: the agent is read only. Passphrase-protected private keys are refused.
- **Identities and exposure.** Identities are SSH-key items (cipher type 5, fields `ssh.private_key`/`ssh.public_key`; fingerprint computed from the public key) of unlocked accounts. `expose = "granted"` (default): items with a live grant covering `ssh.sign` (any agent identity); `all_in_scope`: all SSH-key items, for a connection attributed to a registered agent with a search scope only those inside it ([ADR 0011](0011-agent-search-scope.md)); `list`: exactly the items named in `keys`. Only public key metadata is cached (per item revision, survives locking). A locked account lists nothing.
- **A signature is an access request for the pseudo field `ssh.sign`.** New `FieldSelector::SshSign` (`ssh.sign`, target `SSH_SIGN`), covered by `ssh.sign`, `ssh.private_key` or `*`. The request (reason `ssh signature (<kind>)`) is evaluated by the normal policy against the grants of the attributed agent (bindings, project, lease, durations including `once`); without a covering grant a normal pending approval is created (`PendingKind::Access` with additive `ssh: SshSignInfo`). The private key is read from the vault only for the signature, parsed, used and dropped (zeroizing types); the listed public key must still equal it. `ssh.sign` never returns key material; normal access requests for it are refused ("ssh.sign is only used through the ssh-agent socket"). The fields of an ssh approval cannot be edited.
- **Attribution.** The caller is identified like on the main socket (peer credentials, pidfd, process chain, cwd). A registered agent whose binding (`cwd_prefix`, anchor executable, host) or project matches the caller wins (most specific); otherwise the built-in pseudo agent `ssh client` (agent type `ssh-client`) is created on first use: no token, no key, cannot authenticate on the main socket, lease refreshed on every request, visible in `sesa agents`.
- **Host binding reuses `command_pattern`.** The request's command is `ssh-sign <host|-> <hostkey-fingerprint|->`; a remembered grant may carry a glob such as `ssh-sign *.example.org *` or `ssh-sign * SHA256:...`; no pattern = any host. The daemon refuses a pattern that does not match the request it approves. The mirror shows `fields: SSH_SIGN=ssh.sign` and the `command:` line unchanged.
- **Host key and name.** `session-bind` is parsed and its host-key signature over the session id is verified; unverifiable binds are ignored (never an error for the client). The session id inside the signed userauth data is matched to the verified bind (several binds per connection). The host NAME is best effort: the verified key is looked up in `known_hosts` (read only; hashed entries only against candidate names from the requesting ssh process' command line, so a client cannot make sesa show a name `known_hosts` does not attest). No bind (SSHSIG: `git`, `ssh-keygen -Y sign`) = no host. A `forwarded` bind makes the approval warn. The data to sign is classified (`ssh_userauth` + user, `sshsig` + namespace, `unknown`) and never kept.
- **Locked accounts.** SIGN fails with `FAILURE`; `Event::UnlockNeeded { account, reason }` is emitted at most once per minute and account, only when the account is locked and would contribute identities (cached keys, or `expose = "list"`); `sesad` starts `sesa-gui` as for a pending approval and the GUI notifies.
- **Audit.** `AuditKind::SshSign` (`ssh_sign`), detail `outcome=... fingerprint=... host=... hostkey=... kind=... [namespace=...]`, item = key name; never the data or key material.
- **Protocol (additive, version stays 2):** `Request::SshAgentInfo` (approver) -> `Response::SshAgentInfo { enabled, running, socket, expose, identities[SshIdentityInfo] }`, `SshSignInfo`, `PendingKind::Access.ssh`, `Event::UnlockNeeded`, audit kind `ssh_sign`, config `[ssh_agent]`. CLI `sesa ssh-agent status|env|keys|enable|disable`; `sesa approve` shows an ssh block; GUI: [gui.md](../gui.md).
- **Dependencies:** `ssh-key` 0.6.7 (keys, signatures), `rsa` 0.9, `hmac` + `sha1` (hashed `known_hosts` entries only); all MIT/Apache-2.0, compatible with GPL-3.0. `ssh-key` 0.6.7 converts `RsaKeypair` to `rsa::RsaPrivateKey` with `p` passed twice, so the RSA key is assembled from its components in `keys.rs`. RSA key generation in tests is very slow unoptimised: `[profile.dev.package.{num-bigint-dig,rsa,num-integer,num-traits}] opt-level = 3`. Since the update to `ssh-key` 0.7 and `rsa` 0.10 the conversion is correct and used directly, and the crates with `opt-level = 3` are `crypto-bigint`, `crypto-primes` and `rsa`.

## Consequences

- Every signature has an explicit decision or a live grant; the approval shows the process chain, key, host key, forwarding state and signed data kind. Revocation and expiry work as for other grants (mirror in the item included).
- The socket is an authority for any process of the same uid. This is the same trust level as the main socket; the approval is the control.
- With `granted` the first approval needs `list`/`all_in_scope` or an approver-created grant (`sesa grants add ... --map SSH_SIGN=ssh.sign`), because only granted keys are listed.
- Agent forwarding (`ssh -A`) exposes the socket to the remote host; sesa can only warn.
- Host names are a hint, host key fingerprints are the fact. SSHSIG is not host bound.
- Not supported: passphrase-protected keys, destination constraints (`ssh-add -h`, planned), adding keys to the agent, key types beyond the list above (they are not signed).
- A pattern in `command_pattern` doubles as host pattern, so a grant edited in the GUI/CLI uses the same field and validation as command bindings.

## Alternatives rejected

- **An agent library (`ssh-agent-lib`) or a socket per agent:** the needed subset is small, the library would own the connection loop and error behaviour (unknown messages, extensions), and a socket per agent would need a way to hand each agent its own `SSH_AUTH_SOCK` instead of attributing by peer credentials like everywhere else.
- **A new grant kind instead of a pseudo field:** would duplicate policy, mirror, GUI and CLI handling; `ssh.sign` as selector reuses grants, durations, bindings, lease, mirror and audit unchanged.
- **A new `host_pattern` grant field instead of reusing `command_pattern`:** a second binding attribute would need schema, mirror, GUI and CLI changes; the existing glob over a defined command string does the job.
- **Exposing all keys always:** reveals the key inventory (public information, but still metadata) to every process of the uid and to agents; `granted` as default keeps the listing minimal.
- **Adding keys to the agent (`ssh-add`):** would create a second place with key material and bypass the vault; the agent is read only.
- **Exporting the key to a real ssh-agent:** the private key would leave the daemon and every use would be unapproved.
- **FUSE or key files, agent forwarding as a feature:** files expose the key; forwarding exposes the socket to remote hosts.

## Amendment (R1c)

The ssh-agent is also reachable from remote hosts through the relay, with a remote caller context, a pseudo agent per relay host and `remote`/`host_reported` in `SshSignInfo`: [ADR 0022](0022-ssh-agent-through-the-relay.md). "Agent forwarding exposes the socket to remote hosts" stays true for `ssh -A`; the relay path is the alternative.
