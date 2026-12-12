# Agent authentication

Modular via the trait `AgentAuthenticator`. Several methods can be combined (e.g. OIDC plus binding).

| Method | How it works | Use case |
|---|---|---|
| Bearer token + lease | Random token, only hash stored; renewal 1 h to 30 days | Basic mode, local |
| Pairing (device code, RFC 8628) | Agent shows a code, user confirms in the GUI, credentials follow | First contact of unknown agents |
| Key pair per agent (Ed25519, proof-of-possession) | Signature per request or challenge; no shared secret; key possibly in TPM/Secure Enclave/OS keystore | Recommended default after pairing |
| SSH keys/certificates | Signature via forwarded ssh-agent or SSH CA | Remote via SSH |
| OIDC workload identity | JWT from the IdP (GitHub Actions, GitLab CI, Kubernetes, cloud, Keycloak `private_key_jwt`); verification of issuer, audience, claims | Headless/CI without a stored secret |
| mTLS / SPIFFE SVID | Short-lived client certificates (corporate PKI, SPIRE) | Enterprise hub, data center |
| MCP OAuth 2.1 (PKCE, resource indicators) | sesa as authorization and resource server for MCP over HTTP | Remote MCP clients |
| Delegation to sub-agents | Token exchange (RFC 8693) or macaroons/Biscuit with restricted scope | Agent hierarchies |
| Process identity (additional) | Peer credentials, hash/signature of the executable, cwd; not sufficient on its own | Binding and display |

## Implementation order

1. Phase 1: bearer + lease, plus pairing.
2. Phase 2: Ed25519 proof-of-possession becomes the default.
3. Phase 3: SSH signature.
4. Phase 4: OIDC workload identity, mTLS/SPIFFE, MCP OAuth, delegation.
