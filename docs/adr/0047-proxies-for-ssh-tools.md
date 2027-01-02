# ADR 0047: SOCKS and HTTP proxies for the ssh tools (ProxyCommand helper)

Status: accepted (2026-12-29, package PX1); implemented (unreleased). Extends [ADR 0038](0038-ssh-tools-for-agents.md) (ssh tools, jump hosts).

## Context

Agents often reach a network only through a proxy that already exists: a SOCKS proxy of an ssh or VPN tool on the user's machine, a corporate HTTP proxy, or a proxy the agent started itself. OpenSSH has no built-in SOCKS or HTTP client; it needs a `ProxyCommand` helper, and the usual one (`nc -X`) differs between platforms and is missing on Windows. The ssh tools accept no ssh options from the agent, and a `ProxyCommand` of `~/.ssh/config` runs unhardened and without vault password logins.

sesa does not open tunnels or proxies itself; it only has to get its ssh connections through a proxy that exists.

## Decision

- **Helper.** sesa ships `sesa proxy-connect PROXY HOST PORT`: it connects to the proxy, performs the handshake for `HOST:PORT` and then copies bytes between stdin/stdout and the socket (the `ProxyCommand` contract). Proxy forms:
  - `socks4://host:port` (destination resolved locally, sent as IPv4),
  - `socks4a://host:port` (name resolved by the proxy),
  - `socks5://host:port` (resolved locally, IPv4 or IPv6),
  - `socks5h://host:port` (name resolved by the proxy),
  - `http://host:port` (HTTP `CONNECT`).
  Optional `user:password@` (SOCKS5 user/password authentication per RFC 1929, the SOCKS4 user id, HTTP basic authentication); credentials can also come from the environment variable `SESA_PROXY_AUTH` (`user:password`) so they stay out of command lines. No other schemes, no path, query or fragment. Users can put it into `~/.ssh/config` themselves: `ProxyCommand sesa proxy-connect socks5h://127.0.0.1:1080 %h %p`.
- **Agent parameter.** `ssh_exec`, `ssh_copy`, `ssh_su_exec` and `ssh_session` take an optional `proxy` (CLI `--proxy URL` on `sesa ssh` and `sesa scp`). sesa then sets `ProxyCommand` to the helper (absolute path of the running `sesa` binary) with the proxy, host and port as quoted arguments, using the same quoting and `%` rules as for jump hosts (ADR 0038 "ProxyCommand quoting"; Windows: `CreateProcess` command line). All hardening options stay (`BatchMode`, no multiplexing, `ClearAllForwardings`, sesa's known hosts); vault keys, vault passwords and the local agent work as without a proxy. With `jump`, the proxy carries the first hop only.
- **Config routes.** A `ProxyCommand` of the ssh config that is exactly the helper (`<sesa> proxy-connect URL %h %p`, sesa found at its installed path) counts as hardened: vault passwords are allowed and the approval names the proxy instead of "through a ProxyCommand of the ssh configuration". Any other config `ProxyCommand` keeps today's rules. An explicit `proxy` replaces a config `ProxyCommand`.
- **Approval.** The approval string names the proxy without credentials, after the login markers and before the destination: `ssh --proxy socks5h://127.0.0.1:1080 host command`; credentials show as `user:***@`. A grant pattern covers it like the other markers (a pattern without `--proxy` does not cover a command with one). For `socks4` and `socks5` the approval notes that the destination is resolved locally.

## Consequences

- Agents and users reach hosts behind existing SOCKS and HTTP proxies with the full ssh tool set (vault passwords, host key pinning) on Linux and Windows, with one helper instead of platform-specific `nc` variants.
- sesa gains a small SOCKS4/4a/5 and HTTP CONNECT client, tested against in-process test proxies (every scheme and authentication, refusals, IPv6) and in an end-to-end step through a SOCKS5 and an HTTP proxy to the test sshd.
- No tunnels, no `-L`/`-R`/`-D`, no proxy configuration stored by sesa.

## Implementation notes

- **Code.** `sesa_core::proxy` (URL, redaction, approval marker), `sesa_client::proxy_connect` (handshakes, stdio copy, recognizing the helper in a config), `route` (the proxy takes the place of `ProxyCommand=none` on the first connection), the daemon parses the marker again from the announced command. 30 seconds for the handshake.
- **Credentials.** The `ProxyCommand` holds `scheme://host:port` only; user and password reach the helper in `SESA_PROXY_AUTH` of the ssh process. So they are not in the ssh argv and need no `%` escaping. `sesad` never gets them: its strings are the redacted ones. Credentials from the variable show in the approval like those of the URL. A SOCKS4 password is refused (dropped when it comes from the variable).
- **First contact.** `sesad` does not scan a host behind a proxy: it has neither the credentials nor an approval for connecting to an agent-chosen proxy. The client learns the key through the proxy in the approved discovery run that jump hosts use (one connection, which learns the key type ssh negotiates; nothing is authenticated), so the first contact has two approvals.
- **Helper path.** The running `sesa` binary. In a config route `sesa` by name or its installed absolute path counts.
- **Host key scan.** For direct hosts `sesad` scans with `ssh` where `ssh-keyscan` cannot (always on Windows) ([ADR 0038](0038-ssh-tools-for-agents.md) "Host key scan through ssh"), which fixes first contacts with the Windows `ssh-keyscan` 9.5p2 against OpenSSH 10.0 hosts.
- **Limits.** `sesa hosts probe` and `rekey` connect directly (no proxy is stored). SOCKS5 and HTTP credentials go to the proxy unencrypted, as these protocols define.
