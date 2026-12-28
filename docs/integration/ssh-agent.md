# ssh-agent: SSH keys from Vaultwarden with approval per use (P2.10)

`sesad` can serve the OpenSSH agent protocol on a second Unix socket (Windows: a named pipe). `ssh`, `git`, `ssh-keygen -Y sign`, `scp`, `rsync` and every other client that honours `SSH_AUTH_SOCK` can then use the **SSH-key items** of your unlocked Vaultwarden accounts without the private key ever leaving the daemon. Every signature is an access request for the pseudo field `ssh.sign` and goes through the normal grant model: a live grant allows it, otherwise you see an approval (GUI or `sesa approve`) that names the key, the destination host, the process that asks and what is being signed. Decision: [ADR 0012](../adr/0012-ssh-agent.md); threat model: [threat-model.md](../security/threat-model.md#ssh-agent-p210-adr-0012).

Why: keys stay in the vault (no `~/.ssh/id_*` files, no passphrase typing), every use is visible and revocable, and AI agents that run `ssh` or `git` get no standing access: they are attributed, shown in the approval and limited by their grants.

## Enable

The agent is **off by default**.

```bash
sesa ssh-agent enable              # sets [ssh_agent] enabled = true in config.toml and reloads sesad
sesa ssh-agent status              # enabled/listening, socket, expose mode, key counts
eval "$(sesa ssh-agent env)"       # exports SSH_AUTH_SOCK for this shell (works without a running daemon)
ssh-add -L                         # lists the exposed public keys
```

or in `config.toml` (applied by `sesa daemon reload` or, on Linux, `SIGHUP`, by `sesa ssh-agent enable|disable` and `sesa daemon restart`):

```toml
[ssh_agent]
enabled = true
# socket = "/run/user/1000/sesa/ssh-agent.sock"   # default: ssh-agent.sock next to sesad.sock
# expose = "granted"                              # "granted" | "all_in_scope" | "list"
# keys = ["deploy key"]                           # item references, only with expose = "list"
# known_hosts = ["/home/me/.ssh/known_hosts"]     # default: ~/.ssh/known_hosts, /etc/ssh/ssh_known_hosts
```

The socket lives in the same directory as `sesad.sock` (`$XDG_RUNTIME_DIR/sesa/`, directory mode 0700, socket mode 0600). Connections from another uid are dropped. Disabling the agent (or removing the section and sending `SIGHUP`) closes the socket and removes the file.

`sesa ssh-agent env` prints `SSH_AUTH_SOCK=<socket>; export SSH_AUTH_SOCK;` (the path is single-quoted when needed) and a warning on stderr if the agent is not enabled. `--json` is supported by `status` and `keys`.

### Windows

The agent listens on a named pipe. Enable it with `sesa ssh-agent enable` (applied by `sesa daemon reload`), then:

```powershell
sesa ssh-agent env | Invoke-Expression    # sets $env:SSH_AUTH_SOCK = '\\.\pipe\...'
ssh-add -L
```

Per host, put `IdentityAgent //./pipe/<name>` (the pipe name printed above, written with forward slashes: ssh's config parser treats backslashes as escapes) into `%USERPROFILE%\.ssh\config`; for all sessions set the user environment variable `SSH_AUTH_SOCK` to it. Use the OpenSSH Client of Windows: the ssh bundled with Git for Windows cannot open named pipes, so for git set `core.sshCommand` to `C:/Windows/System32/OpenSSH/ssh.exe` (these settings are not verified on a real Windows machine). The Windows service "OpenSSH Authentication Agent" uses another pipe.

## Which keys are listed (`expose`)

Identities are the items of type **SSH key** (Vaultwarden cipher type 5, fields `ssh.private_key` and `ssh.public_key`) of **unlocked** accounts. The fingerprint is computed from the public key. Public key metadata is cached per item revision and survives locking (public keys only; nothing is listed from a locked account).

| `expose` | Listed keys | Use |
| --- | --- | --- |
| `granted` (default) | SSH-key items with a live grant that covers `ssh.sign` (for any agent identity) | Nothing is visible until you have granted something |
| `all_in_scope` | All SSH-key items of the unlocked accounts. For a connection attributed to a registered agent only the items inside its search scope ([ADR 0011](../adr/0011-agent-search-scope.md)); an agent without a scope sees no keys | Convenient: `ssh-add -L` shows everything, every use still needs approval |
| `list` | Exactly the items named in `keys` (name, uuid or `sesa://` reference, optionally with account) | Explicit allow-list |

**First approval caveat.** With `granted` a key is only listed once a grant exists, but a grant is normally created by approving a request, and a request needs the key to be listed. So the first approval needs either `expose = "list"` / `"all_in_scope"` (at least temporarily) or a grant that you create beforehand as approver:

```bash
sesa grants add --agent "ssh client" --item "deploy key" --map SSH_SIGN=ssh.sign \
    --expires 8h --command-pattern 'ssh-sign *.example.org *'
```

(`ssh client` is the built-in identity described below; it exists after the first ssh request, or use the name of a registered agent.) Listing a key exposes only public information.

`sesa ssh-agent keys` shows every SSH-key item of the unlocked accounts with account, name, type, fingerprint, whether it is currently listed, whether a signing grant exists and the public key.

## Using it

```bash
# ssh, scp, rsync
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/sesa/ssh-agent.sock"      # or: eval "$(sesa ssh-agent env)"
ssh user@host.example.org

# a single host only, without touching the environment (~/.ssh/config)
Host build.example.org
    IdentityAgent /run/user/1000/sesa/ssh-agent.sock
    ForwardAgent no

# git commit signing with a key from the vault
git config gpg.format ssh
git config user.signingkey "key::ssh-ed25519 AAAA..."            # public key (see: sesa ssh-agent keys)
git config gpg.ssh.defaultKeyCommand "ssh-add -L"                # alternative: first listed key
git commit -S -m "signed"

# sign a file (SSHSIG)
ssh-keygen -Y sign -f <public key file> -n file document.txt
```

systemd user services and desktop sessions: set `SSH_AUTH_SOCK=%t/sesa/ssh-agent.sock` in `~/.config/environment.d/50-sesa-ssh.conf`, or for the running session `systemctl --user set-environment SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/sesa/ssh-agent.sock`. This is Linux only; Windows: see [Windows](#windows).

**Conflicts.** A session that already exports `SSH_AUTH_SOCK` (gnome-keyring, a running `ssh-agent`, `gpg-agent --enable-ssh-support`, the desktop's agent) keeps using it until you override the variable. Use `eval "$(sesa ssh-agent env)"` in the shell you want, or `IdentityAgent` per host. Both agents can exist side by side; only one is addressed by `SSH_AUTH_SOCK`.

## What sesa supports

`sesad` implements the needed subset of the agent protocol itself (draft-miller-ssh-agent):

| Message | Behaviour |
| --- | --- |
| `REQUEST_IDENTITIES` | the exposed keys (comment = item name) |
| `SIGN_REQUEST` | ed25519; RSA with `rsa-sha2-256` / `rsa-sha2-512` according to the request flags (the legacy SHA-1 `ssh-rsa` signature is refused); ECDSA `nistp256` / `nistp384` |
| `ADD_IDENTITY`, `REMOVE_IDENTITY`, `REMOVE_ALL`, `LOCK`, `UNLOCK`, smartcard messages | answer `FAILURE`: the agent is **read only** (`ssh-add key`, `ssh-add -d`, `ssh-add -D`, `ssh-add -x` fail) |
| extension `session-bind@openssh.com` | parsed and the host-key signature over the session id is verified; unverifiable binds are ignored; never an error for the client |
| extension `query` | answers with the supported extensions |

Keys that are protected by a passphrase inside the vault item are refused (sesa does not ask for passphrases); store unencrypted OpenSSH-format keys (the vault protects them). Destination constraints (`ssh-add -h`) are not supported (planned).

## Who is asking: attribution

The daemon identifies the connecting process like it does on the main socket (peer credentials, pidfd where available, process chain, working directory).

- If a **registered agent**'s binding (`cwd_prefix`, anchor executable, host) or project matches the caller, the request is attributed to it (the most specific match wins). Its grants, bindings, project and lease apply.
- Otherwise it is attributed to the built-in pseudo agent **`ssh client`** (agent type `ssh-client`). It is created on first use, has no token and no key (it cannot authenticate on the main socket), its lease is refreshed on every request and it shows up in `sesa agents`. Its grants work like any other grant.

## The approval

A sign request appears like any access request (GUI window, notification, `sesa approve`, [gui.md](../gui.md)), with:

- the agent name, the executable chain of the process that asked (up to six entries), its working directory;
- the key: item name, key type, `SHA256:` fingerprint;
- the destination host key fingerprint and, best effort, the host name (see below), the user (`ssh login as <user>`);
- a **forwarded** warning when OpenSSH says the agent connection is forwarded (`ssh -A`); a signature on the forward socket of an `ssh_exec` with `forward_agent` ([agent forwarding through the ssh tools](#agent-forwarding-through-the-ssh-tools-f1)) additionally names the destination it was forwarded to ("forwarded via \<host>", with the route) and is matched as `ssh-sign-fwd <via> <host> <hostkey>`;
- for SSHSIG signatures (git, `ssh-keygen -Y sign`) the namespace, e.g. `git`; these are not bound to a host;
- the reason `ssh signature (<kind>)` and the host pattern the approval would remember.

In `sesa approve`:

```text
Item:     deploy key  [account home]
SSH key:  deploy key  ssh-ed25519  SHA256:...
Host:     build.example.org  (host key SHA256:...)
Signs:    ssh login as deploy
Process:  /usr/bin/ssh < /usr/bin/bash < /usr/bin/claude
Mode:     ssh signature (the private key never leaves the daemon)
Host pattern for a remembered grant matches "ssh-sign build.example.org SHA256:..." (e.g. "ssh-sign *.example.org *").
```

The fields of an ssh approval cannot be edited (`e` is refused). Durations are as usual: once, 15m, 1h, ..., unlimited (unlimited needs the extra confirmation). `once` is consumed by the signature. A registered agent with an expired lease gets the "renew lease" prompt. Without a decision the request is denied after `[policy] approval_timeout_secs` (default 120); the ssh client waits that long.

## Host patterns

A remembered grant can be limited to hosts. sesa reuses the grant's `command_pattern`. For ssh requests the request's command is

```text
ssh-sign <host|-> <hostkey-fingerprint|->
```

(`-` = unknown; whitespace is removed, at most 255 characters per part). A grant matches when its glob matches this string; no pattern = any host.

| Pattern | Allows |
| --- | --- |
| (none) | every host and every signature (including git signing) |
| `ssh-sign build.example.org *` | exactly that host name |
| `ssh-sign *.example.org *` | host names below `example.org` |
| `ssh-sign * SHA256:abc...` | exactly that host key, whatever its name (preferred: the key is verified, the name is not) |
| `ssh-sign - -` | requests without a host (git/`ssh-keygen -Y sign`) |

The daemon refuses to approve a pattern that does not match the request it approves ("the host pattern does not match this request"). Edit patterns later with `sesa grants edit --command-pattern`. The mirror in the vault item shows `fields: SSH_SIGN=ssh.sign` and the pattern as `command:` line ([grant-field-format.md](../grant-field-format.md)).

### How the host name is derived

OpenSSH's `session-bind` carries only the host KEY (and the session id), not the name. sesad verifies the signature of the bind with that key and then looks the key up in `known_hosts` (read only; `[ssh_agent] known_hosts`, default `~/.ssh/known_hosts` and `/etc/ssh/ssh_known_hosts`). A plain entry gives the name. Hashed entries (`|1|salt|hash`) are matched only against candidate names taken from the command line of the requesting `ssh` process, so a client cannot make the daemon display a name that `known_hosts` does not attest for this host key. The session id inside the signed login data is matched to the verified bind, so with several binds on one connection the right host is shown.

Without a bind (`ssh-keygen -Y sign`, `git` signing, old clients) there is no host (`-`). Treat the name as a hint and the host key fingerprint as the fact.

## On a remote host (through the relay)

With [relay mode](remote-ssh.md) the keys stay on the desktop and `ssh`, `git` and `ssh-keygen -Y sign` on the remote host sign through the relay, without `ssh -A`.

1. Desktop: `sesa ssh-agent enable` (as above; `expose = "list"` or `all_in_scope` lists keys without a prior grant) and a paired relay ([remote-ssh.md](remote-ssh.md)).
2. Remote host: `[relay] ssh_agent = true` in `~/.config/sesa/config.toml`, or `sesa remote add <host> --ssh-agent` from the desktop (idempotent; also for an existing remote). Restart the relay if it already runs (`pkill -f 'sesad --relay'`; the next `sesa` command starts it).
3. Remote shell: `eval "$(sesa ssh-agent env)"` (prints `SSH_AUTH_SOCK=<socket>; export SSH_AUTH_SOCK;`, starts the relay if needed). Put it into `~/.profile` to have it in every login shell; `sesa remote add` does not touch shell files. The socket lies in the relay's runtime directory (default `$XDG_RUNTIME_DIR/sesa/ssh-agent.sock`, directory 0700, socket 0600; `[ssh_agent] socket` overrides it).

Then `ssh-add -L` on the remote host lists the keys the desktop exposes, and `ssh target` asks for an approval on the desktop. Every ssh-agent client of the remote host gets its own connection to the desktop that the session mapping of the relay chooses (session ancestry, `[relay] upstream`, or the single personal desktop; see [remote-ssh.md](remote-ssh.md#several-desktops-on-one-remote-account)).

The approval (GUI, `sesa approve`) shows **Requested from: remote host `<relay host>`**, the process chain as reported by the relay (`ssh < bash < ...` on the remote host), the key, the verified destination host key and the user. The host name is the one of the remote ssh command line, labelled "reported by relay, unverified", unless the desktop's own `known_hosts` attests it. Requests through the relay are never marked "forwarded" (that stays for `ssh -A`, e.g. when the remote ssh itself forwards on).

- **Attribution and grants.** A registered agent bound to the relay host wins; otherwise the pseudo agent `ssh client@<relay host>` (one per relay host, bound to it). A remembered grant is bound to the relay host (a host-bound grant covers the next signature from that remote host and no other) and may carry the usual `ssh-sign <host> <hostkey>` pattern. When the name is only reported, a remembered approval defaults to the **host key** pattern (`ssh-sign * SHA256:...`): the GUI preselects "This host key" (the name choice is labelled UNVERIFIED), `sesa approve` says so, and the daemon applies that pattern when a remembered `decide` carries no `--command-pattern`. A name pattern is used only if you set it explicitly.
- **Shared accounts.** If the relay is `shared` (the default after pairing), grants through it are limited to `once` and up to `[relay] shared_max_grant` (default 15m) and always bound to that host; anybody who can use the remote account can use the relay's agent socket.
- **No desktop.** Without a live forward, a pairing, an unambiguous desktop or an enabled ssh-agent on the desktop, every request is answered with the agent protocol's `FAILURE`: `ssh-add -L` fails and `ssh` goes on with its other methods. `sesa relay status` and the relay log (`ssh-agent` lines) name the reason.
- **Audit.** `ssh_sign` events carry `remote=<relay host>` (and `host_reported=true`); `sesa status` counts them as ssh signatures.

## Locked accounts

A locked account lists no identities and signing fails (`FAILURE`; ssh falls back to other methods or reports `Permission denied`). When an ssh client asks while an account is locked and that account would contribute identities (it has cached keys, or `expose = "list"`), sesad emits an `unlock_needed` event (at most once per minute and account) and starts `sesa-gui` like for a pending approval; the GUI shows a notification so that you can unlock and retry.

## Audit

Every request is logged with kind `ssh_sign`: `outcome=signed|denied|timed_out|unknown_key|denied_by_policy|<error> fingerprint=... host=... hostkey=... kind=ssh_userauth|sshsig|unknown [namespace=...]`, item = key name. Never the signed data, never key material. Approvals and grants appear as for other grants.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `ssh-add -L`: `Could not open a connection to your authentication agent` | `SSH_AUTH_SOCK` not set or pointing to another agent; `sesa ssh-agent status`; `ls -l $XDG_RUNTIME_DIR/sesa/`; the agent must be enabled and `sesad` running (any `sesa` command starts it, see [operations.md](../operations.md#ssh-agent-p210); the ssh socket exists only while `enabled = true` is loaded) Windows: check `sesa ssh-agent status` and `$env:SSH_AUTH_SOCK`. |
| `The agent has no identities` | Account locked (`sesa status`), or `expose = "granted"` with no grant yet (see the first approval caveat), or `list` with names that do not match (`sesa ssh-agent keys`) |
| `Permission denied (publickey)` right after the command | Signing failed: denied, timed out, account locked, passphrase-protected key, or a grant whose host pattern does not match; see `sesa log` (`ssh_sign`) |
| ssh seems to hang | It waits for the approval (up to `approval_timeout_secs`). Open the GUI or `sesa approve`; with no approver connected the GUI is started if a display is available |
| `Connection refused` / socket missing | The socket is removed on `sesad` stop and recreated on start when enabled; check `sesa ssh-agent status` and the daemon log |
| The key is listed but another key is offered first | `ssh -v`; use `IdentitiesOnly yes` with `IdentityFile <public key file>` to select the key |
| Approval shows `unknown name` | The host key is not in `known_hosts` or the entry is hashed and the host is not on the command line (ProxyJump, `ssh -J`, config aliases); use the host key fingerprint |
| `ssh-add key` fails | By design: the agent is read only; add the key to Vaultwarden instead |

## Your own agent as login of the ssh tools

With `[ssh_exec] local_agent = true` (default) `ssh_exec` / `sesa ssh` may log in with your own ssh-agent. The process that runs ssh needs to reach it, and a program started by a desktop app (for example `sesa mcp` started by Claude Code) often has no `SSH_AUTH_SOCK`. On Linux and macOS, when the variable is unset, empty or not a socket, sesa sets it for ssh to the first of these that exists (`/run/user/<uid>` when `XDG_RUNTIME_DIR` is unset): `$XDG_RUNTIME_DIR/ssh-agent.socket` (systemd unit), `keyring/ssh` (GNOME keyring), `gcr/ssh` (gcr-ssh-agent), `openssh_agent` (Debian's `ssh-agent.service`). A candidate must be a socket owned by you in a directory owned by you without group or other write permission. An `IdentityAgent` in your ssh configuration keeps priority. If there is no agent and none of ssh's identity files exists, the run fails before ssh starts and says so. When ssh is refused (`Permission denied`), the result carries the warning "the user's ssh-agent offered no accepted key". Windows uses the fixed pipe of the OpenSSH agent.

## Agent forwarding through the ssh tools (F1)

`ssh_exec` / `ssh_su_exec` (`sesa ssh`) accept `forward_agent` ([ADR 0038](../adr/0038-ssh-tools-for-agents.md), "Agent forwarding (F1)"). That is NOT this socket: the daemon opens a dedicated forward socket for that one execution and gives it to the destination's ssh as `-o ForwardAgent=<socket>` (OpenSSH 8.2+; never to jump hosts). It lists the SSH keys in the search scope of the agent that runs the command (whatever `[ssh_agent] expose` says) and every signature on it is an ordinary approval, like the ones above, marked **forwarded via \<destination>** and showing the destination of the onward login (the host key from `session-bind`). The approval of the remote command never covers a signature, a remembered approval is bound to the forwarding destination (`ssh-sign-fwd <via> * <hostkey>`) and a local grant (`ssh-sign ...`, also "any host") does not cover it either. Forwarding is allowed for every host unless `[ssh_exec] forward_agent_hosts` lists the allowed destinations (it matches the name the client announces: a guard against mistakes, not a boundary against a hostile client). The destination counts as verified only when sesa checked its host key through the session-bind of the run's own key login; a forwarded signature without an onward host key can only be approved once; the socket accepts only a trusted `ssh` that is a direct child of the sesa client.

## The ssh tools on Windows

`ssh_exec`, `ssh_su_exec`, `ssh_copy` and `list_hosts` behave as on Linux ([ADR 0038](../adr/0038-ssh-tools-for-agents.md), "Windows"). Requirements:

- the Windows optional feature **OpenSSH Client** (`C:\Windows\System32\OpenSSH`), version 8.6 or newer (`ssh -V`), `ssh_copy` 8.7 or newer; an OpenSSH installed elsewhere is not used
- `sesa-askpass.exe` next to `sesa.exe` for password logins (a copy of `sesa.exe`; without it sesa copies itself for each run)
- remote hosts as on Linux (POSIX `sh`, `base64 -d`), or Windows hosts ([below](#windows-as-the-remote-host))

Your `%USERPROFILE%\.ssh\config` applies as on Linux (`ssh -G`). Differences: password logins never use `sshpass`; a one-letter host needs a user in `ssh_copy` (`user@x`); with `forward_agent` the output may contain "Cannot forward agent socket path" (harmless for a pipe).

### Windows as the remote host

Plain commands work against the OpenSSH server of Windows: they go to its login shell (`cmd.exe` by default, or PowerShell) as they are. Secrets and `files` work too, without Git Bash (ADR 0038, R1): sesa sends one fixed `powershell -NoProfile -NonInteractive -EncodedCommand ...` line (Windows PowerShell is part of Windows). This bootstrap runs the script it gets as the first line of ssh's stdin, so your command does not appear in the remote process command line. The script reads the values from the rest of stdin, sets them as environment variables, writes the files into a new directory under `%TEMP%` that only the current user can access (`SESA_FILES`, removed after the run) and runs your command in the chosen shell with its input closed.

- **Which shell:** `shell` of `ssh_exec` / `sesa ssh --shell posix|cmd|powershell`. Without it sesa uses what its facts probe saw on the host (`list_hosts` / `sesa hosts show`, "shell"), else `posix`. The probe runs after the first successful connection: a first call with secrets to an unknown host needs `shell`, or comes after a plain command. A host recorded before this version needs `sesa hosts probe <host>` once.
- **Approval:** for `cmd` and `powershell` the approved string is `ssh --shell cmd <host> <command>`, because the shell decides what the text means; grant patterns must contain the same marker (`ssh *` covers it). Grants made for such a host before (`ssh <host> ...`) no longer match. Without secrets the login shell runs the command whatever `shell` says, so only the detected shell is marked.
- **Syntax:** values are `%NAME%` in `cmd`, `$env:NAME` in PowerShell; `{{file:NAME}}` becomes `"%SESA_FILES%\NAME"` or `"$env:SESA_FILES\NAME"`. A `cmd` command is one line (`&`, `&&`). `cmd` expands `%NAME%` before it parses the line, so a value with `&`, `|`, `<`, `>`, `^` or `"` changes the command: use `powershell` for such values.
- **Limits:** the command limit of `ssh_exec` applies as everywhere (7000 bytes). `cmd.exe` takes 8191 characters for its command line, so a `cmd` command that grows beyond 8000 (file paths) is refused. `ssh_su_exec` is refused (no `su`). If the connection is cut, Windows may end the process before the directory is removed. An empty value leaves the variable unset. With PowerShell as the server's login shell, OpenSSH reports every failure as exit code 1. The wrapper sets UTF-8 output; a program that writes another encoding can print a non-ASCII value in a form the masking does not recognize.
- **Alternative:** Git Bash as the server's login shell (`HKLM\SOFTWARE\OpenSSH`, value `DefaultShell` = `C:\Program Files\Git\bin\bash.exe`) makes the host a `posix` host; commands then run in bash. Probe the host again after changing it.

A Windows login item's user name is the account name as Windows shows it (for example `Administrator`); an agent that passes another `user` finds no login.

### Windows manual checklist

The automated tests cannot run OpenSSH under wine. On a Windows 11 machine with a Linux test server (dummy accounts and passwords only):

1. `ssh -V` shows 8.6 or newer; `sesa ssh --key <item> <host> -- id` asks once and runs (vault key through the pipe).
2. A host without `--key` uses the Windows ssh-agent when `[ssh_exec] local_agent` allows it.
3. First contact shows the host key fingerprint; a changed key fails.
4. A password login item (`ssh://host`), also with a TOTP code; try it with a user profile path that contains a space.
5. Secrets and `files` for the remote command arrive (`printenv` of a dummy value shows `<concealed by sesa>`).
6. `sesa ssh --su <user> <host> -- id`, then with secrets and `files` (ACL directory removed afterwards).
7. `sesa scp` upload and download, a directory with `-r`, a local path with `C:\` and one with a space in the project path.
8. Jump host: `--jump bastion` with a key, with a password on the hop, with two hops; first contact of a host behind the hop.
9. `--forward-agent`: `ssh-add -L` on the remote lists the keys, an onward `ssh` asks for the forwarded signature.
10. Ctrl+C and a timeout end `ssh.exe` and its `ProxyCommand` children (no leftover processes in Task Manager).
11. `sesa run -- ssh.exe h` is refused; with the Claude Code hook, `ssh` in the Bash and PowerShell tools is denied.

## Limits and security notes

- The socket is an authority: any process of your user can connect. That is why every use needs a grant or an approval and the approval shows the process chain.
- **Do not use `ssh -A` / `ForwardAgent yes` with this socket** (the ssh tools' `forward_agent` uses its own, per-execution socket with per-signature approvals instead). A forwarded agent is just OpenSSH relaying requests to this socket; root on the remote host and anything that can use the forwarded connection can ask for signatures. sesa cannot prevent forwarding but shows `forwarded` in the approval. Treat it as a high-risk case, prefer `ForwardAgent no` and `ProxyJump`, and if you remember such a grant, bind it to the host key and use a short duration.
- `session-bind` binds a signature to the verified host key, so a signature obtained for host A cannot be replayed against host B. It does not prove the host name.
- SSHSIG signatures (git commit signing, `ssh-keygen -Y sign`) are not host bound; the namespace is shown. A grant without a pattern covers them.
- `ssh.private_key` or `*` grants also cover signing. `ssh.sign` never returns key material and cannot be requested through `sesa run`, `request_access` or `access` ("ssh.sign is only used through the ssh-agent socket").
- Remote hosts: use the relay's ssh-agent socket (next section, [ADR 0022](../adr/0022-ssh-agent-through-the-relay.md)) instead of `ssh -A`.
- See also [agent-rules.md](agent-rules.md#ssh-through-the-sesa-ssh-agent-p210) for what AI agents may do.
