# Claude Code

Status: MCP server implemented (P1.5), configuration below follows the Claude Code MCP documentation but was not run against a real Claude Code in this package. The ssh hook below is implemented (X5), the other hooks are sketches.

Windows (see [Windows](#windows-claude-code-native)): the MSI puts `sesa.exe` on `PATH` (open a new terminal). Use `%APPDATA%\sesa\claude-code.token` for the token file; in JSON or TOML write an absolute path such as `C:/Users/<you>/AppData/Roaming/sesa/claude-code.token`.

## Quickstart

1. Configure server and account, start `sesad`, `sesa login <account>` (see [operations.md](../operations.md#quickstart-from-zero-real-vaultwarden)).
2. `sesa pair --name claude-code --token-file ~/.config/sesa/claude-code.token` and approve it (`sesa approve` or `sesa decide`).
3. `claude mcp add sesa -- sesa mcp --token-file ~/.config/sesa/claude-code.token`
4. In Claude Code ask it to run a command that needs a secret; approve the request in `sesa approve`. `request_access` is a dry run (no values read, `once` grants stay unused); `run_with_secrets` uses the grant.

## Per-project pairing (recommended)

```bash
claude mcp add --scope user sesa -- sesa mcp --agent auto
```

Start Claude Code in a project; the first call of `list_access`/`run_with_secrets` tells the model to call `pair_project`, you approve the pairing (project and type are shown) and the model documents the usage in the project's `CLAUDE.md`. Project root: `--project`/`SESA_PROJECT`, then MCP roots, then the cwd of the `claude` process, then the server's cwd. Whether Claude Code declares the MCP `roots` capability is unverified (not tested; the fallbacks cover it). Not run against a real Claude Code in this package (an isolated config dir needs a login).

## MCP server

```bash
sesa pair --name claude-code --token-file ~/.config/sesa/claude-code.token   # approve in `sesa approve`
claude mcp add sesa -- sesa mcp --token-file ~/.config/sesa/claude-code.token
```

Or project-wide in `.mcp.json` (no secrets in it; only a token *path*):

```json
{
  "mcpServers": {
    "sesa": {
      "command": "sesa",
      "args": ["mcp", "--token-file", "/home/me/.config/sesa/claude-code.token"]
    }
  }
}
```

Claude Code passes the server `instructions` to the model; the tool descriptions repeat the rules. Optional: add `CLAUDE.md` text from [agent-rules.md](agent-rules.md).

Typical flow with handles: the first `run_with_secrets { item, mapping, reason, command }` is approved and the result contains `grant_id`; later calls use `run_with_secrets { grant: "<id>", reason, command }` without approval. If the item is unknown, call `request_access { targets: ["DB_USER", "DB_PASS=password"], hint: "netbox", reason }`; the user picks item and fields in `sesa approve`. With per-project pairing the ids are kept in `.sesa/agent.toml` and listed by `list_access`.

Optional idea (not implemented): a PostToolUse hook for the `mcp__sesa__run_with_secrets` tool that scans the tool output for known token shapes and redacts it before it enters the context (defence in depth; the output is already masked by sesa).

## Windows (Claude Code native)

Claude Code running natively on Windows 11 uses the Windows build of sesa ([ADR 0040](../adr/0040-windows-11-support.md)); the MSI puts `sesa.exe` on `PATH`.

1. Install the sesa MSI, start `sesa-gui`, add your server and account and log in.
2. In a new terminal: `claude mcp add --scope user sesa -- sesa mcp --agent auto`.
3. Optional: `sesa integrate claude-code --user` installs the hook and the instruction snippet below `%USERPROFILE%\.claude`.

Claude Code runs its Bash tool in Git Bash when Git for Windows is installed, and `run_with_secrets` then uses Git Bash too (`[exec] shell = "auto"`), so the agent writes the same POSIX syntax in both. Without Git Bash it gets PowerShell 7 or `cmd.exe`; the tool description names the shell. Details: [shell of command strings](../cli.md#shell-of-command-strings-exec-shell). `ssh_exec`, `ssh_su_exec` and `ssh_copy` use the OpenSSH Client of Windows ([requirements](ssh-agent.md#the-ssh-tools-on-windows)). Not tested with a real Claude Code on Windows.

## ssh, scp, sftp, rsync (ADR 0038, X5)

```bash
sesa integrate claude-code --dry-run     # show what would change in ./.claude/settings.json and ./CLAUDE.md
sesa integrate claude-code               # project: PreToolUse hook + instruction snippet
sesa integrate claude-code --user        # for all projects (~/.claude/settings.json, ~/.claude/CLAUDE.md)
sesa integrate claude-code --remove      # take both out again (use --hook / --instructions for one)
```

The hook (`sesa hook claude-code-pretooluse`, matcher `Bash`; on Windows `Bash|PowerShell`) denies `ssh`, `scp`, `sftp`, `sshpass` and rsync over ssh in the Bash tool and tells the model to use `ssh_exec`, `ssh_copy` and `list_hosts`; `sesa ssh|scp|hosts` pass. The snippet in `CLAUDE.md` (between `<!-- BEGIN sesa-ssh -->` markers) says the same in prose. The hook is optional and separate from `[ssh_exec] refuse_in_run`: removing it disables it. It is defense in depth (an agent can still run a script that calls ssh), see the [threat model](../security/threat-model.md#claude-code-hook-for-ssh-adr-0038-x5). `settings.json` contains the absolute path of the `sesa` binary: for a committed project file use `--user` or keep it out of version control. Not run against a real Claude Code in this package (the hook JSON follows the documentation). Other agents: `sesa integrate agents-md` writes the snippet into `AGENTS.md`.

## Hook points (sketches)

- `CLAUDE_CODE_SHELL_PREFIX`: route commands through `sesa run`.
- PreToolUse `updatedInput`: rewrite the command (optional).
- PostToolUse `updatedToolOutput`: mask the output.
- MCP `headersHelper`: obtain headers via a helper.
- `sandbox.credentials`: masking via egress injection.
- Plugins: agent-specific plugin later.

See [generic.md](generic.md).
