# Claude Code

Status: MCP server implemented (P1.5), configuration below follows the Claude Code MCP documentation but was not run against a real Claude Code in this package. Hooks are sketches.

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

## Hook points (sketches)

- `CLAUDE_CODE_SHELL_PREFIX`: route commands through `sesa run`.
- PreToolUse `updatedInput`: rewrite the command (optional).
- PostToolUse `updatedToolOutput`: mask the output.
- MCP `headersHelper`: obtain headers via a helper.
- `sandbox.credentials`: masking via egress injection.
- Plugins: agent-specific plugin later.

See [generic.md](generic.md).
