# Codex

Status: MCP server implemented (P1.5); the configuration below is untested against a real Codex.

```toml
# ~/.codex/config.toml
[mcp_servers.sesa]
command = "sesa"
args = ["mcp", "--token-file", "/home/me/.config/sesa/codex.token"]
# Prefer the token file; env_vars forwards variables of the Codex process, e.g.
# env_vars = ["SESA_TOKEN_FILE"]
```

Pair first: `sesa pair --name codex --token-file ~/.config/sesa/codex.token`. Whether Codex passes `instructions` to the model is unverified; the tool descriptions carry the rules in any case.

## Hook points (sketches)

- PreToolUse `updatedInput`: rewrite the command.
- `http_headers_helper` for HTTP MCP.
- Limitation: there is no hook that can replace the output; masking therefore goes through `sesa run`.

See [generic.md](generic.md).
