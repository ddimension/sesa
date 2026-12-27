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

Windows (not tested with this client): the MSI puts `sesa.exe` on `PATH` (open a new terminal). Use `%APPDATA%\sesa\codex.token` for the token file; in JSON or TOML write an absolute path such as `C:/Users/<you>/AppData/Roaming/sesa/codex.token`. The Codex configuration is `%USERPROFILE%\.codex\config.toml`; an absolute command path is `C:/Program Files/sesa/sesa.exe`.

## Per-project pairing (recommended)

```toml
# ~/.codex/config.toml
[mcp_servers.sesa]
# "sesa" must be on the PATH of Codex; TOML does not expand "~", so use an absolute path
# such as "/home/<user>/bin/sesa" if it is not.
command = "sesa"
args = ["mcp", "--agent", "auto"]
```

Observed with Codex 0.151.0 (isolated `CODEX_HOME`, wrapper logging the spawn): the server is started with the **project cwd** and the parent process is `codex exec ...` (anchor type `codex`); `initialize` declares only `elicitation`, **no `roots` capability**, so detection uses the anchor cwd. The model documents usage in `AGENTS.md`.

Pair first (fixed identity): `sesa pair --name codex --token-file ~/.config/sesa/codex.token`. Whether Codex passes `instructions` to the model is unverified; the tool descriptions carry the rules in any case.

## Grant ids and item-less requests

Codex receives `grant_id` in every `request_access`/`run_with_secrets` result and reuses it: `run_with_secrets { grant: "<id>", reason, command }`. When it does not know the item it calls `request_access { targets: ["DB_PASS"], hint: "netbox", reason }` and the approver picks item and field. If an id is rejected (`unknown_grant`, `revoked`, `expired`, ...) it asks again with `request_access`.

## Hook points (sketches)

- PreToolUse `updatedInput`: rewrite the command.
- `http_headers_helper` for HTTP MCP.
- Limitation: there is no hook that can replace the output; masking therefore goes through `sesa run`.

See [generic.md](generic.md).
