# OpenCode

Status: MCP server implemented (P1.5); the configuration below is untested against a real OpenCode.

```jsonc
// opencode.json
{
  "mcp": {
    "sesa": {
      "type": "local",
      "command": ["sesa", "mcp", "--token-file", "/home/me/.config/sesa/opencode.token"],
      "enabled": true
    }
  }
}
```

Windows (not tested with this client): the MSI puts `sesa.exe` on `PATH` (open a new terminal). Use `%APPDATA%\sesa\opencode.token` for the token file; in JSON or TOML write an absolute path such as `C:/Users/<you>/AppData/Roaming/sesa/opencode.token`.

## Per-project pairing (untested)

```jsonc
{ "mcp": { "sesa": { "type": "local", "command": ["sesa", "mcp", "--agent", "auto"], "enabled": true } } }
```

Roots support unverified; the anchor cwd (process `opencode`) is used. Usage notes go to `AGENTS.md`.

Pair first (fixed identity): `sesa pair --name opencode --token-file ~/.config/sesa/opencode.token`.

## Hook points (sketches)


- Plugin hook `shell.env`: extend the environment per command.
- Plugin hook `tool.execute.before`: redirect the command to `sesa run`.

See [generic.md](generic.md).
