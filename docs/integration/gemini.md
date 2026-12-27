# Gemini CLI

Status: MCP server implemented (P1.5); the configuration below is untested against a real Gemini CLI.

```json
// ~/.gemini/settings.json
{
  "mcpServers": {
    "sesa": {
      "command": "sesa",
      "args": ["mcp", "--token-file", "/home/me/.config/sesa/gemini.token"]
    }
  }
}
```

Windows (not tested with this client): the MSI puts `sesa.exe` on `PATH` (open a new terminal). Use `%APPDATA%\sesa\gemini.token` for the token file; in JSON or TOML write an absolute path such as `C:/Users/<you>/AppData/Roaming/sesa/gemini.token`.

## Per-project pairing (untested)

```json
{ "mcpServers": { "sesa": { "command": "sesa", "args": ["mcp", "--agent", "auto"] } } }
```

Roots support unverified; the anchor cwd (process `gemini`) is used. Usage notes go to `AGENTS.md`/`GEMINI.md`.

Pair first (fixed identity): `sesa pair --name gemini --token-file ~/.config/sesa/gemini.token`.

## Hook points (sketches)


- Hook `BeforeTool`: rewrite the command to `sesa run`.
- Hook `AfterTool`: mask the output.

See [generic.md](generic.md).
