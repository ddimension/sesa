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

Pair first: `sesa pair --name opencode --token-file ~/.config/sesa/opencode.token`.

## Hook points (sketches)


- Plugin hook `shell.env`: extend the environment per command.
- Plugin hook `tool.execute.before`: redirect the command to `sesa run`.

See [generic.md](generic.md).
