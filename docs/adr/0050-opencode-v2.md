# 0050: opencode v2: MCP, a permission-hook plugin and `sesa integrate opencode`

- Status: accepted
- Date: 2027-01-02

## Context

sesa needs one agent that works with Claude, OpenAI and Mistral models and waits for approvals that take minutes. opencode v2 was chosen. v2 replaced v1's configuration and plugin API.

Facts relied on, from the opencode documentation ([config](https://opencode.ai/v2/docs/config), [MCP servers](https://opencode.ai/v2/docs/mcp-servers), [permissions](https://opencode.ai/v2/docs/permissions), [server plugins](https://opencode.ai/v2/docs/build/plugins/server), [instructions](https://opencode.ai/v2/docs/instructions), [providers](https://opencode.ai/v2/docs/providers), [migrate from v1](https://opencode.ai/v2/docs/migrate-v1)) and checked with opencode 2.7.0:

- MCP servers are `mcp.servers.<name>`; server instructions reach the system prompt; `codemode` (default true) hides tools behind a code tool; `timeout.execution` defaults to 12 h.
- Permissions are ordered rules, the last match wins; the base policy allows everything. `opencode run` refuses `ask` without `--auto`.
- A plugin in `<config>/plugins/` is loaded automatically and needs no dependency. `ctx.permission.hook("evaluate")` may turn `allow` or `ask` into `deny` with a message the model sees; it is not called for a configured `deny`. The request holds the parsed command segments; the full line is in `ctx.tool.hook("execute.before")`.
- Code Mode's `tools.automation.create` can schedule a shell command. It asks for the `shell` permission once, at creation, with the id of the Code Mode call.
- A server process (`opencode serve`, as a private child or as one background service per user) starts the MCP servers: working directory = project, roots = project; the service's own directory is the home directory.

## Decision

- `sesa integrate opencode` edits the configuration with a concrete syntax tree (`jsonc-parser`), so comments and other settings stay: the MCP entry with `codemode: false` and a 24 h execution timeout, at user level a first `shell * ask` rule (user rules come later and win), the plugin, and the sesa snippet in the instruction file. The plugin header records what was added, for `--remove`, including whether this integration added the snippet and into which file: a block of another integration (`claude-code`, `agents-md`) is left in place, and only a file this integration created is deleted.
- The guard is a plugin on the permission hook that calls `sesa hook opencode` (`{"command","resources"}` on stdin, `{"decision","reason"}` out), so the detector is the one of the Claude Code hook. The plugin has no detection logic of its own and **fails closed**, unlike the Claude Code hook: it was installed to be a guard and a missing `sesa` also means no MCP tools.
- Not used: permission `deny` rules for `ssh *` (they miss `env ssh` and `bash -c`, give no reason and would skip the hook).
- Detection: the anchor rules already know `opencode`. The working directory of an `opencode serve` anchor is not a project candidate.
- No change of the daemon's approval timeout (120 s by default); documented.
- Providers stay the user's configuration. For Claude behind a LiteLLM proxy the docs recommend opencode's Anthropic package (`/v1/messages`) over the OpenAI-compatible one: it sends prompt cache breakpoints.

## Consequences

- The guard depends on opencode's beta plugin API. `scripts/e2e-opencode.sh` checks it against a real opencode and should be run after opencode upgrades.
- A plugin that opencode fails to load leaves the shell unchecked; nothing reports that from sesa's side.
