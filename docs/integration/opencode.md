# opencode (v2)

opencode v2 works with sesa over MCP, with a plugin that keeps `ssh` and friends out of its shell ([ADR 0050](../adr/0050-opencode-v2.md)). Verified with opencode 2.7.0 on Linux (`scripts/e2e-opencode.sh`) with Claude, OpenAI and Mistral models through a LiteLLM proxy (Claude over both the Messages and the OpenAI-compatible API). opencode v1 is not supported: its configuration and plugins differ.

## Set up

```sh
sesa integrate opencode            # user level (recommended): ~/.config/opencode/
sesa integrate opencode --dry-run  # show the changes, write nothing
sesa integrate opencode --remove   # undo exactly what was added
opencode reload                    # or: opencode service restart
```

`--project DIR` writes `<DIR>/.opencode/` and `<DIR>/AGENTS.md` instead. Project files are usually committed, and the guard then only covers sessions in that project; prefer the user level.

It writes:

| File | Content |
| --- | --- |
| `opencode.jsonc` or `opencode.json` | `mcp.servers.sesa`: `sesa mcp --agent auto` (absolute path), `codemode: false` (sesa's tools are called directly), `timeout.execution` 24 h. A first rule `{"action": "shell", "resource": "*", "effect": "ask"}`: your own rules come after it and win. It is not added when you already have a rule for all shell commands or a v1 `permission` section, nor at project level. Comments and other settings stay. |
| `plugins/sesa.ts` | the guard: asks `sesa hook opencode` about every shell command |
| `AGENTS.md` | the managed sesa snippet. Without an `AGENTS.md` it goes into the `CLAUDE.md` that opencode reads instead (`~/.claude/CLAUDE.md` at user level), because a new `AGENTS.md` would replace it. `--remove` takes the snippet out only of a file this integration added it to; a block written by `claude-code` or `agents-md` before, or a `CLAUDE.md` used while the Claude Code hook is installed, stays (and `--remove` says so) |

A file or MCP entry named `sesa` that sesa did not write is not touched; the command stops with a message.

On Windows and macOS the same paths apply below the home directory (`%USERPROFILE%\.config\opencode`). `XDG_CONFIG_HOME` and `OPENCODE_CONFIG_DIR` are honored. Windows and macOS are compiled and linted, not yet run with opencode.

## Use

Start opencode in a project directory. The first sesa call answers that the project is not paired; the model calls `pair_project` and you approve it in sesa. The agent is `opencode@<project>`.

opencode runs MCP servers from a server process, often one background service for all projects. sesa takes the project from the MCP roots opencode sends and from the directory of its own MCP process, never from the service's directory. The service keeps the environment of whoever started it: a `SESA_PROJECT`, `SESA_AGENT` or `SESA_AGENT_TYPE` set there applies to every project.

### Long approvals

opencode's own timeout for a tool call is set to 24 h, so it does not cut off a waiting call. sesa itself denies a request that is not decided within `[policy] approval_timeout_secs` (default 120 s). Raise it in sesa's `config.toml` if approvals often take longer.

### Headless

`opencode run` cannot ask for permission: a shell command with an `ask` rule is refused. Use `opencode run --auto` (approves everything not denied) or add `allow` rules for the commands a script needs. The sesa guard denies ssh also with `--auto`. sesa approvals are not affected by `--auto`: someone still has to approve them.

## What the guard does

The plugin denies a shell command that runs `ssh`, `scp`, `sftp`, `sshpass` or rsync over ssh, also behind `env`, `bash -c`, a full path or a pipe (the same detector as the Claude Code hook). The model gets the reason and the sesa tool to use instead. It applies to subagents and to shell commands scheduled with Code Mode (`tools.automation.create`). If `sesa` cannot be run, every shell command is denied.

Limits:

- It is a guard rail, not a sandbox: a script the agent writes and then runs is not looked into.
- A configured `deny` rule is final in opencode and skips plugins (the command is denied anyway).
- If opencode cannot load the plugin, or the configuration disables it, commands run unchecked. A project's own opencode configuration can change permissions and plugins.
- Commands you type yourself (`!command`) are not checked.

## Providers

The providers are your part of the configuration; `sesa integrate opencode` does not touch them.

- **Claude, OpenAI, Mistral directly:** opencode lists their models when `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` or `MISTRAL_API_KEY` is set, or after `/connect` in the TUI. Model ids look like `anthropic/...`, `openai/...`, `mistral/...`. (Listing checked; requests directly to these providers were not.) A background service only sees environment variables that were set when it started.
- **Through a LiteLLM proxy**, two routes:

```jsonc
{
  "providers": {
    // Claude: opencode's Anthropic package, Messages API (POST <baseURL>/messages)
    "litellm-claude": {
      "package": "@opencode/ai/providers/anthropic",
      "settings": { "baseURL": "http://proxy.example.com:4000/v1", "apiKey": "{env:LITELLM_API_KEY}" },
      "models": { "openrouter/anthropic/claude-haiku-5.5": {} }
    },
    // everything else: OpenAI-compatible (POST <baseURL>/chat/completions)
    "litellm": {
      "settings": { "baseURL": "http://proxy.example.com:4000/v1", "apiKey": "{env:LITELLM_API_KEY}" },
      "models": {
        "openrouter/openai/gpt-6-luna": {},
        "openrouter/mistralai/mistral-small-2603": {}
      }
    }
  },
  "model": "litellm-claude/openrouter/anthropic/claude-haiku-5.5"
}
```

A proxy without authentication still needs some `apiKey` value. The `baseURL` of the Anthropic package includes `/v1`.

**Use the Messages API route for Claude.** Tool calls and thinking blocks stay in Claude's own format instead of being translated to and from OpenAI's, and opencode marks the prompt for caching: measured with opencode 2.7.0, requests on this route carry `cache_control` breakpoints, requests on the OpenAI-compatible route carry none. The proxy tested passes caching on (`cache_read_input_tokens` on a repeated `/v1/messages` request). LiteLLM's `/anthropic/...` pass-through path is a different thing: it needs an Anthropic key of your own.

## Test

`scripts/e2e-opencode.sh` runs the whole path with a test daemon (mock vault), a temporary home and real models: setup, tools and instructions, pairing, the guard, headless permissions, a four minute approval and the background service. It skips itself without opencode or the proxy; see the script header for `SESA_OC_PROXY`, `SESA_OC_MODELS` and `SESA_BIN_DIR` (installed binaries).

See [generic.md](generic.md) for `sesa run` and fixed agent identities (`sesa pair --name opencode`).
