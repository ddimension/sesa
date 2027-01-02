# ADR 0045: Interactive device sessions with an enable password (routers, switches, firewalls)

Status: accepted, implemented (unreleased; 2026-12-28, package D1, planned for 0.4.5); see "Implementation notes" for what differs from the design and what is left out. Builds on [ADR 0038](0038-ssh-tools-for-agents.md) (ssh tools, `ssh_su_exec`) and [ADR 0037](0037-request-review.md) (request review).

## Context

`ssh_su_exec` runs `su - USER -c CMD` on a remote pty and types the su password into su's prompt. Network devices do not fit that model:

- Cisco IOS / IOS-XE / ASA, Aruba, HP ProCurve and Huawei raise privileges inside an interactive CLI (`enable` or `super`) with a second password, the enable password.
- Many devices have no POSIX shell and accept no command on the ssh exec channel; commands must be typed into the CLI and their end is only visible as the next prompt.
- Juniper, MikroTik, FortiGate and NX-OS need no second password but have the same interactive CLI.

Agents work around this by building the session themselves (piping a password into `script`, `expect` or `sshpass`), which exposes the password and bypasses the approval of what is typed.

## Decision

- **Tool.** MCP `ssh_session { host, profile? | template?, commands, reason, user?, port?, jump?, timeout_secs? }`, CLI `sesa ssh --session PROFILE HOST -- CMD...`. The ssh login works as for `ssh_exec` (key, password login, local agent, jump hosts, host key pinning); the agent may name the ssh user. sesa opens an interactive pty session (`ssh -tt`, no remote command) and drives it with a small expect engine of its own.
- **Profiles.** A profile describes one CLI dialect:
  - `prompt`: the regular expression of the CLI prompt (user level), anchored at the end of the output, e.g. `[\w.-]+>\s*$`;
  - `enable`: optional; the command (`enable`, `super`), the password prompt (e.g. `^Password:\s*$`), the privileged prompt (e.g. `[\w.-]+#\s*$`) and the failure texts (`% Access denied`, `% Bad secrets`);
  - `setup`: commands sent first, e.g. `terminal length 0` (no pager);
  - `pager`: an optional pager prompt (`--More--`) answered with a space;
  - `exit`: the commands that end the session (`end`, `exit`).
- **Built-in profiles** ship with sesa and are reviewed with the code: `cisco-ios` (also IOS-XE), `cisco-asa`, `cisco-nxos`, `aruba-os`, `hp-procurve`, `huawei-vrp`, `juniper-junos`, `mikrotik-routeros`, `fortios`. They live in `crates/sesa-client` as data with tests against recorded transcripts.
- **Agent templates.** An agent may pass `template` (the same fields as a profile) for a device without a built-in profile. A template is checked before anything is sent:
  - deterministic rules: every pattern compiles, is anchored at the end, has a bounded length, and does not match the empty string, a bare `#`, `>` or `$`, or every line (tested against a fixed corpus of command output); the enable password prompt must contain a password word (`password`, `passwort`, `secret`, `kennwort`, ...); commands must not contain control characters other than tab; at most 200 commands;
  - the request review ([ADR 0037](0037-request-review.md)) gets the template as part of the request: the deterministic rules report findings, and the language model review (`[review.llm]`, deep review on demand) judges whether the template does what the reason says, in particular whether a prompt pattern could make sesa type the enable password somewhere else. The review stays advisory: the human approves.
  - A template that the approver approved can be saved as a user profile (vault secure note in the folder `sesa profiles` of the inventory account) and is then offered like a built-in profile.
- **Enable password.** From the device's login item: the custom field `enable_password` (also `enable`, `enable_secret`), else a login item with the URI `ssh://host` and the user name `enable`. Several candidates, or none among the login items for the host: the approver picks the item, as for the su password (an enable pick is not remembered in the inventory, unlike a su item). No login item for the host: no enable password and no pick, whatever the ssh user is (unlike su: a device login may be privileged already, and the pick could not be answered). sesa types it at most once and only when the enable password prompt of the profile matched the last output line; a second password prompt aborts the session (wrong password), nothing is retried. The value never reaches the agent and is masked in the output.
- **Approval.** The command string is `ssh-session [-p PORT] [user@]host --profile NAME [--enable-password <id>] -- CMD1 ; CMD2 ...` (an agent template is shown as `--template <sha256>` with its full content in the dialog). The approver sees the profile or template, every command, and where the enable password comes from. Grants bind to the exact string or a pattern, as for `ssh_exec`; a template is part of the bound string through its hash, so a changed template needs a new approval.
- **Output.** The transcript after the setup commands, prompts included, masked like any output (32 KiB per session); the exit status is 0 when every command returned to the prompt, 2 on a failure text of the profile, 124 on timeout.
- **Review rules.** `ssh_session` commands get the remote rules of `ssh_exec` (destructive, power, privilege) plus device rules: `reload`, `write erase`, `erase startup-config`, `format`, `delete`, `configure replace` (high); `configure terminal`, `copy running-config startup-config`, `write memory` (warn).
- **Enforcement.** `ssh_exec` refuses to start `enable` on a device it cannot run (it has no pty) and points to `ssh_session`; the existing refusals for hand-built `su`/`sudo` stay.

## Alternatives rejected

- **Only built-in profiles.** Too narrow: the device landscape is large and agents meet devices sesa does not know. Agent templates with deterministic checks plus the model review keep the human in control.
- **Free-form expect scripts from the agent.** An arbitrary script could type the password anywhere; the profile model limits sesa to typing the password into one checked prompt, once.
- **The enable password as a secret input of `ssh_exec`.** The agent would place `$ENABLE_PW` into a command line or stdin itself: the value would pass through the agent's construction and could be echoed.

## Consequences

- New tool, CLI mode, approval kind and audit events (`ssh_session` with host, profile or template hash, commands, enable password item, exit status; never output or passwords).
- A transcript corpus per built-in profile in the tests; a simulated device (a small pty program) for the integration tests.
- The GUI shows the profile or template and the command list in the approval dialog, and the user profiles on the Hosts page.

## Implementation notes (2026-12-28)

- **Where the profiles live.** The profile model, the deterministic rules and the built-in profiles are in `crates/sesa-core/src/device.rs`, not in `sesa-client`: the daemon needs them too (it validates the template again, shows it and reviews it). The expect engine is `crates/sesa-client/src/session.rs`.
- **Transcripts.** The transcripts in the tests are written from the documented CLI behavior of the systems (prompts, enable dialog, pager, failure texts); they are not captures of real devices. A device whose prompts differ needs a template until the profile is corrected.
- **Timing.** The engine acts only after the output has been quiet for 150 ms and only on the last unfinished line; text inside a command's output that looks like a prompt or a password prompt is followed by more output and is never answered. The enable password is typed only after sesa sent the enable command, into a line the `password_prompt` matches, once.
- **Additional profile field.** `newline` (`lf`, `cr`, `crlf`) for devices that expect a carriage return.
- **Enable password release.** It reuses the one-time release of the su password (`ssh_exec_su_password`, bound to the approved execution and the client process); the marker in the string is `--enable-password <item id>`. A login item with the user name `enable` is never used for the ssh login of a session unless the agent names that user.
- **String.** Commands are joined with ` ; `; a command must not contain ` ; ` or control characters. A template is sent to the daemon in canonical JSON and bound as `--template <sha256>`; the hash is compared exactly, never as a glob. There is no pattern for all sessions (`ssh-session *` matches nothing).
- **Template texts.** No text of a template may contain ` | ` or ` ; ` (with the spaces): the approval text joins its lines with them, so a template could otherwise add a line of its own.
- **Review.** Rule codes `device_destructive`, `device_config_change`, `session_template`, `session_template_enable`, `session_template_enable_command`; the language model review gets the template as untrusted data (`session_template`) and a paragraph about sessions in its instructions.
- **Exit codes.** 0, 2 (enable step failed: failure text, second password prompt, or a prompt without a password in the vault), 124 (timeout), otherwise the exit code of ssh or 1 when the connection ended before the last command returned.
- **Left out.** Saving an approved template as a user profile in the vault and the list of user profiles on the Hosts page of the GUI are not implemented; a template is passed with every call (a grant for "this host" covers repeated use of the same template). A `Username:` prompt in the enable step (some ProCurve setups) and commands that ask a question (`[confirm]`) are not supported. When the host has login items but none is marked as the enable password, the approver always gets the pick; there is no "no enable password" answer in the picker yet.
