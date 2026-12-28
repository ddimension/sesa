# ADR 0008: Multi-part access requests, pty and rendered files

Status: accepted (P2.6c)

## Context

Real commands need secrets from several items (a NetBox token and a switch password for `netboxctl`); agents worked around it by nesting `sesa run` inside `sesa run`, which hides the second approval inside a child and multiplies prompts. Interactive tools (`sshpass -e ssh host`) need a terminal, and some tools only read secrets from config files.

## Decision

- One `Access` request carries several parts (item + mapping, grant handle, item-less targets). The daemon evaluates each part; if any part needs approval, ONE combined pending approval (`PendingKind::Multi`) lists all parts (covered parts marked) and one decision approves or denies the whole request. Every approved item gets its own new grant; the response returns one grant id per part and all values. Target names must be unique across parts. Single-part requests keep their exact wire shape (additive, `#[serde(default)]`, protocol stays v2).
- Item-less targets of a request may be answered with several `(item, mapping)` groups (`Decide.groups`), validated like the single item/mapping case.
- Nested `sesa run` is refused (`SESA_RUN_DEPTH=1` in the child environment, or a `sesa run`/`sesa mcp` ancestor process); the supported way is several `--grant`/`--item` in one call. Agent rules say so.
- `--pty` runs the command on a pseudo terminal (own crate `sesa-pty`, plain `libc`, no new dependency): output masked, input unmasked, masked output mode only.
- `--render` renders templates into a private runtime directory (own crate `sesa-render`), `{{file:NAME}}` replaced in the command, removed on every exit path. Only template names reach the daemon (approval, audit).
- `sshpass -p` is refused (password in the process list); `-e` is the supported form.
- Reverse mirror check: a missing field or block revokes only after a fresh server read confirms it.

## Consequences

One prompt for a multi-secret command and a visible, complete picture for the approver. The combined approval is all-or-nothing; per-part narrowing is not offered (revoke or edit the grants afterwards). A part served before a later part fails (e.g. a vanished field) has already counted a use. Rendered files hold plain values while the command runs (documented in the threat model). Two small crates (`sesa-pty`, `sesa-render`) isolate the unsafe/terminal and file handling code from the client.
