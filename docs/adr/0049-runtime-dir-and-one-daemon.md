# 0049: Daemon runtime directory without `XDG_RUNTIME_DIR`, one daemon per state directory

- Status: accepted
- Date: 2027-01-02

## Context

Some agents start MCP servers with a minimal environment. Without `XDG_RUNTIME_DIR` such a client looked for the daemon under the state directory, found none and started a second one. Nobody watched that daemon, so its approval requests went unseen.

## Decision

- **Runtime directory.** On Linux, when `XDG_RUNTIME_DIR` is unset, clients and daemon use `/run/user/<uid>`, but only if it is a real directory owned by the user that others cannot write to. Otherwise the sockets stay under the state directory.
- **One daemon per state directory.** `sesad` holds an exclusive lock on `<state>/sesad.lock` and records its socket next to it. A second daemon exits with status 3, and the client that started it reports both sockets.

## Consequences

- A client that still looks at another socket fails with a message that names `SESA_SOCKET` and `XDG_RUNTIME_DIR`, instead of talking to a second daemon.
- The relay has no state directory and takes no lock.
