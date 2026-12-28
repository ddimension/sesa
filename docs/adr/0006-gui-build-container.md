# ADR 0006: GUI is built in a Debian 13 container

Status: accepted

## Context

The Tauri GUI (`crates/sesa-gui`) needs GTK 3, WebKitGTK 4.1, libayatana-appindicator and librsvg development headers, plus Node.js for the frontend. The development host has only the runtime libraries and no `sudo`, and the main workspace (`sesa`, `sesad`, `sesa-mcp`) must keep building on the host without them.

## Decision

- `crates/sesa-gui` is **excluded from the root workspace** and has its own `[workspace]` and `Cargo.lock`. Host `cargo build/clippy/test --workspace` never sees it.
- It is built in the image `sesa-build-gui:trixie` (`contrib/build/Dockerfile.gui`, `debian:trixie`, the same distribution and glibc as the host, Rust 1.101.0 via rustup, Node.js 26 from the official image) by `scripts/build-gui.sh`. The container runs as the host uid/gid and mounts the project at the same path.
- Everything the build writes lives under `/vol/release/sesa/cache`: Cargo target `target-gui` (separate from the host target, no glibc/feature mixing), `cargo-home`, `npm`, and `gui-node_modules`, which is bind-mounted onto the (empty, gitignored) `crates/sesa-gui/ui/node_modules`, so the project folder stays free of dependencies.
- The result is a normal binary `sesa-gui` copied next to `sesa`/`sesad` in the release folder and installed by `scripts/install.sh`.

## Consequences

- Building the GUI needs Docker or podman; building everything else does not. The first run builds the image (a few minutes), later runs reuse it (rebuilt automatically when the Dockerfile changes).
- The binary links dynamically against the host's webkit2gtk-4.1/GTK/appindicator runtime libraries; it is not portable to other distributions (a bundle format such as AppImage is out of scope for now).
- The GUI crate does not use workspace inheritance for dependencies; its own lock file pins the Tauri dependency tree.
- Alternative considered: installing the dev packages on the host (needs root) or `default-members` in the main workspace (still breaks `--workspace` checks on the host).
