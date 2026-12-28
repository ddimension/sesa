# ADR 0044: Lint rules

Status: accepted (2026-12-28).

## Context

sesa had no lint configuration of its own, so only the default clippy lints applied. The project rules in `CLAUDE.md` (suppressions with a reason, no panics in production code, hand-written `Debug` for types with secrets) were checked by review only.

## Decision

1. **Lints** are configured in `.clippy.toml` and `[workspace.lints]`: the default clippy groups, `pedantic` and `cargo`, plus selected stricter lints. CI already runs clippy with `-D warnings` for Linux and Windows, so every finding blocks a merge.
   - `unsafe_code = "deny"` instead of `forbid`: sesa needs a few system calls that std does not offer (`mlock`, pty, `prctl`, peer credentials, Win32). Each new one has an attribute with a reason on the smallest item.
   - `allow-unwrap-in-tests`, `allow-expect-in-tests` and `allow-panic-in-tests`: a panic is the failure report of a test. Helper functions of integration tests are not covered by that and carry one attribute per file.
   - `crates/sesa-gui` is its own workspace and cannot inherit the tables, so its `Cargo.toml` carries a copy. Change both together.
2. **Suppressions** always carry a `reason` and sit on the smallest item. About 80 older ones without a reason get theirs when their code is touched; `clippy::allow_attributes_without_reason` can be enabled after that. `expect` is preferred to `allow`, so that a suppression that is no longer needed shows up. A lint that fires on one platform only needs `cfg_attr`, because an unfulfilled `expect` is a finding too.
3. **`missing_debug_implementations`** is not a reason to derive `Debug`: a type that can hold a secret implements it by hand, omits those fields and ends with `finish_non_exhaustive()`.
4. **Documentation lints** apply to private items too. One short line is enough; it says what the name does not.

## Consequences

- A function that is `const` on Linux may not be on Windows. Lint fixes need a clippy run for both targets (`scripts/check-windows.sh --clippy`).
- Doc comments on clap items are the `--help` text. Items without one get a suppression instead of a comment, so that the output does not change by accident.
- Long functions and similar findings are suppressed where they stand, not restructured. Splitting them is separate work with its own review.
