# ADR 0035: Debian package

Status: accepted (unreleased, package D1); builds on [ADR 0021](0021-static-server-build-and-remote-comfort.md) (static build) and [ADR 0023](0023-approver-presence.md) (GUI recognition)

## Context

The GUI deb installs `/usr/bin/sesa-gui` only. The daemon trusts the GUI only if `sesa-gui` lies in the same directory as the running `sesad` (`[approver] gui_path`), and quick unlock by polkit needs a policy file that was installed by hand with `sudo install`. Without a package, a desktop needs several manual steps and a wrong symlink makes the GUI a CLI approver (`PresenceRequired`).

## Decision

- **One `sesa` deb** (amd64) with the **static musl binaries** `sesa` and `sesad` in `/usr/bin`, next to the GUI's `/usr/bin/sesa-gui`, plus the helper links `docker-credential-sesa` and `git-credential-sesa` (sesa dispatches on its file name).
- **polkit policy shipped** (`/usr/share/polkit-1/actions/org.sesa.quick-unlock.policy`); `Recommends: polkitd`.
- **systemd user unit shipped, not enabled** (`/usr/lib/systemd/user/sesad.service`, `ExecStart=/usr/bin/sesad --foreground`, generated from `contrib/systemd/sesad.service`). The user enables it. The unit has no `PrivateTmp`/`ProtectSystem`/`ProtectHome`/`ReadWritePaths` (0.2.7): in a user instance they create a user namespace that hides `/proc/<pid>/fd` and `/exe` of the clients from sesad, which breaks the presence and GUI trust checks; `NoNewPrivileges` and `LimitCORE` stay.
- **No maintainer scripts, no `Depends`** (static binaries): the package changes nothing outside its files.
- **Remote source directory:** `/usr/lib/sesa/remote/linux-x86_64-musl/{sesa,sesad}` are relative symlinks to the binaries in `/usr/bin`, with a real `SHA256SUMS`; it is the last candidate of `sesa remote add|upgrade`.
- **Build:** `scripts/build-deb.sh` with `dpkg-deb --root-owner-group -Zxz` (no fakeroot) from the static output (checked: static, sha256 as in `SHA256SUMS`); output in its own folder `<version>+<hash>/linux-x86_64-deb/` because the musl folder is copied to remote hosts. `scripts/build.sh` calls it, the release job `build-musl` attaches the `.deb`. The GUI deb gets `Recommends: sesa`; the `sesa` deb `Suggests: sesa-gui`.

## Alternatives rejected

- **cargo-deb:** another tool in the build environment, needs a cargo build tree and does not fit the container-built static binaries; `dpkg-deb` is enough.
- **glibc binaries:** would need `Depends` on library versions and a build per distribution release; the musl binaries run everywhere and are already built and tested.
- **Merging into the GUI deb:** servers and headless hosts need `sesa` and `sesad` without the webkit stack.

## Consequences

`apt install ./sesa_X.Y.Z_amd64.deb ./sesa-gui_X.Y.Z_amd64.deb` gives a working desktop. The binaries are large (static, about 60 MB installed). Lintian reports embedded libyaml, missing manual pages and static-pie as "shared library"; these are overridden in the package. The package is not verified on a real Debian/Ubuntu desktop yet.
