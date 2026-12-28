# ADR 0014: Attachments and file delivery

Status: accepted (P2.11)

## Context

Many secrets are files: kubeconfigs, TLS client certificates and keys, PKCS#12 bundles, GPG keys. Vaultwarden stores them as item attachments, but sesa could only inject text fields as environment variables. Tools such as `kubectl --kubeconfig`, `curl --cert`, `ssh -i` and `gpg --import` need a path. The agent must still never see the bytes. Agents also need a way to store such files without reading them.

## Decision

- **Selectors.** `FieldSelector::Attachment(name)` (`attachment:<file name>`, quoted for special characters, e.g. `attachment:"my file.pem"`) and `AttachmentId(id)` (`attachment#<id>`). Pickers, approval windows and `list_items` show attachments with name and size only (`FieldDescriptor.size`, label "Attachment: \<name>"). `*` does not cover attachments: they must be granted by name; grants cover them like fields and the mirror line shows `attachment:<name>`.
- **Delivery only as a file.** `sesa run --file NAME=selector` (MCP `run_with_secrets { file_mapping, file_mode }`) accepts any selector (attachment, `ssh.private_key`, `password`, ...). The child gets NAME=path in its environment and `{{file:NAME}}` in the command and in `--render` templates is replaced by the path (the namespace is shared with `--render` files). An attachment in a plain `--map` is an error; reveal mode is denied (`attachments can only be delivered to commands as files (sesa run --file), never revealed`); attachments are not part of `sesa get` or the environment.
- **Three delivery modes** (`sesa_render::files::FileDelivery`, `--file-mode`, default memfd on Linux, tmpfs elsewhere):
  - `memfd`: `memfd_create`, sealed (`F_SEAL_WRITE|SHRINK|GROW|SEAL`) after writing; `FD_CLOEXEC` is cleared only for the child (`pre_exec`); path `/proc/self/fd/N`, valid only in the process tree that inherited the descriptor; re-open and seek work; nothing on disk.
  - `fifo`: named pipe in a private 0700 directory below `$XDG_RUNTIME_DIR/sesa/render/<random>/`, written by a helper thread; one read by default (`--file-max-reads N`, readers one after another), no seek; unlinked after the last read so a later open fails instead of hanging.
  - `tmpfs`: 0600 file in the same kind of directory; re-open and seek work; removed after the command (also when the child dies by signal; sesa forwards SIGINT/SIGTERM and cleans up); stale directories older than 1 h are swept at the next run.
  Without `$XDG_RUNTIME_DIR` the directory is `/dev/shm/sesa-<uid>` (Linux) or `sesa-<uid>` in the temp dir, with a warning. Fifo/tmpfs files keep a plain attachment name (extensions help tools). `--pty` works too.
- **Limits and wire form.** `[limits] attachment_max_bytes` (default 10 MiB, valid 1..16 MiB); a larger attachment gives an error naming the limit (`BackendError::TooLarge`, "raise [limits] attachment_max_bytes to allow it"). The IPC `MAX_FRAME_LEN` rises from 1 MiB to 32 MiB (`MAX_ATTACHMENT_BYTES` = 16 MiB, base64 overhead included). Attachment bytes travel base64 inside `AccessGranted.values`; `AccessGranted.binary` lists the targets whose value is base64 binary; `CreateSecret.binary`, `FieldDescriptor.size`, `AttachmentMeta.id`, `InboxEntry.attachment_size` are additive. The protocol stays v2.
- **Backend.** `VaultBackend::read_attachment(item, selector, max_bytes) -> Zeroizing<Vec<u8>>` (GET `/api/ciphers/{id}/attachment/{aid}` gives a URL, then the blob; decrypted with the attachment key through the Bitwarden SDK `AttachmentsClient`; size checked before and after) and `add_attachment(item, file_name, content)` (POST `/api/ciphers/{id}/attachment/v2` with the encrypted key, file name and size, then a multipart POST of the encrypted blob). `CreateItem` can use an attachment selector: the item is created, then `add_attachment` runs.
- **Memory hygiene.** Daemon and client keep plaintext in `sesa_ipc::secmem::LockedBytes` (`Zeroizing<Vec<u8>>` plus best-effort `mlock`; `EPERM`/`ENOMEM` only logged at debug level); the base64 wire string is a `SecretString` (zeroized, not mlocked). sesa writes no attachment to disk except in `tmpfs` mode (and then on tmpfs).
- **Masking.** A text attachment (valid UTF-8, no control characters except tab/CR/LF, at most 64 KiB) contributes every non-empty line of at least 8 characters as a mask pattern, so a printed PEM line is concealed. Binary or larger attachments are not masked. A text field delivered with `--file` is masked like an environment value. Tests assert that attachment bytes never appear in MCP output, audit log or daemon logs.
- **Agent-created attachments.** MCP `create_secret { attachment: {file_name, value_file | generate, remove_source} }` and `sesa secret new --attach NAME=PATH` (also `--existing ITEM`). `value_file` is confined to the project root like the field `value_file` (relative path, no `..`, symlinks stay inside, regular file), binary safe, at most `attachment_max_bytes`; `generate` uses the generator spec; `attachment` excludes `value`, `value_file`, `generate` and `field`. The attachment is uploaded to the inbox item at once; the inbox entry shows its size; an automatic grant on `attachment:<name>` allows immediate use. Placement: new item = the inbox item is moved (same account) and keeps the attachment; across accounts it is recreated with a re-uploaded attachment; existing item = upload to the target (same name replaced), staging item deleted.
- **Mapping suggestions** (`sesa_core::mapping::attachment_target_suffix`): `client.pem` -> `CLIENT_CERT_FILE`, `tls.key` -> `TLS_KEY_FILE`, `bundle.p12` -> `BUNDLE_PKCS12_FILE`, `*.kubeconfig` -> `KUBECONFIG`, `id_*` -> `..._SSH_KEY_FILE`, other -> `<STEM>_FILE`; with a prefix `PROD_CLIENT_CERT_FILE`.
- Agent rule 18 (served instructions and `agent-rules.md`).

## Consequences

- Agents can use kubeconfigs, certificates and keys without ever receiving them; the path is valid only inside the approved command.
- Each mode has limits (see the comparison in [cli.md](../cli.md#--file-attachments-and-fields-as-files-p211-adr-0014)): memfd does not survive `sudo`, containers or tools that close inherited descriptors; fifo is single-read; tmpfs is visible to same-uid processes and root while the command runs.
- Binary and large attachments cannot be masked; the guarantee is only that sesa itself never returns attachment bytes. Output modes and the agent rules cover the rest.
- Memory: plaintext sits in daemon and client memory (mlock best effort, zeroized); the client does not disable core dumps (the daemon does). A 32 MiB frame limit lets an authenticated same-uid agent connection cause larger allocations.
- Moving items with attachments into an organization is not verified against org shares.

## Alternatives considered

- **Always write a temp file:** simplest and works everywhere, but puts the content on disk and makes cleanup after crashes a security issue; kept only as the opt-in `tmpfs` mode.
- **Environment variable with the content:** limited in size, shows up in `/proc/<pid>/environ`, and tools want paths.
- **Reveal mode for attachments:** would hand the bytes to the agent; denied.
- **Streaming attachments outside the IPC frame (separate channel):** more protocol surface; the 16 MiB cap fits in a 32 MiB frame.
- **Only memfd:** not usable through `sudo`, containers or some tools; fifo and tmpfs cover those cases.
- **Masking all attachments by hashing/encodings:** infeasible for binary data; accepted as a documented limit.
