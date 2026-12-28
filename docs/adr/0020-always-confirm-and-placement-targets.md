# ADR 0020: Always confirm and placement targets

Status: accepted (package I1)

## Context

1. While reviewing the inbox, the approver often needs a folder or collection that does not exist yet and had to leave sesa to create it in Vaultwarden.
2. Some items (production root passwords, signing keys) should ask on every use, even when a grant is live. Grants only know "live or not".

## Decisions

### Placement targets

- Containers are created **at place time**, not when the name is typed. Cancelling a dialog leaves no orphan folder. The protocol reuses the existing folder form (`folder` + `create_folder`, the "new folder") and adds `Placement.new_collections`; `Response::Placed.notes` reports what was created or selected. A separate create request was rejected: it needs cleanup and a second round trip.
- Nesting is Bitwarden's: a `Parent/Child` name. Names are validated in `sesa_core::item_policy::validate_container_name` (trimmed, non-empty, at most 200 characters, no control characters, no leading/trailing `/`, no `//`).
- A duplicate name selects the existing container (case-sensitive match first, then case-insensitive) and says so; an existing but read-only collection is an error.
- `VaultBackend::create_collection(org, name)` encrypts the name with the org key (`CollectionsClient`) and `POST /organizations/{org}/collections`. The creator is writable: owners/admins write everywhere; Vaultwarden assigns a manager without "access all" to the new collection (source based, see below).
- `OrgInfo.can_create_collections` is derived from the profile: type owner/admin/manager, or a custom role with `permissions.createNewCollections`. Otherwise the picker disables the action with the reason and the daemon refuses with `Forbidden`.
- Audit `folder_created`, `collection_created` (name, account/org).

Vaultwarden 1.37.5 findings: verified against the test environment: the owner `alice` of `sesa-test-org` can create a collection with a nested name, the name decrypts after a full sync, the collection is writable and an item can be moved into it at once (SDK testenv test `alice_creates_folder_and_collection`). Not verified empirically (no such test users): manager auto-assignment and the custom permission; they follow the server source (`post_organization_collections`) as remembered and the server stays authoritative (an error is shown if it refuses).

### Always confirm

- **Item policy** `sesa_policy` custom field (`format: sesa/1`, `confirm: always`, unknown keys preserved; see [grant-field-format](../grant-field-format.md)). **Grant flag** `confirm_each_use` with mirror line `confirm: each_use`.
- `sesa_core::policy::evaluate` stays pure. After it returns Allow, the daemon gate `confirm_needed` checks the item policy (read via `VaultBackend::item_policy` from the SDK's decrypted cache, which follows item revisions, so no extra cache) and the grant flag, and turns the Allow into a pending request with `ApprovalReason::ConfirmUse` and `confirm_use { grant_id, reason }`.
- Approving a confirmation creates no grant and renews no lease; the request is evaluated again so once-grants are consumed only on confirm. Denying refuses that use only (audit `use_denied`; allow: `use_confirmed`).
- The gate covers access, handles, multi-part parts, verify, ssh signatures and (through the access path) credential helpers. Fresh approvals that create a grant serve immediately: that approval is the confirmation. Sends always need approval. Dry runs skip the gate. A multi-part request with a confirm part is shown as a normal multi-part approval, not the light variant. A backend error while reading the policy fails closed.
- Agents cannot see or set `sesa_policy` (it is a meta field like `agent_*`); `set_item_policy` is approver-only. Users can edit it in Vaultwarden; it is picked up on sync.
- Helpers and the ssh-agent wait for the confirmation like for any approval (same timeout; the ssh client sees a failed signature when denied).

## Consequences

- Protocol additive (v2). Old clients ignore the new fields; an old GUI would show a confirmation as a normal access approval with a duration selector (its decision is still applied as a plain confirmation by the daemon).
- More prompts for flagged items by design.
