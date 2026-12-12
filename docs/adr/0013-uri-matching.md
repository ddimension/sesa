# ADR 0013: Items by URI, cards, identities and linked fields

Status: accepted (P2.10b)

## Context
Agents often know a URL ("the NetBox at https://netbox.example.org") but not the item name. The item-less flow makes the user search, and `list_items` only filters by name. Bitwarden already stores a per-URI match type for every login URI, which expresses how the user wants a URL to be matched. Cards, identities and linked custom fields were not usable through selectors yet.

## Decision
- **Reference form.** `uri:<url-or-host>`, accepted wherever an agent names an item (like `secret:<id>`): CLI `--item`, MCP `request_access`/`run_with_secrets` `item`, multi-part `items`. Parsed by `sesa_core::uri_match::parse_uri_ref` / `UriQuery::parse`: trimmed, at most 2048 characters, a missing scheme means `https`, `host`, `host:port`, `//host/path` and full URLs work, IDN hosts become punycode, empty or unparsable input is an error "invalid URI reference". `list_items` gets the filter `uri` (`SearchItems.uri`) with the same semantics.
- **Match semantics per stored URI type** (`UriQuery::matches(stored_uri, match_type)`, as in the Bitwarden clients):
  - Domain (default when no type is stored): same registrable domain; subdomains and ports are ignored; IP addresses, `localhost` and other single-label hosts compare as whole hosts. For unknown TLDs (such as `.test`) the public suffix list rule `*` applies, so the registrable domain of `x.foo.test` is `foo.test`.
  - Host: host plus explicit non-default port equal, scheme ignored.
  - Starts with: the query URL starts with the stored URI (path case-sensitive, host and scheme normalized).
  - Exact: normalized URLs equal (trailing slash on a bare host is irrelevant).
  - Regular expression: the stored string is a case-insensitive regex matched against the query (raw and normalized); `regex` crate, compiled size limit 256 KiB, pattern at most 512 bytes, nest limit 32; invalid or oversized patterns never match and never panic.
  - Never: never matches.
- **Public suffix list: crate `psl`.** The list is compiled into the binary, so no runtime file or download is needed. The private section is included, so `a.github.io` and `b.github.io` are different domains. License MPL-2.0: compatible with GPLv3, because MPL-2.0 section 3.3 allows combining under a Secondary License and GPL-3.0-or-later is one; the MPL files keep their license, the combined work is GPLv3.
- **Default Domain; the account setting is not read.** Bitwarden's "default URI match detection" is kept client-side and is not part of `/api/sync`, so the daemon cannot know it. URIs without a type use Domain, which is also the Bitwarden default.
- **Resolution** (`sesad::access::resolve_uri`) searches the items of all unlocked accounts. With `restrict_requests_to_scope` on, only items inside the agent's search scope are candidates and an empty scope denies at once; with the switch off the scope does not limit `uri:` requests (the approval stays the control, as in ADR 0011). `list_items { uri }` still requires a scope.
  - One match: the request continues as an ordinary request for that item.
  - Several matches: the approval becomes a `PickItem` request with `uri` (as given, control characters removed, at most 300 characters) and `candidates` (`vw://<instance>/<account>/<uuid>`). Approver UIs offer only the candidates and a decision naming another item is rejected ("the item does not match the requested URI"). A non-empty mapping (`NAME=selector`) is required.
  - No match: `not_found` "no item matches the URI (host <host>)" (+ " inside this agent's search scope" with the switch on).
  - In multi-part requests a `uri:` part must match exactly one item; otherwise the request fails and asks for a more specific URI or the `item_ref`.
- **Grants bind to the item id** (`ItemKey::Id`), never to the URI. A later request with the same URI is resolved again (the vault may have changed); a grant handle keeps working on the original item.
- **Audit.** Only the host of the URI is written: `items_listed` gets ` uri_host=<host>`, the PickItem approval detail is `uri request (host H, N matches)`.
- **Linked custom fields** (type 3, `linkedId`: login 100/101, card 300-305, identity 400-418): `field:<name>` returns the value of the linked property (identity full name = first, middle, last joined by spaces); an unknown link or empty target behaves like a missing field. `FieldDescriptor.linked_to` names the target selector (`password`, `card.number`, `identity.full_name`); the `secret` flag follows the target; linked fields are not part of `*`; `agent_*`/`sesa_*` fields stay hidden.
- **Cards and identities.** Selectors `card.number|code|cardholder|brand|exp_month|exp_year|expiry` (`card.holder` is an alias normalized to `card.cardholder`) and `identity.<property>` (`FieldSelector::Identity(IdentityField)`; secret: `ssn`, `passport_number`, `license_number`); `*` expands to all non-empty properties; suggested environment names `<PREFIX>_CARD_NUMBER`, `_CARD_HOLDER`, `_IDENTITY_FIRST_NAME`, etc. `list_items` lists the selector names as `fields` for these items so that agents can map them.
- **Masker.** `sesa_client::masker::card_number_forms`: a card number (12-19 digits, only digits, spaces, dashes) is masked as digits only, in groups of four with spaces or dashes, and as 4-6-5 for 15 digits, in addition to the existing encodings.
- **Protocol (additive, version stays 2):** `SearchItems.uri`, `PendingKind::PickItem.uri` and `.candidates`, `FieldDescriptor.linked_to`; `ItemMeta.uris` carries match types (`UriSpec`, internal). Agent rule 17.

## Consequences
- Agents can find items by URL without names; the user keeps approving each access, and with several matches picks among exactly those.
- Matching on full URIs happens in the daemon: an agent can only learn "this in-scope item matches this URL" (threat model: probing could reveal parts of stored URIs). Stored URIs are never returned; hosts only with `show_uri_hosts`.
- Without `restrict_requests_to_scope` a `uri:` request may surface an item outside the scope to the approver, who sees and decides on it.
- Domain matching depends on the compiled-in public suffix list, which ages until the crate is updated.
- Regular expressions from the vault run against agent input; the limits bound the cost.

## Alternatives rejected
- `publicsuffix` crate: needs a list file at runtime (download or packaging, update and integrity concerns); `psl` embeds the list.
- Exact host only: ignores the user's match types and fails for `www.` versus bare domain, ports and paths.
- Matching in the agent/MCP process: would require shipping stored URIs to the agent and weaken the metadata-only rule.
- Exposing URIs to agents (full stored URIs in `list_items`): reveals paths and query strings that can contain tokens; the daemon-side filter gives the same convenience.
