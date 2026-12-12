<script lang="ts">
  // Small type pill of an item (login, card, identity, note, ssh key).
  import { kindInfo } from '../lib/itemKind';
  let { kind }: { kind: string | null | undefined } = $props();
  const info = $derived(kindInfo(kind));
</script>

<span class="kindpill k-{info.kind}" title="Item type: {info.label}"><span class="dot" aria-hidden="true"></span>{info.label}</span>

<style>
  .kindpill { display: inline-flex; align-items: baseline; gap: .2rem; padding: 0 .4rem; border-radius: 999px; border: 1px solid var(--border); font-size: .72rem; line-height: 1.3; color: var(--muted); white-space: nowrap; flex: none; }
  .dot { width: .5rem; height: .5rem; border-radius: 50%; background: var(--muted); align-self: center; }
  .k-login .dot { background: var(--accent); }
  .k-card .dot { background: var(--warn); }
  .k-identity .dot { background: var(--ok); }
  .k-ssh_key .dot { background: var(--danger); }
</style>
