<script lang="ts">
  import { overflowTitle } from '../lib/columns';
  import { onDestroy, untrack } from 'svelte';
  import { onMount } from 'svelte';
  import { LOCAL, type Api } from '../lib/api';
  import { multiSource, type Tagged } from '../lib/sources';
  import SourcePill from './SourcePill.svelte';
  import type { Store } from '../lib/store.svelte';
  import type { AccountStatus, AgentInfo, ApprovalContext, ListedItem, PendingApproval, ScopeEntry } from '../lib/types';
  import ScopePicker from './ScopePicker.svelte';
  import { handleText, commandScope } from '../lib/grants';
  import { WORKLOAD_MAX_SECS, claimProblems, claimStrings, displayRows, initClaimRows, type ClaimRow } from '../lib/claims';
  import { parseMapping } from '../lib/grantEdit';
  import { combineBindings, containerLabel, containerOptions, defaultOption, dirLines } from '../lib/container';
  import { pickComplete, pickDecision, repromptNames, splitParts, type ChosenGroup } from '../lib/pickGroups';
  import { describe } from '../lib/mapping';
  import PickPanel from './PickPanel.svelte';
  import { filterCandidates } from '../lib/itemKind';
  import { useConfirmQuestion, useConfirmReason, useConfirmation } from '../lib/itemPolicy';
  import { DEFAULT_DURATION, DURATIONS, HELPER_DURATION, extensionDuration, formatSecs, needsUnlimitedConfirm, parseRenew, parseSecs } from '../lib/duration';
  import { initRows, isEdited, problems, toEntries, type Row } from '../lib/mapping';
  import { availableLimits, defaultLimit, forwardedViaText, hostText, limitLabel, signOnceOnly, signText, sshPattern, commandLogin, type SshLimit } from '../lib/ssh';
  import { isDiscoveryCommand, type PatternChoice, choiceAvailable, patternBlocked, needsCommandPattern, onceBindsExactly, defaultChoice, exactIssue, exactNote, commandPatternMatch, isPasskeyCommand, isSshCommandString, patternSuggestions, resolvePattern, sshForwardsAgent, sshRoute, sshSessionInfo, sessionTemplateLines, sshSuInfo, suChainText } from '../lib/pattern';
  import { approveLabel, durationPhrase, scopeLabel } from '../lib/approveLabel';
  import { freshKeys, holdWanted, resolveShown } from '../lib/pin';
  import { MODEL_TEXT, fitLabel, reviewHeader, severityLabel } from '../lib/review';
  import { repickChoices, repickHint, repickLabel } from '../lib/repick';
  import type { Repick } from '../lib/types';
  import ClampText from './ClampText.svelte';
  import { OUTPUT_MODES, anchorLabel, clean, ts, whyText } from '../lib/format';
  import type { OutputMode } from '../lib/types';
  import { fitWindow } from '../lib/autosize';
  import { APPROVE_ARM_MS, CLICK_GUARD_MS, createKeyGuard, type Decision } from '../lib/keyGuard';
  import MappingEditor from './MappingEditor.svelte';
  import SendRequest from './SendRequest.svelte';
  import SendResultDialog from './SendResultDialog.svelte';
  import Findings from './Findings.svelte';
  import { initSendEdit, sendProblems, toDecision, type SendEdit } from '../lib/send';
  import type { SendResult } from '../lib/types';

  let { api, store }: { api: Api; store: Store } = $props();

  let selected = $state<string | null>(null);
  // One queue of this computer and the attached hubs; the dialog talks to the source of the shown request.
  const keyOf = (p: Tagged<PendingApproval>) => `${p.source}/${p.id}`;
  const queue = $derived(store.allPending);
  // The shown request is pinned (`selected`): a request that arrives, even one that sorts first,
  // does not replace the one being read; it only raises the counter. When the shown request is
  // decided, the one that took its place is shown.
  let lastIndex = 0;
  const shownKey = $derived(resolveShown(queue.map(keyOf), selected, lastIndex));
  const current = $derived<Tagged<PendingApproval> | undefined>(shownKey === null ? undefined : queue.find((p) => keyOf(p) === shownKey));
  const index = $derived(current ? queue.findIndex((p) => keyOf(p) === keyOf(current)) : -1);
  $effect(() => {
    if (index >= 0) lastIndex = index;
  });
  // A focus request for a request that is not queued yet (see `holdWanted`).
  let wanted: string | null = null;
  let wantedAt = 0;
  $effect(() => {
    const keys = queue.map(keyOf);
    void now; // re-evaluated while a wanted request is awaited, so the timeout can fire
    untrack(() => {
      const w = holdWanted(keys, wanted, wantedAt, Date.now());
      wanted = w.wanted;
      if (!w.hold && selected !== shownKey) selected = shownKey;
    });
  });
  // Requests that arrived after the window opened and were not shown yet ("N new").
  let known = $state<string[]>([]);
  let seenAny = false;
  const startedAt = Date.now();
  const fresh = $derived(freshKeys(queue.map(keyOf), new Set(known)));
  $effect(() => {
    const keys = queue.map(keyOf);
    const shown = shownKey;
    untrack(() => {
      // Requests present when the window opens (the hubs' queues arrive a moment later) are not "new".
      const quiet = !seenAny || Date.now() - startedAt < 2000;
      if (keys.length > 0) seenAny = true;
      const add = keys.filter((k) => !known.includes(k) && (quiet || k === shown));
      if (add.length > 0) known = [...known, ...add];
    });
  });
  const sapi = $derived(api.forSource(current?.source ?? LOCAL));
  // The approval window was asked to show one request (clicked on the Approvals page).
  // input meant for another window must not decide a request that just appeared (F1)
  const guard = createKeyGuard();
  guard.shown();
  // (Re)arms the input guard and shows it: Approve / Deny are dimmed with a thin progress bar until they accept input.
  function arm() {
    guard.shown();
    now = Date.now();
    armKey += 1;
  }
  let armKey = $state(0);
  let hint = $state<string | null>(null);
  let hintTimer: ReturnType<typeof setTimeout> | undefined;
  function flashHint() {
    hint = 'Just opened: input is ignored for a moment so a stray key or click cannot decide.';
    clearTimeout(hintTimer);
    hintTimer = setTimeout(() => (hint = null), 2500);
  }
  onMount(() => {
    const onFocus = () => guard.focused();
    const onVisible = () => {
      if (document.visibilityState === 'visible') arm();
    };
    window.addEventListener('focus', onFocus);
    document.addEventListener('visibilitychange', onVisible);
    let off: (() => void) | undefined;
    let offShown: (() => void) | undefined;
    void api.onApprovalShown(() => arm()).then((u) => (offShown = u)).catch(() => {});
    const apply = (f: { source: string; request_id: string } | null) => {
      if (!f) return;
      // the request may not be in the queue yet: it stays wanted until it shows up (or times out)
      wanted = `${f.source}/${f.request_id}`;
      wantedAt = Date.now();
      selected = wanted;
    };
    void api.approvalFocus().then(apply).catch(() => {});
    void api.onApprovalFocus((f) => {
      apply(f);
      void api.approvalFocus().catch(() => {});
    }).then((u) => (off = u));
    return () => {
      off?.();
      offShown?.();
      window.removeEventListener('focus', onFocus);
      document.removeEventListener('visibilitychange', onVisible);
    };
  });

  let ctx = $state<ApprovalContext | null>(null);
  // The item could not be read: Approve is not held back any longer (the daemon still validates).
  let ctxFailed = $state(false);
  let rows = $state<Row[]>([]);
  let duration = $state(DEFAULT_DURATION);
  let confirmUnlimited = $state(false);
  let renewText = $state('1h');
  // the user edited the renew interval (only then, or with a loaded context, it is sent)
  let renewTouched = false;
  let outputMode = $state<OutputMode>('masked');
  let patternChoice = $state<PatternChoice>('any');
  let customPattern = $state('');
  let patternTouched = $state(false);
  // the user picked the duration (an extension then no longer preselects the grant's own)
  let durationTouched = false;
  // the duration reset() chose for a new grant
  let baseDuration = DEFAULT_DURATION;
  let wasExtending = false;
  let confirmReveal = $state(false);
  // new grants made by this approval ask for a confirmation of every use
  let confirmEachUse = $state(false);
  let showEditor = $state(false);
  // ssh signature requests: host restriction of a remembered approval
  let sshLimit = $state<SshLimit>('any');
  // remote requests: the new grant/agent is bound to the relay host unless the approver widens it
  let hostChoice = $state<'bound' | 'any'>('bound');
  // relay pairing: trust level of the new pairing (ADR 0018), default shared
  let relayTrust = $state<'shared' | 'personal'>('shared');
  // requests through a shared relay: trust this remote agent as a single-user account (ADR 0033)
  let trustRemote = $state(false);
  // item-less / multi-part requests
  let items = $state<ListedItem[]>([]);
  let accounts = $state<AccountStatus[]>([]);
  let groups = $state<ChosenGroup[]>([]);
  // extend an existing grant instead of creating a new one
  let extendMode = $state<'new' | 'extend'>('new');
  let extendId = $state('');
  // pairing: optional search scope of the new agent (prefilled with the agent's proposal)
  let scopeEntries = $state<ScopeEntry[]>([]);
  let restrictedPick = $state(false);
  // callers in a local container (ADR 0031): the checked options bind the new grant (and agent)
  let ctChecked = $state<Record<string, boolean>>({});
  let claimRows = $state<ClaimRow[]>([]);
  let newClaim = $state('');
  let newPattern = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);
  let now = $state(Date.now());
  let wrapEl = $state<HTMLElement | null>(null);
  let headEl = $state<HTMLElement | null>(null);
  let contentEl = $state<HTMLElement | null>(null);
  let footEl = $state<HTMLElement | null>(null);

  const timer = setInterval(() => (now = Date.now()), 100);
  onDestroy(() => {
    clearInterval(timer);
    clearTimeout(hintTimer);
  });
  const approveWait = $derived.by(() => {
    void now;
    return guard.remaining('approve');
  });
  const denyWait = $derived.by(() => {
    void now;
    return guard.remaining('deny');
  });

  const access = $derived(current?.kind.type === 'access' ? current.kind : null);
  const pick = $derived(current?.kind.type === 'pick_item' ? current.kind : null);
  const multi = $derived(current?.kind.type === 'multi' ? current.kind : null);
  const capture = $derived(current?.kind.type === 'capture_command' ? current.kind : null);
  const sendReq = $derived(current?.kind.type === 'send' ? current.kind : null);
  let sendEdit = $state<SendEdit>({ max: 1, expValue: 1, expUnit: 'd', password: false, hideEmail: true, deliver: 'approver' });
  // URL and password of an approved send: component state only (never stored or logged)
  let sendResult = $state<SendResult | null>(null);
  const pairing = $derived(current?.kind.type === 'pairing' ? current.kind : null);
  // a request that came through a relay: all caller details are reported by the relay (unverified)
  const remote = $derived(current?.caller.remote === true);
  const relay = $derived(current?.caller.relay ?? null);
  const remoteHost = $derived(current?.caller.host ?? relay?.relay_host ?? 'unknown host');
  const relayPairing = $derived(pairing?.relay ?? null);
  // requests through a shared relay: other users of the remote account can use this connection
  // A CI workload proves its identity with a token on every connection, so the shared-relay limit does not apply to it.
  const oidc = $derived(current?.caller.oidc ?? null);
  const workloadPairing = $derived(pairing?.workload ?? null);
  // a request from a local container (ADR 0031); relay callers only report an id
  const container = $derived(!remote ? (current?.caller.container ?? null) : null);
  const ctOpts = $derived(containerOptions(container));
  const dirs = $derived(current ? dirLines(current.caller) : { host: null, inside: null, internal: false });
  const relayShared = $derived(remote && relay?.trust === 'shared' && !oidc);
  // the approver ticks "trust this remote agent": the shared limits no longer apply to this decision
  const shared = $derived(relayShared && !trustRemote);
  const overridden = $derived(remote && !!relay?.trust_override && !oidc);
  const sharedMax = $derived(relay?.shared_max_secs ?? 900);
  // ssh signature requests (ADR 0012): fixed fields (`ssh.sign`), nothing to edit, nothing revealed
  const ssh = $derived(access?.ssh ?? null);
  // Approvals that can only be given once: a forwarded signature without a verified onward host
  // key, and a host key discovery (it learns one key and runs nothing; never remembered).
  const discovery = $derived(capture !== null && isDiscoveryCommand(capture.command));
  const onceOnlyReason = $derived(
    ssh && signOnceOnly(ssh)
      ? 'This forwarded signature has no verified onward host key, so it can only be approved once.'
      : discovery
        ? 'A host key discovery is always asked and can only be approved once.'
        : null,
  );
  const onceOnly = $derived(onceOnlyReason !== null);
  $effect(() => {
    if (onceOnly && duration !== 'once') duration = 'once';
  });
  // Workload grants are limited by `[oidc] max_grant` (default 30 days) and are never unlimited; the daemon enforces the configured limit.
  const durationOptions = $derived(
    onceOnly
      ? DURATIONS.filter((d) => d.value === 'once')
      : oidc
      ? DURATIONS.filter((d) => d.value === 'once' || (d.value !== 'unlimited' && (parseSecs(d.value) ?? Infinity) <= WORKLOAD_MAX_SECS))
      : shared
        ? DURATIONS.filter((d) => d.value === 'once' || (d.value !== 'unlimited' && (parseSecs(d.value) ?? Infinity) <= sharedMax))
        : DURATIONS,
  );
  const req = $derived(access ?? pick ?? multi);
  // The agent's project root (capture requests only; from the agent list).
  let agentInfo = $state<AgentInfo | null>(null);
  const project = $derived(agentInfo?.project ?? agentInfo?.bindings.cwd_prefix ?? null);
  // A capture run is remembered (exec grant) with any duration but `once`.
  const remembering = $derived(capture !== null && duration !== 'once');
  const renewing = $derived(access?.why === 'lease_expired');
  // light confirmation: a live grant covers the request, only this use needs a fresh confirmation
  const useConf = $derived(current && access ? useConfirmation(current) : null);
  // ssh signature requests (ADR 0012): fixed fields (`ssh.sign`), nothing to edit, nothing revealed
  // a remembered ssh approval (any duration but `once`) can be limited to a host
  const rememberingSsh = $derived(ssh !== null && !renewing && duration !== 'once');
  // docker / git credential-helper requests (ADR 0017): the value goes to that process only
  const helperInfo = $derived(access?.helper ?? pick?.helper ?? null);
  const reveal = $derived(req?.mode === 'reveal' && !ssh);
  // grant parameters (duration, output, command pattern) apply to everything but renewals and pairings
  const grantish = $derived((access !== null && !renewing && !useConf) || pick !== null || multi !== null);
  // a pick that only chooses the key / password login of an ssh_exec creates no grant: duration,
  // output and pattern have no effect (ADR 0038)
  const loginPick = $derived(pick?.login === true);
  const widenable = $derived(remote && !oidc && !renewing && (grantish || capture !== null || (pairing !== null && !relayPairing)));
  const pickTargets = $derived(pick?.targets ?? multi?.pick_targets ?? []);
  const parts = $derived(multi ? splitParts(multi.parts) : { open: [], covered: [] });
  const existing = $derived(access?.existing_grants ?? []);
  const extending = $derived(access !== null && !ssh && !renewing && !useConf && extendMode === 'extend' && extendId !== '');
  const ctOffer = $derived(ctOpts.length > 0 && ((grantish && !extending) || (pairing !== null && !relayPairing)));
  const ctBinding = $derived(ctOffer ? combineBindings(ctOpts, new Set(Object.keys(ctChecked).filter((k) => ctChecked[k]))) : undefined);
  const extendGrant = $derived(existing.find((g) => g.grant_id === extendId));
  // An extension replaces the grant's pattern (a grant has one pattern). "Keep" is only possible
  // when the current pattern already covers the command.
  const cmdText = $derived((capture?.command ?? req?.command ?? '').trim());
  // ssh / scp strings are never served by an unbound grant: "any command" is not offered
  const sshString = $derived(isSshCommandString(cmdText));
  // passkey requests (ADR 0046): fixed field, nothing to edit or reveal; a registration is once only
  const passkey = $derived(access?.passkey ?? capture?.passkey ?? null);
  const passkeyString = $derived(isPasskeyCommand(cmdText));
  // `ssh-su` strings (ADR 0038, S1): the command runs as another user through su
  const suInfo = $derived(sshSuInfo(cmdText));
  // `ssh-session` strings (ADR 0045): commands typed into the CLI of a network device
  const sessionInfo = $derived(sshSessionInfo(cmdText));
  const templateLines = $derived(sessionInfo?.template ? sessionTemplateLines(capture?.context) : []);
  // jump hosts (ADR 0038, J1): the route is part of the approved string
  const route = $derived(sshRoute(cmdText));
  // agent forwarding (ADR 0038, F1): the `-A` marker of the approved string
  const forwardsAgent = $derived(sshForwardsAgent(cmdText));
  const keepPattern = $derived(extendGrant?.command_pattern ?? null);
  // "once" for a new ssh/scp grant: the daemon binds exactly this request, no pattern is sent
  const onceExact = $derived(grantish && !loginPick && !ssh && onceBindsExactly(cmdText, duration, extending));
  const keepAvailable = $derived(extending && extendGrant !== undefined && extendGrant.command_exact == null && cmdText !== '' && (keepPattern === null ? !sshString : commandPatternMatch(keepPattern, cmdText)));
  const sentPattern = $derived(
    ssh ? (rememberingSsh ? sshPattern(sshLimit, ssh) : undefined) : onceExact ? undefined : resolvePattern(patternChoice, req?.command, customPattern, keepPattern),
  );
  const replacesPattern = $derived(extending && extendGrant !== undefined && (extendGrant.command_exact != null || (sentPattern ?? null) !== keepPattern));
  // "Exactly" is not offered for a command with wildcards / several lines / over 512 bytes
  const patNote = $derived(grantish && !loginPick && !ssh && !onceExact ? exactNote(req?.command) : capture && remembering ? exactNote(capture.command) : null);
  const rpNames = $derived(pick || multi ? repromptNames(groups, multi?.parts ?? [], items) : []);
  const suggestions = $derived(patternSuggestions(capture?.command ?? req?.command));
  const errs = $derived(problems(rows));
  const renewSecs = $derived(parseRenew(renewText));
  const edited = $derived(ctx ? isEdited(rows, ctx.requested) : false);

  // (Re)initialise the form whenever the displayed request changes.
  let loadedId: string | null = null;
  $effect(() => {
    const id = current ? keyOf(current) : null;
    if (id === loadedId) return;
    loadedId = id;
    if (id) arm();
    untrack(() => reset(current));
  });

  // A pattern must be chosen deliberately when "exactly" is unsafe and the approval is remembered
  // (or replaces a grant's pattern, or ssh/scp where "any command" does not exist).
  const needsPattern = $derived(
    grantish && !loginPick && !ssh && !passkeyString && needsCommandPattern(cmdText, duration, extending, keepAvailable),
  );
  // extending a grant: keep its pattern when it covers the command, else the default (replaces it);
  // an unsafe "exactly" leaves the choice empty (custom, blocked) instead of silently widening to "any"
  $effect(() => {
    const ext = extending;
    const keep = keepAvailable;
    const need = needsPattern;
    untrack(() => {
      if (patternTouched) return;
      if (ext && keep) patternChoice = 'keep';
      else if (need) patternChoice = 'custom';
      else if (patternChoice === 'keep' || patternChoice === 'custom') patternChoice = defaultChoice(req?.command);
    });
  });

  // extending a grant: its remaining lifetime class is preselected (the daemon replaces the expiry)
  $effect(() => {
    const g = extending ? extendGrant : undefined;
    const offered = durationOptions.map((d) => d.value);
    untrack(() => {
      if (durationTouched) return;
      if (g) {
        wasExtending = true;
        duration = extensionDuration(g, offered, Date.now());
      } else if (wasExtending) {
        wasExtending = false;
        duration = baseDuration;
      }
    });
  });

  // ssh / scp commands: "this host" is preselected as soon as the approval is remembered
  $effect(() => {
    void (current ? keyOf(current) : null); // re-run after reset() for every new request
    const host = suggestions.host;
    const remember = duration !== 'once';
    untrack(() => {
      if (patternTouched) return;
      if (host && remember && (patternChoice === 'any' || patternChoice === 'exact')) patternChoice = 'host';
      else if (!remember && patternChoice === 'host') patternChoice = defaultChoice(capture?.command ?? req?.command);
    });
  });

  // The request is still the shown one (source and id, not the id alone).
  const stillCurrent = (key: string) => (current ? keyOf(current) : null) === key;

  async function reset(p: Tagged<PendingApproval> | undefined) {
    const key = p ? keyOf(p) : '';
    const sa = api.forSource(p?.source ?? LOCAL);
    ctx = null;
    renewText = '1h';
    renewTouched = false;
    ctxFailed = false;
    error = null;
    const isHelper = (p?.kind.type === 'access' || p?.kind.type === 'pick_item') && !!p.kind.helper;
    relayTrust = 'shared';
    trustRemote = false;
    const cmd = p?.kind.type === 'access' || p?.kind.type === 'pick_item' || p?.kind.type === 'multi' ? p.kind.command : null;
    const unsafeExact = !!p && p.kind.type !== 'capture_command' && !(p.kind.type === 'access' && p.kind.ssh) && exactIssue(cmd) !== null;
    durationTouched = false;
    wasExtending = false;
    duration = unsafeExact || p?.kind.type === 'capture_command' || (p?.caller.remote && p.caller.relay?.trust === 'shared' && !p.caller.oidc) ? 'once' : isHelper ? HELPER_DURATION : DEFAULT_DURATION;
    baseDuration = duration;
    confirmUnlimited = false;
    outputMode = 'masked';
    patternChoice = p?.kind.type === 'capture_command' ? 'exact' : defaultChoice(cmd);
    agentInfo = null;
    if (p?.kind.type === 'send') sendEdit = initSendEdit(p.kind);
    customPattern = '';
    patternTouched = false;
    confirmReveal = false;
    confirmEachUse = false;
    showEditor = false;
    hostChoice = 'bound';
    sshLimit = p?.kind.type === 'access' && p.kind.ssh ? defaultLimit(p.kind.ssh) : 'any';
    groups = [];
    items = [];
    extendMode = 'new';
    extendId = '';
    restrictedPick = false;
    claimRows = p?.caller.oidc ? initClaimRows(p.caller.oidc) : [];
    {
      const def = p && !p.caller.remote ? defaultOption(containerOptions(p.caller.container)) : null;
      ctChecked = def ? { [def.key]: true } : {};
    }
    newClaim = '';
    newPattern = '';
    rows = [];
    scopeEntries = p?.kind.type === 'pairing' ? (p.kind.proposed_scope ?? []).map((i) => ({ ...i.entry })) : [];
    if (!p) return;
    // Screenshot harness (mock only): `&sendresult` shows the result dialog of a send directly.
    if (p.kind.type === 'send' && new URLSearchParams(location.search).has('mock') && new URLSearchParams(location.search).has('sendresult')) {
      void sa.decideSend(p.id, toDecision(sendEdit)).then((r) => (sendResult = r));
    }
    if (p.kind.type === 'access' && (p.kind.existing_grants?.length ?? 0) > 0 && p.kind.why !== 'lease_expired') {
      // A handle whose command is not covered: extending that grant is preselected.
      const k = p.kind;
      const h = k.grant && k.why === 'command_not_covered' ? k.existing_grants?.find((g) => g.grant_id === k.grant) : undefined;
      extendId = (h ?? k.existing_grants![0]).grant_id;
      if (h) extendMode = 'extend';
    }
    if (p.kind.type === 'capture_command') {
      const aid = p.kind.agent_id;
      void sa
        .listAgents()
        .then((a) => {
          if (stillCurrent(key)) agentInfo = a.find((x) => x.id === aid) ?? null;
        })
        .catch(() => {});
    }
    if (p.kind.type === 'pick_item' || p.kind.type === 'multi') {
      // An agent that warns about requests outside its scope gets the in-scope items first.
      const aid = p.kind.agent_id;
      const pk = p.kind;
      void Promise.all([sa.listAgents(), sa.status()])
        .then(async ([ag, a]) => {
          const restricted = ag.find((x) => x.id === aid)?.restrict_requests === true;
          const i = await sa.listItems(undefined, restricted ? aid : undefined);
          if (!stillCurrent(key)) return;
          // the candidates of a login pick only rank: every item stays selectable
          items = filterCandidates(i, pk.type === 'pick_item' && !pk.login ? pk.candidates : undefined);
          accounts = a;
          restrictedPick = restricted;
        })
        .catch((e) => {
          if (stillCurrent(key)) error = String(e);
        });
    }
    await loadContext(p, key, sa);
  }

  // The item (for the field editor and the re-prompt tag); a failure can be retried.
  async function loadContext(p: Tagged<PendingApproval>, key: string, sa: Api) {
    ctxFailed = false;
    try {
      const c = await sa.approvalContext(p.id);
      if (!stillCurrent(key)) return;
      ctx = c;
      // a late context never overwrites what the user typed
      if (!renewTouched) renewText = formatSecs(c.renew_secs);
      rows = initRows(c.selectors, c.requested, c.suggested);
      error = null;
      // Screenshot harness (mock only): `&editor` opens the field editor.
      if (new URLSearchParams(location.search).has('mock') && new URLSearchParams(location.search).has('editor')) showEditor = true;
    } catch (e) {
      if (!stillCurrent(key)) return;
      ctxFailed = true;
      error = String(e);
    }
  }

  function retryContext() {
    if (!current) return;
    error = null;
    void loadContext(current, keyOf(current), sapi);
  }

  // Fit the window height to the content (header + content + footer); debounced.
  $effect(() => {
    if (!wrapEl || !headEl || !contentEl || !footEl) return;
    let t: ReturnType<typeof setTimeout> | undefined;
    const fit = () => {
      clearTimeout(t);
      t = setTimeout(() => {
        const cs = getComputedStyle(wrapEl!);
        const gap = parseFloat(cs.rowGap) || 0;
        const pad = (parseFloat(cs.paddingTop) || 0) + (parseFloat(cs.paddingBottom) || 0);
        void fitWindow(pad + gap * 2 + headEl!.offsetHeight + contentEl!.offsetHeight + footEl!.offsetHeight + 2);
      }, 150);
    };
    const ro = new ResizeObserver(fit);
    [headEl, contentEl, footEl].forEach((e) => ro.observe(e!));
    return () => {
      ro.disconnect();
      clearTimeout(t);
    };
  });

  // The item is only needed for the re-prompt tag and the field editor; a renewal or a light confirmation never needs it.
  const loadingItem = $derived(access !== null && !ctx && !ctxFailed && !renewing && !useConf);
  const approveText = $derived.by(() => {
    if (loadingItem) return 'Loading item\u2026';
    if (sendReq) return 'Create Send link';
    if (renewing) return 'Approve (renew lease)';
    if (useConf) return 'Allow once';
    if (grantish) {
      if (extending) return `Approve (extend grant \u00b7 ${duration === 'once' ? 'once' : `for ${durationPhrase(duration)}`}${replacesPattern ? ' \u00b7 replaces pattern' : ''})`;
      if (passkeyString && patternChoice === 'host') return approveLabel(duration, 'this relying party');
      return approveLabel(duration, ssh || onceExact ? null : scopeLabel(patternChoice, !!req?.command?.trim()));
    }
    if (capture?.passkey) return 'Register passkey';
    if (capture) return approveLabel(duration, remembering ? scopeLabel(patternChoice, true) : null);
    return 'Approve';
  });
  const reasons = $derived.by(() => {
    const out: string[] = [];
    if (busy) out.push('busy');
    if (pick || multi) {
      if (!pickComplete(pickTargets, groups)) out.push('targets');
    }
    if (grantish) {
      if (needsUnlimitedConfirm(duration) && !confirmUnlimited) out.push('unlimited');
      if (!ssh && !onceExact && patternChoice === 'custom' && customPattern.trim() === '') out.push('pattern');
      if (patternBlocked(needsPattern, patternTouched, patternChoice, customPattern)) out.push('pattern');
      if (!ssh && !onceExact && (!choiceAvailable(patternChoice, req?.command) || (patternChoice === 'keep' && !keepAvailable))) out.push('pattern');
    }
    if (capture) {
      if (needsUnlimitedConfirm(duration) && !confirmUnlimited) out.push('unlimited');
      if (remembering && patternChoice === 'custom' && customPattern.trim() === '') out.push('pattern');
      if (remembering && !choiceAvailable(patternChoice, capture?.command)) out.push('pattern');
    }
    if (access && !passkey && !renewing && !ssh && !useConf) {
      if (rows.length > 0 && toEntries(rows).length === 0) out.push('no fields');
      if (errs.size > 0) out.push('mapping');
    }
    if (oidc && grantish && !extending && claimProblems(claimRows).length > 0) out.push('claims');
    if (reveal && !confirmReveal) out.push('reveal');
    if (sendReq) {
      if (sendProblems(sendReq, sendEdit).length > 0) out.push('send limits');
    } else if (renewSecs === null) out.push('renew');
    if (loadingItem) out.push('loading');
    return out;
  });
  const canApprove = $derived(current !== undefined && reasons.length === 0);

  // Compact summary that stays visible while the long review scrolls (agent, item, command, fit, severity).
  const reviewHdr = $derived(current && (access || pick || multi || capture) ? reviewHeader(current) : null);
  const stickyItem = $derived(
    access ? clean(ssh ? ssh.key_name : (access.item_display ?? access.item)) : multi ? 'several items' : pick ? 'item to be chosen' : commandLogin(capture?.vault_login, capture?.local_agent),
  );
  const stickyCommand = $derived(clean(capture?.command ?? req?.command ?? ''));
  const stickyTitle = $derived(`${clean(current?.agent_name ?? '')} \u2192 ${stickyItem}${stickyCommand ? `\n${stickyCommand}` : ''}`);

  async function deny() {
    if (!current || busy) return;
    await send({ request_id: current.id, approve: false });
  }

  async function approveSend() {
    if (!current || !sendReq || !canApprove) return;
    const key = keyOf(current);
    const sa = sapi;
    const id = current.id;
    busy = true;
    error = null;
    try {
      sendResult = await sa.decideSend(id, toDecision(sendEdit));
    } catch (e) {
      if (stillCurrent(key)) error = String(e);
    } finally {
      busy = false;
    }
  }

  async function closeResult() {
    sendResult = null;
    try {
      await api.releaseApproval();
    } catch {
      // the window can still be closed by hand
    }
  }

  async function approve() {
    if (sendReq) return approveSend();
    if (!current || !canApprove) return;
    // request and source are fixed before any await: a switch while sending must not redirect it
    const key = keyOf(current);
    const sa = sapi;
    const input = {
      request_id: current.id,
      approve: true,
      // the agent keeps its interval unless the user changed it (a value that is only the policy default is never sent)
      renew_secs: renewTouched && renewSecs !== null && !(ctx?.renew_known && ctx.renew_secs === renewSecs) ? renewSecs : undefined,
      host: widenable && !shared && hostChoice === 'any' ? '*' : undefined,
      relay_trust: relayPairing ? relayTrust : undefined,
      remote_trust: relayShared && !relayPairing && trustRemote ? ('personal' as const) : undefined,
      ...(grantish
        ? {
            duration,
            confirm_unlimited: confirmUnlimited,
            output_mode: ssh || passkeyString ? undefined : outputMode,
            command_pattern: sentPattern,
            extend_grant: extending ? extendId : undefined,
            // an extension keeps the flag of the grant; it can only be switched on here
            confirm_each_use: confirmEachUse ? true : undefined,
            claims: oidc && !extending ? claimStrings(claimRows) : undefined,
            container: ctBinding,
          }
        : capture
          ? {
              duration,
              confirm_unlimited: confirmUnlimited,
              // exact = no pattern: the daemon remembers the exact command line
              command_pattern: remembering && patternChoice !== 'exact' ? resolvePattern(patternChoice, capture.command, customPattern) : undefined,
            }
          : pairing
            ? { scope: relayPairing ? undefined : ($state.snapshot(scopeEntries) as ScopeEntry[]), container: ctBinding }
            : {}),
    };
    busy = true;
    error = null;
    try {
      let mapping: string | undefined;
      if (access && !passkey && !renewing && !ssh && !useConf && edited) mapping = await api.mappingBuild(toEntries(rows));
      const choice = pick || multi ? await pickDecision(groups, (e) => api.mappingBuild(e), multi !== null) : {};
      await sa.decide({ ...input, mapping, ...choice }, confirmReveal);
    } catch (e) {
      if (stillCurrent(key)) error = String(e);
    } finally {
      busy = false;
    }
  }

  async function send(input: Parameters<Api['decide']>[0]) {
    const key = current ? keyOf(current) : '';
    const sa = sapi;
    busy = true;
    error = null;
    try {
      await sa.decide(input);
    } catch (e) {
      if (stillCurrent(key)) error = String(e);
    } finally {
      busy = false;
    }
  }

  function isTextField(t: EventTarget | null): boolean {
    if (!(t instanceof HTMLElement)) return false;
    if (t instanceof HTMLTextAreaElement) return true;
    return t instanceof HTMLInputElement && ['text', 'search', 'url', 'email', 'password', 'number', ''].includes(t.type);
  }

  // Only Escape denies (never Enter). Enter on a focused button or inside a text field keeps its
  // normal meaning. All keys are ignored for a moment after the window appears or gains focus.
  function onKey(e: KeyboardEvent) {
    if (guard.keysBlocked()) {
      const decides = e.key === 'Escape' || e.key === 'Enter';
      // A text field cannot decide: typing into it is never swallowed (Escape / Enter still are).
      if (!decides && isTextField(e.target)) return;
      e.preventDefault();
      flashHint();
      return;
    }
    // the result dialog is open: nothing is denied, and it is only closed with its button
    if (sendResult) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      void deny();
    }
  }

  // Deep model review on demand (R3): the result arrives with the request update.
  let deepBusy = $state(false);
  async function startDeep() {
    if (!current || deepBusy) return;
    deepBusy = true;
    error = null;
    const key = keyOf(current);
    const sa = sapi;
    const id = current.id;
    try {
      await sa.reviewDeep(id);
    } catch (e) {
      if (stillCurrent(key)) error = String(e);
    } finally {
      deepBusy = false;
    }
  }

  // Manual choice of the ssh login (`decide_repick`): the request is withdrawn and comes back
  // with the new login after the pick; nothing runs in between.
  const repicks = $derived(repickChoices(current?.repick));
  async function repick(r: Repick) {
    if (!current || busy) return;
    const key = keyOf(current);
    const sa = sapi;
    const id = current.id;
    busy = true;
    error = null;
    try {
      await sa.decideRepick(id, r);
    } catch (e) {
      if (stillCurrent(key)) error = String(e);
    } finally {
      busy = false;
    }
  }

  function guarded(e: MouseEvent, action: () => unknown, decision: Decision = 'deny') {
    if (guard.clickBlocked(e, decision)) {
      e.preventDefault();
      flashHint();
      return;
    }
    void action();
  }

  function step(d: number) {
    const n = queue.length;
    if (n < 2) return;
    selected = keyOf(queue[(index + d + n) % n]);
  }
</script>

<svelte:window onkeydown={onKey} />

{#if !current}
  <div class="empty">
    <h1>No pending requests</h1>
    <p class="muted">Requests appear here as soon as an agent asks for access.</p>
  </div>
{:else}
  <form class="wrap" bind:this={wrapEl} onsubmit={(e) => e.preventDefault()} aria-labelledby="title">
    <header bind:this={headEl}>
      <h1 id="title">
        {#if access}{renewing ? 'Lease renewal' : useConf ? 'Confirm use of a grant' : passkey ? 'Passkey sign-in request' : ssh ? 'SSH signature request' : 'Approval request'}{:else if pick || multi}Approval request{:else if capture?.passkey}Passkey registration request{:else if capture}Command approval request{:else if sendReq}Share via Send link{:else if relayPairing}Relay pairing request{:else if workloadPairing}Workload pairing request{:else}Pairing request{/if}
      </h1>
      {#if multiSource(store.sources)}<SourcePill source={current.source} />{/if}
      {#if queue.length > 1}
        <div class="queue" role="status">
          <button type="button" class={['small', { fresh: fresh.length > 0 }]} onclick={() => step(-1)} aria-label="Previous request">&lsaquo;</button>
          Request {index + 1} of {queue.length}
          <button type="button" class={['small', { fresh: fresh.length > 0 }]} onclick={() => step(1)} aria-label="Next request">&rsaquo;</button>
          {#if fresh.length > 0}<span class="newbadge">{fresh.length} new</span>{/if}
        </div>
      {/if}
      <span class="muted expires">expires {ts(current.expires_at)}</span>
    </header>

    <div class="body">
     <div class="content" bind:this={contentEl}>
      {#if reviewHdr && !sendReq}
        <div class="sticky" role="note" aria-label="Request summary">
          <div class="who" title={stickyTitle}>
            <strong>{clean(current.agent_name)}</strong>
            <span class="muted">&rarr;</span>
            <span class="what">{stickyItem}</span>
          </div>
          {#if stickyCommand}<div class="mono cmd" title={stickyCommand}>{stickyCommand}</div>{/if}
          <div class="badges">
            {#if reviewHdr.fit}<span class="fitb {reviewHdr.fit}" title="Model opinion, not a check">{fitLabel(reviewHdr.fit)} <span class="muted">({MODEL_TEXT})</span></span>{/if}
            {#if reviewHdr.worst}<span class="sevb {reviewHdr.worst}">{severityLabel(reviewHdr.worst)}</span>{/if}
          </div>
        </div>
      {/if}
      {#if sendReq}
        <SendRequest kind={sendReq} agent={current.agent_name} bind:edit={sendEdit} />
      {:else}
      {#if remote}
        <section class="card remotebox" aria-label="Remote request" role="note">
          <h2 class="remote">remote: {clean(remoteHost)}</h2>
          <p class="remote"><strong>Reported by relay (unverified)</strong></p>
          <p class="muted note">This request came through an SSH relay. The process, directory and project below are claimed by the remote host and cannot be checked here; a compromised host can report anything.</p>
          <dl>
            {#if relay}<dt>Relay user</dt><dd class="mono">{clean(relay.relay_user)}@{clean(relay.relay_host)}</dd>{/if}
            <dt>Process</dt>
            <dd class="mono box">{clean(relay?.chain[0]?.exe ?? current.caller.exe ?? 'unknown')} <span class="muted">(pid {relay?.chain[0]?.pid ?? current.caller.pid})</span></dd>
            {#if (relay?.chain.length ?? 0) > 1}
              <dt>Parents</dt>
              <dd class="mono box">{relay!.chain.slice(1, 7).map((c) => `${clean(c.exe ?? c.cmdline.join(' ') ?? 'unknown')} (pid ${c.pid})`).join('\n ← ')}</dd>
            {/if}
            <dt>Directory</dt>
            <dd class="mono box">{clean(current.caller.cwd ?? 'unknown')}</dd>
            {#if relay?.project}<dt>Project</dt><dd class="mono box">{clean(relay.project)}</dd>{/if}
          </dl>
        </section>
      {/if}
      {#if shared}
        <p class="notice forwarded" role="alert"><strong>Shared remote account{overridden ? ' (agent override)' : ''}:</strong> other users of {clean(relay?.relay_user ?? '')}@{clean(remoteHost)} can use this connection. Only once or short grants (up to {formatSecs(sharedMax)}) are offered.</p>
      {/if}
      {#if relayShared && !relayPairing}
        <label class="check remotetrust">
          <input type="checkbox" bind:checked={trustRemote} onchange={() => { if (!durationOptions.some((d) => d.value === duration)) duration = 'once'; }} />
          Trust this remote agent (single-user account)
        </label>
        {#if trustRemote}
          <p class="notice forwarded" role="alert"><strong>Warning:</strong> every user of {clean(relay?.relay_user ?? '')}@{clean(remoteHost)} who can read this agent's token can use its grants; they are treated as personal, not limited to {formatSecs(sharedMax)}. Only tick this if the account is yours alone.</p>
        {/if}
      {:else if overridden && !shared}
        <p class="muted note">Trust: personal (agent override). Change it on the Agents page.</p>
      {/if}
      {#if oidc}
        <section class="card oidcbox" aria-label="CI workload" role="note">
          <h2>{workloadPairing ? 'CI workload asks to pair' : 'CI workload'}</h2>
          <p class="muted note">A CI job proved its identity with an OIDC token of issuer <strong>{clean(oidc.issuer)}</strong> (signature, audience and expiry were checked by the daemon). {#if workloadPairing}No secret is stored for it: every request needs a fresh token. Approving creates the workload agent <span class="mono">{clean(workloadPairing.identity)}</span>; its access is approved separately and bound to the claims below.{:else}The claims below come from that token; the grant is bound to the constraints you choose.{/if}</p>
          <dl class="claims" aria-label="Claims of the token">
            {#each displayRows(oidc) as [k, v] (k)}<div><dt>{clean(k)}</dt><dd class="mono">{clean(v)}</dd></div>{/each}
            <div><dt>token expires</dt><dd class="mono">{ts(oidc.exp)}</dd></div>
          </dl>
        </section>
      {/if}
      {#if relay?.route}
        <p class="muted note">Route (reported by relay, unverified): desktop {clean(relay.route.desktop_id ?? '?')}, mapping {clean(relay.route.mapping ?? '?')}{#if relay.route.sshd_pid}, sshd session {relay.route.sshd_pid}{/if}{#if relay.route.client_addr}, client {clean(relay.route.client_addr)}{/if}{#if relay.route.container}, container {clean(relay.route.container)}{/if}{#if relay.route.listener === 'jobs'}, via the jobs socket{/if}</p>
      {/if}
      {#if relayPairing}
        <section class="card remotebox" aria-label="Relay pairing" role="note">
          <h2 class="remote">Relay pairing</h2>
          <p class="muted note">A relay on another host asks to forward agent requests to this daemon. Host, user and machine id are self-reported by that host.</p>
          <dl>
            <dt>Host</dt><dd class="mono">{clean(relayPairing.host)} <span class="muted">(self-reported)</span></dd>
            <dt>User</dt><dd class="mono">{clean(relayPairing.user)} <span class="muted">(self-reported)</span></dd>
            <dt>Machine id</dt><dd class="mono">{clean(relayPairing.machine_id)} <span class="muted">(self-reported)</span></dd>
            <dt>Key fingerprint</dt><dd class="mono fpr">{clean(pairing?.fingerprint ?? 'unknown')}</dd>
            <dd class="span">Compare the fingerprint with <code>sesa relay status</code> on that host before approving.</dd>
            <dd class="span notice" role="note"><strong>A relay can never approve.</strong> It only forwards requests; every grant created from them is bound to its host.</dd>
            <dt>Trust level</dt>
            <dd>
              <select id="rtrust" bind:value={relayTrust} aria-label="Trust level of this relay">
                <option value="shared">shared (default)</option>
                <option value="personal">personal</option>
              </select>
            </dd>
            <dd class="span muted">Shared: other users of the remote account can use this connection, so only once or short grants are possible. Personal: the remote account is yours alone.</dd>
          </dl>
        </section>
      {/if}
      <section class="card">
        <dl>
          <dt>Agent</dt>
          <dd><strong>{clean(current.agent_name)}</strong></dd>
          {#if helperInfo}
            {#if helperInfo.helper === 'vault'}
              <dt>Vault API</dt>
              <dd>
                <strong>Read</strong> <span class="mono">{clean(helperInfo.target)}</span>
                <div class="muted">Values handed to the requesting tool (e.g. terraform) via the Vault API; they never go to an agent or model.</div>
              </dd>
            {:else}
            <dt>Credential helper</dt>
            <dd>
              <strong>{helperInfo.helper === 'docker' ? 'Docker registry login' : 'Git credential'}</strong>
              for <span class="mono">{#if helperInfo.helper === 'git'}{clean(helperInfo.protocol ?? 'https')}://{/if}{clean(helperInfo.target)}{#if helperInfo.path}/{clean(helperInfo.path)}{/if}</span>
              <div class="muted">The value goes to the {helperInfo.helper} process only, never to an agent.</div>
            </dd>
            {/if}
            <dt>Process{remote ? ' (reported)' : ''}</dt>
            <dd class="mono box">{#if (helperInfo.process_chain?.length ?? 0) > 0}{helperInfo.process_chain!.map(clean).join('\n ← ')}{:else}{anchorLabel(current.caller)}{/if}</dd>
          {/if}
          {#if access && ssh}
            <dt>SSH key</dt>
            <dd>
              <strong>{clean(ssh.key_name)}</strong>
              {#if ctx?.item}<span class="muted">[account {ctx.item.account}]</span>{/if}
              {#if ctx?.reprompt}<span class="tag">master password re-prompt item</span>{/if}
            </dd>
            <dt>Key type</dt>
            <dd class="mono">{clean(ssh.key_type)}</dd>
            <dt>Fingerprint</dt>
            <dd class="mono">{clean(ssh.fingerprint)}</dd>
            <dt>Signs</dt>
            <dd><strong>{signText(ssh)}</strong></dd>
            <dt>Destination</dt>
            <dd>
              <span class={{ unknown: !ssh.host && !ssh.host_key }}>{hostText(ssh)}</span>
              {#if ssh.host_key}<div class="mono muted">host key {clean(ssh.host_key)}</div>{/if}
            </dd>
            {#if ssh.remote}
              <dt>Requested from</dt>
              <dd>remote host <strong>{clean(ssh.remote)}</strong> <span class="muted">(through a relay; process chain and host name reported by the relay)</span></dd>
            {/if}
            {#if ssh.forwarded_via}
              <dd class="span notice forwarded" role="alert">
                <strong>Forwarded via {forwardedViaText(ssh)}{ssh.forwarded_route ? ` (route ${clean(ssh.forwarded_route)})` : ''}:</strong> the agent's ssh command forwarded sesa's agent to that host and a process there asks for this signature. Anyone with access to that host can ask while the connection is open. The approval of the command did not cover this signature.{signOnceOnly(ssh) ? ' Without a verified onward host key this signature can only be approved once.' : ' A remembered approval stays bound to that host and the onward host key.'}
              </dd>
            {:else if ssh.forwarded}
              <dd class="span notice forwarded" role="alert">
                <strong>Agent forwarding (ssh -A):</strong> the signature is requested on behalf of a forwarded connection. Anyone with access to the remote host can use this key while the connection is open.
              </dd>
            {/if}
            <dt>Process{remote ? ' (reported)' : ''}</dt>
            <dd class="mono box">{#if (ssh.process_chain?.length ?? 0) > 0}{ssh.process_chain!.map(clean).join('\n ← ')}{:else}{anchorLabel(current.caller)}{/if}</dd>
            <dt>Directory</dt>
            <dd class="mono box">{clean(current.caller.cwd ?? 'unknown')}</dd>
            {#if renewing}
              <dt>Why asked</dt>
              <dd>{whyText(access.why)}</dd>
            {/if}
          {:else if access}
            <dt>Item</dt>
            <dd>
              <strong>{clean(access.item_display ?? access.item)}</strong>
              {#if ctx?.item}<span class="muted">[account {ctx.item.account}]</span>{/if}
              {#if ctx?.reprompt}<span class="tag">master password re-prompt item</span>{/if}
            </dd>
            <dt>Reason</dt>
            <dd><ClampText text={clean(access.reason)} /></dd>
            {#if useConf}
              <dt>Fields</dt>
              <dd class="mono box">{describe(parseMapping(ctx ? ctx.requested.map((e) => `${e.target}=${e.selector}`).join(',') : access.mapping))}</dd>
              <dd class="span notice" role="note" data-testid="confirm-use">
                <strong>{useConfirmQuestion(useConf)}</strong> {useConfirmReason(useConf)}
              </dd>
            {:else}
              <dt>Why asked</dt>
              <dd>{whyText(access.why)}</dd>
            {/if}
            {#if access.outside_scope}
              <dd class="span notice" role="alert"><strong>Outside the agent's search scope:</strong> the agent is not meant to use this item. Approve only if you expect this request.</dd>
            {/if}
            {#if access.passkey}
              <dt>Passkey</dt>
              <dd class="box" role="note" data-testid="passkey"><strong>Sign in at <span class="mono">{clean(access.passkey.origin)}</span></strong> (relying party <span class="mono">{clean(access.passkey.rp_id)}</span>){access.passkey.user_name ? ` as ${clean(access.passkey.user_name)}` : ''}. sesa signs this one challenge; the private key never leaves the daemon.</dd>
            {/if}
            {#if access.verify}
              <dt>Compare only</dt>
              <dd>
                <strong>compare only – the value is not revealed</strong>; the agent learns only match or no match for
                <span class="mono">{clean(access.verify.field)}</span>.
                Candidate from: <span class="mono">{access.verify.source.type === 'file' ? `file ${clean(access.verify.source.path)}` : access.verify.source.type === 'command' ? `command ${clean(access.verify.source.command)}` : access.verify.source.type === 'stdin' ? 'standard input' : 'a literal value supplied by the agent (agent-supplied)'}</span>
              </dd>
              {#if access.verify.many_compares}
                <dd class="span notice" role="alert"><strong>Many compares:</strong> this field was compared many times within the hour. Repeated compares can be used to probe the value; approve only if this is expected.</dd>
              {/if}
            {/if}
            <dt>Command</dt>
            <dd class="mono box">{access.command ? clean(access.command) : '(not given)'}</dd>
            {#if route}
              <dt>Route</dt>
              <dd class="box" role="alert"><strong>{route.hops.map((h) => clean(h)).join(' \u2192 ')} \u2192 {clean(route.dest)}</strong> (through jump hosts; each hop is a separate login, see below)</dd>
            {/if}
            {#if forwardsAgent}
              <dt>Agent forwarding</dt>
              <dd class="box" role="alert"><strong>Agent forwarding: sesa agent (each signature needs approval).</strong> The remote command can ask for signatures with the in-scope vault keys while the connection is open (root on the host can too); every signature is a separate approval marked forwarded. Your own ssh-agent is not forwarded.</dd>
            {/if}
            {#if suInfo}
              <dt>Runs as</dt>
              <dd class="box" role="alert"><strong>{clean(suInfo.suUser)} via {suInfo.chain.length > 1 ? `a chain of ${suInfo.chain.length} su steps` : 'su'}</strong> on {clean(suInfo.host)}{suInfo.sshUser ? `, logged in over ssh as ${clean(suInfo.sshUser)}` : ''}{suInfo.chain.length > 1 ? `: ${clean(suChainText(suInfo))}` : suInfo.suPassword ? ' (su password from the vault)' : ' (no su password in the vault)'}</dd>
            {/if}
            {#if access.context}
              <dt>Key</dt>
              <dd class="box">{clean(access.context)}</dd>
            {/if}
            {#if access.grant}
              <dt>Grant</dt>
              <dd class="mono">{access.grant}</dd>
            {/if}
          {:else if pick || multi}
            <dt>Item</dt>
            <dd>{multi ? 'Several items (see below)' : 'Not named: choose it below'}</dd>
            <dt>Reason</dt>
            <dd><ClampText text={clean((pick ?? multi)?.reason)} /></dd>
            <dt>Command</dt>
            <dd class="mono box">{req?.command ? clean(req.command) : '(not given)'}</dd>
            {#if route}
              <dt>Route</dt>
              <dd class="box" role="alert"><strong>{route.hops.map((h) => clean(h)).join(' \u2192 ')} \u2192 {clean(route.dest)}</strong> (through jump hosts; each hop is a separate login, see below)</dd>
            {/if}
            {#if forwardsAgent}
              <dt>Agent forwarding</dt>
              <dd class="box" role="alert"><strong>Agent forwarding: sesa agent (each signature needs approval).</strong> The remote command can ask for signatures with the in-scope vault keys while the connection is open (root on the host can too); every signature is a separate approval marked forwarded. Your own ssh-agent is not forwarded.</dd>
            {/if}
            {#if suInfo}
              <dt>Runs as</dt>
              <dd class="box" role="alert"><strong>{clean(suInfo.suUser)} via {suInfo.chain.length > 1 ? `a chain of ${suInfo.chain.length} su steps` : 'su'}</strong> on {clean(suInfo.host)}{suInfo.sshUser ? `, logged in over ssh as ${clean(suInfo.sshUser)}` : ''}{suInfo.chain.length > 1 ? `: ${clean(suChainText(suInfo))}` : suInfo.suPassword ? ' (su password from the vault)' : ' (no su password in the vault)'}</dd>
            {/if}
            {#if multi?.context}
              <dt>Key</dt>
              <dd class="box">{clean(multi.context)}</dd>
            {/if}
            {#if pick?.context}
              <dt>Login</dt>
              <dd class="box">{clean(pick.context)}</dd>
            {/if}
            {#if multi?.hint ?? pick?.hint}
              <dt>Hint</dt>
              <dd>{clean(multi?.hint ?? pick?.hint)}</dd>
            {/if}
          {:else if capture?.passkey}
            <dt>Passkey</dt>
            <dd class="box" role="alert" data-testid="passkey"><strong>Register a new passkey for <span class="mono">{clean(capture.passkey.origin)}</span></strong> (relying party <span class="mono">{clean(capture.passkey.rp_id)}</span>){capture.passkey.user_name ? `, user ${clean(capture.passkey.user_name)}` : ''}. The key is generated by sesa and never leaves the daemon; whoever can use it can sign in as this user.</dd>
            <dt>Stored in</dt>
            <dd><strong>{clean(capture.passkey.item_name)}</strong>{capture.passkey.new_item ? ' (new login item in the sesa inbox)' : ''}</dd>
            <dt>Reason</dt>
            <dd><ClampText text={clean(capture.reason)} /></dd>
          {:else if capture}
            {#if project}
              <dt>Project</dt>
              <dd class="mono box">{clean(project)}</dd>
            {/if}
            <dt>Directory</dt>
            <dd class="mono box">{clean(capture.cwd ?? current.caller.cwd ?? 'unknown')}</dd>
            <dt>Command</dt>
            <dd class="mono box">{clean(capture.command)}</dd>
            {#if route}
              <dt>Route</dt>
              <dd class="box" role="alert"><strong>{route.hops.map((h) => clean(h)).join(' \u2192 ')} \u2192 {clean(route.dest)}</strong> (through jump hosts; each hop is a separate login, see below)</dd>
            {/if}
            {#if forwardsAgent}
              <dt>Agent forwarding</dt>
              <dd class="box" role="alert"><strong>Agent forwarding: sesa agent (each signature needs approval).</strong> The remote command can ask for signatures with the in-scope vault keys while the connection is open (root on the host can too); every signature is a separate approval marked forwarded. Your own ssh-agent is not forwarded.</dd>
            {/if}
            {#if suInfo}
              <dt>Runs as</dt>
              <dd class="box" role="alert"><strong>{clean(suInfo.suUser)} via {suInfo.chain.length > 1 ? `a chain of ${suInfo.chain.length} su steps` : 'su'}</strong> on {clean(suInfo.host)}{suInfo.sshUser ? `, logged in over ssh as ${clean(suInfo.sshUser)}` : ''}{suInfo.chain.length > 1 ? `: ${clean(suChainText(suInfo))}` : suInfo.suPassword ? ' (su password from the vault)' : ' (no su password in the vault)'}</dd>
            {/if}
            {#if sessionInfo}
              <dt>Device session</dt>
              <dd class="box" role="alert">
                {#if sessionInfo.profile}
                  <strong>Built-in profile {clean(sessionInfo.profile)}</strong> on {clean(sessionInfo.host)}{sessionInfo.sshUser ? `, logged in over ssh as ${clean(sessionInfo.sshUser)}` : ''}
                {:else}
                  <strong>TEMPLATE written by the agent</strong> on {clean(sessionInfo.host)}{sessionInfo.sshUser ? `, logged in over ssh as ${clean(sessionInfo.sshUser)}` : ''}: it decides what sesa types and where the enable password goes. Check every line.
                  <ul class="session-list mono">
                    {#each templateLines as line}
                      <li>{clean(line)}</li>
                    {/each}
                  </ul>
                  <span class="mono small">sha256 {clean(sessionInfo.template ?? '')}</span>
                {/if}
                <div>{sessionInfo.enablePassword ? 'Enable password from the vault: typed once, only into the enable password prompt.' : 'No enable password from the vault.'}</div>
              </dd>
              <dt>Commands</dt>
              <dd class="box">
                <ol class="session-list mono">
                  {#each sessionInfo.commands as c}
                    <li>{clean(c)}</li>
                  {/each}
                </ol>
              </dd>
            {/if}
            {#if capture.context}
              <dt>Key</dt>
              <dd class="box">{clean(capture.context)}</dd>
            {/if}
            {#if capture.captures.length > 0}
              <dt>Captures</dt>
              <dd class="mono box">{capture.captures.map(clean).join(', ')}</dd>
            {/if}
            <dt>Reason</dt>
            <dd><ClampText text={clean(capture.reason)} /></dd>
            <dd class="span notice" role="note">
              <strong>Runs outside the agent's sandbox.</strong> No secrets are injected;{capture.captures.length > 0 ? ' the output values are captured into the inbox.' : ' nothing is stored.'} Approving this never grants access to any vault item.
            </dd>
          {:else if current.kind.type === 'pairing'}
            {#if current.kind.project}
              <dt>Project</dt>
              <dd class="mono box">{clean(current.kind.project)} <span class="muted">({clean(current.kind.agent_type ?? 'agent')})</span></dd>
            {/if}
            {#if !workloadPairing}
              <dt>Pairing code</dt>
              <dd class="mono code">{clean(current.kind.code)}</dd>
              <dd class="muted span">The code must match the one printed by the agent.</dd>
            {/if}
          {/if}
          {#if req && (req.renders?.length ?? 0) > 0}
            <dt>Files</dt>
            <dd class="renders">Renders {req.renders!.length} file{req.renders!.length === 1 ? '' : 's'}: <span class="mono">{req.renders!.map(clean).join(', ')}</span></dd>
          {/if}
          {#if reveal}
            <dt>Mode</dt>
            <dd><strong class="reveal">REVEAL: the agent receives the plain values!</strong></dd>
          {/if}
        </dl>
      </section>
      <Findings pending={current} ondeep={(e) => guarded(e, startDeep)} busy={deepBusy} />
      {/if}

      {#if multi}
        <section class="card parts" aria-label="Parts of this request">
          <h2>Parts of this request ({multi.parts.length}{pickTargets.length > 0 ? ` + ${pickTargets.length} target${pickTargets.length === 1 ? '' : 's'} without item` : ''})</h2>
          {#each parts.open as p, i (i)}
            <div class="part">
              <strong>{clean(p.item_display ?? p.item)}</strong>
              {#if p.why}<span class="pill warn">{whyText(p.why)}</span>{/if}
              <div class="mono">{describe(parseMapping(p.mapping))}</div>
            </div>
          {/each}
          {#if parts.covered.length > 0}
            <details>
              <summary><span class="sum" {@attach overflowTitle}>{parts.covered.length} part{parts.covered.length === 1 ? '' : 's'} covered by grant{parts.covered.length === 1 ? '' : 's'} (nothing to decide)</span></summary>
              {#each parts.covered as p, i (i)}
                <div class="part muted">
                  {clean(p.item_display ?? p.item)}: <span class="mono">{describe(parseMapping(p.mapping))}</span>
                  <span class="pill ok">covered by grant {p.grant ?? 'existing'}</span>
                </div>
              {/each}
            </details>
          {/if}
          {#if parts.open.length === 0 && pickTargets.length === 0}<p class="muted">Nothing needs a decision.</p>{/if}
          <p class="muted note">One decision approves or denies all parts; each approved item gets its own grant.</p>
        </section>
      {/if}

      {#if pairing && !relayPairing && !workloadPairing}
        <details class="card scopecard" open={(pairing.proposed_scope?.length ?? 0) > 0 || (pairing.proposed_unresolved?.length ?? 0) > 0}>
          <summary>
            <span class="sum" {@attach overflowTitle}>Search scope (optional): {scopeEntries.length === 0 ? 'none, the agent cannot search' : `${scopeEntries.length} entr${scopeEntries.length === 1 ? 'y' : 'ies'}`}</span>
          </summary>
          <p class="muted note">Items the agent may find with <code>list_items</code> (metadata only). It can be changed later on the Agents page.</p>
          {#if (pairing.proposed_unresolved?.length ?? 0) > 0}
            <p class="note" role="note">
              <strong>Proposed by the agent but not resolved</strong> (unknown name or account locked; not applied):
              <span class="mono">{pairing.proposed_unresolved!.map(clean).join(', ')}</span>
            </p>
          {/if}
          <ScopePicker api={sapi} bind:entries={scopeEntries} compact />
        </details>
      {/if}

      {#if (pick || multi) && pickTargets.length > 0}
        {#if restrictedPick}
          <p class="note muted" role="note">This agent warns about requests outside its search scope: items inside it are listed first, the others are behind a toggle.</p>
        {/if}
        {#if pick?.not_found}
          <p class="note notice" role="alert">
            {#if pick.stale_id}<strong>The remembered id is no longer valid.</strong> The item no longer exists or moved out of reach; pick a replacement (the agent is told to update its notes).{:else}<strong>Item not found:</strong> the agent asked for <span class="mono">{clean(pick.not_found)}</span>, which matches nothing. Pick the item it means.{/if}
          </p>
        {/if}
        <PickPanel api={sapi} targets={pickTargets} hint={pick?.hint ?? multi?.hint} {items} {accounts} bind:groups uri={pick?.uri} candidates={pick?.candidates} kind={pick?.candidates_kind} login={pick?.login ?? false} />
      {/if}

      {#if oidc && grantish && !extending}
        <fieldset class="card claimedit">
          <legend>Constraints on the token's claims</legend>
          <p class="muted note">The grant only applies to tokens whose claims match all checked constraints (<span class="mono">*</span> any text, <span class="mono">?</span> one character). A request that does not match asks for a new approval.</p>
          {#each claimRows as r, i (i)}
            <div class="crow">
              <input type="checkbox" bind:checked={r.on} aria-label="Use constraint {r.claim}" />
              <span class="mono cname">{clean(r.claim)}</span>
              <input type="text" class="mono" bind:value={r.pattern} aria-label="Pattern for {r.claim}" disabled={!r.on} />
            </div>
          {/each}
          <div class="crow add">
            <span></span>
            <input type="text" class="mono" bind:value={newClaim} placeholder="claim" aria-label="Another claim" />
            <input type="text" class="mono" bind:value={newPattern} placeholder="pattern" aria-label="Pattern of another claim" />
            <button type="button" class="small" disabled={newClaim.trim() === '' || newPattern.trim() === ''} onclick={() => { claimRows.push({ claim: newClaim.trim(), pattern: newPattern.trim(), on: true }); newClaim = ''; newPattern = ''; }}>Add</button>
          </div>
          {#each claimProblems(claimRows) as p (p)}<p class="err" role="alert">{p}</p>{/each}
        </fieldset>
      {/if}

      {#if access && !ssh && !renewing && !useConf && existing.length > 0}
        <fieldset class="card extend">
          <legend>Grant to create</legend>
          <label class="radio"><input type="radio" name="gmode" value="new" bind:group={extendMode} /> Create a new grant</label>
          <label class="radio"><input type="radio" name="gmode" value="extend" bind:group={extendMode} /> Extend an existing grant</label>
          {#if extendMode === 'extend'}
            <select aria-label="Grant to extend" bind:value={extendId}>
              {#each existing as g (g.grant_id)}<option value={g.grant_id}>{g.grant_id.slice(0, 8)} · {handleText(g)}</option>{/each}
            </select>
            {#if extendGrant}
              <dl class="ext">
                <dt>Fields</dt><dd class="mono">{describe(parseMapping(extendGrant.mapping ?? ''))}</dd>
                <dt>Commands</dt><dd class="mono">{commandScope(extendGrant) ?? 'any command'}</dd>
                <dt>Output</dt><dd>{extendGrant.output_mode.replace(/_/g, ' ')}</dd>
                <dt>Expires</dt><dd>{extendGrant.once ? 'once' : extendGrant.expires_at ? ts(extendGrant.expires_at) : 'unlimited'}</dd>
              </dl>
            {/if}
          {/if}
        </fieldset>
      {/if}

      {#if container}
        <section class="card container" aria-label="Container">
          <p class="line"><strong>Container</strong> <span class="mono">{clean(containerLabel(container))}</span>
            {#if !container.inspected}<span class="pill warn" title="The container CLI could not be used (or [containers] inspect = off): grants cannot be bound to the image or compose service">details unavailable</span>{/if}</p>
          {#if container.inspected}
            <dl>
              {#if container.image}<dt>Image</dt><dd class="mono box">{clean(container.image)}{#if container.image_id} <span class="muted">({clean(container.image_id.slice(0, 19))})</span>{/if}</dd>{/if}
              {#if container.compose_service}<dt>Compose</dt><dd class="mono">{clean(container.compose_project ?? '?')} / {clean(container.compose_service)}</dd>{/if}
              {#if container.devcontainer_folder}<dt>Devcontainer</dt><dd class="mono box">{clean(container.devcontainer_folder)}</dd>{/if}
            </dl>
          {/if}
          {#if dirs.inside}
            <p class="line">Directory <span class="mono">{clean(dirs.inside)}</span>
              {#if dirs.host}<span class="muted">&rarr;</span> <span class="mono">{clean(dirs.host)}</span> <span class="muted">(container path &rarr; host path)</span>
              {:else}<span class="pill warn" title="No bind mount maps this directory to the host: no directory binding matches it">container-internal</span>{/if}</p>
          {/if}
          <p class="muted note">Name, image and labels come from the container runtime of your own user: whoever starts a container chooses them. They scope a grant, they do not protect it from other processes of yours.</p>
        </section>
      {:else if current?.caller.container?.reported}
        <section class="card container" aria-label="Container">
          <p class="line"><strong>Container</strong> <span class="mono">{clean(current.caller.container.id)}</span> <span class="muted">(reported by the relay, unverified)</span></p>
        </section>
      {/if}

      <details class="card">
        <summary>
          {#if remote}
            <span class="sum" {@attach overflowTitle}>Caller: <span class="remote">remote: {clean(remoteHost)}</span> <span class="muted">(reported by relay, unverified)</span></span>
          {:else}
            <span class="sum" {@attach overflowTitle}>Caller: <span class="mono">{anchorLabel(current.caller)}</span></span>
          {/if}
        </summary>
        {#if remote}
        <dl>
          <dt>Host</dt>
          <dd><strong class="remote">remote: {clean(remoteHost)}</strong></dd>
          <dt>Reported</dt>
          <dd class="mono box">{anchorLabel(current.caller)} <span class="muted">(pid {current.caller.pid}, uid {current.caller.uid}; reported by relay, unverified)</span></dd>
          {#if access}
            <dt>Agent id</dt>
            <dd class="mono">{access.agent_id}</dd>
            <dt>Item reference</dt>
            <dd class="mono box">{access.item}</dd>
          {/if}
        </dl>
        {:else}
        <dl>
          <dt>Anchor process</dt>
          <dd class="mono box">{anchorLabel(current.caller)}</dd>
          <dt>Direct caller</dt>
          <dd class="mono box">{clean(current.caller.exe ?? 'unknown')} <span class="muted">(pid {current.caller.pid}, uid {current.caller.uid})</span></dd>
          <dt>Directory</dt>
          <dd class="mono box">{clean(current.caller.cwd ?? dirs.inside ?? 'unknown')}{#if dirs.internal} <span class="muted">(container-internal)</span>{/if}</dd>
          <dt>Host</dt>
          <dd>{clean(current.caller.host ?? 'unknown')}</dd>
          {#if access}
            <dt>Agent id</dt>
            <dd class="mono">{access.agent_id}</dd>
            <dt>Item reference</dt>
            <dd class="mono box">{access.item}</dd>
          {/if}
        </dl>
        {/if}
      </details>

      {#if access && !passkey && !ssh && !renewing && !useConf}
        <details class="card" bind:open={showEditor}>
          <summary>
            <span class="sum" {@attach overflowTitle}>Fields: <span class="mono">{ctx ? ctx.requested.map((e) => e.target).join(', ') : access.mapping}</span>{edited ? ' (edited)' : ''}</span>
          </summary>
          <p class="mono box muted">{ctx ? ctx.requested.map((e) => `${e.target} ← ${e.selector}`).join(', ') : access.mapping}</p>
          {#if rows.length === 0}
            <p class="muted">The item's fields are not available; the requested mapping is used as is.</p>
          {:else}
            <MappingEditor bind:rows fields={ctx?.item?.item.fields} />
          {/if}
        </details>
      {/if}
     </div>
    </div>

    <footer bind:this={footEl}>
      {#if !sendReq && !useConf}
      <div class="opts">
        {#if onceOnlyReason}
          <p class="muted opt wide" role="note" data-testid="once-only">{onceOnlyReason}</p>
        {/if}
        {#if grantish && !loginPick}
          <div class="opt">
            <label for="dur">Duration</label>
            <select id="dur" bind:value={duration} onchange={() => (durationTouched = true)}>
              {#each durationOptions as d (d.value)}<option value={d.value}>{d.label}</option>{/each}
            </select>
          </div>
          {#if ssh}
            <div class="opt">
              <label for="slim">Limit to <span class="muted">(remembered approvals)</span></label>
              <select id="slim" bind:value={sshLimit} disabled={duration === 'once'}>
                {#each availableLimits(ssh) as l (l)}<option value={l} title={limitLabel(l, ssh)}>{limitLabel(l, ssh)}</option>{/each}
              </select>
            </div>
          {:else}
          {#if !passkeyString}
          <div class="opt">
            <label for="out">Output the agent may see</label>
            <select id="out" bind:value={outputMode}>
              {#each OUTPUT_MODES as m (m.value)}<option value={m.value}>{m.label}</option>{/each}
            </select>
          </div>
          {/if}
          <div class="opt">
            <label for="pat">Allowed commands</label>
            {#if onceExact}
              <select id="pat" disabled title="The approval is bound to exactly this command line, compared literally">
                <option>Once: exactly this request</option>
              </select>
            {:else}
            <select id="pat" bind:value={patternChoice} onchange={() => (patternTouched = true)}>
              {#if !sshString && !passkeyString}<option value="any">Any command</option>{/if}
              {#if keepAvailable}<option value="keep" title={keepPattern ?? 'any command'}>Keep current: {keepPattern ?? 'any command'}</option>{/if}
              {#if suggestions.exact}<option value="exact" title={suggestions.exact}>Exactly: {suggestions.exact}</option>{/if}
              {#if suggestions.host}<option value="host" title={suggestions.host}>{passkeyString ? 'This relying party' : 'This host'} ({suggestions.host})</option>{/if}
              {#if suggestions.first}<option value="first" title={suggestions.first}>Pattern: {suggestions.first}</option>{/if}
              <option value="custom">Custom pattern...</option>
            </select>
            {/if}
          </div>
          {/if}
        {/if}
        {#if capture && !capture.passkey}
          <div class="opt">
            <label for="cdur">Approve</label>
            <select id="cdur" bind:value={duration} onchange={() => (durationTouched = true)}>
              {#each durationOptions as d (d.value)}<option value={d.value}>{d.value === 'once' ? 'Once (this run only)' : `Remember for ${d.label.toLowerCase()}`}</option>{/each}
            </select>
          </div>
          <div class="opt">
            <label for="cpat">Command pattern</label>
            <select id="cpat" bind:value={patternChoice} disabled={!remembering} onchange={() => (patternTouched = true)}>
              <option value="exact" title={suggestions.exact ?? ''} disabled={!suggestions.exact}>Exactly this command</option>
              {#if suggestions.host}<option value="host" title={suggestions.host}>This host ({suggestions.host})</option>{/if}
              {#if suggestions.first}<option value="first" title={suggestions.first}>Pattern: {suggestions.first}</option>{/if}
              <option value="custom">Custom pattern...</option>
            </select>
          </div>
        {/if}
        {#if widenable && !capture?.passkey}
          <div class="opt wide">
            <label for="hostc">Host binding</label>
            <select id="hostc" bind:value={hostChoice} title="Bound: only requests through {remoteHost} match. Any host: widens the grant to every caller.">
              <option value="bound" title="Only requests coming through the relay host {remoteHost}">This host only: {remoteHost}</option>
              <option value="any" title="Widen: the grant matches callers of any host">Any host (widen)</option>
            </select>
          </div>
        {/if}
        <div class="opt">
          <label for="renew">Renew interval <span class="muted">(1m to 30d)</span></label>
          <input id="renew" type="text" bind:value={renewText} oninput={() => (renewTouched = true)} aria-invalid={renewSecs === null} size="8" />
        </div>
      </div>
      {/if}
      {#if grantish && !loginPick}
        <label class="check"><input type="checkbox" bind:checked={confirmEachUse} /> Confirm every use of this grant <span class="muted">({extending ? 'switches it on; a grant that already asks keeps asking' : 'each use asks again'})</span></label>
      {/if}
      {#if patNote}<p class="notice" role="note">{patNote}{patternBlocked(needsPattern, patternTouched, patternChoice, customPattern) ? ' Choose the allowed commands to continue.' : capture && remembering ? ' Choose a command pattern to remember it.' : ''}</p>{/if}
      {#if extending && extendGrant}
        <p class="notice forwarded" role="alert"><strong>Extending replaces the grant's duration{replacesPattern ? ' and pattern' : ''}:</strong> {extendGrant.once ? 'once' : extendGrant.expires_at ? `until ${ts(extendGrant.expires_at)}` : 'unlimited'} &rarr; {duration === 'once' ? 'once' : duration === 'unlimited' ? 'unlimited' : `${durationPhrase(duration)} from now`}</p>
      {/if}
      {#if replacesPattern && extendGrant}
        <p class="notice forwarded" role="alert"><strong>Replaces the grant's pattern:</strong> <span class="mono">{commandScope(extendGrant) ?? 'any command'}</span> &rarr; <span class="mono">{sentPattern ?? 'any command'}</span></p>
      {/if}
      {#if ctOffer}
        <fieldset class="ctbind">
          <legend>{pairing ? 'Bind the agent to the container' : 'Bind the grant to the container'}</legend>
          {#each ctOpts as o (o.key)}
            <label class="check"><input type="checkbox" checked={!!ctChecked[o.key]} onchange={(e) => (ctChecked = { ...ctChecked, [o.key]: e.currentTarget.checked })} /> {clean(o.label)}</label>
          {/each}
          <span class="muted">{ctBinding ? 'Works only from a matching container.' : 'No binding: the grant also works from the host and from other containers (subject to the other bindings).'}</span>
        </fieldset>
      {/if}
      {#if (grantish || remembering) && !loginPick && !ssh && !onceExact && patternChoice === 'custom'}
        <div class="opt">
          <label for="cp">Pattern</label>
          <input id="cp" type="text" bind:value={customPattern} oninput={() => (patternTouched = true)} placeholder="psql *  (* any text, ? one character)" />
        </div>
      {/if}
      {#if (grantish || capture) && needsUnlimitedConfirm(duration)}
        <label class="check warn">
          <input type="checkbox" bind:checked={confirmUnlimited} />
          I confirm: unlimited access until revoked
        </label>
      {/if}
      {#each rpNames as n (n)}
        <div class="opt"><span class="tag">master password re-prompt item</span> {clean(n)}</div>
      {/each}
      {#if reveal}
        <label class="check warn">
          <input type="checkbox" bind:checked={confirmReveal} />
          I understand that this reveals the plain values to the agent
        </label>
      {/if}
      {#if widenable && hostChoice === 'any'}
        <p class="notice forwarded" role="alert"><strong>Any host:</strong> callers on every host, local and remote, will match this approval.</p>
      {/if}
      {#if error}
        <p class="banner error" role="alert">
          {error}
          {#if ctxFailed}<button type="button" class="retry" onclick={retryContext}>Retry</button>{/if}
        </p>
      {/if}
      {#if hint}<p class="hint" role="status">{hint}</p>{/if}
      {#if repicks.length > 0}
        <div class="repick" role="group" aria-label="Choose another login">
          <span class="repick-label">Not the right login?</span>
          {#each repicks as r}
            <button type="button" class="small" disabled={busy} title={repickHint(r)} onclick={(e) => guarded(e, () => repick(r), 'deny')}>{repickLabel(r)}</button>
          {/each}
        </div>
      {/if}
      <div class="btns">
        <button type="button" class={['danger', { arming: denyWait > 0 }]} onclick={(e) => guarded(e, deny, 'deny')} disabled={busy} title={denyWait > 0 ? 'Ready in a moment' : undefined}>
          Deny (Esc)
          {#if denyWait > 0}{#key armKey}<span class="arm" style="--ms: {CLICK_GUARD_MS}ms" aria-hidden="true"></span>{/key}{/if}
        </button>
        <button type="button" class={['primary', { arming: approveWait > 0 }]} onclick={(e) => guarded(e, approve, 'approve')} disabled={!canApprove} title={approveWait > 0 ? 'Ready in a moment' : undefined}>
          {approveText}
          {#if approveWait > 0}{#key armKey}<span class="arm" style="--ms: {APPROVE_ARM_MS}ms" aria-hidden="true"></span>{/key}{/if}
        </button>
      </div>
    </footer>
  </form>
{/if}

{#if sendResult}
  <SendResultDialog result={sendResult} onclose={closeResult} />
{/if}

<style>
  .wrap { height: 100%; display: flex; flex-direction: column; gap: .5rem; padding: .75rem 1rem; max-width: 760px; margin: 0 auto; min-width: 0; }
  .empty { padding: 2rem; text-align: center; }
  header { display: flex; align-items: center; gap: .75rem; flex-wrap: wrap; min-width: 0; }
  h1 { margin: 0; font-size: 1.1rem; }
  .expires { margin-left: auto; font-size: .85rem; }
  header, footer { flex: none; }
  .body { flex: 0 1 auto; overflow: auto; min-height: 0; min-width: 0; }
  .content { display: flex; flex-direction: column; gap: .5rem; min-width: 0; }
  .content > * { flex: none; }
  .card { padding: .5rem .75rem; min-width: 0; }
  .container .line { margin: .1rem 0; overflow-wrap: anywhere; }
  .ctbind { border: 0; padding: 0; margin: 0 0 .4rem; min-width: 0; }
  .ctbind legend { font-weight: 500; padding: 0; }
  dl { display: grid; grid-template-columns: 6.5rem minmax(0, 1fr); gap: .2rem .6rem; margin: 0; }
  dt { color: var(--muted); }
  dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
  dd.span { grid-column: 2; }
  details > dl, details > p { margin-top: .4rem; }
  .box { white-space: pre-wrap; overflow-wrap: anywhere; max-height: 18em; overflow: auto; }
  summary { cursor: pointer; display: flex; gap: .5rem; align-items: baseline; min-width: 0; }
  summary .sum { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; flex: 1; }
  footer { display: grid; gap: .4rem; min-width: 0; padding-top: .5rem; border-top: 1px solid var(--border); background: var(--bg); }
  .opts { display: grid; grid-template-columns: repeat(auto-fit, minmax(11rem, 1fr)); gap: .4rem .6rem; }
  .opt.wide { grid-column: 1 / -1; }
  .opt { display: grid; gap: .1rem; min-width: 0; }
  .opt label { font-size: .8rem; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .opt select, .opt input[type='text'] { width: 100%; min-width: 0; padding: .25rem .4rem; }
  .check { display: flex; gap: .5rem; align-items: center; }
  .check.warn { background: var(--warn-bg); color: var(--warn); padding: .35rem .6rem; border-radius: 6px; }
  .tag { background: var(--warn-bg); color: var(--warn); border-radius: 4px; padding: 0 .4rem; font-size: .85rem; }
  .remote, .reveal { color: var(--danger); }
  .unknown { color: var(--warn); }
  .notice.forwarded { grid-column: 1 / -1; background: var(--danger-bg); color: var(--danger); border: 1px solid var(--danger); }
  .notice { background: var(--warn-bg); color: var(--warn); border-radius: 6px; padding: .35rem .6rem; }
  .remotebox { border-color: var(--danger); }
  .remotebox h2 { margin: 0; }
  .remotebox p { margin: .1rem 0 .3rem; }
  .fpr { font-size: 1.05rem; font-weight: 600; word-break: break-all; }
  .code { font-size: 1.4rem; letter-spacing: .2em; }
  .queue { display: flex; align-items: center; gap: .5rem; }
  .btns { display: flex; gap: .75rem; flex-wrap: wrap; }
  .btns button { flex: 1 1 10rem; padding: .55rem 1rem; font-weight: 600; white-space: nowrap; }
  .banner { margin: 0; }
  .hint { margin: 0; padding: .3rem .6rem; border-radius: 6px; background: var(--warn-bg); color: var(--warn); font-size: .85rem; }
  .btns button { position: relative; overflow: hidden; }
  .btns button.arming { opacity: .65; }
  .arm { position: absolute; left: 0; bottom: 0; height: 3px; width: 100%; background: currentColor; opacity: .7; transform-origin: left; animation: arm var(--ms) linear forwards; }
  @keyframes arm { from { transform: scaleX(0); } to { transform: scaleX(1); } }
  @media (prefers-reduced-motion: reduce) { .arm { animation: none; transform: scaleX(.5); } }
  .newbadge { font-size: .75rem; font-weight: 600; padding: 0 .45rem; border-radius: 999px; background: var(--accent, #1f6feb); color: #fff; animation: newpulse 1.4s ease-in-out 3; }
  button.fresh { outline: 2px solid var(--accent, #1f6feb); outline-offset: 1px; }
  @keyframes newpulse { 0%, 100% { opacity: 1; } 50% { opacity: .55; } }
  @media (prefers-reduced-motion: reduce) { .newbadge { animation: none; } }
  .sticky { position: sticky; top: 0; z-index: 2; display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: .05rem .6rem; align-items: center; padding: .3rem .6rem; border: 1px solid var(--border); border-radius: 6px; background: var(--bg); box-shadow: 0 2px 4px rgba(0, 0, 0, .12); min-width: 0; }
  .sticky .who { grid-column: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
  .sticky .cmd { grid-column: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; font-size: .85rem; }
  .sticky .badges { grid-column: 2; grid-row: 1 / span 2; display: flex; flex-direction: column; align-items: flex-end; gap: .15rem; }
  .fitb, .sevb { font-size: .75rem; font-weight: 600; padding: 0 .4rem; border-radius: 999px; border: 1px solid currentColor; white-space: nowrap; }
  .fitb.partial, .sevb.warn { color: var(--warn); }
  .fitb.mismatch, .sevb.high { color: var(--danger); }
  .sevb.info { color: var(--muted); }
  h2 { margin: 0 0 .25rem; font-size: 1rem; }
  .part { padding: .15rem 0; overflow-wrap: anywhere; }
  .part + .part { border-top: 1px solid var(--border); }
  .note { margin: .25rem 0 0; font-size: .85rem; }
  .renders { overflow-wrap: anywhere; }
  .oidcbox h2 { margin: 0 0 .3rem; font-size: .95rem; }
  dl.claims { display: grid; grid-template-columns: repeat(auto-fill, minmax(19rem, 1fr)); gap: .1rem 1rem; margin: 0; min-width: 0; }
  dl.claims > div { display: grid; grid-template-columns: 7.5rem minmax(0, 1fr); gap: .4rem; min-width: 0; }
  dl.claims dt { color: var(--muted); overflow-wrap: anywhere; }
  dl.claims dd { margin: 0; overflow-wrap: anywhere; min-width: 0; }
  .claimedit { display: grid; gap: .3rem; min-width: 0; }
  .claimedit legend { padding: 0 .3rem; color: var(--muted); }
  .crow { display: grid; grid-template-columns: 1.4rem 9rem minmax(0, 1fr); gap: .4rem; align-items: center; min-width: 0; }
  .crow.add { grid-template-columns: 1.4rem minmax(0, 9rem) minmax(0, 1fr) auto; }
  .crow input[type='text'] { width: 100%; min-width: 0; padding: .2rem .4rem; }
  .cname { overflow-wrap: anywhere; }
  .retry { margin-left: .5rem; }
  .extend { display: grid; gap: .3rem; min-width: 0; }
  .extend legend { padding: 0 .3rem; color: var(--muted); }
  .extend select { width: 100%; min-width: 0; padding: .25rem .4rem; }
  .radio { display: flex; gap: .5rem; align-items: center; }
  dl.ext { grid-template-columns: 5rem minmax(0, 1fr); font-size: .9rem; }
  .session-list {
    margin: 0.3rem 0;
    padding-left: 1.6rem;
    overflow-wrap: anywhere;
  }
  .repick {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.4rem;
    margin: 0.4rem 0;
  }
  .repick-label {
    opacity: 0.8;
  }
</style>
