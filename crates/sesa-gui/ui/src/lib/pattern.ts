// Command pattern helpers (glob over the whole command line: `*` any run, `?` one char).

export type PatternChoice = 'any' | 'exact' | 'host' | 'first' | 'custom' | 'keep';

/**
 * "This host" pattern of an ssh/scp approval command (mirror of `ssh_host_pattern` in
 * sesa-core): everything up to and including the host token (markers `-A`, `--shell`, `-i`, `--password`, `-J`, `-p`, `--proxy`
 * and `user@` kept; for `ssh-su` also `--su USER [--su-password ID]`, for `ssh-session` also
 * `--profile NAME | --template HASH [--enable-password ID] --`), then ` *` (ssh, ssh-su, ssh-session) or
 * `*` after `host:` (scp-up / scp-down). `undefined` for other commands, malformed strings or
 * glob characters in the kept part.
 */
export function sshHostPattern(command: string | null | undefined): string | undefined {
  const c = (command ?? '').trim();
  const sp = c.indexOf(' ');
  if (sp < 0) return undefined;
  const verb = c.slice(0, sp);
  if (verb !== 'ssh' && verb !== 'ssh-su' && verb !== 'ssh-session' && verb !== 'scp-up' && verb !== 'scp-down') return undefined;
  const scp = verb === 'scp-up' || verb === 'scp-down';
  const toks = c.slice(sp + 1).split(' ');
  const kept = [verb];
  const suTail: string[] = [];
  let i = 0;
  for (;;) {
    const t = toks[i++];
    if (t === undefined) return undefined;
    if (t === '-A' && !scp && verb !== 'ssh-session') {
      kept.push(t);
      continue;
    }
    if (t === '--shell' || t === '-i' || t === '--password' || t === '-J' || t === '-p' || t === '--proxy') {
      const v = toks[i++];
      if (v === undefined) return undefined;
      kept.push(t, v);
      continue;
    }
    let target: string;
    if (scp) {
      const colon = t.indexOf(':');
      if (colon < 0) return undefined;
      if (colon === t.length - 1 && i >= toks.length) return undefined;
      target = t.slice(0, colon);
      kept.push(`${target}:`);
    } else {
      if (verb === 'ssh-su') {
        // the su chain binds too: `--su USER [--su-password ID]` per step
        let steps = 0;
        while (toks[i] === '--su' && steps < SU_CHAIN_MAX) {
          i++;
          steps++;
          const u = toks[i++];
          if (u === undefined) return undefined;
          suTail.push('--su', u);
          if (toks[i] === '--su-password') {
            i++;
            const id = toks[i++];
            if (id === undefined) return undefined;
            suTail.push('--su-password', id);
          }
        }
        if (steps === 0) return undefined;
      }
      if (verb === 'ssh-session') {
        // profile or template and the enable password item bind too (ADR 0045)
        const m = toks[i++];
        if (m !== '--profile' && m !== '--template') return undefined;
        const v = toks[i++];
        if (v === undefined) return undefined;
        suTail.push(m, v);
        if (toks[i] === '--enable-password') {
          i++;
          const id = toks[i++];
          if (id === undefined) return undefined;
          suTail.push('--enable-password', id);
        }
        if (toks[i++] !== '--') return undefined;
        suTail.push('--');
      }
      if (i >= toks.length) return undefined; // a command must follow the host
      target = t;
      kept.push(t);
    }
    const host = target.slice(target.lastIndexOf('@') + 1);
    if (target === '' || host === '' || target.startsWith('-')) return undefined;
    kept.push(...suTail);
    break;
  }
  const head = kept.join(' ');
  // the `***` of a redacted proxy password matches itself and is no wildcard of the user's
  const checked = kept.map((w, n) => (kept[n - 1] === '--proxy' ? w.replace(':***@', ':@') : w));
  if (/[*?]/.test(checked.join(' '))) return undefined;
  return scp ? `${head}*` : `${head} *`;
}

/** Longest command pattern the daemon accepts (bytes). */
export const MAX_PATTERN_BYTES = 512;

/**
 * Why the command cannot be used as its own ("exactly") pattern, or `null` when it can. The glob
 * has no escaping: `*` and `?` in the command would be wildcards and cover other commands.
 */
export function exactIssue(command: string | null | undefined): string | null {
  const c = (command ?? '').trim();
  if (!c) return null;
  if (/[*?]/.test(withoutProxyRedaction(c))) return 'contains wildcard characters (* or ?)';
  if (/[\r\n]/.test(c)) return 'has several lines';
  if (new TextEncoder().encode(c).length > MAX_PATTERN_BYTES) return `is longer than ${MAX_PATTERN_BYTES} bytes`;
  return null;
}

/** Mirror of `without_proxy_redaction` in sesa-core: the command without the `***` of its `--proxy` marker. */
function withoutProxyRedaction(c: string): string {
  if (!isSshCommandString(c)) return c;
  const v = parseSshParts(c)?.markers.find(([m]) => m === '--proxy')?.[1];
  return v && v.includes(':***@') ? c.replace(v, () => v.replace(':***@', ':@')) : c;
}

/** Short visible note when "Exactly" is not offered; `null` when it is offered (or no command). */
export function exactNote(command: string | null | undefined): string | null {
  const why = exactIssue(command);
  return why ? `This command ${why}: approve once or give a pattern.` : null;
}

/**
 * True when a command approval is sent without a pattern because the daemon binds it to exactly
 * that request: a new `once` grant for an ssh/scp string (any length, several lines, `*`/`?`).
 */
export function onceBindsExactly(command: string | null | undefined, duration: string, extending: boolean): boolean {
  return duration === 'once' && !extending && isSshCommandString((command ?? '').trim());
}

/**
 * A pattern must be chosen deliberately: "exactly" is unsafe for this command and the approval is
 * remembered or extends a grant whose pattern cannot be kept. A new `once` approval never needs one.
 */
export function needsCommandPattern(command: string, duration: string, extending: boolean, keepAvailable: boolean): boolean {
  return command !== '' && exactIssue(command) !== null && !keepAvailable && (duration !== 'once' || extending);
}

/** A `passkey-get` / `passkey-create` approval string (ADR 0046): "any command" never covers it. */
export function isPasskeyCommand(command: string | null | undefined): boolean {
  return /^passkey-(get|create) /.test((command ?? '').trim());
}

/** Suggestions for a command line: exact, "this host" (ssh/scp), and first word + ` *`. */
export function patternSuggestions(
  command: string | null | undefined,
): { exact?: string; host?: string; first?: string } {
  const c = (command ?? '').trim();
  if (!c) return {};
  const out: { exact?: string; host?: string; first?: string } = {};
  if (exactIssue(c) === null) out.exact = c;
  // passkey strings (ADR 0046): the only wider scope is "every origin of this relying party"
  if (isPasskeyCommand(c)) {
    const [verb, rp] = c.split(' ');
    if (verb === 'passkey-get' && rp) out.host = `passkey-get ${rp} *`;
    return out;
  }
  const host = sshHostPattern(c);
  if (host) out.host = host;
  const i = c.indexOf(' ');
  // `ssh *` / `scp-up *` / `scp-down *` would cover every host, key, login and command
  if (i > 0 && !isSshCommandString(c)) out.first = `${c.slice(0, i)} *`;
  return out;
}

/**
 * Preselected choice: a request that carries a command is limited to exactly that command, when
 * that is safe (see `exactIssue`); otherwise `any` (the caller then preselects `once`).
 */
export function defaultChoice(command: string | null | undefined): PatternChoice {
  const c = (command ?? '').trim();
  return c && exactIssue(c) === null ? 'exact' : 'any';
}

/** The choice can be sent as it is (an unavailable "exactly" must never turn into "any command"). */
export function choiceAvailable(choice: PatternChoice, command: string | null | undefined): boolean {
  const s = patternSuggestions(command);
  switch (choice) {
    case 'exact':
      return s.exact !== undefined;
    case 'keep':
      return true;
    case 'host':
      return s.host !== undefined;
    case 'first':
      return s.first !== undefined;
    default:
      return true;
  }
}

/** The pattern to send for a choice; `undefined` = any command. */
export function resolvePattern(
  choice: PatternChoice,
  command: string | null | undefined,
  custom: string,
  keep?: string | null,
): string | undefined {
  const s = patternSuggestions(command);
  switch (choice) {
    case 'any':
      return undefined;
    case 'exact':
      return s.exact;
    case 'host':
      return s.host ?? s.exact;
    case 'first':
      return s.first ?? s.exact;
    case 'keep':
      return keep ?? undefined;
    case 'custom': {
      const t = custom.trim();
      return t === '' ? undefined : t;
    }
  }
}

/** Glob match as the daemon does it (only `*` and `?` are special). */
export function globMatch(pattern: string, text: string): boolean {
  const re = new RegExp(
    '^' +
      [...pattern]
        .map((ch) => (ch === '*' ? '[\\s\\S]*' : ch === '?' ? '[\\s\\S]' : ch.replace(/[.+^${}()|[\]\\]/g, '\\$&')))
        .join('') +
      '$',
    'u',
  );
  return re.test(text);
}

/** True for ssh/scp approval strings (`ssh `, `ssh-su `, `ssh-session `, `scp-up `, `scp-down `); mirror of `is_ssh_command_string`. */
export function isSshCommandString(command: string | null | undefined): boolean {
  const c = command ?? '';
  return ['ssh ', 'ssh-su ', 'ssh-session ', 'scp-up ', 'scp-down '].some((v) => c.startsWith(v));
}

/** Text of a host key discovery's approval string in place of a remote command (J1); mirror of `DISCOVER_COMMAND` in sesa-core. */
export const DISCOVER_COMMAND = '# sesa: learn the host key only, nothing is run on the host';

/** True for the approval string of a host key discovery: no grant covers it and it cannot be remembered. */
export function isDiscoveryCommand(command: string | null | undefined): boolean {
  const c = command ?? '';
  return isSshCommandString(c) && c.trimEnd().endsWith(DISCOVER_COMMAND);
}

interface SshParts {
  verb: string;
  markers: [string, string][];
  dest: string;
  rest: string;
  scp: boolean;
  /** `ssh-su`: `--su USER` and optionally `--su-password ID`. */
  su: [string, string][];
}

/** Mirror of `take_marker` in sesa-core: `--flag value rest`. */
function takeMarker(s: string): [string, string, string] | undefined {
  const mr = splitOnce(s, ' ');
  if (!mr || !mr[0].startsWith('--')) return undefined;
  const vr = splitOnce(mr[1], ' ');
  if (!vr || vr[0] === '') return undefined;
  return [mr[0], vr[0], vr[1]];
}

function splitOnce(s: string, sep: string): [string, string] | undefined {
  const i = s.indexOf(sep);
  return i < 0 ? undefined : [s.slice(0, i), s.slice(i + sep.length)];
}

/** Mirror of `parse_ssh_parts` in sesa-core. */
function parseSshParts(s: string): SshParts | undefined {
  const vr = splitOnce(s, ' ');
  if (!vr) return undefined;
  const verb = vr[0];
  let rest = vr[1];
  if (verb !== 'ssh' && verb !== 'ssh-su' && verb !== 'ssh-session' && verb !== 'scp-up' && verb !== 'scp-down') return undefined;
  const scp = verb === 'scp-up' || verb === 'scp-down';
  const markers: [string, string][] = [];
  for (;;) {
    const tr = splitOnce(rest, ' ');
    const tok = tr ? tr[0] : rest;
    const after = tr ? tr[1] : '';
    // `-A`: agent forwarding (F1), a marker without a value
    if (tok === '-A' && !scp && verb !== 'ssh-session') {
      markers.push([tok, '']);
      rest = after;
      continue;
    }
    if (tok === '--shell' || tok === '-i' || tok === '--password' || tok === '-J' || tok === '-p' || tok === '--proxy') {
      const vv = splitOnce(after, ' ');
      if (!vv) return undefined;
      markers.push([tok, vv[0]]);
      rest = vv[1];
      continue;
    }
    if (scp) {
      const dc = splitOnce(tok, ':');
      if (!dc) return undefined;
      const dest = dc[0];
      return { verb, markers, dest, rest: rest.slice(dest.length + 1), scp, su: [] };
    }
    const su: [string, string][] = [];
    let tail = after;
    if (verb === 'ssh-su') {
      // `--su USER [--su-password ID]` once per step of the chain (mirrors `parse_ssh_parts`)
      let steps = 0;
      for (;;) {
        const m = takeMarker(tail);
        if (!m || m[0] !== '--su' || steps === SU_CHAIN_MAX) break;
        steps++;
        su.push([m[0], m[1]]);
        tail = m[2];
        const m2 = takeMarker(tail);
        if (m2 && m2[0] === '--su-password') {
          su.push([m2[0], m2[1]]);
          tail = m2[2];
        }
      }
      if (steps === 0) return undefined;
    }
    if (verb === 'ssh-session') {
      // `--profile NAME | --template HASH [--enable-password ID] -- <commands>`
      const m = takeMarker(tail);
      if (!m || (m[0] !== '--profile' && m[0] !== '--template')) return undefined;
      su.push([m[0], m[1]]);
      tail = m[2];
      const m2 = takeMarker(tail);
      if (m2 && m2[0] === '--enable-password') {
        su.push([m2[0], m2[1]]);
        tail = m2[2];
      }
      if (!tail.startsWith('-- ')) return undefined;
      tail = tail.slice(3);
    }
    return { verb, markers, dest: tok, rest: tail, scp, su };
  }
}

/**
 * The route of an ssh / scp approval string with `-J` (ADR 0038, J1): the jump hosts in order
 * and the destination, without the daemon's `~i=` / `~pw=` decorations; `undefined` without a
 * route. Display only.
 */
export function sshRoute(command: string | null | undefined): { hops: string[]; dest: string } | undefined {
  const c = (command ?? '').trim();
  const p = parseSshParts(c);
  if (!p) return undefined;
  const j = p.markers.find(([m]) => m === '-J');
  if (!j) return undefined;
  const hops = j[1].split(',').map((h) => h.split('~')[0]);
  const dest = p.dest;
  return { hops, dest };
}

/** True when an ssh / ssh-su approval string forwards the agent (`-A` marker, ADR 0038, F1). */
export function sshForwardsAgent(command: string | null | undefined): boolean {
  const p = parseSshParts((command ?? '').trim());
  return !!p && !p.scp && p.markers.some(([m]) => m === '-A');
}

/** Most `su` steps of one `ssh-su` string (mirrors `SU_CHAIN_MAX` of sesa-core). */
export const SU_CHAIN_MAX = 4;

/**
 * What an `ssh-su` approval string asks for (display only); `undefined` for other strings.
 * `suUser` is the user the command runs as (the last step); `chain` has every step in order.
 */
export function sshSuInfo(command: string | null | undefined):
  | {
      sshUser: string | null;
      host: string;
      suUser: string;
      suPassword: boolean;
      chain: { user: string; password: boolean }[];
      command: string;
    }
  | undefined {
  const c = (command ?? '').trim();
  if (!c.startsWith('ssh-su ')) return undefined;
  const p = parseSshParts(c);
  if (!p || p.su.length === 0) return undefined;
  const chain: { user: string; password: boolean }[] = [];
  for (const [m, v] of p.su) {
    if (m === '--su') chain.push({ user: v, password: false });
    else if (chain.length > 0) chain[chain.length - 1].password = true;
  }
  if (chain.length === 0) return undefined;
  const at = p.dest.lastIndexOf('@');
  return {
    sshUser: at < 0 ? null : p.dest.slice(0, at),
    host: p.dest.slice(at + 1),
    suUser: chain[chain.length - 1].user,
    suPassword: chain.some((s) => s.password),
    chain,
    command: p.rest,
  };
}

/** The steps of an su chain for the approval ("technik → root (su password from the vault) → postgres (no password) → command"); empty for a single step. */
export function suChainText(info: { sshUser: string | null; chain: { user: string; password: boolean }[] }): string {
  if (info.chain.length < 2) return '';
  const steps = info.chain.map((s) => `${s.user} (${s.password ? 'su password from the vault' : 'no password'})`);
  return [info.sshUser ?? 'ssh user', ...steps, 'command'].join(' → ');
}

/** What an `ssh-session` approval string asks for (display only, ADR 0045); `undefined` for other strings. */
export function sshSessionInfo(command: string | null | undefined):
  | {
      sshUser: string | null;
      host: string;
      profile: string | null;
      template: string | null;
      enablePassword: boolean;
      commands: string[];
    }
  | undefined {
  const c = (command ?? '').trim();
  if (!c.startsWith('ssh-session ')) return undefined;
  const p = parseSshParts(c);
  if (!p || p.su.length === 0) return undefined;
  const at = p.dest.lastIndexOf('@');
  return {
    sshUser: at < 0 ? null : p.dest.slice(0, at),
    host: p.dest.slice(at + 1),
    profile: p.su[0][0] === '--profile' ? p.su[0][1] : null,
    template: p.su[0][0] === '--template' ? p.su[0][1] : null,
    enablePassword: p.su.length > 1,
    // mirror of `split_commands` in sesa-core
    commands: p.rest.split(' ; '),
  };
}

/**
 * The lines of an agent-written session template in the daemon's context text (`template: ...`
 * lines, joined with ` | `; a template text can never hold that separator). Display only.
 */
export function sessionTemplateLines(context: string | null | undefined): string[] {
  return (context ?? '')
    .split(' | ')
    .filter((l) => l.startsWith('template: '))
    .map((l) => l.slice('template: '.length));
}

function destinationMatch(pattern: string, dest: string): boolean {
  const split = (s: string): [string | null, string] => {
    const i = s.lastIndexOf('@');
    return i < 0 ? [null, s] : [s.slice(0, i), s.slice(i + 1)];
  };
  const [pu, ph] = split(pattern);
  const [cu, ch] = split(dest);
  let userOk: boolean;
  if (pu === null && cu === null) userOk = true;
  else if (pu !== null && cu !== null) userOk = !cu.includes('@') && globMatch(pu, cu);
  else userOk = false;
  return userOk && ch !== '' && globMatch(ph, ch);
}

/**
 * Route of a `-J` marker matched hop by hop (mirror of `jump_match` in sesa-core): the same number
 * of hops; of every hop the host part (before the first `~`) is a glob that never crosses a `~`
 * or `,`, and the `~...` decoration (the hop's login) must be exactly equal.
 */
export function jumpMatch(pattern: string, value: string): boolean {
  const ph = pattern.split(',');
  const vh = value.split(',');
  if (ph.length !== vh.length) return false;
  const split = (h: string): [string, string] => {
    const i = h.indexOf('~');
    return i < 0 ? [h, ''] : [h.slice(0, i), h.slice(i)];
  };
  return ph.every((p, i) => {
    const [phost, pdeco] = split(p);
    const [vhost, vdeco] = split(vh[i]);
    return pdeco === vdeco && globMatch(phost, vhost);
  });
}

/**
 * Proxy of a `--proxy` marker (mirror of `proxy_match` in sesa-core): the scheme exactly, the
 * user information (on both sides or on neither) and `host:port` as separate globs.
 */
function proxyMatch(pattern: string, value: string): boolean {
  const split = (s: string): [string, string | null, string] | undefined => {
    const sr = splitOnce(s, '://');
    if (!sr) return undefined;
    const [scheme, rest] = [sr[0], s.slice(sr[0].length + 3)];
    const i = rest.lastIndexOf('@');
    return i < 0 ? [scheme, null, rest] : [scheme, rest.slice(0, i), rest.slice(i + 1)];
  };
  const p = split(pattern);
  const v = split(value);
  if (!p || !v) return false;
  const [pu, vu] = [p[1], v[1]];
  const userOk = pu === null ? vu === null : vu !== null && globMatch(pu, vu);
  return p[0] === v[0] && userOk && globMatch(p[2], v[2]);
}

function markerValueMatch(marker: string, pattern: string, value: string): boolean {
  if (marker === '-J') return jumpMatch(pattern, value);
  return marker === '--proxy' ? proxyMatch(pattern, value) : globMatch(pattern, value);
}

/**
 * Command pattern match as the daemon does it (mirror of `command_pattern_match` in sesa-core):
 * ssh/scp approval strings are matched token-aware, everything else is a plain glob.
 */
export function commandPatternMatch(pattern: string, command: string): boolean {
  if (!isSshCommandString(command)) return globMatch(pattern, command);
  // (not for a string that forwards the agent, F1: that needs a pattern with `-A`)
  if (pattern === 'ssh *' && command.startsWith('ssh ') && !sshForwardsAgent(command)) return true;
  if (pattern === 'ssh-su *' && command.startsWith('ssh-su ') && !sshForwardsAgent(command)) return true;
  if (pattern === 'scp-up *' && command.startsWith('scp-up ')) return true;
  if (pattern === 'scp-down *' && command.startsWith('scp-down ')) return true;
  const pp = parseSshParts(pattern);
  const cp = parseSshParts(command);
  if (!pp || !cp) return false;
  if (pp.verb !== cp.verb || pp.scp !== cp.scp || pp.markers.length !== cp.markers.length) return false;
  for (let i = 0; i < pp.markers.length; i++) {
    if (pp.markers[i][0] !== cp.markers[i][0] || !markerValueMatch(pp.markers[i][0], pp.markers[i][1], cp.markers[i][1])) return false;
  }
  if (cp.dest === '' || !destinationMatch(pp.dest, cp.dest)) return false;
  if (pp.su.length !== cp.su.length) return false;
  for (let i = 0; i < pp.su.length; i++) {
    // the template of a device session is bound by its hash: never a glob
    const same = pp.su[i][0] === '--template' ? pp.su[i][1] === cp.su[i][1] : globMatch(pp.su[i][1], cp.su[i][1]);
    if (pp.su[i][0] !== cp.su[i][0] || !same) return false;
  }
  if (pp.rest === '') return cp.rest === '';
  return globMatch(pp.rest, cp.rest);
}

/**
 * The approval is blocked until the allowed commands are chosen: a pattern is required
 * (`needsPattern`) and neither a deliberate choice was made nor a non-empty custom pattern typed.
 */
export function patternBlocked(needsPattern: boolean, touched: boolean, choice: PatternChoice, custom: string): boolean {
  if (!needsPattern || touched) return false;
  return !(choice === 'custom' && custom.trim() !== '');
}
