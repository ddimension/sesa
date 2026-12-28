// Command pattern helpers (glob over the whole command line: `*` any run, `?` one char).

export type PatternChoice = 'any' | 'exact' | 'host' | 'first' | 'custom' | 'keep';

/**
 * "This host" pattern of an ssh/scp approval command (mirror of `ssh_host_pattern` in
 * sesa-core): everything up to and including the host token (markers `-A`, `--shell`, `-i`, `--password`, `-J`, `-p`
 * and `user@` kept; for `ssh-su` also `--su USER [--su-password ID]`), then ` *` (ssh, ssh-su) or
 * `*` after `host:` (scp-up / scp-down). `undefined` for other commands, malformed strings or
 * glob characters in the kept part.
 */
export function sshHostPattern(command: string | null | undefined): string | undefined {
  const c = (command ?? '').trim();
  const sp = c.indexOf(' ');
  if (sp < 0) return undefined;
  const verb = c.slice(0, sp);
  if (verb !== 'ssh' && verb !== 'ssh-su' && verb !== 'scp-up' && verb !== 'scp-down') return undefined;
  const scp = verb === 'scp-up' || verb === 'scp-down';
  const toks = c.slice(sp + 1).split(' ');
  const kept = [verb];
  const suTail: string[] = [];
  let i = 0;
  for (;;) {
    const t = toks[i++];
    if (t === undefined) return undefined;
    if (t === '-A' && !scp) {
      kept.push(t);
      continue;
    }
    if (t === '--shell' || t === '-i' || t === '--password' || t === '-J' || t === '-p') {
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
        // the su user binds too: `--su USER [--su-password ID]`
        if (toks[i++] !== '--su') return undefined;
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
  if (/[*?]/.test(head)) return undefined;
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
  if (/[*?]/.test(c)) return 'contains wildcard characters (* or ?)';
  if (/[\r\n]/.test(c)) return 'has several lines';
  if (new TextEncoder().encode(c).length > MAX_PATTERN_BYTES) return `is longer than ${MAX_PATTERN_BYTES} bytes`;
  return null;
}

/** Short visible note when "Exactly" is not offered; `null` when it is offered (or no command). */
export function exactNote(command: string | null | undefined): string | null {
  const why = exactIssue(command);
  return why ? `This command ${why}: approve once or give a pattern.` : null;
}

/** Suggestions for a command line: exact, "this host" (ssh/scp), and first word + ` *`. */
export function patternSuggestions(
  command: string | null | undefined,
): { exact?: string; host?: string; first?: string } {
  const c = (command ?? '').trim();
  if (!c) return {};
  const out: { exact?: string; host?: string; first?: string } = {};
  if (exactIssue(c) === null) out.exact = c;
  const host = sshHostPattern(c);
  if (host) out.host = host;
  const i = c.indexOf(' ');
  // `ssh *` / `scp-up *` / `scp-down *` would cover every host, key, login and command
  if (i > 0 && !/^(ssh|ssh-su|scp-up|scp-down) /.test(c)) out.first = `${c.slice(0, i)} *`;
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

/** True for ssh/scp approval strings (`ssh `, `ssh-su `, `scp-up `, `scp-down `); mirror of `is_ssh_command_string`. */
export function isSshCommandString(command: string | null | undefined): boolean {
  const c = command ?? '';
  return c.startsWith('ssh ') || c.startsWith('ssh-su ') || c.startsWith('scp-up ') || c.startsWith('scp-down ');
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
  if (verb !== 'ssh' && verb !== 'ssh-su' && verb !== 'scp-up' && verb !== 'scp-down') return undefined;
  const scp = verb === 'scp-up' || verb === 'scp-down';
  const markers: [string, string][] = [];
  for (;;) {
    const tr = splitOnce(rest, ' ');
    const tok = tr ? tr[0] : rest;
    const after = tr ? tr[1] : '';
    // `-A`: agent forwarding (F1), a marker without a value
    if (tok === '-A' && !scp) {
      markers.push([tok, '']);
      rest = after;
      continue;
    }
    if (tok === '--shell' || tok === '-i' || tok === '--password' || tok === '-J' || tok === '-p') {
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
      const m = takeMarker(tail);
      if (!m || m[0] !== '--su') return undefined;
      su.push([m[0], m[1]]);
      tail = m[2];
      const m2 = takeMarker(tail);
      if (m2 && m2[0] === '--su-password') {
        su.push([m2[0], m2[1]]);
        tail = m2[2];
      }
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

/** What an `ssh-su` approval string asks for (display only); `undefined` for other strings. */
export function sshSuInfo(
  command: string | null | undefined,
): { sshUser: string | null; host: string; suUser: string; suPassword: boolean; command: string } | undefined {
  const c = (command ?? '').trim();
  if (!c.startsWith('ssh-su ')) return undefined;
  const p = parseSshParts(c);
  if (!p || p.su.length === 0) return undefined;
  const at = p.dest.lastIndexOf('@');
  return {
    sshUser: at < 0 ? null : p.dest.slice(0, at),
    host: p.dest.slice(at + 1),
    suUser: p.su[0][1],
    suPassword: p.su.length > 1,
    command: p.rest,
  };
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

function markerValueMatch(marker: string, pattern: string, value: string): boolean {
  return marker === '-J' ? jumpMatch(pattern, value) : globMatch(pattern, value);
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
    if (pp.su[i][0] !== cp.su[i][0] || !globMatch(pp.su[i][1], cp.su[i][1])) return false;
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
