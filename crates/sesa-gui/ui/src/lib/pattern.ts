// Command pattern helpers (glob over the whole command line: `*` any run, `?` one char).

export type PatternChoice = 'any' | 'exact' | 'host' | 'first' | 'custom' | 'keep';

/**
 * "This host" pattern of an ssh/scp approval command (mirror of `ssh_host_pattern` in
 * sesa-core): everything up to and including the host token (markers `-i`, `--password`, `-p`
 * and `user@` kept), then ` *` (ssh) or `*` after `host:` (scp-up / scp-down). `undefined` for
 * other commands, malformed strings or glob characters in the kept part.
 */
export function sshHostPattern(command: string | null | undefined): string | undefined {
  const c = (command ?? '').trim();
  const sp = c.indexOf(' ');
  if (sp < 0) return undefined;
  const verb = c.slice(0, sp);
  if (verb !== 'ssh' && verb !== 'scp-up' && verb !== 'scp-down') return undefined;
  const scp = verb !== 'ssh';
  const toks = c.slice(sp + 1).split(' ');
  const kept = [verb];
  let i = 0;
  for (;;) {
    const t = toks[i++];
    if (t === undefined) return undefined;
    if (t === '-i' || t === '--password' || t === '-p') {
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
      if (i >= toks.length) return undefined; // a command must follow the host
      target = t;
      kept.push(t);
    }
    const host = target.slice(target.lastIndexOf('@') + 1);
    if (target === '' || host === '' || target.startsWith('-')) return undefined;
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
  if (i > 0 && !/^(ssh|scp-up|scp-down) /.test(c)) out.first = `${c.slice(0, i)} *`;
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
  );
  return re.test(text);
}
