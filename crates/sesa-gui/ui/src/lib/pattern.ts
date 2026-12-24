// Command pattern helpers (glob over the whole command line: `*` any run, `?` one char).

export type PatternChoice = 'any' | 'exact' | 'host' | 'first' | 'custom';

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

/** Suggestions for a command line: exact, "this host" (ssh/scp), and first word + ` *`. */
export function patternSuggestions(
  command: string | null | undefined,
): { exact?: string; host?: string; first?: string } {
  const c = (command ?? '').trim();
  if (!c) return {};
  const out: { exact?: string; host?: string; first?: string } = { exact: c };
  const host = sshHostPattern(c);
  if (host) out.host = host;
  const i = c.indexOf(' ');
  if (i > 0) out.first = `${c.slice(0, i)} *`;
  return out;
}

/** Preselected choice: a request that carries a command is limited to exactly that command. */
export function defaultChoice(command: string | null | undefined): PatternChoice {
  return (command ?? '').trim() ? 'exact' : 'any';
}

/** The pattern to send for a choice; `undefined` = any command. */
export function resolvePattern(
  choice: PatternChoice,
  command: string | null | undefined,
  custom: string,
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
