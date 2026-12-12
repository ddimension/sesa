// Command pattern helpers (glob over the whole command line: `*` any run, `?` one char).

export type PatternChoice = 'any' | 'exact' | 'first' | 'custom';

/** Suggestions for a command line: exact, and first word + ` *`. */
export function patternSuggestions(command: string | null | undefined): { exact?: string; first?: string } {
  const c = (command ?? '').trim();
  if (!c) return {};
  const out: { exact?: string; first?: string } = { exact: c };
  const i = c.indexOf(' ');
  if (i > 0) out.first = `${c.slice(0, i)} *`;
  return out;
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
