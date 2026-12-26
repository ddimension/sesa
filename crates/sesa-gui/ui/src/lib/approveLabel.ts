// Text of the Approve button: says what the approval grants (duration and command scope).
import type { PatternChoice } from './pattern';

const PHRASE: Record<string, string> = {
  '15m': '15 minutes',
  '1h': '1 hour',
  '8h': '8 hours',
  '1d': '1 day',
  '7d': '7 days',
  '30d': '30 days',
};

/** "1 hour", "8 hours", "unlimited"; unknown values are shown as they are. */
export function durationPhrase(duration: string): string {
  return duration === 'unlimited' ? 'unlimited time' : (PHRASE[duration] ?? duration);
}

/** Short wording of the command scope; `null` when the request carries no command. */
export function scopeLabel(choice: PatternChoice, hasCommand: boolean): string | null {
  if (!hasCommand) return null;
  switch (choice) {
    case 'any':
      return 'any command';
    case 'exact':
      return 'this command';
    case 'host':
      return 'this host';
    case 'keep':
      return 'current pattern';
    case 'first':
    case 'custom':
      return 'matching commands';
  }
}

/** `Approve once`, `Approve for 1 hour · this command`, ... */
export function approveLabel(duration: string, scope: string | null): string {
  if (duration === 'once') return 'Approve once';
  return `Approve for ${durationPhrase(duration)}${scope ? ` \u00b7 ${scope}` : ''}`;
}
