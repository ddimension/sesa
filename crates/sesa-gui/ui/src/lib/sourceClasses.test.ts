import { describe, expect, it } from 'vitest';
import rust from '../../../src/source.rs?raw';
import ts from './tauriApi.ts?raw';

// The classification of every command lives in crates/sesa-gui/src/source.rs (COMMANDS, kept in
// step with the Rust code by its own tests). The frontend's choice between `t` (targetable),
// `l` (local only) and `p` (pure) in tauriApi.ts must say the same.

const classes = new Map<string, string>();
for (const m of rust.matchAll(/\("([a-z_]+)", (Targetable|LocalOnly|Pure)\)/g)) classes.set(m[1], m[2]);
const KIND: Record<string, string> = { t: 'Targetable', l: 'LocalOnly', p: 'Pure' };

describe('command classes of the frontend', () => {
  const used = [...ts.matchAll(/this\.([tlp])<[^(]*>\('([a-z_]+)'/g)].map((m) => [m[2], KIND[m[1]]] as const);
  it('finds the commands', () => {
    expect(used.length).toBeGreaterThan(70);
    expect(classes.size).toBeGreaterThan(70);
  });
  it('uses the class the Rust side declares', () => {
    for (const [cmd, kind] of used) expect(classes.get(cmd), cmd).toBe(kind);
  });
});
