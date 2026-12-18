/**
 * Every code the protocol can send has wording in copy.ts. The code lists are read from the
 * generated bindings themselves, so a code added on the Rust side fails this test until it gets
 * its wording here.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { copy } from '../src/lib/copy';

const BINDINGS = fileURLToPath(new URL('../../crates/qz-proto/bindings', import.meta.url));

/** The string literals of `export type Name = "a" | "b" | …;` in a generated binding. */
function codesOf(typeName: string): string[] {
  const text = readFileSync(join(BINDINGS, `${typeName}.ts`), 'utf8');
  const m = new RegExp(`export type ${typeName} = ([^;]+);`).exec(text);
  if (!m?.[1]) throw new Error(`no union in ${typeName}.ts`);
  const codes = [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]!);
  if (codes.length === 0) throw new Error(`${typeName} has no string codes`);
  return codes;
}

const TABLES: Array<[string, Record<string, unknown>]> = [
  ['FailureReason', copy.status.failure],
  ['FindingCode', copy.findings],
  ['ErrorCode', copy.errors.service],
  ['UnusableReason', copy.lines.unusable],
  ['SubscriptionErrorCode', copy.lines.subErrorCause],
  ['SubscriptionErrorCode', copy.lines.subErrorAdvice],
  ['RejectReason', copy.importer.reasons],
  ['ImportWarningCode', copy.importer.warnings],
  ['ImportFormat', copy.importer.formats],
  ['LineKind', copy.protocols],
];

describe('every protocol code has wording', () => {
  for (const [typeName, table] of TABLES) {
    it(typeName, () => {
      const codes = codesOf(typeName);
      const missing = codes.filter((c) => typeof table[c] !== 'string' || (table[c] as string).trim() === '');
      expect(missing, `${typeName} without wording`).toEqual([]);
      // No stale entries for codes the protocol no longer has.
      expect(Object.keys(table).filter((k) => !codes.includes(k)), `${typeName} extra entries`).toEqual([]);
    });
  }

  it('line verification modes', () => {
    const text = readFileSync(join(BINDINGS, 'LineVerifyMode.ts'), 'utf8');
    const modes = [...text.matchAll(/"type": "([a-z_]+)"/g)].map((m) => m[1]!);
    expect(modes.length).toBeGreaterThan(0);
    for (const m of modes) expect((copy.lines.verifyModes as Record<string, string>)[m], m).toBeTruthy();
  });

  it('a missing code is caught', () => {
    const table = { a: 'x' } as Record<string, unknown>;
    expect(['a', 'b'].filter((c) => typeof table[c] !== 'string')).toEqual(['b']);
  });
});
