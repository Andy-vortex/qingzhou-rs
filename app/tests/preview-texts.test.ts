/**
 * Text the browser preview shows in place of the service's or the shell's own words must be
 * those words exactly: read from their sources and compared.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { previewTexts } from '../src/lib/preview-texts';
import { copy } from '../src/lib/copy';

const source = (path: string) => readFileSync(new URL(`../../${path}`, import.meta.url), 'utf8');
/** Every string literal of a Rust file, with format!() placeholders such as {name} matching any text. */
function patterns(path: string): RegExp[] {
  const escape = (l: string) => l.replace(/[.*+?^${}()|[\]\\]/g, (c) => `\\${c}`);
  return [...source(path).matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => new RegExp(`^${escape(m[1]!).replace(/\\\{[a-z_]*\\\}/g, '.+')}$`));
}
/** The value of `pub const NAME: &str = "…";`. */
function constant(path: string, name: string): string {
  const m = new RegExp(`pub const ${name}: &str =\\s*"([^"]*)";`).exec(source(path));
  if (!m) throw new Error(`${name} not in ${path}`);
  return m[1]!;
}

const ENGINE = 'crates/qz-engine/src/text.rs';
const SERVICE = 'crates/qz-service/src/text.rs';
const SHELL = 'app/src-tauri/src/text.rs';

describe('preview texts are the real ones', () => {
  it('recovery bubble: the service title and the check headline', () => {
    expect(previewTexts.recoveredTitle).toBe(constant(ENGINE, 'ALERT_RECOVERED_TITLE'));
    const headline = previewTexts.recoveredText('东京 01', '203.0.113.24');
    expect(patterns(ENGINE).some((p) => p.test(headline)), headline).toBe(true);
  });

  it('tray bubble and danger buttons: the shell constants', () => {
    expect(previewTexts.trayTitle).toBe(constant(SHELL, 'TOAST_TRAY_TITLE'));
    expect(previewTexts.trayText).toBe(constant(SHELL, 'TOAST_TRAY_MESSAGE'));
    expect(previewTexts.reconnectNow).toBe(constant(SHELL, 'TOAST_RECONNECT_NOW'));
    expect(previewTexts.open).toBe(constant(SHELL, 'TOAST_OPEN'));
    expect(previewTexts.switchTo('X')).toBe(`${constant(SHELL, 'TOAST_SWITCH_TO')}“X”`);
  });

  it('the refusal the interface repeats for a chosen file is the service sentence', () => {
    for (const [place, name] of [
      ['windows', 'PLACE_WINDOWS'],
      ['network', 'PLACE_NETWORK'],
    ] as const) {
      const text = copy.routing.programRefused('x.exe', place);
      expect(text).toContain(constant(SERVICE, name));
      expect(patterns(SERVICE).some((p) => p.test(text)), text).toBe(true);
    }
  });
});
