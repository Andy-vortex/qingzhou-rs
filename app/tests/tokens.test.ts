import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { checkDeclaration, lintProject, lintSource, lintTokens } from '../scripts/token-lint.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const tokens = readFileSync(join(ROOT, 'src/styles/tokens.css'), 'utf8');

describe('token lint', () => {
  it('finds no literal sizes, colors, radii or timings in the project', () => {
    const problems = lintProject(ROOT);
    expect(problems.map((p) => `${p.file}:${p.line} ${p.message}`)).toEqual([]);
  });

  it('accepts token-based declarations', () => {
    expect(checkDeclaration('font-size', 'var(--fs-3)')).toBeNull();
    expect(checkDeclaration('padding', '0 var(--space-4)')).toBeNull();
    expect(checkDeclaration('margin-top', 'calc(var(--space-3) * -1)')).toBeNull();
    expect(checkDeclaration('border-radius', 'var(--radius-row)')).toBeNull();
    expect(checkDeclaration('transition', 'opacity var(--dur-mid) var(--ease-out)')).toBeNull();
    expect(checkDeclaration('box-shadow', 'inset 0 0 0 var(--space-1) var(--accent)')).toBeNull();
    expect(checkDeclaration('border', 'var(--hairline) solid var(--divider)')).toBeNull();
  });

  it('rejects literals', () => {
    expect(checkDeclaration('font-size', '13px')).not.toBeNull();
    expect(checkDeclaration('font-weight', '700')).not.toBeNull();
    expect(checkDeclaration('gap', '10px')).not.toBeNull();
    expect(checkDeclaration('border-radius', '8px')).not.toBeNull();
    expect(checkDeclaration('border-radius', 'calc(var(--radius-panel) - var(--space-1))')).not.toBeNull();
    expect(checkDeclaration('border-radius', 'var(--space-2)')).not.toBeNull();
    expect(checkDeclaration('transition', 'color 150ms ease')).not.toBeNull();
    expect(checkDeclaration('color', '#333')).not.toBeNull();
    expect(checkDeclaration('background', 'rgba(0, 0, 0, 0.1)')).not.toBeNull();
    expect(checkDeclaration('border', '2px solid var(--accent)')).not.toBeNull();
    expect(checkDeclaration('box-shadow', '0 2px 4px var(--x)')).not.toBeNull();
  });

  it('checks inline style attributes and style: directives', () => {
    expect(lintSource('<div style="margin: 3px"></div>', 'a.svelte')).toHaveLength(1);
    expect(lintSource('<div style:font-size="13px"></div>', 'a.svelte')).toHaveLength(1);
    expect(lintSource('<div style:--count={3}></div>', 'a.svelte')).toHaveLength(0);
  });

  it('keeps exactly four type sizes, two weights, six spacing steps and three radii', () => {
    expect(lintTokens(tokens)).toEqual([]);
    expect(lintTokens(tokens.replace('--fs-4: 12px', '--fs-4: 11px'))).toHaveLength(1);
  });

  it('uses only the two allowed font weights anywhere in components', () => {
    const files: string[] = [];
    const walk = (d: string) => {
      for (const n of readdirSync(d)) {
        const p = join(d, n);
        if (statSync(p).isDirectory()) walk(p);
        else if (n.endsWith('.svelte') || n.endsWith('.css')) files.push(p);
      }
    };
    walk(join(ROOT, 'src'));
    for (const f of files) {
      const text = readFileSync(f, 'utf8').replace(/@font-face\s*\{[^}]*\}/g, '');
      expect(text, f).not.toMatch(/font-weight:(?!\s*var\(--fw-(regular|strong)\))/);
    }
  });
});

/* ---------- Background glow: at most 6 L* above the base color (B.1 acceptance). ---------- */

function hexToRgb(hex: string): [number, number, number] {
  const h = hex.replace('#', '');
  return [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16)) as [number, number, number];
}

function lightness([r, g, b]: [number, number, number]): number {
  const lin = (c: number) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  const y = 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
  return y > 216 / 24389 ? 116 * Math.cbrt(y) - 16 : (24389 / 27) * y;
}

function themeBlock(theme: 'light' | 'dark'): string {
  const marker = theme === 'light' ? ':root[data-theme="light"] {' : ':root[data-theme="dark"] {';
  const start = tokens.indexOf(marker);
  return tokens.slice(start, tokens.indexOf('}', start));
}

function read(block: string, name: string): string {
  const m = new RegExp(`${name}:\\s*([^;]+);`).exec(block);
  if (!m?.[1]) throw new Error(`missing ${name}`);
  return m[1].trim();
}

function contrast(a: [number, number, number], b: [number, number, number]): number {
  const lum = ([r, g, bl]: [number, number, number]) => {
    const lin = (c: number) => {
      const s = c / 255;
      return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    };
    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(bl);
  };
  const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p) as [number, number];
  return (x + 0.05) / (y + 0.05);
}

describe('colors', () => {
  for (const theme of ['light', 'dark'] as const) {
    it(`${theme}: glows stay within 6 L* of the base`, () => {
      const block = themeBlock(theme);
      const base = hexToRgb(read(block, '--bg'));
      for (const glow of ['--glow-a', '--glow-b']) {
        const m = /rgba\((\d+),\s*(\d+),\s*(\d+),\s*([\d.]+)\)/.exec(read(block, glow))!;
        const [r, g, b, a] = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
        const mixed: [number, number, number] = [
          base[0] * (1 - a) + r * a,
          base[1] * (1 - a) + g * a,
          base[2] * (1 - a) + b * a,
        ];
        expect(Math.abs(lightness(mixed) - lightness(base)), glow).toBeLessThanOrEqual(6);
      }
    });

    it(`${theme}: filled buttons reach 4.5:1 with white text`, () => {
      const block = themeBlock(theme);
      const white: [number, number, number] = [255, 255, 255];
      expect(contrast(hexToRgb(read(block, '--primary-fill')), white)).toBeGreaterThanOrEqual(4.5);
      expect(contrast(hexToRgb(read(block, '--danger-fill')), white)).toBeGreaterThanOrEqual(4.5);
    });

    it(`${theme}: body text and status text reach 4.5:1 on the base`, () => {
      const block = themeBlock(theme);
      const base = hexToRgb(read(block, '--bg'));
      for (const name of ['--ink-1', '--ink-2', '--accent-text', '--ok-text', '--warn-text', '--danger-text']) {
        expect(contrast(hexToRgb(read(block, name)), base), name).toBeGreaterThanOrEqual(4.5);
      }
    });
  }
});
