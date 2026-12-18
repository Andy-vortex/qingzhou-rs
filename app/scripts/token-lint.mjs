// Design-token lint. Every size, color, radius, duration and curve outside src/styles/tokens.css
// must come from a token (CSS custom property). Also checks that tokens.css itself only defines
// the four type sizes, two weights, six spacing steps and three radii.
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const TOKENS_FILE = join('src', 'styles', 'tokens.css');

const TYPE_PROPS = {
  'font-size': /^var\(--fs-[1-4]\)$/,
  'line-height': /^var\(--lh-[1-4]\)$/,
  'font-weight': /^var\(--fw-(regular|strong)\)$/,
  'font-family': /^var\(--font-(ui|mono)\)$/,
};

const SPACING_PROPS = /^(margin|padding)(-(top|right|bottom|left|inline|block)(-(start|end))?)?$|^(gap|row-gap|column-gap)$/;
const RADIUS_PROPS = /^border(-(top|bottom)-(left|right))?-radius$|^border-(start|end)-(start|end)-radius$/;
const MOTION_PROPS = /^(transition|animation)(-(duration|delay|timing-function))?$/;
const COLOR_PROPS = /^(color|background|background-color|border|border-(top|right|bottom|left)|border-color|outline|outline-color|fill|stroke|caret-color|accent-color|text-decoration-color|box-shadow)$/;
/** Sizes, column widths and offsets: fixed lengths must be tokens (%, fr and viewport units are fine). */
const SIZE_PROPS = /^(min-|max-)?(width|height|inline-size|block-size)$|^flex-basis$|^grid-template-(columns|rows)$|^grid-auto-(columns|rows)$|^(top|right|bottom|left|inset)$/;
const STROKE_PROPS = /^(border|border-(top|right|bottom|left)|border-width|outline|outline-width|outline-offset)$/;

const LITERAL_COLOR = /#[0-9a-f]{3,8}\b|\b(rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\(|\b(white|black|red|green|blue|gray|grey|orange|yellow|purple|pink)\b/i;
const LENGTH = /(^|[\s(,*/+-])-?\d*\.?\d+(px|rem|em|%|vh|vw|vmin|vmax|ch|ex|pt)\b/i;
const FIXED_LENGTH = /(^|[\s(,*/+-])-?\d*\.?\d+(px|rem|em|ch|ex|pt)\b/i;
const TIME = /(^|[\s(,])-?\d*\.?\d+(ms|s)\b/i;
const NAMED_EASING = /\b(ease|ease-in|ease-out|ease-in-out|cubic-bezier\(|steps\()/i;

/** Remove var(...) calls, including nested ones, so only literal parts remain. */
export function stripVars(value) {
  let out = value;
  let prev;
  do {
    prev = out;
    out = out.replace(/var\(--[a-z0-9-]+(?:,[^()]*)?\)/gi, ' ');
  } while (out !== prev);
  return out;
}

function hasLiteralLength(value) {
  return LENGTH.test(stripVars(value));
}

export function checkDeclaration(prop, rawValue) {
  const prop0 = prop.trim().toLowerCase();
  const value = rawValue.replace(/!important/i, '').trim();
  if (prop0.startsWith('--')) return null; // custom properties are allowed to compose tokens
  if (/^(inherit|initial|unset|revert)$/i.test(value)) return null;

  if (prop0 in TYPE_PROPS) {
    return TYPE_PROPS[prop0].test(value) ? null : `${prop0} must use a type token (got "${value}")`;
  }
  if (prop0 === 'font') return `use font-size / line-height / font-weight tokens instead of the "font" shorthand`;

  if (SPACING_PROPS.test(prop0) && hasLiteralLength(value)) return `${prop0} must use spacing tokens (got "${value}")`;
  if (RADIUS_PROPS.test(prop0) && !/^(0|inherit|var\(--radius-(control|panel|pill|row)\))$/.test(value)) {
    return `${prop0} must be one radius token: --radius-control, --radius-panel, --radius-pill or --radius-row (got "${value}")`;
  }

  if (MOTION_PROPS.test(prop0)) {
    const lit = stripVars(value);
    if (TIME.test(lit)) return `${prop0} must use duration tokens (got "${value}")`;
    if (NAMED_EASING.test(lit)) return `${prop0} must use easing tokens (got "${value}")`;
  }

  if (SIZE_PROPS.test(prop0) && FIXED_LENGTH.test(stripVars(value))) return `${prop0} must use size tokens (got "${value}")`;

  if (STROKE_PROPS.test(prop0) && hasLiteralLength(value)) return `${prop0} width must use --hairline / --focus-* tokens (got "${value}")`;

  if (prop0 === 'box-shadow' && value !== 'none') {
    const lit = stripVars(value);
    if (/\d*\.?\d+(px|rem|em)/.test(lit)) return `box-shadow must use shadow tokens (got "${value}")`;
  }

  if (COLOR_PROPS.test(prop0) && LITERAL_COLOR.test(stripVars(value))) return `${prop0} must use color tokens (got "${value}")`;

  if (prop0 === 'opacity' && !/^(0|1)$/.test(value) && !/^var\(--[a-z0-9-]+\)$/.test(value)) {
    return `opacity must be 0, 1 or a token (got "${value}")`;
  }
  return null;
}

/** Strip comments and at-rule preludes, return [prop, value, index] for each declaration. */
export function declarations(css) {
  const blank = (m) => m.replace(/[^\n]/g, ' ');
  // Comments and @font-face descriptors (weight/style of a font file) are not styling declarations.
  const clean = css.replace(/\/\*[\s\S]*?\*\//g, blank).replace(/@font-face\s*\{[^}]*\}/g, blank);
  const out = [];
  const re = /([a-zA-Z-]+)\s*:\s*([^;{}]+?)\s*(?=;|\})/g;
  let m;
  while ((m = re.exec(clean))) {
    // Skip selector fragments such as "a:hover" that happen to precede a block.
    const after = clean.slice(re.lastIndex).trimStart();
    if (after.startsWith('{')) continue;
    out.push([m[1], m[2], m.index]);
  }
  return out;
}

function lineOf(text, index) {
  return text.slice(0, index).split('\n').length;
}

/** CSS chunks inside a .svelte file: <style> blocks and style="…" attributes, with offsets. */
export function cssChunks(source, file) {
  if (!file.endsWith('.svelte')) return [{ css: source, offset: 0 }];
  const chunks = [];
  const styleRe = /<style[^>]*>([\s\S]*?)<\/style>/g;
  let m;
  while ((m = styleRe.exec(source))) chunks.push({ css: m[1], offset: m.index + m[0].indexOf(m[1]) });
  const attrRe = /\sstyle="([^"]*)"/g;
  while ((m = attrRe.exec(source))) chunks.push({ css: `${m[1]};`, offset: m.index });
  return chunks;
}

export function lintSource(source, file) {
  const problems = [];
  for (const chunk of cssChunks(source, file)) {
    for (const [prop, value, index] of declarations(chunk.css)) {
      const msg = checkDeclaration(prop, value);
      if (msg) problems.push({ file, line: lineOf(source, chunk.offset + index), message: msg });
    }
  }
  if (file.endsWith('.svelte')) {
    const directive = /\sstyle:([a-z][a-z-]*)=/g;
    let m;
    while ((m = directive.exec(source))) {
      problems.push({ file, line: lineOf(source, m.index), message: `style:${m[1]} directive bypasses tokens; use a class or a custom property` });
    }
  }
  return problems;
}

function readTokens(css) {
  const map = new Map();
  const re = /(--[a-z0-9-]+)\s*:\s*([^;]+);/g;
  let m;
  while ((m = re.exec(css))) if (!map.has(m[1])) map.set(m[1], m[2].trim());
  return map;
}

/** tokens.css may only define the allowed scales. */
export function lintTokens(css) {
  const problems = [];
  const t = readTokens(css);
  const pick = (prefix) => [...t.entries()].filter(([k]) => k.startsWith(prefix)).map(([, v]) => v);
  const expect = (label, got, want) => {
    const a = [...got].sort().join(',');
    const b = [...want].sort().join(',');
    if (a !== b) problems.push({ file: TOKENS_FILE, line: 1, message: `${label}: expected {${b}}, found {${a}}` });
  };
  expect('font sizes', pick('--fs-'), ['24px', '16px', '14px', '12px']);
  expect('line heights', pick('--lh-'), ['32px', '24px', '22px', '18px']);
  expect('font weights', pick('--fw-'), ['400', '600']);
  expect('spacing', pick('--space-'), ['4px', '8px', '12px', '16px', '24px', '32px']);
  expect('radii', pick('--radius-'), ['6px', '12px', '999px', 'calc(var(--radius-panel) - var(--space-1))']);
  return problems;
}

function walk(dir, files = []) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, files);
    else if (/\.(svelte|css)$/.test(name)) files.push(p);
  }
  return files;
}

export function lintProject(root) {
  const problems = [];
  const tokensPath = join(root, TOKENS_FILE);
  problems.push(...lintTokens(readFileSync(tokensPath, 'utf8')));
  for (const abs of walk(join(root, 'src'))) {
    const rel = relative(root, abs);
    if (rel === TOKENS_FILE || rel.split(sep).join('/') === 'src/styles/tokens.css') continue;
    problems.push(...lintSource(readFileSync(abs, 'utf8'), rel.split(sep).join('/')));
  }
  return problems;
}
