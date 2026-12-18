/**
 * Motion helpers that read the timing tokens from CSS, so script-driven transitions use the same
 * durations and curves as stylesheets (including the reduced-motion overrides).
 */
import type { TransitionConfig } from 'svelte/transition';

export function cssVar(name: string, el: Element = document.documentElement): string {
  return getComputedStyle(el).getPropertyValue(name).trim();
}

/** Parses "200ms" / "0.2s" / "8px" into a number (ms or px). */
export function parseUnit(value: string): number {
  const n = parseFloat(value);
  if (Number.isNaN(n)) return 0;
  return value.endsWith('ms') ? n : value.endsWith('s') ? n * 1000 : n;
}

export function tokenMs(name: string): number {
  return typeof document === 'undefined' ? 0 : parseUnit(cssVar(name));
}

/** Cubic bezier easing, same definition as CSS cubic-bezier(). */
export function cubicBezier(x1: number, y1: number, x2: number, y2: number): (t: number) => number {
  const cx = 3 * x1;
  const bx = 3 * (x2 - x1) - cx;
  const ax = 1 - cx - bx;
  const cy = 3 * y1;
  const by = 3 * (y2 - y1) - cy;
  const ay = 1 - cy - by;
  const sx = (t: number) => ((ax * t + bx) * t + cx) * t;
  const sy = (t: number) => ((ay * t + by) * t + cy) * t;
  const dx = (t: number) => (3 * ax * t + 2 * bx) * t + cx;
  const solve = (x: number): number => {
    let t = x;
    for (let i = 0; i < 8; i++) {
      const err = sx(t) - x;
      if (Math.abs(err) < 1e-6) return t;
      const d = dx(t);
      if (Math.abs(d) < 1e-6) break;
      t -= err / d;
    }
    let lo = 0;
    let hi = 1;
    t = x;
    while (lo < hi) {
      const v = sx(t);
      if (Math.abs(v - x) < 1e-6) return t;
      if (x > v) lo = t;
      else hi = t;
      t = (lo + hi) / 2;
      if (hi - lo < 1e-6) break;
    }
    return t;
  };
  return (t: number) => (t <= 0 ? 0 : t >= 1 ? 1 : sy(solve(t)));
}

/** Reads a cubic-bezier() curve token; falls back when there is no document (tests, SSR). */
export function tokenEase(name: string, fallback: [number, number, number, number]): (t: number) => number {
  const raw = typeof document === 'undefined' ? '' : cssVar(name);
  const m = /cubic-bezier\(([^)]+)\)/.exec(raw);
  const n = m?.[1]?.split(',').map((x) => Number(x.trim())) ?? [];
  const [a, b, c, d] = n.length === 4 && n.every((x) => Number.isFinite(x)) ? n : fallback;
  return cubicBezier(a!, b!, c!, d!);
}

const OUT: [number, number, number, number] = [0.2, 0, 0, 1];
const EXIT: [number, number, number, number] = [0.4, 0, 1, 1];
/** The two curves, read once per transition so reduced-motion and theme overrides apply. */
const easeOut = (): ((t: number) => number) => tokenEase('--ease-out', OUT);
const easeExit = (): ((t: number) => number) => tokenEase('--ease-exit', EXIT);

/** Plain fade used for cross-fading text that changes in place. */
export function fadeIn(_node: Element, params: { duration?: string } = {}): TransitionConfig {
  return { duration: tokenMs(params.duration ?? '--dur-mid'), easing: easeOut(), css: (t) => `opacity: ${t};` };
}

export function fadeOut(_node: Element, params: { duration?: string } = {}): TransitionConfig {
  return { duration: tokenMs(params.duration ?? '--dur-exit'), easing: easeExit(), css: (t) => `opacity: ${t};` };
}

/**
 * Fade-through for text that changes in place: the old text fades out in the first half, the new
 * text fades in during the second half, so the two never show at the same time. Total = `totalMs`.
 */
export function fadeThrough(totalMs: number): { out: { delay: number; duration: number }; in: { delay: number; duration: number } } {
  const half = Math.max(0, totalMs) / 2;
  return { out: { delay: 0, duration: half }, in: { delay: half, duration: half } };
}

export function swapOut(_node: Element): TransitionConfig {
  const { out } = fadeThrough(tokenMs('--dur-mid'));
  return { ...out, easing: easeExit(), css: (t) => `opacity: ${t};` };
}

export function swapIn(_node: Element): TransitionConfig {
  const { in: enter } = fadeThrough(tokenMs('--dur-mid'));
  return { ...enter, easing: easeOut(), css: (t) => `opacity: ${t};` };
}

/**
 * Exit for blocks that leave the flow (strips, banners, inline editors): height, vertical padding
 * and opacity go to zero together, so whatever is below slides up instead of jumping.
 * Entry is the CSS class .expand (see base.css), which always completes.
 */
export function collapse(node: Element): TransitionConfig {
  const el = node as HTMLElement;
  const cs = getComputedStyle(el);
  const h = el.offsetHeight;
  const pt = parseFloat(cs.paddingTop) || 0;
  const pb = parseFloat(cs.paddingBottom) || 0;
    return {
    duration: tokenMs('--dur-exit'),
    easing: easeExit(),
    css: (t) =>
      `overflow: clip; overflow-clip-margin: var(--focus-room); height: ${t * h}px; padding-top: ${t * pt}px; padding-bottom: ${t * pb}px; opacity: ${t};`,
  };
}
