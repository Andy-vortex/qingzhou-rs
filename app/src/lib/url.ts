/**
 * URL parameters for previews and acceptance screenshots, e.g.
 *   ?page=home&state=warn-dns&theme=dark
 *   ?view=toast&kind=danger
 *   ?frame=min&motion=reduce&freeze=1
 */
import { isScenarioId, type ScenarioId } from './backend/scenario-ids';
import { isPage, type PageId } from './state/app.svelte';
import type { Theme as ThemePreference } from '@proto';

export type ViewId = 'main' | 'toast';
import type { ToastKind } from './present/toast';
export type { ToastKind };
export type FrameId = 'default' | 'min' | 'compact' | 'wide';

export interface UrlOptions {
  view: ViewId;
  page: PageId | null;
  scenario: ScenarioId | null;
  theme: ThemePreference | null;
  toast: ToastKind;
  /** Preview aid for the danger toast: toasts waiting behind it (?pending=2). */
  toastPending: number;
  frame: FrameId | null;
  reduceMotion: boolean;
  reduceTransparency: boolean;
  freeze: boolean;
  dev: boolean;
  /** Preview aid: open the last line's menu on the lines page (?menu=last). */
  openLastMenu: boolean;
}

/** Window sizes: default 976×680, minimum 776×600, a compact width under the 860 breakpoint, and wide. */
export const FRAMES: Record<FrameId, { width: number; height: number }> = {
  default: { width: 976, height: 680 },
  min: { width: 776, height: 600 },
  compact: { width: 840, height: 640 },
  wide: { width: 1280, height: 800 },
};

export function parseUrl(search: string): UrlOptions {
  const p = new URLSearchParams(search);
  const view = p.get('view');
  const theme = p.get('theme');
  const toast = p.get('kind');
  const frame = p.get('frame');
  const state = p.get('state');
  const page = p.get('page');
  return {
    view: view === 'toast' ? view : 'main',
    page: isPage(page) ? page : null,
    scenario: isScenarioId(state) ? state : null,
    theme: theme === 'light' || theme === 'dark' || theme === 'system' ? theme : null,
    toast: toast === 'recovered' || toast === 'tray' ? toast : 'danger',
    toastPending: /^[1-9]\d{0,2}$/.test(p.get('pending') ?? '') ? Number(p.get('pending')) : 0,
    frame: frame && frame in FRAMES ? (frame as FrameId) : null,
    reduceMotion: p.get('motion') === 'reduce',
    reduceTransparency: p.get('transparency') === 'reduce',
    freeze: p.get('freeze') === '1',
    dev: p.get('dev') === '1',
    openLastMenu: p.get('menu') === 'last',
  };
}
