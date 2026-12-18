/**
 * Alert bubble content.
 *
 * Inside the shell the bubble shows what the shell hands out (`toast_current`): the service's
 * own alert text and the shell's buttons. In a browser preview it is built from the same status
 * view as the home page, so title, text and buttons always describe the same event; it returns
 * null when the kind does not apply to the current state.
 */
import type { LineList, StatusSnapshot } from '@proto';
import type { ShellToast } from '../backend/types';
import { previewTexts } from '../preview-texts';
import { clock } from '../format';
import { copy } from '../copy';
import type { ActionKind, StatusView } from './status';

export type ToastKind = 'danger' | 'recovered' | 'tray';
export type ToastTone = 'danger' | 'warn' | 'ok' | 'info';

export interface ToastAction {
  /** A status action id (browser preview) or `primary` / `secondary` (shell buttons). */
  id: string;
  label: string;
  kind: ActionKind;
}

export interface ToastView {
  tone: ToastTone;
  title: string;
  text: string;
  meta: string | null;
  actions: ToastAction[];
  /** Danger stays until handled; the others close by themselves. */
  sticky: boolean;
  /** Toasts waiting behind this one; 0 when none (then no row for them). */
  pending: number;
}

export function presentToast(kind: ToastKind, view: StatusView, status: StatusSnapshot, lines: LineList, pending = 0): ToastView | null {
  // The preview shows what the service and the shell write on a real machine.
  const p = previewTexts;
  switch (kind) {
    case 'danger':
      if (view.tone !== 'danger') return null;
      return {
        tone: 'danger',
        title: view.title,
        text: view.message,
        meta: view.meta,
        // The shell's two buttons, in its words: reconnect now, and switch to another line or open Qingzhou.
        actions: [
          { id: 'reconnect_now', label: p.reconnectNow, kind: 'danger' },
          view.switchTo ? { id: 'switch_to', label: p.switchTo(view.switchTo.name), kind: 'glass' } : { id: 'open', label: p.open, kind: 'glass' },
        ],
        sticky: true,
        // Only a danger toast makes others wait (the shell queues behind it).
        pending,
      };
    case 'recovered': {
      if (status.stage !== 'connected' || view.tone === 'danger') return null;
      const line = lines.lines.find((l) => l.id === status.active_line);
      if (!line) return null;
      const ip = status.verification?.exit_ip ?? '';
      return { tone: 'ok', title: p.recoveredTitle, text: p.recoveredText(line.name, ip), meta: null, actions: [], sticky: false, pending: 0 };
    }
    case 'tray':
      return { tone: 'info', title: p.trayTitle, text: p.trayText, meta: null, actions: [], sticky: false, pending: 0 };
  }
}

const SHELL_TONES: Record<ShellToast['level'], ToastTone> = { danger: 'danger', warn: 'warn', ok: 'ok', info: 'info' };

/** The shell's bubble, shown as it is. */
export function presentShellToast(t: ShellToast): ToastView {
  const tone = SHELL_TONES[t.level] ?? 'info';
  const actions: ToastAction[] = [];
  if (t.primary) actions.push({ id: 'primary', label: t.primary, kind: tone === 'danger' ? 'danger' : 'primary' });
  if (t.secondary) actions.push({ id: 'secondary', label: t.secondary, kind: 'glass' });
  return {
    tone,
    title: t.title,
    text: t.message,
    // Danger also says the work goes on (as the old bubble did); the others show the time only.
    meta: t.at !== null ? (tone === 'danger' ? copy.toast.dangerMeta(clock(t.at)) : clock(t.at)) : null,
    actions,
    sticky: t.auto_hide_ms === null,
    pending: t.pending,
  };
}

/**
 * The bubble window the shell makes for a toast, in CSS pixels: 392 wide; 136 tall, 180 with
 * buttons, 24 more with a time row, 28 more with the waiting-toasts row. The card inside is this minus --toast-margin on every side
 * (tests/toast-layout.test.ts checks that the card's own layout fits these numbers).
 */
export const TOAST_WINDOW = { width: 392, height: 136, buttons: 44, timeRow: 24, pendingRow: 28 } as const;

export function toastWindowSize(t: Pick<ToastView, 'actions' | 'meta'> & { pending?: number }): { width: number; height: number } {
  const w = TOAST_WINDOW;
  return {
    width: w.width,
    height: w.height + (t.actions.length ? w.buttons : 0) + (t.meta ? w.timeRow : 0) + ((t.pending ?? 0) > 0 ? w.pendingRow : 0),
  };
}
