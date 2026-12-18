/**
 * The alert bubble window's link to the shell: `toast_current` returns the bubble to show, event
 * `qz:toast` pushes a new one, `toast_action(id, button)` reports a press. The bubble window has
 * no access to `qz_request`. Both inputs pass through `toShellToast`; the shapes are checked
 * against the shell's own samples in `fixtures/shell-contract/`.
 */
import type { Level } from '@proto';
import type { ShellToast, ToastButton, Unsubscribe } from '../backend/types';
import type { InvokeFn, ListenFn } from '../backend/tauri';

export const TOAST_COMMANDS = {
  current: 'toast_current',
  action: 'toast_action',
} as const;

export const TOAST_EVENT = 'qz:toast';

/** Every button `toast_action` accepts. */
export const TOAST_BUTTONS: readonly ToastButton[] = ['primary', 'secondary', 'dismiss', 'more'];

/** Every alert level a bubble can carry. */
export const TOAST_LEVELS: ReadonlySet<string> = new Set<Level>(['info', 'ok', 'warn', 'danger']);

const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const isTextOrNull = (v: unknown): v is string | null => v === null || typeof v === 'string';

/** Accepts only the agreed bubble shape; anything else reads as "no bubble". */
export function toShellToast(raw: unknown): ShellToast | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const { id, level, title, message, at, primary, secondary, auto_hide_ms, pending } = raw as Record<string, unknown>;
  if (!isCount(id) || typeof level !== 'string' || !TOAST_LEVELS.has(level)) return null;
  if (typeof title !== 'string' || typeof message !== 'string') return null;
  if (!(at === null || isCount(at)) || !(auto_hide_ms === null || isCount(auto_hide_ms))) return null;
  if (!isTextOrNull(primary) || !isTextOrNull(secondary) || !isCount(pending)) return null;
  return { id, level: level as Level, title, message, at, primary, secondary, auto_hide_ms, pending };
}

export interface ToastSource {
  current(): Promise<ShellToast | null>;
  onToast(listener: (toast: ShellToast | null) => void): Unsubscribe;
  /** Rejects when the shell refuses the press (that bubble is no longer shown, or lacks the button). */
  act(id: number, button: ToastButton): Promise<void>;
}

export function shellToastSource(invoke: InvokeFn, listen: ListenFn): ToastSource {
  return {
    async current() {
      return toShellToast(await invoke(TOAST_COMMANDS.current));
    },
    onToast(listener) {
      let stop: (() => void) | null = null;
      let cancelled = false;
      void listen<unknown>(TOAST_EVENT, (e) => listener(toShellToast(e.payload))).then((u) => {
        if (cancelled) u();
        else stop = u;
      });
      return () => {
        cancelled = true;
        stop?.();
      };
    },
    async act(id, button) {
      await invoke(TOAST_COMMANDS.action, { id, button });
    },
  };
}

export async function createShellToastSource(): Promise<ToastSource> {
  const [{ invoke }, { listen }] = await Promise.all([import('@tauri-apps/api/core'), import('@tauri-apps/api/event')]);
  return shellToastSource((cmd, args) => invoke(cmd, args), listen as ListenFn);
}
