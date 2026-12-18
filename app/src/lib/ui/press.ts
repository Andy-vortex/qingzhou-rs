/**
 * Immediate press feedback. Marks the element as pressed on pointerdown (not on click) and on
 * Space/Enter keydown, and releases on pointerup/cancel/leave or keyup. The visual part
 * (scale 0.97, darker overlay) lives in base.css under `.pressable[data-pressed]`.
 */
import type { Attachment } from 'svelte/attachments';

function disabled(el: HTMLElement): boolean {
  return el.matches(':disabled, [aria-disabled="true"]');
}

export const press: Attachment<HTMLElement> = (el) => {
  el.classList.add('pressable');
  const on = () => {
    if (!disabled(el)) el.setAttribute('data-pressed', '');
  };
  const off = () => el.removeAttribute('data-pressed');
  const down = (e: PointerEvent) => {
    if (e.button !== 0) return;
    on();
  };
  const keydown = (e: KeyboardEvent) => {
    if ((e.key === ' ' || e.key === 'Enter') && e.target === el && !e.repeat) on();
  };
  const keyup = (e: KeyboardEvent) => {
    if (e.key === ' ' || e.key === 'Enter') off();
  };
  el.addEventListener('pointerdown', down);
  el.addEventListener('pointerup', off);
  el.addEventListener('pointercancel', off);
  el.addEventListener('pointerleave', off);
  el.addEventListener('keydown', keydown);
  el.addEventListener('keyup', keyup);
  el.addEventListener('blur', off);
  return () => {
    el.removeEventListener('pointerdown', down);
    el.removeEventListener('pointerup', off);
    el.removeEventListener('pointercancel', off);
    el.removeEventListener('pointerleave', off);
    el.removeEventListener('keydown', keydown);
    el.removeEventListener('keyup', keyup);
    el.removeEventListener('blur', off);
    el.classList.remove('pressable');
  };
};

/** Same feedback for whole rows: a gentler 0.99 scale. */
export const pressRow: Attachment<HTMLElement> = (el) => {
  el.classList.add('row-press');
  const cleanup = press(el);
  return () => {
    if (typeof cleanup === 'function') cleanup();
    el.classList.remove('row-press');
  };
};
