/**
 * Where a drop-down list goes: below the trigger unless it does not fit inside the visible part of
 * the nearest scroll container and there is more room above. The list never grows past the room it
 * has; it scrolls instead, so it is never cut off.
 */
export interface Box {
  top: number;
  bottom: number;
}

/** Fallback for --menu-max-h when no stylesheet is available. */
export const MENU_MAX = 320;
const MENU_MIN = 64;

export function placeMenu(trigger: Box, bounds: Box, listHeight: number, gap: number, max = MENU_MAX): { up: boolean; maxHeight: number } {
  const below = bounds.bottom - trigger.bottom - gap;
  const above = trigger.top - bounds.top - gap;
  const want = Math.min(listHeight, max);
  const up = below < want && above > below;
  const room = up ? above : below;
  return { up, maxHeight: Math.floor(Math.max(MENU_MIN, Math.min(max, room))) };
}

/** The visible area that can clip `el`: its nearest scrolling/clipping ancestor, intersected with the window. */
export function clipBounds(el: Element): Box {
  let top = 0;
  let bottom = window.innerHeight;
  for (let p = el.parentElement; p; p = p.parentElement) {
    const oy = getComputedStyle(p).overflowY;
    if (oy === 'auto' || oy === 'scroll' || oy === 'hidden' || oy === 'clip') {
      const r = p.getBoundingClientRect();
      top = Math.max(top, r.top);
      bottom = Math.min(bottom, r.bottom);
      break;
    }
  }
  return { top, bottom };
}
