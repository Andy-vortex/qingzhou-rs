/** Choosing programs for the routing lists: from running programs or a typed executable name. */
import type { Routing, RoutingSuggestion, SuggestionKind } from '@proto';
import { copy } from '../copy';
import type { MenuItem } from '../../components/Menu.svelte';

export const MANUAL_ITEM = 'manual';
export const PICK_ITEM = 'pick';
const RUN_PREFIX = 'run:';

const sameExe = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/** Every program already in either list (a program cannot be both direct and on a line). */
export function listedPrograms(routing: Routing | null): string[] {
  return routing ? [...routing.direct_programs, ...routing.program_lines.map((p) => p.program)] : [];
}

/** Menu: running programs first (already listed ones disabled), then "type a name". */
/** What to do with a program chosen in the file dialog: refuse it here, or add it by name. */
export function pickedProgram(
  picked: { name: string; place: 'local' | 'windows' | 'network' },
  existing: string[],
): { ok: true; program: string } | { ok: false; error: string } {
  if (picked.place !== 'local') return { ok: false, error: copy.routing.programRefused(picked.name, picked.place) };
  return checkExeName(picked.name, existing);
}

export function programMenuItems(running: string[], existing: string[], truncated = false): MenuItem[] {
  const r = copy.routing;
  const section = truncated ? r.runningTruncated : r.runningLabel;
  const items: MenuItem[] = running.length
    ? running.map((exe, i) => ({
        id: RUN_PREFIX + exe,
        label: exe,
        disabled: existing.some((e) => sameExe(e, exe)),
        ...(i === 0 ? { section } : {}),
      }))
    : [{ id: 'none', label: r.noneRunning, disabled: true, section }];
  items.push({ id: PICK_ITEM, label: r.pickFile }, { id: MANUAL_ITEM, label: r.typeName });
  return items;
}

const GROUP_PREFIX = 'group:';
/** What each known group is called in the menu (kinds the interface does not know are left out). */
const GROUP_LABELS: Record<SuggestionKind, (n: number) => string> = { awesun: (n) => copy.routing.awesunItem(n) };

/**
 * The direct list's add menu also offers the service's known program groups (e.g. Sunflower),
 * one item each for all of its programs, before "choose a file".
 */
export function withGroups(items: MenuItem[], groups: RoutingSuggestion[]): MenuItem[] {
  const extra: MenuItem[] = groups
    .filter((g) => g.programs.length && g.kind in GROUP_LABELS)
    .map((g, i) => ({ id: GROUP_PREFIX + g.kind, label: GROUP_LABELS[g.kind](g.programs.length), ...(i === 0 ? { section: copy.routing.bundleSection } : {}) }));
  if (!extra.length) return items;
  const at = items.findIndex((i) => i.id === PICK_ITEM);
  return at < 0 ? [...items, ...extra] : [...items.slice(0, at), ...extra, ...items.slice(at)];
}

export function groupFromMenu(id: string, groups: RoutingSuggestion[]): string[] | null {
  if (!id.startsWith(GROUP_PREFIX)) return null;
  return groups.find((g) => GROUP_PREFIX + g.kind === id)?.programs ?? null;
}

/** A set of programs split into the ones to add and the ones already listed (same name rule). */
export function splitListed(set: string[], existing: string[]): { add: string[]; skipped: string[] } {
  const add: string[] = [];
  const skipped: string[] = [];
  for (const p of set) (existing.some((e) => sameExe(e, p)) ? skipped : add).push(p);
  return { add, skipped };
}

export function programFromMenu(id: string, running: string[]): string | null {
  if (!id.startsWith(RUN_PREFIX)) return null;
  const exe = id.slice(RUN_PREFIX.length);
  return running.includes(exe) ? exe : null;
}

export type ExeCheck = { ok: true; program: string } | { ok: false; error: string };

/** A typed name must be a bare file name ending in .exe (at most 128 characters), not already listed. */
export function checkExeName(input: string, existing: string[]): ExeCheck {
  const exe = input.trim();
  if (!/^[^\\/:*?"<>|\s][^\\/:*?"<>|]{0,123}\.exe$/i.test(exe)) return { ok: false, error: copy.routing.exeInvalid };
  if (existing.some((e) => sameExe(e, exe))) return { ok: false, error: copy.routing.exeDuplicate };
  return { ok: true, program: exe };
}
