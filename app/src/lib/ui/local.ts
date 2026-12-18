/**
 * Interface preferences kept on this computer only (the browser storage of the window), for
 * things that are not settings of the service, such as a hint the user closed.
 */
const KEY = 'qingzhou.ui';

interface LocalPrefs {
  /** Suggestion groups the user closed on the home page (see suggestionKey). */
  closedSuggestions: string[];
}

function read(): LocalPrefs {
  try {
    const raw = typeof localStorage === 'undefined' ? null : localStorage.getItem(KEY);
    const v = raw ? (JSON.parse(raw) as Partial<LocalPrefs>) : {};
    return { closedSuggestions: Array.isArray(v.closedSuggestions) ? v.closedSuggestions.filter((x) => typeof x === 'string') : [] };
  } catch {
    return { closedSuggestions: [] };
  }
}

function write(p: LocalPrefs): void {
  try {
    if (typeof localStorage !== 'undefined') localStorage.setItem(KEY, JSON.stringify(p));
  } catch {
    // Storage full or blocked: the hint comes back next time, nothing else breaks.
  }
}

/** One group of suggested programs, independent of order and case. */
export const suggestionKey = (programs: string[]): string => [...programs].map((p) => p.toLowerCase()).sort().join('|');

export function suggestionClosed(programs: string[]): boolean {
  return read().closedSuggestions.includes(suggestionKey(programs));
}

export function closeSuggestion(programs: string[]): void {
  const p = read();
  const key = suggestionKey(programs);
  if (!p.closedSuggestions.includes(key)) write({ ...p, closedSuggestions: [...p.closedSuggestions, key].slice(-20) });
}

/** The interface's own part of a backup: the text of one JSON object (only closed suggestions today). */
export function uiForBackup(): string {
  return JSON.stringify({ closedSuggestions: read().closedSuggestions });
}

/**
 * Takes back the interface's part of a restored backup. Only known keys are read; anything that
 * is not the expected shape is ignored without complaint.
 */
export function applyUiFromBackup(ui: string | null): boolean {
  if (!ui) return false;
  let v: unknown;
  try {
    v = JSON.parse(ui);
  } catch {
    return false;
  }
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const closed = (v as Record<string, unknown>)['closedSuggestions'];
  if (!Array.isArray(closed)) return false;
  const keys = closed.filter((x): x is string => typeof x === 'string').slice(-20);
  const p = read();
  write({ ...p, closedSuggestions: [...new Set([...p.closedSuggestions, ...keys])].slice(-20) });
  return true;
}
