/** Restore results → what the result page lists. Pure functions. */
import type { BackupNote } from '@proto';
import { copy } from '../copy';

/**
 * Settings named to the user in the backup lists. "Start at sign-in" belongs to each Windows
 * account now and a restore never changes it, so it is not listed (the file still carries it).
 */
export function shownSettings<K extends string>(keys: readonly K[]): K[] {
  return keys.filter((k) => k !== 'launch_at_login');
}

export type FailedRow = { kind: 'one'; text: string } | { kind: 'more'; count: number; texts: string[] };

/** "Line “X”: message", with the item named in plain words; nameless items say only what they are. */
export const failedText = (n: Pick<BackupNote, 'item' | 'name' | 'message'>): string => copy.backup.failedItem(copy.backup.itemNames[n.item] ?? n.item, n.name, n.message);

/** A restore notice: "Line “X”: sentence", or the sentence alone when it names no entry. */
export const noticeText = (n: Pick<BackupNote, 'item' | 'name' | 'message'>): string =>
  copy.backup.noticeItem(copy.backup.itemNames[n.item] ?? n.item, n.name, n.message);

/**
 * Every entry that was not written, in order. A long run of "not reached" entries shows its first
 * one and folds the rest into "N more not written", so a failure early on does not flood the page.
 */
export function failedRows(failed: BackupNote[], keep = 1, foldFrom = 3): FailedRow[] {
  const rows: FailedRow[] = [];
  let i = 0;
  while (i < failed.length) {
    const n = failed[i]!;
    if (n.reason !== 'not_reached') {
      rows.push({ kind: 'one', text: failedText(n) });
      i += 1;
      continue;
    }
    let j = i;
    while (j < failed.length && failed[j]!.reason === 'not_reached') j += 1;
    const run = failed.slice(i, j).map(failedText);
    if (run.length >= foldFrom) {
      for (const t of run.slice(0, keep)) rows.push({ kind: 'one', text: t });
      rows.push({ kind: 'more', count: run.length - keep, texts: run.slice(keep) });
    } else {
      for (const t of run) rows.push({ kind: 'one', text: t });
    }
    i = j;
  }
  return rows;
}
