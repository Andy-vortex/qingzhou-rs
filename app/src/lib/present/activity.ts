/** Activity record and core log → rows. Messages and reasons are the service's own text. */
import type { ActivityEntry, ActivityKind, CoreLogLine, LineList } from '@proto';
import { copy } from '../copy';
import { clock, sameDay } from '../format';

export type EventFilter = 'all' | 'switch' | 'check' | 'alert';
export type LogFilter = 'all' | 'line' | 'direct' | 'error';

/** Filters map to activity kinds; the service does the filtering (`list_activity.kinds`). */
export const FILTER_KINDS: Record<EventFilter, ActivityKind[]> = {
  all: [],
  switch: ['connected', 'connect_failed', 'disconnected', 'line_selected', 'line_switched', 'switch_fallback', 'reconnected'],
  check: ['check_passed', 'check_warning', 'check_failed', 'self_healed', 'self_heal_failed', 'network_changed'],
  alert: ['alert', 'core_stopped', 'connect_failed', 'check_failed', 'self_heal_failed', 'ports_exhausted', 'restore_interrupted'],
};

export function matchesFilter(e: ActivityEntry, filter: EventFilter): boolean {
  const kinds = FILTER_KINDS[filter];
  return kinds.length === 0 || kinds.includes(e.kind);
}

/** Adds entries (from a page or an event) without duplicates, newest first. */
export function mergeEntries(current: ActivityEntry[], incoming: ActivityEntry[]): ActivityEntry[] {
  const bySeq = new Map(current.map((e) => [e.seq, e]));
  for (const e of incoming) bySeq.set(e.seq, e);
  return [...bySeq.values()].sort((a, b) => b.seq - a.seq);
}

export type EventRow =
  | { type: 'day'; key: string; text: string }
  | { type: 'event'; key: string; time: string; text: string; level: ActivityEntry['level']; kind: ActivityKind };

/** Newest first, with a day header whenever the date changes. */
export function eventRows(entries: ActivityEntry[], now: number): EventRow[] {
  const rows: EventRow[] = [];
  let lastDay: number | null = null;
  const yesterday = now - 86_400_000;
  for (const e of [...entries].sort((a, b) => b.seq - a.seq)) {
    if (lastDay === null || !sameDay(lastDay, e.at)) {
      lastDay = e.at;
      const d = new Date(e.at);
      const date = copy.common.monthDay(d.getMonth() + 1, d.getDate());
      const text = sameDay(e.at, now) ? copy.activity.today(date) : sameDay(e.at, yesterday) ? copy.activity.yesterday(date) : date;
      rows.push({ type: 'day', key: `day-${e.seq}`, text });
    }
    rows.push({ type: 'event', key: String(e.seq), time: clock(e.at), text: e.message, level: e.level, kind: e.kind });
  }
  return rows;
}

export interface LogRow {
  key: string;
  time: string;
  route: 'line' | 'direct' | 'error' | 'system';
  label: string;
  target: string;
  reason: string;
  error: string | null;
}

export function matchesLog(l: CoreLogLine, filter: LogFilter, search: string): boolean {
  const route = l.connection?.route ?? 'system';
  if (filter !== 'all' && route !== filter) return false;
  const q = search.trim().toLowerCase();
  return !q || (l.connection?.target ?? l.text).toLowerCase().includes(q);
}

/** Newest first. Lines without a connection are plain log lines, shown with their text. */
export function logRows(entries: CoreLogLine[], lines: LineList, filter: LogFilter, search: string): LogRow[] {
  const name = (id: string | null) => (id ? (lines.lines.find((l) => l.id === id)?.name ?? copy.common.dash) : copy.common.dash);
  return [...entries]
    .sort((a, b) => b.seq - a.seq)
    .filter((l) => matchesLog(l, filter, search))
    .map((l) => {
      const c = l.connection;
      const route = c?.route ?? 'system';
      return {
        key: String(l.seq),
        time: l.at !== null ? clock(l.at) : copy.common.dash,
        route,
        label:
          route === 'direct' ? copy.activity.direct : route === 'system' ? copy.activity.system : route === 'error' ? copy.activity.error : name(c?.line_id ?? null),
        target: c ? c.target : l.text,
        reason: c?.reason ?? '',
        error: c?.error ?? null,
      };
    });
}

/** Keeps the newest `max` lines, merging by sequence number. */
export function mergeLog(current: CoreLogLine[], incoming: CoreLogLine[], max = 120): CoreLogLine[] {
  const bySeq = new Map(current.map((l) => [l.seq, l]));
  for (const l of incoming) bySeq.set(l.seq, l);
  return [...bySeq.values()].sort((a, b) => a.seq - b.seq).slice(-max);
}

export function errorCount(entries: CoreLogLine[]): number {
  return entries.filter((l) => l.connection?.route === 'error').length;
}
