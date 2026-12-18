import { copy } from './copy';

/** Formatting helpers. Timestamps are Unix milliseconds; local time, fixed-width digits. */

const pad = (n: number): string => String(n).padStart(2, '0');

export function clock(at: number): string {
  const d = new Date(at);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function clockShort(at: number): string {
  const d = new Date(at);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** The one date format: "12 月 16 日 10:30". */
export function dateTimeShort(at: number): string {
  const d = new Date(at);
  return copy.common.dateTime(copy.common.monthDay(d.getMonth() + 1, d.getDate()), clockShort(at));
}

export function duration(ms: number): string {
  if (ms < 0) ms = 0;
  const total = Math.floor(ms / 1000);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  return `${pad(h)}:${pad(m)}:${pad(s)}`;
}

export function sameDay(a: number, b: number): boolean {
  const x = new Date(a);
  const y = new Date(b);
  return x.getFullYear() === y.getFullYear() && x.getMonth() === y.getMonth() && x.getDate() === y.getDate();
}
