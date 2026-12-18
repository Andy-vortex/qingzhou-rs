/** Line list → rows for the home page and the lines page. Pure functions. */
import type { LineList, LineSummary, LineVerifyMode, Routing, StatusSnapshot, SubscriptionErrorCode, SubscriptionSummary } from '@proto';
import { copy } from '../copy';
import { dateTimeShort } from '../format';

const TRANSPORTS: Record<string, string> = { reality: 'Reality', ws: 'WebSocket', grpc: 'gRPC', h2: 'HTTP/2' };

export function lineDescriptor(line: LineSummary): string {
  const proto = copy.protocols[line.kind] ?? line.kind;
  const transport = line.transport ? (TRANSPORTS[line.transport] ?? line.transport) : null;
  return copy.lines.descriptor(proto, transport);
}

/** What the exit IP is checked against: fixed addresses, a followed domain, or the remembered exit. */
export function expectedExit(line: LineSummary): string | null {
  const v = line.verification;
  const l = copy.lines;
  switch (v.mode.type) {
    case 'fixed':
      return v.mode.exits.length ? l.expectFixed(v.mode.exits.join(copy.common.listSeparator)) : null;
    case 'follow_domain':
      return l.expectDomain(v.mode.domain, v.remembered_exit);
    case 'learn':
      return v.remembered_exit ? l.expectLearned(v.remembered_exit) : null;
  }
}

/** Second line of a line row: "server · expected exit". */
export function lineSecondary(line: LineSummary): string {
  return copy.lines.serverAndExpected(line.server, expectedExit(line));
}

/** Time and result of the latest exit check through this line. */
export function lastCheckText(line: LineSummary): string {
  const c = line.last_check;
  if (!c) return copy.lines.lastCheckNone;
  return copy.lines.lastCheck(dateTimeShort(c.at), copy.lines.lastCheckResults[c.verdict]);
}

/** Hover text for a row: name, protocol, server and expected exit, last check. */
export function lineTitle(line: LineSummary): string {
  return copy.lines.rowTitle(line.name, lineDescriptor(line), lineSecondary(line), lastCheckText(line));
}

/** Why the line cannot be used, or null. */
export function lineProblem(line: LineSummary): string | null {
  if (line.usable) return null;
  return line.unusable_reason ? copy.lines.unusable[line.unusable_reason] : copy.lines.unusable.invalid_parameters;
}

/**
 * A line the service will not delete now: the one carrying traffic, or the chosen one while a
 * connection runs or is being set up (the service's check_removable).
 */
export function lineInUse(st: StatusSnapshot | null, ids: string[]): boolean {
  if (!st) return false;
  const idle = st.stage === 'idle' || st.stage === 'failed';
  return ids.some((id) => st.active_line === id || (!idle && st.selected_line === id));
}

/** Programs told to use this line (the service drops them from the routing when the line is deleted). */
export function programsOnLines(routing: Routing | null, lineIds: string[]): string[] {
  return routing ? routing.program_lines.filter((p) => lineIds.includes(p.line_id)).map((p) => p.program) : [];
}

/**
 * Lines shown on the home page, at most `max`, in the user's order: first the selected and the
 * active line, then starred ones, then the rest of the list fills up the room. So with `max`
 * lines or fewer the home page shows them all, starred or not (lines carried over from the old
 * version have no stars). Selection never reorders the list.
 */
export function homeLines(list: LineList, status: StatusSnapshot | null, max = 5): LineSummary[] {
  const must = new Set<string>();
  const selected = status?.selected_line ?? list.selected;
  if (selected) must.add(selected);
  if (status?.active_line) must.add(status.active_line);
  const picked = new Set<string>();
  const take = (ids: string[]) => {
    for (const id of ids) if (picked.size < max) picked.add(id);
  };
  take(list.lines.filter((l) => must.has(l.id)).map((l) => l.id));
  take(list.lines.filter((l) => l.pinned).map((l) => l.id));
  take(list.lines.map((l) => l.id));
  return list.lines.filter((l) => picked.has(l.id));
}

export interface GroupView {
  id: string;
  /** null for the manual group. */
  subscription: SubscriptionSummary | null;
  title: string;
  meta: string;
  error: string | null;
  lines: LineSummary[];
}

export const MANUAL_GROUP = 'manual';

const inSubscription = (l: LineSummary, id: string) => l.source.type === 'subscription' && l.source.subscription_id === id;

/** Manual lines form their own group; each subscription is a group, even when empty. */
export function groupLines(list: LineList): GroupView[] {
  const manual = list.lines.filter((l) => l.source.type === 'manual');
  const groups: GroupView[] = [];
  if (manual.length) {
    groups.push({ id: MANUAL_GROUP, subscription: null, title: copy.lines.manualGroup, meta: copy.lines.count(manual.length), error: null, lines: manual });
  }
  for (const s of list.subscriptions) {
    const lines = list.lines.filter((l) => inSubscription(l, s.id));
    const meta = s.updating
      ? copy.lines.updating
      : copy.lines.groupMeta(
          copy.lines.count(lines.length),
          s.updated_at !== null ? copy.lines.updatedAt(dateTimeShort(s.updated_at)) : copy.lines.neverUpdated,
        );
    groups.push({
      id: s.id,
      subscription: s,
      title: s.name,
      meta,
      error: s.last_error ? subscriptionErrorText(s.last_error.code, s.last_error.detail) : null,
      lines,
    });
  }
  return groups;
}

/** The service's reason says the same as our cause for this code (then only the more specific one stays). */
const SAME_CAUSE: Record<SubscriptionErrorCode, RegExp> = {
  network: /连不上|无法连接|连接.*超时|没有响应/,
  too_large: /太大|超过/,
  unrecognized: /认不出|格式|无法识别/,
  http_status: /状态码/,
};

/**
 * A failed subscription update in plain words: our sentence for the code, then the service's
 * reason when it adds something, then what to do (unless the reason already says).
 */
export function subscriptionErrorText(code: SubscriptionErrorCode, detail: string | null): string {
  const l = copy.lines;
  const reason = detail?.trim().replace(/。$/, '') ?? '';
  const advice = reason.includes('请') ? '' : l.subErrorAdvice[code];
  if (!reason) return l.subErrorLead(l.subErrorCause[code]) + advice;
  if (SAME_CAUSE[code].test(reason)) return l.subErrorLead(`${reason}。`) + advice;
  return l.subErrorLead(l.subErrorCause[code]) + `${reason}。` + advice;
}

/** Move a line one step within its group; returns the new id order, or null at the edge. */
export function moveLine(list: LineList, id: string, delta: -1 | 1): string[] | null {
  const line = list.lines.find((l) => l.id === id);
  if (!line) return null;
  const sameGroup = list.lines.filter((l) =>
    line.source.type === 'manual' ? l.source.type === 'manual' : inSubscription(l, line.source.subscription_id),
  );
  const pos = sameGroup.findIndex((l) => l.id === id);
  const neighbour = sameGroup[pos + delta];
  if (!neighbour) return null;
  const ids = list.lines.map((l) => l.id);
  const a = ids.indexOf(id);
  const b = ids.indexOf(neighbour.id);
  ids[a] = neighbour.id;
  ids[b] = id;
  return ids;
}

/* ---------------- Exit check settings ---------------- */

const IPV4_OR_NET = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(\/([0-9]|[12]\d|3[0-2]))?$/;
const DOMAIN = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/i;

/** Grace minutes of "follow a domain" (the service's DEFAULT_GRACE_MINUTES / MAX_GRACE_MINUTES; not in the bindings). */
export const DEFAULT_GRACE_MINUTES = 10;
export const MAX_GRACE_MINUTES = 1440;

export type VerifyDraft = { type: LineVerifyMode['type']; exits: string; domain: string; grace: string; viaRelay: boolean };

export function draftFromLine(line: LineSummary): VerifyDraft {
  const m = line.verification.mode;
  return {
    type: m.type,
    exits: m.type === 'fixed' ? m.exits.join(copy.common.listSeparator) : '',
    domain: m.type === 'follow_domain' ? m.domain : '',
    grace: String(m.type === 'follow_domain' ? (m.grace_minutes ?? DEFAULT_GRACE_MINUTES) : DEFAULT_GRACE_MINUTES),
    viaRelay: line.verification.via_relay,
  };
}

/** Builds the protocol mode from the editor, or returns the problem to show. */
export function modeFromDraft(d: VerifyDraft): { ok: true; mode: LineVerifyMode } | { ok: false; field: 'exits' | 'domain' | 'grace'; error: string } {
  if (d.type === 'learn') return { ok: true, mode: { type: 'learn' } };
  if (d.type === 'fixed') {
    const exits = d.exits
      .split(/[\s,，、;；]+/)
      .map((e) => e.trim())
      .filter(Boolean);
    if (exits.length < 1 || exits.length > 16 || exits.some((e) => !IPV4_OR_NET.test(e))) {
      return { ok: false, field: 'exits', error: copy.lines.verifyExitsInvalid };
    }
    return { ok: true, mode: { type: 'fixed', exits } };
  }
  const domain = d.domain.trim().toLowerCase().replace(/\.$/, '');
  if (!DOMAIN.test(domain)) return { ok: false, field: 'domain', error: copy.lines.verifyDomainInvalid };
  const g = d.grace.trim();
  const grace = /^\d+$/.test(g) ? Number(g) : NaN;
  if (!(grace >= 1 && grace <= MAX_GRACE_MINUTES)) return { ok: false, field: 'grace', error: copy.lines.verifyGraceInvalid };
  return { ok: true, mode: { type: 'follow_domain', domain, grace_minutes: grace } };
}
