/** Import preview and result → what the import flow shows. Pure functions. */
import type { ImportRejection, RejectReason, ImportedSettings, ImportConfirmation, ImportPreview, ImportResult, LineSummary, PreviewEntry } from '@proto';
import { copy } from '../copy';
import { DEFAULT_GRACE_MINUTES } from './lines';

export interface CandidateView {
  index: number;
  name: string;
  /** Protocol and server (for rejected entries what was recognised, possibly empty). */
  detail: string;
  /** Rejected entries: why, as one sentence (the service's own for most codes). */
  reason: string | null;
  /** Warning badges (certificate, duplicate, dropped fields, …). */
  badges: string[];
  /** The user must tick a confirmation before this entry is imported. */
  needsConfirm: boolean;
  /** Settings the source carries for this line (Qingzhou's own line text), as one short line. */
  settings: string | null;
}

/** Codes whose message the service writes as a plain sentence for the user; shown as it is. */
const SERVICE_WORDS = new Set<RejectReason>([
  'missing_field',
  'invalid_field',
  'malformed',
  'unsupported_feature',
  'unsupported_protocol',
  'server_rejected',
  'unknown_format',
  'duplicate',
  'not_text',
  'too_large',
  'subscription_address',
]);

/**
 * Why an entry is not imported: the service's sentence for the codes above (ours only when it
 * sent none); ours for the rest, e.g. `insecure_not_allowed`, whose wording goes with the
 * "allow" choice on this page.
 */
export function rejectionText(r: ImportRejection): string {
  const ours = copy.importer.reasons[r.reason];
  const theirs = r.message?.trim();
  if (SERVICE_WORDS.has(r.reason) && theirs) return theirs;
  return ours ?? theirs ?? copy.importer.reasons.unknown_format;
}

/** A pasted text that is just one https address belongs in the subscription method. */
export function singleSubscriptionUrl(text: string): string | null {
  const t = text.trim();
  return /^https:\/\/\S+$/i.test(t) ? t : null;
}

export interface PreviewView {
  summary: string;
  format: string | null;
  /** One sentence under the title: format and counts. */
  hint: string;
  ready: CandidateView[];
  rejected: CandidateView[];
  truncated: string | null;
  /** Subscriptions get a group name the user can edit. */
  askGroupName: boolean;
}

const nameOf = (e: { name: string | null }): string => e.name?.trim() || copy.importer.unnamed;

function candidateView(e: PreviewEntry): CandidateView {
  if (e.rejection) {
    return {
      index: e.index,
      name: nameOf(e),
      detail: copy.importer.rejectedSource(e.detected, e.server),
      reason: rejectionText(e.rejection),
      badges: [],
      needsConfirm: false,
      settings: null,
    };
  }
  const proto = e.kind ? copy.protocols[e.kind] : copy.common.dash;
  const badges = [
    ...(e.duplicate_of ? [copy.importer.duplicate] : []),
    // The service's note is a whole sentence for the user; only without one does the code pick ours.
    ...e.warnings.map((w) => w.note || (copy.importer.warnings[w.code] ?? w.code)),
  ];
  if (e.insecure_tls && !e.warnings.some((w) => w.code === 'insecure_tls')) badges.push(copy.importer.warnings.insecure_tls);
  return {
    index: e.index,
    name: nameOf(e),
    detail: copy.importer.candidate(proto, e.server),
    reason: null,
    badges,
    needsConfirm: e.insecure_tls,
    settings: settingsText(e.settings),
  };
}

/**
 * The settings an imported line brings, in the words the line list uses for the exit IP check,
 * plus "relay" and "starred". Null when the entry carries none.
 */
export function settingsText(s: ImportedSettings | null): string | null {
  if (!s) return null;
  const i = copy.importer;
  const l = copy.lines;
  const parts: string[] = [];
  const v = s.verification;
  if (v?.type === 'fixed') parts.push(l.expectFixed(v.exits.join(copy.common.listSeparator)));
  else if (v?.type === 'follow_domain') {
    parts.push(l.expectDomain(v.domain, null));
    const grace = v.grace_minutes ?? DEFAULT_GRACE_MINUTES;
    if (grace !== DEFAULT_GRACE_MINUTES) parts.push(i.settingsGrace(grace));
  } else if (v?.type === 'learn') parts.push(l.verifyModes.learn);
  if (s.via_relay) parts.push(i.settingsRelay);
  if (s.pinned) parts.push(i.settingsPinned);
  return parts.length ? i.settingsLine(parts) : null;
}

export function presentPreview(p: ImportPreview): PreviewView {
  const summary = copy.importer.previewSummary(
    p.entries.filter((e) => e.rejection === null).length,
    p.entries.filter((e) => e.rejection !== null).length,
  );
  const format = p.format ? copy.importer.previewFormat(copy.importer.formats[p.format]) : null;
  const ready = p.entries.filter((e) => e.rejection === null).map(candidateView);
  const rejected = p.entries.filter((e) => e.rejection !== null).map(candidateView);
  return {
    summary,
    format,
    hint: copy.importer.previewHint(format, summary),
    ready,
    rejected,
    truncated: p.truncated ? copy.importer.previewTruncated : null,
    askGroupName: p.source === 'subscription',
  };
}

export interface Selection {
  /** Entries the user keeps (all importable ones by default). */
  accept: Set<number>;
  /** Entries whose certificate warning the user accepted (none by default). */
  confirmed: Set<number>;
}

export function initialSelection(p: ImportPreview): Selection {
  return { accept: new Set(p.entries.filter((e) => e.rejection === null).map((e) => e.index)), confirmed: new Set<number>() };
}

/** Entries that will actually be imported: kept, and confirmed when they need it. */
export function effectiveIndices(p: ImportPreview, sel: Selection): number[] {
  return p.entries
    .filter((e) => e.rejection === null && sel.accept.has(e.index))
    .filter((e) => !e.insecure_tls || sel.confirmed.has(e.index))
    .map((e) => e.index);
}

/** `allow_insecure` is always a subset of `accept`. */
export function buildConfirmation(p: ImportPreview, sel: Selection, groupName: string | null): ImportConfirmation {
  const accept = effectiveIndices(p, sel);
  const insecure = new Set(p.entries.filter((e) => e.insecure_tls).map((e) => e.index));
  return {
    preview_id: p.preview_id,
    accept,
    allow_insecure: accept.filter((i) => insecure.has(i) && sel.confirmed.has(i)),
    group_name: p.source === 'subscription' ? groupName?.trim() || p.group_name : null,
  };
}

export interface ResultView {
  title: string;
  tone: 'ok' | 'warn' | 'danger';
  updated: string | null;
  unchanged: string | null;
  failed: Array<{ name: string; reason: string }>;
  next: string | null;
}

/** `lines`: the current list, to tell when an imported line still needs its login. */
export function presentResult(r: ImportResult, lines: readonly LineSummary[] = []): ResultView {
  const ok = r.added.length + r.updated.length;
  const failed = r.failed.map((f) => ({ name: nameOf(f), reason: rejectionText(f.rejection) }));
  const any = ok + r.unchanged;
  const needsLogin = lines.some((l) => l.unusable_reason === 'missing_login' && (r.added.includes(l.id) || r.updated.includes(l.id)));
  const title =
    any === 0
      ? copy.importer.resultTitleNone
      : failed.length > 0
        ? copy.importer.resultTitlePartial(any, failed.length)
        : copy.importer.resultTitleOk(any);
  return {
    title,
    tone: any === 0 ? 'danger' : failed.length > 0 ? 'warn' : 'ok',
    updated: r.updated.length > 0 ? copy.importer.resultUpdated(r.updated.length) : null,
    unchanged: r.unchanged > 0 ? copy.importer.resultUnchanged(r.unchanged) : null,
    failed,
    next: ok === 0 ? null : needsLogin ? copy.importer.resultNeedsLogin : copy.importer.resultNext,
  };
}
