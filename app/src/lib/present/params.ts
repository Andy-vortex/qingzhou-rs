/** Line parameters and the self-test → what the forms show. Pure functions. */
import type { LineParam, LineParamKey, LineParams, LineParamsUpdate, SecretSlotName, SelfTestReport } from '@proto';
import { copy } from '../copy';
import { clockShort } from '../format';

/** The uTLS fingerprints the service accepts, in the order of crates/qz-node/src/model.rs. */
export const FINGERPRINTS = [
  'chrome',
  'chrome_psk',
  'chrome_psk_shuffle',
  'chrome_padding_psk_shuffle',
  'chrome_pq',
  'chrome_pq_psk',
  'firefox',
  'edge',
  'safari',
  '360',
  'qq',
  'ios',
  'android',
  'random',
  'randomized',
] as const;

/** Common ones first, then the rest in list order; none dropped. */
const COMMON_FINGERPRINTS = ['chrome', 'firefox', 'safari', 'edge'];

/**
 * Choices for the fingerprint: "none" only where the protocol allows it (REALITY needs one), the
 * names, and a value from older data the service does not know, kept while it is the current one.
 */
export function fingerprintChoices(current: string, allowNone: boolean): Array<{ id: string; label: string; checked: boolean }> {
  const t = copy.params;
  const names = [...COMMON_FINGERPRINTS, ...FINGERPRINTS.filter((f) => !COMMON_FINGERPRINTS.includes(f))];
  const items = names.map((f) => ({ id: f, label: f, checked: f === current }));
  if (current && !(FINGERPRINTS as readonly string[]).includes(current)) items.unshift({ id: current, label: t.fingerprintUnknown(current), checked: true });
  if (allowNone) items.unshift({ id: '', label: t.fingerprintNone, checked: current === '' });
  return items;
}

/** REALITY lines must keep a fingerprint. */
export const fingerprintRequired = (p: LineParams): boolean => p.params.some((x) => x.key === 'reality_public_key');

/** Shown at the top of the form; everything else goes under "more parameters". */
export const COMMON_KEYS: readonly LineParamKey[] = ['server', 'port', 'username'];

/** Keys that only come with the provider's file: importing it again is the way to change them. */
export const FILE_SECRETS: readonly SecretSlotName[] = ['client_key', 'control_key'];

/** Secrets still to be filled in before the line can be used: their boxes open by themselves. */
export const missingSecrets = (p: LineParams, line: { unusable_reason: string | null }): SecretSlotName[] =>
  p.editable && line.unusable_reason === 'missing_login' ? p.secrets.filter((s) => !s.set && !FILE_SECRETS.includes(s.slot)).map((s) => s.slot) : [];

export interface ParamRows {
  common: LineParam[];
  more: LineParam[];
  /** Certificate checking is off for this line (only then is the certificate row shown). */
  insecure: boolean;
}

/** Splits the parameters for the form. The certificate mode is not a text field. */
export function paramRows(p: LineParams): ParamRows {
  const fields = p.params.filter((x) => x.key !== 'cert_check');
  return {
    common: COMMON_KEYS.flatMap((k) => fields.filter((x) => x.key === k)),
    more: fields.filter((x) => !COMMON_KEYS.includes(x.key)),
    insecure: p.params.some((x) => x.key === 'cert_check' && x.value === 'insecure'),
  };
}

export interface ParamsDraft {
  values: Partial<Record<LineParamKey, string>>;
  secrets: Partial<Record<SecretSlotName, string>>;
  /** Turn certificate checking on (the only change allowed to that mode). */
  certOn: boolean;
}

/** Only what changed: edited parameters, replaced secrets, and the certificate mode when turned on. */
export function paramsUpdate(p: LineParams, d: ParamsDraft): LineParamsUpdate {
  const params: LineParam[] = [];
  for (const x of p.params) {
    if (x.key === 'cert_check') continue;
    const v = d.values[x.key];
    if (v !== undefined && v !== x.value) params.push({ key: x.key, value: v });
  }
  if (d.certOn && p.params.some((x) => x.key === 'cert_check' && x.value !== 'system')) params.push({ key: 'cert_check', value: 'system' });
  const secrets = p.secrets.flatMap((s) => {
    const v = d.secrets[s.slot];
    return v ? [{ slot: s.slot, value: v }] : [];
  });
  return { line_id: p.line_id, params, secrets };
}

/** The one field a refusal can be shown next to: when exactly one thing changed. Otherwise null. */
/**
 * The checks the page makes itself before sending, each tied to one field. The service's own
 * refusals carry no field (ErrorInfo is code, message, detail), so they never land on a field.
 */
export function localCheck(u: LineParamsUpdate): { place: string; text: string } | null {
  const port = u.params.find((p) => p.key === 'port');
  if (port) {
    const v = port.value.trim();
    const n = Number(v);
    if (!/^\d+$/.test(v) || n < 1 || n > 65535) return { place: 'param:port', text: copy.params.portRange };
  }
  return null;
}

export interface SelfTestRow {
  key: string;
  name: string;
  outcome: string;
  state: 'pass' | 'fail' | 'skip';
  summary: string;
  details: string[];
}

/** One line in the result: a check, or many checks of one kind folded into one summary line. */
export type SelfTestEntry =
  | ({ type: 'item' } & SelfTestRow)
  | { type: 'group'; key: string; state: 'pass' | 'fail' | 'skip'; text: string; failed: SelfTestRow[] };

export interface SelfTestView {
  summary: string;
  tone: 'ok' | 'warn';
  at: string;
  /** The system the self-test ran on, when the report says. */
  system: string | null;
  entries: SelfTestEntry[];
  /** Every check, unfolded. */
  items: SelfTestRow[];
}

/** A check that comes back this many times or more (e.g. per line × mode) is folded into one line. */
export const SELF_TEST_FOLD = 4;

/**
 * Self-test result. Checks the interface does not know yet are shown all the same, under the
 * name the service gives (or a plain "other check"), never dropped.
 */
export function presentSelfTest(r: SelfTestReport): SelfTestView {
  const s = copy.settings;
  const known: Record<string, string> = s.selfTestChecks;
  type Item = SelfTestReport['items'][number];
  const items = r.items;
  const failed = items.filter((i) => i.outcome === 'failed').length;
  const skipped = items.filter((i) => i.outcome === 'skipped').length;
  const rowOf = (i: Item, n: number): SelfTestRow => ({
    key: `${i.check}-${n}`,
    // The service's own name; older services send an empty one, then ours.
    name: (typeof i.name === 'string' && i.name.trim()) || known[i.check] || s.selfTestOther,
    outcome: s.selfTestOutcomes[i.outcome] ?? i.outcome,
    state: i.outcome === 'passed' ? 'pass' : i.outcome === 'failed' ? 'fail' : 'skip',
    summary: i.summary,
    details: Array.isArray(i.details) ? i.details : [],
  });
  const rows = items.map(rowOf);
  const counts = new Map<string, number>();
  for (const i of items) counts.set(i.check, (counts.get(i.check) ?? 0) + 1);
  const entries: SelfTestEntry[] = [];
  const done = new Set<string>();
  items.forEach((i, n) => {
    const row = rows[n]!;
    if ((counts.get(i.check) ?? 0) < SELF_TEST_FOLD) {
      entries.push({ type: 'item', ...row });
      return;
    }
    if (done.has(i.check)) return;
    done.add(i.check);
    const all = rows.filter((_, k) => items[k]!.check === i.check);
    const bad = all.filter((x) => x.state === 'fail');
    const skip = all.filter((x) => x.state === 'skip').length;
    entries.push({
      type: 'group',
      key: `group-${i.check}`,
      state: bad.length ? 'fail' : skip === all.length ? 'skip' : 'pass',
      text: bad.length ? s.selfTestGroupFailed(all.length, row.name, bad.length) : s.selfTestGroupPassed(all.length, row.name, skip),
      failed: bad,
    });
  });
  // The Windows version as the service read it, and who ran the self-test.
  const os = typeof r.os_version === 'string' ? r.os_version.trim() : '';
  const runAs = r.run_as ? s.selfTestRunAs[r.run_as] : null;
  const system = [os ? s.selfTestSystem(os) : null, runAs].filter(Boolean).join(' · ');
  return {
    summary: failed > 0 ? s.selfTestFailed(failed) : s.selfTestAllPassed(skipped),
    tone: failed > 0 ? 'warn' : 'ok',
    at: s.selfTestAt(clockShort(r.finished_at)),
    system: system || null,
    entries,
    items: rows,
  };
}
