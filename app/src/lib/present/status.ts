/**
 * Status → what the screen shows. A pure function of the protocol snapshot, the line list and
 * the clock, so every state can be tested without rendering. Durations and countdowns are
 * computed here from timestamps; the service does not push a snapshot every second.
 */
import type { Finding, FindingCode, LineList, LineSummary, StatusSnapshot, Verdict, Verification } from '@proto';
import { copy, failureText } from '../copy';
import { clock, clockShort, duration } from '../format';

export type Tone = 'idle' | 'working' | 'ok' | 'warn' | 'danger';
export type CheckState = 'off' | 'wait' | 'run' | 'pass' | 'warn' | 'fail' | 'skip';
export type RingMode = 'idle' | 'spin' | 'full' | 'countdown';
export type RingIcon = 'power' | 'swap' | 'check' | 'alert' | 'none';
export type ActionId = 'connect' | 'cancel' | 'disconnect' | 'reconnect_now' | 'reconnect' | 'switch_to' | 'import';
export type ActionKind = 'primary' | 'danger' | 'glass' | 'text';

export interface ActionView {
  id: ActionId;
  label: string;
  kind: ActionKind;
  disabled: boolean;
}

export interface CheckRowView {
  key: 'dns' | 'exit' | 'domain' | 'expected' | 'china';
  title: string;
  detail: string;
  state: CheckState;
  /** Detail needs attention. */
  alert: boolean;
}

export interface StatView {
  label: string;
  value: string;
  tone: Tone | null;
}

export interface LineTag {
  text: string;
  tone: 'accent' | 'working' | 'warn' | 'danger' | 'idle';
}

export interface BannerView {
  id: string;
  tone: 'warn' | 'danger';
  text: string;
  action: { id: 'view_activity'; label: string } | null;
}

export interface StatusView {
  /** Drives the status area: title color, ring color, icon. */
  tone: Tone;
  /** A stable key per visual state, used to cross-fade the status area. */
  key: string;
  title: string;
  message: string;
  caution: string | null;
  meta: string | null;
  /** Sanitized technical detail of a failed attempt (folded away by default); null when none. */
  detail: string | null;
  ring: { mode: RingMode; tone: Tone; fraction: number; countdown: number | null; icon: RingIcon };
  stats: StatView[];
  actions: ActionView[];
  /** Line offered by the `switch_to` action. */
  switchTo: LineSummary | null;
  hasLines: boolean;
  checks: CheckRowView[];
  checkSummary: { text: string; tone: Tone };
  checkFooter: string;
  canRecheck: boolean;
  nav: { text: string; tone: Tone };
  /** Shown at the top of other pages while the real IP is in use. */
  dangerStrip: string | null;
  /** The strip's direct action: the status area's own first action for the same state. */
  stripAction: ActionView | null;
  /** The other core that keeps "connect" off: where it runs from (split for a middle ellipsis; empty when unknown). */
  foreignProgram: { dir: string; file: string; pid: number; shortened: boolean } | null;
  banners: BannerView[];
  lineTags: Record<string, LineTag>;
}

const RANK: Record<Verdict, number> = { ok: 0, info: 1, warning: 2, danger: 3 };

/** Tie-break among findings of the same verdict: the more telling one first. */
const ORDER: FindingCode[] = [
  'exit_leak',
  'exit_via_relay',
  'exit_unreachable',
  'exit_mismatch',
  'domain_exit_mismatch',
  'dns_bypass',
  'split_broken',
  'ddns_changing',
  'ddns_unverified',
  'exit_unverified',
  'dns_probe_failed',
  'exit_probe_failed',
  'domain_probe_failed',
  'china_unreachable',
  'exit_ip_changed',
  'exit_learned',
  'colocated',
  'exit_ok',
];

/** The finding the headline shows: highest verdict, then the order above. */
export function worstFinding(v: Verification): Finding | null {
  const sorted = [...v.findings].sort((a, b) => RANK[b.verdict] - RANK[a.verdict] || ORDER.indexOf(a.code) - ORDER.indexOf(b.code));
  return sorted[0] ?? null;
}

export const hasFinding = (v: Verification, ...codes: FindingCode[]): boolean => v.findings.some((f) => codes.includes(f.code));

function lineById(list: LineList, id: string | null): LineSummary | null {
  return id ? (list.lines.find((l) => l.id === id) ?? null) : null;
}

/** Another usable line to offer when the current one is in trouble: pinned first, in the user's order. */
export function alternativeLine(list: LineList, currentId: string | null): LineSummary | null {
  const others = list.lines.filter((l) => l.id !== currentId && l.usable);
  return others.find((l) => l.pinned) ?? others[0] ?? null;
}

function action(id: ActionId, label: string, kind: ActionKind, disabled = false): ActionView {
  return { id, label, kind, disabled };
}

const joinIps = (ips: string[]): string => (ips.length ? ips.join(copy.common.listSeparator) : copy.common.dash);

/**
 * The other core's process (`foreign_core_process`, with `foreign_core` only): its folder, file
 * name and process id; the path may be missing (not readable) or start with "…" (shortened).
 */
function foreignProgramOf(st: StatusSnapshot): StatusView['foreignProgram'] {
  const p = st.foreign_core_process;
  if (!st.foreign_core || !p || !p.pid) return null;
  const path = p.path ?? '';
  const cut = Math.max(path.lastIndexOf('\\'), path.lastIndexOf('/')) + 1;
  // A path the service already shortened starts with "…": shown whole (wrapping), never cut again.
  return { dir: path.slice(0, cut), file: path.slice(cut), pid: p.pid, shortened: path.startsWith('…') };
}

export function presentStatus(st: StatusSnapshot, list: LineList, now: number): StatusView {
  const c = copy.status;
  const hasLines = list.lines.length > 0;
  const selected = st.selected_line ?? list.selected;
  const currentId = st.stage === 'switching' ? selected : (st.active_line ?? selected);
  const current = lineById(list, currentId);
  const currentName = current?.name ?? copy.common.dash;
  const other = alternativeLine(list, currentId);
  const v = st.verification;
  const connectedLike = st.stage === 'connected' || st.stage === 'switching';
  const elapsed = st.connected_since !== null && connectedLike ? duration(now - st.connected_since) : copy.common.dash;

  let tone: Tone = 'idle';
  let key: string = st.stage;
  let title = '';
  let message = '';
  let caution: string | null = null;
  let meta: string | null = null;
  let ring: StatusView['ring'] = { mode: 'idle', tone: 'idle', fraction: 0, countdown: null, icon: 'power' };
  let stats: StatView[] = [];
  let actions: ActionView[] = [];
  let dangerStrip: string | null = null;
  const switchOffer = other ? action('switch_to', copy.actions.switchTo(other.name), 'glass') : null;

  const effectiveMode = st.loaded_switch_mode ?? st.switch_mode;
  // Right after a seamless switch (still checking) the third figure is how many old connections were closed.
  const thirdStat = (): StatView =>
    st.last_switch_closed !== null && (st.stage === 'switching' || !v)
      ? { label: c.statClosed, value: c.closedCount(st.last_switch_closed), tone: null }
      : { label: c.statSwitchMode, value: c.switchModeNames[effectiveMode], tone: null };
  const statsConnected = (): StatView[] => [
    { label: c.statDuration, value: elapsed, tone: null },
    v?.exit_ip
      ? // The service already masks the exit IP when it is the real address.
        { label: c.statExitIp, value: v.exit_ip, tone: v.overall === 'danger' ? 'danger' : null }
      : v
        ? { label: c.statExitIp, value: copy.common.dash, tone: null }
        : { label: c.statExitIp, value: c.statChecking, tone: 'working' },
    thirdStat(),
  ];

  switch (st.stage) {
    case 'idle': {
      if (!hasLines) {
        key = 'empty';
        title = c.emptyTitle;
        message = c.emptyMessage;
        actions = [action('import', copy.actions.importLines, 'primary')];
      } else if (st.foreign_core) {
        key = 'foreign';
        tone = 'warn';
        title = c.foreignTitle;
        message = c.foreignMessage;
        ring = { ...ring, tone: 'warn', icon: 'alert' };
        actions = [action('connect', copy.actions.connect, 'primary', true)];
      } else {
        title = c.idleTitle;
        message = current ? c.idleMessage(current.name) : c.idleNoSelection;
        actions = [action('connect', copy.actions.connect, 'primary', !current || !current.usable)];
      }
      break;
    }
    case 'starting': {
      tone = 'working';
      title = c.startingTitle(currentName);
      message = c.startingMessage;
      ring = { mode: 'spin', tone: 'working', fraction: 0.25, countdown: null, icon: 'power' };
      stats = [
        { label: c.statLine, value: currentName, tone: null },
        { label: c.statExitIp, value: c.statChecking, tone: 'working' },
      ];
      actions = [action('cancel', copy.actions.cancel, 'glass')];
      break;
    }
    case 'switching': {
      tone = 'working';
      title = c.switchingTitle(currentName);
      message = st.switching_seamless ? c.switchingSeamless : c.switchingRestart;
      ring = { mode: 'spin', tone: 'working', fraction: 0.25, countdown: null, icon: 'swap' };
      stats = statsConnected().map((s, i) => (i === 1 ? { ...s, value: c.statChecking, tone: 'working' } : s));
      break;
    }
    case 'stopping': {
      tone = 'working';
      title = c.stoppingTitle;
      message = c.stoppingMessage;
      ring = { mode: 'spin', tone: 'idle', fraction: 0.25, countdown: null, icon: 'power' };
      break;
    }
    case 'restarting': {
      tone = 'danger';
      title = c.restartTitle;
      caution = c.caution;
      const r = st.restart;
      if (r) meta = c.restartMeta(clock(r.core_stopped_at), Math.max(1, r.attempt));
      if (r && r.reconnect_at !== null && r.reconnect_at > now) {
        const left = r.reconnect_at - now;
        const seconds = Math.max(1, Math.ceil(left / 1000));
        const total = r.reconnect_at - r.core_stopped_at;
        const fraction = total <= 0 ? 0 : Math.min(1, Math.max(0, left / total));
        key = 'restarting-countdown';
        message = c.restartCountdown(seconds, currentName);
        ring = { mode: 'countdown', tone: 'danger', fraction, countdown: seconds, icon: 'none' };
      } else {
        key = 'restarting-now';
        message = c.restartNow(currentName);
        ring = { mode: 'spin', tone: 'danger', fraction: 0.25, countdown: null, icon: 'power' };
      }
      actions = [action('reconnect_now', copy.actions.reconnectNow, 'danger')];
      if (switchOffer) actions.push(switchOffer);
      actions.push(action('disconnect', copy.actions.disconnect, 'text'));
      dangerStrip = c.dangerStripRestart;
      break;
    }
    case 'failed': {
      if (st.failure === 'restart_failed') {
        tone = 'danger';
        key = 'failed-danger';
        title = c.failedDangerTitle;
        message = c.failedDangerMessage;
        caution = c.caution;
        ring = { mode: 'full', tone: 'danger', fraction: 1, countdown: null, icon: 'alert' };
        actions = [action('reconnect_now', copy.actions.reconnectNow, 'danger')];
        if (switchOffer) actions.push(switchOffer);
        actions.push(action('disconnect', copy.actions.disconnect, 'text'));
        dangerStrip = c.dangerStripFailed;
      } else {
        tone = 'warn';
        key = `failed-${st.failure ?? 'unknown'}`;
        title = c.failedTitle;
        message = failureText(st.failure);
        ring = { mode: 'idle', tone: 'warn', fraction: 0, countdown: null, icon: 'alert' };
        actions = [action('reconnect', copy.actions.reconnect, 'primary', !current)];
        if ((st.failure === 'config_rejected' || st.failure === 'core_failed') && switchOffer) actions.push(switchOffer);
      }
      break;
    }
    case 'connected': {
      title = c.connectedTitle(currentName);
      stats = statsConnected();
      actions = [action('disconnect', copy.actions.disconnect, 'glass')];
      const worst = v ? worstFinding(v) : null;
      if (v && v.overall === 'danger') {
        tone = 'danger';
        const code = worst?.code ?? null;
        key = `danger-${code ?? 'unknown'}`;
        ring = { mode: 'full', tone: 'danger', fraction: 1, countdown: null, icon: 'alert' };
        const titles: Partial<Record<FindingCode, string>> = c.dangerTitles;
        title = (code && titles[code]) || c.dangerGeneric;
        message = code ? copy.findings[code] : c.dangerGeneric;
        if (code === 'exit_leak') caution = c.caution;
        if (st.line_retry) {
          const seconds = Math.max(0, Math.ceil((st.line_retry.next_at - now) / 1000));
          meta = c.lineRetryMessage(Math.max(1, st.line_retry.attempt), seconds);
        }
        actions = [action('reconnect', copy.actions.reconnect, 'danger')];
        if (switchOffer) actions.push(switchOffer);
        actions.push(action('disconnect', copy.actions.disconnect, 'text'));
        dangerStrip = title;
      } else if (st.line_retry) {
        // The line is not answering; the service keeps the connection and retries the check.
        tone = 'warn';
        key = 'line-retry';
        const seconds = Math.max(0, Math.ceil((st.line_retry.next_at - now) / 1000));
        title = c.lineRetryTitle(currentName);
        message = c.lineRetryMessage(Math.max(1, st.line_retry.attempt), seconds);
        ring = { mode: 'spin', tone: 'warn', fraction: 0.25, countdown: null, icon: 'none' };
        stats = [stats[0]!, stats[2]!];
        actions = switchOffer
          ? [switchOffer, action('disconnect', copy.actions.disconnect, 'text')]
          : [action('disconnect', copy.actions.disconnect, 'glass')];
      } else if (!v) {
        tone = 'working';
        key = 'checking';
        message = c.checkingMessage;
        ring = { mode: 'spin', tone: 'working', fraction: 0.25, countdown: null, icon: 'none' };
      } else if (v.overall === 'warning') {
        tone = 'warn';
        key = `warn-${worst?.code ?? 'unknown'}`;
        ring = { mode: 'full', tone: 'warn', fraction: 1, countdown: null, icon: 'alert' };
        message = worst ? copy.findings[worst.code] : c.checkingMessage;
      } else {
        // ok and info both read as "fine"; info findings only add a remark.
        tone = 'ok';
        key = 'ok';
        ring = { mode: 'full', tone: 'ok', fraction: 1, countdown: null, icon: 'check' };
        message =
          worst?.code === 'exit_ip_changed'
            ? c.exitChanged(joinIps(v.expected_ips), v.exit_ip ?? copy.common.dash)
            : worst && worst.verdict === 'info'
              ? copy.findings[worst.code]
              : c.okMessage;
      }
      break;
    }
  }

  const checks = presentChecks(st);
  const checkSummary = summarize(checks);
  const lastCheck = v ? clockShort(v.checked_at) : null;
  const checkFooter =
    st.stage === 'switching'
      ? copy.checks.footerSwitching
      : st.stage === 'restarting' || (st.stage === 'failed' && st.failure === 'restart_failed')
        ? copy.checks.footerRestart
        : st.stage === 'connected' && v && lastCheck
          ? v.overall === 'ok' || v.overall === 'info'
            ? copy.checks.footerLast(lastCheck)
            : copy.checks.footerLastSoon(lastCheck)
          : st.stage === 'connected' || st.stage === 'starting'
            ? copy.checks.footerRunning
            : copy.checks.footerIdle;

  const banners: BannerView[] = st.notices.map((n) => ({
    id: String(n.id),
    tone: 'warn',
    text: c.portsNotice(n.notice.protocol, n.notice.top_program),
    action: { id: 'view_activity', label: c.portsAction },
  }));

  return {
    tone,
    key,
    title,
    message,
    caution,
    meta,
    detail: st.stage === 'failed' && st.failure_detail?.trim() ? st.failure_detail.trim() : null,
    ring,
    stats,
    actions,
    switchTo: other,
    hasLines,
    checks,
    checkSummary,
    checkFooter,
    canRecheck: st.stage === 'connected' && !st.checking,
    nav: navStatus(st, tone),
    dangerStrip,
    stripAction: dangerStrip ? (actions[0] ?? null) : null,
    foreignProgram: key === 'foreign' ? foreignProgramOf(st) : null,
    banners,
    lineTags: presentLineTags(st, selected),
  };
}

function navStatus(st: StatusSnapshot, tone: Tone): { text: string; tone: Tone } {
  const c = copy.status;
  if (tone === 'danger') return { text: c.navDanger, tone };
  if (st.stage === 'starting') return { text: c.navStarting, tone: 'working' };
  if (st.stage === 'switching') return { text: c.navSwitching, tone: 'working' };
  if (st.stage === 'stopping') return { text: c.navStopping, tone: 'working' };
  if (st.stage === 'connected') {
    if (tone === 'warn') return { text: c.navWarn, tone: 'warn' };
    if (tone === 'working') return { text: c.navStarting, tone: 'working' };
    return { text: c.navOk, tone: 'ok' };
  }
  return { text: c.navIdle, tone: 'idle' };
}

function presentLineTags(st: StatusSnapshot, sel: string | null): Record<string, LineTag> {
  const t = copy.lineTags;
  const tags: Record<string, LineTag> = {};
  const act = st.active_line;
  switch (st.stage) {
    case 'switching':
      if (sel) tags[sel] = { text: t.switching, tone: 'working' };
      if (st.previous_line && st.previous_line !== sel) tags[st.previous_line] = { text: t.previous, tone: 'idle' };
      break;
    case 'restarting': {
      const id = act ?? sel;
      if (id) tags[id] = { text: t.reconnecting, tone: 'danger' };
      break;
    }
    case 'connected':
      if (act) tags[act] = st.line_retry ? { text: t.retrying, tone: 'warn' } : { text: t.current, tone: 'accent' };
      break;
    case 'starting':
      if (sel) tags[sel] = { text: t.current, tone: 'accent' };
      break;
    default:
      if (sel) tags[sel] = { text: t.next, tone: 'accent' };
  }
  return tags;
}

/**
 * Whether the service will update the mainland list now: connected, and the exit IP of the line
 * confirmed by the last check without danger (same rule as the service's `exit_confirmed`).
 */
export function rulesUpdatable(st: StatusSnapshot | null): boolean {
  const v = st?.verification;
  if (!st || st.stage !== 'connected' || !v || v.overall === 'danger') return false;
  return hasFinding(v, 'exit_ok', 'exit_learned', 'colocated', 'exit_ip_changed');
}

/** The line under the home line list saying what switching lines does to the real IP. */
export function switchNote(st: StatusSnapshot | null): string {
  const h = copy.home;
  if (switchModePending(st)) return h.switchPending;
  return (st?.loaded_switch_mode ?? st?.switch_mode) === 'restart' ? h.switchRestart : h.switchSeamless;
}

/**
 * A connection is running or being set up. Changes to a line's parameters (like routing) reach
 * a running connection only after disconnecting and connecting again.
 */
export function connectionRunning(st: StatusSnapshot | null): boolean {
  return !!st && (st.stage === 'starting' || st.stage === 'connected' || st.stage === 'switching' || st.stage === 'restarting');
}

/** The read-only guest page: stage title and ring, from the reduced snapshot a guest receives. */
export function presentGuest(st: StatusSnapshot | null): { title: string; tone: Tone; ring: StatusView['ring'] } {
  const g = copy.guest;
  const ring = (mode: RingMode, tone: Tone, icon: RingIcon): StatusView['ring'] => ({ mode, tone, fraction: mode === 'spin' ? 0.25 : mode === 'full' ? 1 : 0, countdown: null, icon });
  if (!st) return { title: g.stages.idle, tone: 'idle', ring: ring('idle', 'idle', 'power') };
  switch (st.stage) {
    case 'connected':
      return { title: g.stages.connected, tone: 'ok', ring: ring('full', 'ok', 'check') };
    case 'starting':
    case 'switching':
    case 'stopping':
      return { title: g.stages[st.stage], tone: 'working', ring: ring('spin', 'working', st.stage === 'switching' ? 'swap' : 'power') };
    case 'restarting':
      return { title: g.stages.restarting, tone: 'danger', ring: ring('spin', 'danger', 'power') };
    case 'failed':
      return st.failure === 'restart_failed'
        ? { title: g.restartFailed, tone: 'danger', ring: ring('full', 'danger', 'alert') }
        : { title: g.stages.failed, tone: 'warn', ring: ring('idle', 'warn', 'alert') };
    default:
      return { title: g.stages.idle, tone: 'idle', ring: ring('idle', 'idle', 'power') };
  }
}

/** The preferred switch mode differs from the one the running core was built with. */
export function switchModePending(st: StatusSnapshot | null): boolean {
  return !!st && st.loaded_switch_mode !== null && st.loaded_switch_mode !== st.switch_mode;
}

/* ---------------- Line check rows ---------------- */

export function presentChecks(st: StatusSnapshot): CheckRowView[] {
  const k = copy.checks;
  const rows: Array<[CheckRowView['key'], string]> = [
    ['dns', k.dns],
    ['exit', k.exit],
    ['domain', k.domain],
    ['expected', k.expected],
    ['china', k.china],
  ];
  const v = st.verification;
  const make = (key: CheckRowView['key'], title: string, state: CheckState, detail: string, alert = false): CheckRowView => ({
    key,
    title,
    state,
    detail,
    alert,
  });

  if (st.stage === 'idle' || st.stage === 'stopping' || (st.stage === 'failed' && st.failure !== 'restart_failed')) {
    return rows.map(([key, title]) => make(key, title, 'off', k.none));
  }
  if (st.stage === 'restarting' || (st.stage === 'failed' && st.failure === 'restart_failed')) {
    return rows.map(([key, title]) =>
      key === 'china'
        ? make(key, title, 'pass', k.unaffected)
        : key === 'exit'
          ? make(key, title, 'fail', k.leakOnly, true)
          : make(key, title, 'fail', k.notRunning, true),
    );
  }
  if (!v || st.stage === 'starting' || st.stage === 'switching') {
    return rows.map(([key, title], i) =>
      i === 0 && !st.line_retry ? make(key, title, 'run', k.checking) : make(key, title, 'wait', k.waiting),
    );
  }

  const has = (...codes: FindingCode[]) => hasFinding(v, ...codes);

  const dns =
    v.dns_through_tunnel === true
      ? make('dns', k.dns, 'pass', k.dnsOk)
      : v.dns_through_tunnel === false
        ? make('dns', k.dns, 'warn', k.dnsBypassed, true)
        : make('dns', k.dns, 'warn', k.unknown, true);

  // exit_ip is already masked by the service when it is the real address.
  const exit = has('exit_leak')
    ? make('exit', k.exit, 'fail', k.leak(v.exit_ip ?? copy.common.dash), true)
    : v.exit_ip
      ? has('exit_mismatch', 'exit_via_relay')
        ? make('exit', k.exit, 'fail', v.exit_ip, true)
        : make('exit', k.exit, 'pass', v.exit_ip)
      : has('exit_unreachable')
        ? make('exit', k.exit, 'fail', k.unreachable, true)
        : make('exit', k.exit, 'warn', k.unknown, true);

  const domain = has('domain_exit_mismatch')
    ? make('domain', k.domain, 'fail', k.different(v.domain_exit_ip ?? copy.common.dash), true)
    : has('domain_probe_failed')
      ? make('domain', k.domain, 'warn', k.unknown, true)
      : !v.exit_ip
        ? make('domain', k.domain, 'wait', k.none)
        : make('domain', k.domain, 'pass', k.same);

  const expected = has('exit_leak', 'exit_mismatch')
    ? make('expected', k.expected, 'fail', k.shouldBe(joinIps(v.expected_ips)), true)
    : has('exit_via_relay')
      ? make('expected', k.expected, 'fail', k.relay, true)
      : has('ddns_changing')
        ? make('expected', k.expected, 'warn', k.domainChanging, true)
        : has('ddns_unverified')
          ? make('expected', k.expected, 'warn', k.domainUnknown, true)
          : has('exit_unverified')
            ? make('expected', k.expected, 'warn', k.unverified, true)
            : has('exit_ip_changed')
              ? make('expected', k.expected, 'pass', k.changed)
              : has('exit_learned')
                ? make('expected', k.expected, 'pass', k.learned)
                : has('colocated')
                  ? make('expected', k.expected, 'pass', k.colocated)
                  : has('exit_ok')
                    ? make('expected', k.expected, 'pass', k.same)
                    : make('expected', k.expected, 'wait', k.none);

  const china = has('split_broken')
    ? make('china', k.china, 'warn', k.splitBroken, true)
    : has('china_unreachable') || !v.china_reachable
      ? make('china', k.china, 'warn', k.chinaUnreachable, true)
      : make('china', k.china, 'pass', v.real_ip_masked ? k.localIp(v.real_ip_masked) : k.reachable);

  return [dns, exit, domain, expected, china];
}

export function summarize(rows: CheckRowView[]): { text: string; tone: Tone } {
  const k = copy.checks;
  const pass = rows.filter((r) => r.state === 'pass').length;
  const fail = rows.filter((r) => r.state === 'fail').length;
  const warn = rows.filter((r) => r.state === 'warn').length;
  if (rows.every((r) => r.state === 'off')) return { text: k.summaryOff, tone: 'idle' };
  if (rows.some((r) => r.state === 'run' || r.state === 'wait') && fail === 0)
    return { text: k.summaryRunning(pass, rows.length), tone: 'working' };
  if (fail > 0) return { text: k.summaryFail(fail), tone: 'danger' };
  if (warn > 0) return { text: k.summaryWarn(warn), tone: 'warn' };
  return { text: k.summaryOk, tone: 'ok' };
}
