/**
 * In-memory stand-in for the shell and the background service, for development, browser
 * previews and tests. It speaks the protocol: it answers protocol requests with protocol
 * responses, pushes protocol events and rejects with the same error shapes the shell uses.
 *
 * Besides the named scenarios (scenarios.ts) it can demonstrate the two-step import, routing
 * revision conflicts, chunked diagnostics download, request time-outs and the link going away
 * and coming back.
 */
import { rulesUpdatable } from '../present/status';
import { FINGERPRINTS } from '../present/params';
import { lineInUse } from '../present/lines';
import type {
  AccessInfo,
  AccessLevel,
  LineParamKey,
  LineParams,
  ProgramLine,
  ProgramLineState,
  ActivityEntry,
  ActivityKind,
  Alert,
  CoreLogLine,
  DiagnosticsExport,
  ErrorCode,
  Event,
  ImportPreview,
  ImportSource,
  ImportSourceKind,
  Level,
  LineList,
  LineSummary,
  LineVerifyMode,
  PreferencesView,
  PreviewEntry,
  Request,
  Response,
  Routing,
  StatusSnapshot,
  Verification,
} from '@proto';
import { MAX_DIAGNOSTICS_CHUNK_BYTES } from '@proto';
import type { Transport } from './backend';
import { BackendError, serviceError, toBackendError } from './backend';
import type { LinkInfo, LinkState, PickedFile, PickedProgram, ServiceProbe, ShellInfo, Unsubscribe } from './types';
import { recognize, recognizeOwnLines, rejection } from './mock-import';
import {
  SAMPLE_EXIT_IP,
  SAMPLE_REAL_IP_MASKED,
  SAMPLE_RUNNING_PROGRAMS,
  coreLogLine,
  sampleActivity,
  sampleAppInfo,
  sampleCoreLog,
  samplePreferences,
  sampleRouting,
} from './mock-data';
import { buildScenario, type MockFlags } from './scenarios';
import { SAMPLE_GUIDE } from './mock-guide';
import {
  BACKUP_FILE_NAME,
  BACKUP_MESSAGES,
  INTERRUPTED_TEXTS,
  INTERRUPTED_TITLE,
  SAMPLE_EXPORT_NOTE,
  SAMPLE_PASSPHRASE,
  passphraseFits,
  readSampleBackup,
  sampleBackupText,
  sampleRestoreResult,
  sampleRestoreSummary,
} from './mock-backup';
import { SAMPLE_ASSIST_CATALOG, SAMPLE_ASSIST_PROGRAMS, sampleFingerprint, sampleLineParams, samplePublicKey, sampleSelfTest } from './mock-extras';
import type { ScenarioId } from './scenario-ids';

export interface MockOptions {
  scenario?: ScenarioId;
  /** Do not schedule automatic transitions (countdowns, feeds). Good for stable screenshots and tests. */
  freeze?: boolean;
  /** Delay scale; 0 makes every transition immediate (tests). */
  speed?: number;
  now?: () => number;
  /** Largest diagnostics chunk the mock hands out, to show chunking with small packages. */
  chunkLimit?: number;
}

type Listener<T> = (value: T) => void;

const clone = <T>(value: T): T => structuredClone(value);

/** Sample subscription body returned for any subscription address. */
const SUBSCRIPTION_SAMPLE = [
  'hysteria2://secret@203.0.113.40:443?sni=example.com#%E6%96%B0%E5%8A%A0%E5%9D%A1%2002',
  'trojan://secret@203.0.113.41:443?sni=example.com#%E6%96%B0%E5%8A%A0%E5%9D%A1%2003',
  'vless://uuid@203.0.113.42:443?security=reality#%E5%8F%B0%E5%8C%97%2001',
  'tuic://uuid:secret@203.0.113.43:443#%E5%8F%B0%E5%8C%97%2002',
  'ssr://dW5zdXBwb3J0ZWQ#%E6%97%A7%E8%8A%82%E7%82%B9',
].join('\n');

const READ_ONLY = new Set<Request['type']>([
  'ping',
  'get_status',
  'get_app_info',
  'list_lines',
  'get_routing',
  'get_preferences',
  'list_activity',
  'tail_core_log',
  'list_running_programs',
  'read_diagnostics_chunk',
]);

const EXE = /^[^\\/:*?"<>|\s][^\\/:*?"<>|]{0,123}\.exe$/i;
const IPV4_OR_NET = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(\/([0-9]|[12]\d|3[0-2]))?$/;
const DOMAIN = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/i;

function bytesToBase64(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', bytes as Uint8Array<ArrayBuffer>);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

const FULL_ACCESS: AccessInfo = { level: 'full', managed: true, shared_control: false };
// take_over_management is decided by elevation, not by access (see the request).
const GUEST_REQUESTS = new Set<string>(['ping', 'get_status', 'get_access', 'take_over_management']);

/** What a guest sees of the status (same reduction as the service): the stage and failure only. */
export function guestStatus(st: StatusSnapshot): StatusSnapshot {
  return {
    ...st,
    health: 'gray',
    selected_line: null,
    active_line: null,
    previous_line: null,
    connected_since: null,
    checking: false,
    switch_mode: 'seamless',
    loaded_switch_mode: null,
    switching_seamless: false,
    last_switch_closed: null,
    verification: null,
    restart: null,
    line_retry: null,
    failure_detail: null,
    foreign_core: false,
    direct_program_count: 0,
    notices: [],
  };
}

export class MockTransport implements Transport {
  private status!: StatusSnapshot;
  private lines!: LineList;
  private routing: Routing = sampleRouting();
  private prefs: PreferencesView = samplePreferences();
  private activity: ActivityEntry[] = [];
  private coreLog: CoreLogLine[] = [];
  private info;
  private link: LinkState = 'ready';
  private flags: MockFlags = {};
  private params = new Map<string, LineParams>();
  private selfTestRunning = false;
  /** This "account's" access, sent with the link like the shell does. */
  private access: AccessInfo = { ...FULL_ACCESS };
  /** Every request type received, in order (tests use it to prove what a guest never asks). */
  readonly received: string[] = [];
  private timedOut = new Set<string>();
  /** Request kinds whose next request times out (`timeoutNext`). */
  private timeoutKinds = new Set<string>();
  private rulesUpdating = false;
  private restores = new Set<string>();
  private fileFailures = new Map<string, unknown>();
  /** Backups the pretend save "saved" (tests read it). */
  readonly savedBackups: string[] = [];
  /** The `ui` text the last export carried (tests read it). */
  lastBackupUi: string | null = null;
  /** What the next "open a backup file" dialog returns (null: cancelled). */
  private pickedBackup: PickedFile | null = null;
  private probe: ServiceProbe = { installed: true, state: 'running', start_type: 'auto', pipe: true };
  /** What the next "choose a program file" dialog returns (null: cancelled). */
  private picked: PickedProgram | null = { name: 'example-tool.exe', place: 'local' };
  private previews = new Map<string, { preview: ImportPreview; source: ImportSourceKind }>();
  private exports = new Map<string, { export: DiagnosticsExport; bytes: Uint8Array }>();
  private timers = new Set<ReturnType<typeof setTimeout>>();
  private feed: ReturnType<typeof setInterval> | null = null;
  private seq = 0;
  private logSeq = 1000;
  private readonly freeze: boolean;
  private readonly speed: number;
  private readonly now: () => number;
  private readonly chunkLimit: number;

  private eventListeners = new Set<Listener<Event>>();
  private linkListeners = new Set<Listener<LinkInfo>>();
  private navigateListeners = new Set<(page: string, lineId: string | null) => void>();
  private windowListeners = new Set<(visible: boolean) => void>();

  constructor(options: MockOptions = {}) {
    this.freeze = options.freeze ?? false;
    this.speed = options.speed ?? 1;
    this.now = options.now ?? (() => Date.now());
    this.chunkLimit = options.chunkLimit ?? 64 * 1024;
    this.info = sampleAppInfo(this.now());
    this.loadScenario(options.scenario ?? 'idle');
  }

  /* ---------------- Scenario control (mock only) ---------------- */

  loadScenario(id: ScenarioId): void {
    this.clearTimers();
    const now = this.now();
    const s = buildScenario(id, now);
    this.status = s.status;
    this.lines = s.lines;
    this.flags = s.flags;
    this.access = { ...s.access };
    this.probe = { ...s.probe };
    this.timedOut.clear();
    this.routing = sampleRouting();
    if (this.flags.uncheckedPrograms) this.routing.unchecked_programs = [...this.routing.direct_programs];
    if (this.flags.assistPartlyListed) this.routing.direct_programs = [...this.routing.direct_programs, SAMPLE_ASSIST_CATALOG[0]!];
    if (this.flags.programBlocked) {
      // The game is told to use a line without its key: it has no network now.
      this.routing.program_lines = this.routing.program_lines.map((p) => ({ ...p, line_id: 'l-b' }));
      this.later(300, () =>
        this.alert({
          code: 'PROGRAM_BLOCKED',
          level: 'warn',
          title: '有程序暂时不能联网',
          message: '“example-game.exe”指定走的线路“线路 B”现在用不了（线路缺少密钥），它暂时不能联网。',
          offer_switch: null,
          line_id: 'l-b',
        }),
      );
    }
    this.routing.program_line_states = this.lineStates(this.routing.program_lines);
    const cut = this.flags.restoreInterrupted;
    if (cut) {
      this.later(300, () =>
        this.alert({ code: 'RESTORE_INTERRUPTED', level: 'warn', title: INTERRUPTED_TITLE, message: INTERRUPTED_TEXTS[cut], offer_switch: null, line_id: null }),
      );
    }
    this.params.clear();
    this.prefs = samplePreferences();
    this.prefs.preferences.switch_mode = s.status.switch_mode;
    this.activity = s.lines.lines.length ? sampleActivity(now) : [];
    const running = ['connected', 'switching', 'stopping'].includes(s.status.stage);
    this.coreLog = running ? sampleCoreLog(now, s.status.active_line) : [];
    this.setLink(s.link);
    this.emit({ type: 'status', snapshot: clone(this.status) });
    this.emit({ type: 'lines_changed', list: clone(this.lines) });
    this.emit({ type: 'routing_changed', routing: clone(this.routing) });
    this.emit({ type: 'preferences_changed', preferences: clone(this.prefs) });
    if (id === 'danger-restarting') this.scheduleRestart();
    if (running) this.startFeed();
  }

  /** Mock only: pretend the shell hid the main window to the tray or showed it (`qz:window`). */
  showWindow(visible: boolean): void {
    for (const l of this.windowListeners) l(visible);
  }

  /** Mock only: pretend the shell asked the interface to show a page (`qz:navigate`). */
  navigate(page: string, lineId: string | null = null): void {
    for (const l of this.navigateListeners) l(page, lineId);
  }

  /** Mock only: the next request of this kind (or the backup save) fails with the shell's `timeout`. */
  timeoutNext(kind: Request['type'] | 'save_backup'): void {
    this.timeoutKinds.add(kind);
  }

  /** Mock only: this account becomes a guest or gets full access (the link is sent again). */
  setAccess(level: AccessLevel): void {
    this.access = { ...this.access, level, managed: true };
    for (const l of this.linkListeners) l(this.linkInfo());
  }

  dispose(): void {
    this.clearTimers();
    this.eventListeners.clear();
    this.linkListeners.clear();
    this.navigateListeners.clear();
    this.windowListeners.clear();
  }

  /* ---------------- Transport ---------------- */

  onEvent(listener: Listener<Event>): Unsubscribe {
    this.eventListeners.add(listener);
    return () => this.eventListeners.delete(listener);
  }

  async getLink(): Promise<LinkInfo> {
    return this.linkInfo();
  }

  onLink(listener: Listener<LinkInfo>): Unsubscribe {
    this.linkListeners.add(listener);
    return () => this.linkListeners.delete(listener);
  }

  async retryLink(): Promise<void> {
    if (this.link === 'ready') return;
    this.setLink('connecting');
    this.later(800, () => {
      // The service "comes back" with an ordinary idle state.
      this.loadScenario('idle');
    });
  }

  /** A browser has no shell; only the legacy-running scenario answers, to preview the notice. */
  async shellInfo(): Promise<ShellInfo | null> {
    // The preview stands in for a shell too, so the version shows in settings.
    return {
      shell_version: this.info.service_version,
      legacy_running: this.flags.legacyRunning === true,
      elevated: this.flags.elevated === true,
      other_account: this.flags.otherAccount === true,
      window_visible: this.flags.windowHidden !== true,
    };
  }

  /** Mock only: pretend the old version was quit (or started again). */
  setLegacyRunning(running: boolean): void {
    this.flags.legacyRunning = running;
  }

  /** Mock only: whether qz_shell_info reports the main window hidden (as after a start at sign-in). */
  setWindowHidden(hidden: boolean): void {
    this.flags.windowHidden = hidden;
  }

  /** Mock only: what the backup file dialog will return next. */
  setPickedBackup(f: PickedFile | null): void {
    this.pickedBackup = f;
  }

  /** Mock only: the next save or pick fails with this shell error (and its message). */
  failNextFile(kind: 'save' | 'pick', code: string, message?: string): void {
    this.fileFailures.set(kind, { source: 'shell', code, ...(message ? { message } : {}) });
  }

  /** No shell in a preview: saving is pretended, only the name comes back; nothing is downloaded. */
  async saveBackup(file: DiagnosticsExport): Promise<string> {
    const fail = this.fileFailures.get('save');
    this.fileFailures.delete('save');
    if (fail) throw toBackendError(fail);
    if (this.timeoutKinds.delete('save_backup')) throw new BackendError({ source: 'shell', code: 'timeout' });
    if (!this.exports.has(file.export_id)) throw serviceError('not_found', '备份文件已过期，请重新导出。');
    this.savedBackups.push(file.file_name);
    return file.file_name;
  }

  async pickBackup(): Promise<PickedFile | null> {
    const fail = this.fileFailures.get('pick');
    this.fileFailures.delete('pick');
    if (fail) throw toBackendError(fail);
    return this.pickedBackup ?? { name: BACKUP_FILE_NAME, text: sampleBackupText(this.flags.plainBackup ? null : SAMPLE_PASSPHRASE, this.now() - 86_400_000) };
  }

  /** Mock only: what the program file dialog will return next. */
  setPickedProgram(p: PickedProgram | null): void {
    this.picked = p;
  }

  /** Stands for the shell's own start entry of this Windows account. */
  private ownLaunch = false;
  async launchAtLogin(): Promise<boolean> {
    return this.ownLaunch;
  }
  async setLaunchAtLogin(on: boolean): Promise<boolean> {
    this.received.push('set_launch_at_login');
    // As the shell: a refusal with its sentence, or a write that reads back unchanged (e.g. a policy).
    if (this.flags.otherAccount) throw toBackendError({ source: 'shell', code: 'save_failed', message: '现在是以另一个管理员账户的身份打开的，这里改不了你自己账户的开机启动。' });
    if (this.flags.autostartRefused) throw toBackendError({ source: 'shell', code: 'save_failed', message: '没能修改开机启动设置，请稍后再试。' });
    if (!this.flags.autostartStuck) this.ownLaunch = on;
    return this.ownLaunch;
  }

  async pickProgram(): Promise<PickedProgram | null> {
    return this.picked ? { ...this.picked } : null;
  }

  async userGuide(): Promise<string | null> {
    return this.flags.guideMissing ? null : SAMPLE_GUIDE;
  }

  async serviceProbe(): Promise<ServiceProbe | null> {
    return { ...this.probe };
  }

  /** A browser cannot open the Downloads folder; nothing to do. */
  async revealDownload(_fileName: string): Promise<void> {}

  /** A browser saves downloads itself; there is no shell to report back. */
  onDownload(): Unsubscribe {
    return () => undefined;
  }

  onWindow(listener: (visible: boolean) => void): Unsubscribe {
    this.windowListeners.add(listener);
    return () => this.windowListeners.delete(listener);
  }

  onNavigate(listener: (page: string, lineId: string | null) => void): Unsubscribe {
    this.navigateListeners.add(listener);
    return () => this.navigateListeners.delete(listener);
  }

  async request(request: Request): Promise<Response> {
    this.received.push(request.type);
    if (this.link === 'unavailable' || this.link === 'connecting') throw new BackendError({ source: 'shell', code: 'service_unavailable' });
    if (this.link === 'incompatible') throw new BackendError({ source: 'shell', code: 'incompatible_service' });
    if (this.timeoutKinds.delete(request.type)) throw new BackendError({ source: 'shell', code: 'timeout' });
    if (this.flags.timeout && !READ_ONLY.has(request.type) && !this.timedOut.has(request.type)) {
      // Each kind of action times out once, so "retry" can be shown to work.
      this.timedOut.add(request.type);
      throw new BackendError({ source: 'shell', code: 'timeout' });
    }
    // Like the service: a guest may only ask whether it is connected.
    if (this.access.level === 'guest' && !GUEST_REQUESTS.has(request.type)) throw serviceError('not_authorized', '没有权限');
    return this.handle(request);
  }

  /* ---------------- Plumbing ---------------- */

  private linkInfo(): LinkInfo {
    return {
      state: this.link,
      service_version: this.link === 'ready' || this.link === 'incompatible' ? this.info.service_version : null,
      access: this.link === 'ready' ? { ...this.access } : null,
    };
  }

  private setLink(state: LinkState): void {
    if (this.link === state) return;
    this.link = state;
    const info = this.linkInfo();
    for (const l of this.linkListeners) l(info);
  }

  private clearTimers(): void {
    for (const t of this.timers) clearTimeout(t);
    this.timers.clear();
    if (this.feed) clearInterval(this.feed);
    this.feed = null;
  }

  private later(ms: number, fn: () => void): void {
    if (this.speed === 0) {
      fn();
      return;
    }
    const t = setTimeout(() => {
      this.timers.delete(t);
      fn();
    }, ms * this.speed);
    this.timers.add(t);
  }

  private id(prefix: string): string {
    this.seq += 1;
    return `${prefix}${this.seq.toString(36)}`;
  }

  /** A guest receives reduced status snapshots and nothing else, as from the service. */
  private emit(event: Event): void {
    let out: Event | null = event;
    if (this.access.level === 'guest') out = event.type === 'status' ? { type: 'status', snapshot: guestStatus(event.snapshot) } : null;
    if (out) for (const l of this.eventListeners) l(clone(out));
  }

  private setStatus(patch: Partial<StatusSnapshot>): void {
    this.status = { ...this.status, ...patch, updated_at: this.now() };
    this.emit({ type: 'status', snapshot: clone(this.status) });
  }

  private changedLines(): LineList {
    this.lines.revision += 1;
    this.emit({ type: 'lines_changed', list: clone(this.lines) });
    return clone(this.lines);
  }

  private record(kind: ActivityKind, level: Level, message: string): void {
    const last = this.activity.at(-1)?.seq ?? 0;
    const entry: ActivityEntry = { seq: last + 1, at: this.now(), kind, level, message };
    this.activity.push(entry);
    this.emit({ type: 'activity', entry });
  }

  private alert(alert: Omit<Alert, 'at'>): void {
    this.emit({ type: 'alert', alert: { ...alert, at: this.now() } });
  }

  private lineName(id: string | null): string {
    return this.lines.lines.find((l) => l.id === id)?.name ?? '';
  }

  private findLine(id: string): LineSummary {
    const line = this.lines.lines.find((l) => l.id === id);
    if (!line) throw serviceError('not_found', '找不到这条线路');
    return line;
  }

  private okVerification(lineId: string): Verification {
    return {
      line_id: lineId,
      checked_at: this.now(),
      overall: 'ok',
      exit_ip: SAMPLE_EXIT_IP,
      domain_exit_ip: null,
      real_ip_masked: SAMPLE_REAL_IP_MASKED,
      expected_ips: [SAMPLE_EXIT_IP],
      dns_through_tunnel: true,
      china_reachable: true,
      findings: [{ code: 'exit_ok', verdict: 'ok' }],
    };
  }

  private startFeed(): void {
    if (this.freeze || this.speed === 0 || this.feed) return;
    this.feed = setInterval(() => {
      if (this.status.stage !== 'connected') return;
      this.logSeq += 1;
      const line = coreLogLine(this.logSeq, this.now(), this.status.active_line);
      this.coreLog.push(line);
      if (this.coreLog.length > 500) this.coreLog.shift();
      this.emit({ type: 'core_log', lines: [line] });
    }, 2500);
  }

  private runCheck(delay = 1200): void {
    this.setStatus({ checking: true });
    this.later(delay, () => {
      if (this.status.stage !== 'connected' || !this.status.active_line) return;
      const v = this.okVerification(this.status.active_line);
      this.setStatus({ checking: false, verification: v, health: 'green' });
      this.record('check_passed', 'ok', `线路检查全部正常，出口 IP ${v.exit_ip ?? ''}`);
    });
  }

  private goConnected(lineId: string | null): void {
    this.setStatus({
      stage: 'connected',
      health: 'yellow',
      active_line: lineId,
      previous_line: null,
      connected_since: this.status.connected_since ?? this.now(),
      loaded_switch_mode: this.prefs.preferences.switch_mode,
      switching_seamless: false,
      verification: null,
      restart: null,
      line_retry: null,
      failure: null,
      failure_detail: null,
    });
    this.startFeed();
    this.runCheck();
  }

  private scheduleRestart(): void {
    if (this.freeze) return;
    const due = this.status.restart?.reconnect_at ?? this.now();
    this.later(Math.max(0, due - this.now()), () => {
      if (this.status.stage !== 'restarting' || !this.status.restart) return;
      this.setStatus({ restart: { ...this.status.restart, reconnect_at: null } });
      this.later(1500, () => this.recovered());
    });
  }

  private recovered(): void {
    if (this.status.stage !== 'restarting' && this.status.stage !== 'starting') return;
    const name = this.lineName(this.status.active_line);
    this.record('reconnected', 'ok', `已重新连接“${name}”`);
    this.alert({ code: 'RECOVERED', level: 'ok', title: '已恢复连接', message: `海外网站重新走“${name}”。`, offer_switch: null, line_id: this.status.active_line });
    this.goConnected(this.status.active_line);
  }

  /* ---------------- Requests ---------------- */

  private async handle(request: Request): Promise<Response> {
    const ack: Response = { type: 'ack' };
    const lines = (): Response => ({ type: 'lines', list: clone(this.lines) });

    switch (request.type) {
      case 'ping':
        return { type: 'pong' };
      case 'get_status':
        return { type: 'status', snapshot: clone(this.access.level === 'guest' ? guestStatus(this.status) : this.status) };
      case 'get_app_info':
        return { type: 'app_info', info: clone(this.info) };

      case 'connect': {
        // The service's TRIAL_BUSY.
        if (this.selfTestRunning) throw serviceError('busy', '正在自检，网络核心暂时被占用，请稍候再连接。');
        const st = this.status;
        const selected = this.lines.selected;
        if (!selected) throw serviceError('no_usable_line', '还没有可用的线路');
        if (st.foreign_core) throw serviceError('foreign_core', '另一个代理程序在运行');
        if (!this.findLine(selected).usable) throw serviceError('no_usable_line', '这条线路现在不能用');
        if (st.stage !== 'idle' && st.stage !== 'failed') return ack;
        this.setStatus({ stage: 'starting', health: 'yellow', active_line: selected, failure: null, verification: null, connected_since: null, restart: null, notices: [] });
        this.later(1400, () => {
          if (this.status.stage !== 'starting') return;
          this.record('connected', 'ok', `已连接“${this.lineName(this.status.active_line)}”`);
          this.goConnected(this.status.active_line);
        });
        return ack;
      }
      case 'disconnect':
      case 'prepare_quit': {
        if (this.status.stage === 'idle') return ack;
        this.clearTimers();
        this.setStatus({ stage: 'stopping', health: 'yellow', checking: false, line_retry: null });
        this.later(700, () => {
          this.setStatus({
            stage: 'idle',
            health: 'gray',
            active_line: null,
            previous_line: null,
            connected_since: null,
            loaded_switch_mode: null,
            verification: null,
            restart: null,
            failure: null,
            failure_detail: null,
            notices: [],
          });
          this.record('disconnected', 'info', '已断开连接');
        });
        return ack;
      }
      case 'reconnect_now': {
        const st = this.status;
        if (st.stage === 'restarting' || st.stage === 'failed') {
          this.clearTimers();
          this.setStatus({ stage: 'starting', health: 'yellow', restart: null, failure: null, active_line: st.active_line ?? this.lines.selected });
          this.later(1200, () => this.recovered());
        } else if (st.stage === 'connected') {
          this.setStatus({ verification: null, connected_since: this.now() });
          this.runCheck();
        }
        return ack;
      }
      case 'verify_now':
        if (this.status.stage === 'connected' && !this.status.checking) {
          this.setStatus({ verification: null });
          this.runCheck(900);
        }
        return ack;
      case 'select_line': {
        const line = this.findLine(request.line_id);
        const st = this.status;
        this.lines.selected = line.id;
        this.changedLines();
        if (st.stage === 'connected' && st.active_line !== line.id) {
          const from = st.active_line;
          const seamless = this.prefs.preferences.switch_mode === 'seamless';
          this.setStatus({ stage: 'switching', health: 'yellow', selected_line: line.id, previous_line: from, verification: null, line_retry: null, switching_seamless: seamless });
          this.later(1300, () => {
            if (this.status.stage !== 'switching') return;
            this.record('line_switched', 'info', `已从“${this.lineName(from)}”切换到“${line.name}”`);
            this.setStatus({ selected_line: line.id, last_switch_closed: seamless ? 12 : null });
            this.goConnected(line.id);
          });
        } else {
          this.setStatus({ selected_line: line.id, failure: st.stage === 'failed' && st.failure !== 'restart_failed' ? null : st.failure, stage: st.stage === 'failed' && st.failure !== 'restart_failed' ? 'idle' : st.stage });
          this.record('line_selected', 'info', `下次连接使用“${line.name}”`);
        }
        return ack;
      }

      case 'list_lines':
        return lines();
      case 'rename_line': {
        const name = request.name.trim();
        if (!name || [...name].length > 64) throw serviceError('invalid_argument', '名称不能为空，最多 64 个字');
        this.findLine(request.line_id).name = name;
        this.changedLines();
        return lines();
      }
      case 'delete_lines': {
        const ids = new Set(request.line_ids);
        for (const id of ids) this.findLine(id);
        if (lineInUse(this.status, [...ids])) throw serviceError('busy', '这条线路正在使用，请先断开或切换到其他线路再删除。');
        this.lines.lines = this.lines.lines.filter((l) => !ids.has(l.id));
        for (const s of this.lines.subscriptions) s.line_count = this.lines.lines.filter((l) => l.source.type === 'subscription' && l.source.subscription_id === s.id).length;
        // Like the service: programs told to use a deleted line are taken off the routing.
        const kept = this.routing.program_lines.filter((p) => !ids.has(p.line_id));
        if (kept.length !== this.routing.program_lines.length) {
          this.routing = { ...this.routing, revision: this.routing.revision + 1, program_lines: kept, program_line_states: this.lineStates(kept) };
          this.emit({ type: 'routing_changed', routing: clone(this.routing) });
        }
        if (this.status.active_line && ids.has(this.status.active_line) && this.status.stage !== 'idle') await this.handle({ type: 'disconnect' });
        if (this.lines.selected && ids.has(this.lines.selected)) {
          this.lines.selected = this.lines.lines[0]?.id ?? null;
          this.setStatus({ selected_line: this.lines.selected });
        }
        this.changedLines();
        return lines();
      }
      case 'reorder_lines': {
        const byId = new Map(this.lines.lines.map((l) => [l.id, l]));
        const ids = request.line_ids;
        if (ids.length !== byId.size || new Set(ids).size !== ids.length || ids.some((id) => !byId.has(id))) {
          throw serviceError('invalid_argument', '顺序里的线路和现有线路对不上');
        }
        this.lines.lines = ids.map((id) => byId.get(id)!);
        this.changedLines();
        return lines();
      }
      case 'set_line_pinned':
        this.findLine(request.line_id).pinned = request.pinned;
        this.changedLines();
        return lines();
      case 'set_line_verification': {
        const line = this.findLine(request.line_id);
        this.checkMode(request.mode);
        // The service always fills in the grace minutes of "follow a domain".
        const mode = request.mode.type === 'follow_domain' ? { ...request.mode, grace_minutes: request.mode.grace_minutes ?? 10 } : request.mode;
        line.verification = { ...line.verification, mode: clone(mode), via_relay: request.via_relay };
        this.changedLines();
        return lines();
      }
      case 'refresh_subscriptions': {
        const targets = this.lines.subscriptions.filter((s) => request.subscription_id === null || s.id === request.subscription_id);
        if (request.subscription_id !== null && targets.length === 0) throw serviceError('not_found', '找不到这个订阅');
        for (const s of targets) s.updating = true;
        this.changedLines();
        this.later(1200, () => {
          for (const s of targets) {
            s.updating = false;
            s.last_error = null;
            s.updated_at = this.now();
            this.record('subscription_updated', 'info', `订阅“${s.name}”已更新，共 ${s.line_count} 条线路`);
          }
          this.changedLines();
        });
        return ack;
      }
      case 'remove_subscription': {
        const sub = this.lines.subscriptions.find((s) => s.id === request.subscription_id);
        if (!sub) throw serviceError('not_found', '找不到这个订阅');
        const ids = this.lines.lines.filter((l) => l.source.type === 'subscription' && l.source.subscription_id === sub.id).map((l) => l.id);
        if (lineInUse(this.status, ids)) throw serviceError('busy', '这个订阅里有线路正在使用，请先断开或切换到其他线路再删除。');
        if (ids.length) await this.handle({ type: 'delete_lines', line_ids: ids });
        this.lines.subscriptions = this.lines.subscriptions.filter((s) => s.id !== sub.id);
        this.changedLines();
        return lines();
      }

      case 'preview_import':
        return { type: 'import_preview', preview: this.preview(request.source) };
      case 'confirm_import':
        return { type: 'import_result', result: this.confirm(request) };

      case 'get_routing': {
        const answer = clone(this.routing);
        if (this.flags.routingConflict) {
          // Someone else changes the rules right after this read; the next save will conflict.
          this.flags.routingConflict = false;
          this.routing = { ...this.routing, revision: this.routing.revision + 1 };
        }
        return { type: 'routing', routing: answer };
      }
      case 'set_routing': {
        if (request.base_revision !== null && request.base_revision !== this.routing.revision) {
          throw serviceError('conflict', '分流设置刚被别处改过');
        }
        const direct = request.direct_programs;
        const all = [...direct, ...request.program_lines.map((p) => p.program)];
        if (all.some((p) => !EXE.test(p))) throw serviceError('invalid_argument', '程序名不合法');
        // The service refuses names running from the Windows folder or a network location.
        const blocked = direct.find((p) => p.toLowerCase().startsWith('example-system'));
        if (blocked) throw serviceError('invalid_argument', `“${blocked}”正在从Windows 目录运行，这类程序可能替别的程序联网，不能加入分流名单。`);
        if (new Set(all.map((p) => p.toLowerCase())).size !== all.length) throw serviceError('invalid_argument', '同一个程序出现了两次');
        if (request.program_lines.some((p) => !this.lines.lines.some((l) => l.id === p.line_id))) throw serviceError('not_found', '所选线路不存在');
        // Names not running now cannot be located yet: they stay "unchecked" until they run.
        const running = new Set(SAMPLE_RUNNING_PROGRAMS.map((p) => p.toLowerCase()));
        const unchecked = all.filter((p) => !running.has(p.toLowerCase()) && (this.routing.unchecked_programs.includes(p) || !this.listed(p)));
        this.routing = { revision: this.routing.revision + 1, direct_programs: [...direct], program_lines: clone(request.program_lines), unchecked_programs: unchecked, program_line_states: this.lineStates(request.program_lines) };
        this.setStatus({ direct_program_count: direct.length });
        this.emit({ type: 'routing_changed', routing: clone(this.routing) });
        return { type: 'routing', routing: clone(this.routing) };
      }
      case 'list_running_programs':
        return { type: 'running_programs', programs: { programs: [...SAMPLE_RUNNING_PROGRAMS], truncated: false } };

      case 'get_preferences':
        return { type: 'preferences', preferences: clone(this.prefs) };
      case 'set_preferences': {
        if (request.base_revision !== null && request.base_revision !== this.prefs.revision) throw serviceError('conflict', '设置刚被别处改过');
        const p = { ...this.prefs.preferences };
        if (request.theme !== null) p.theme = request.theme;
        if (request.close_to_tray !== null) p.close_to_tray = request.close_to_tray;
        if (request.launch_at_login !== null) p.launch_at_login = request.launch_at_login;
        if (request.connect_on_launch !== null) p.connect_on_launch = request.connect_on_launch;
        if (request.switch_mode !== null) p.switch_mode = request.switch_mode;
        if (request.hide_after_connect !== null) p.hide_after_connect = request.hide_after_connect;
        const until = request.troubleshoot === null ? this.prefs.troubleshoot_until : request.troubleshoot ? this.now() + 30 * 60_000 : null;
        this.prefs = { revision: this.prefs.revision + 1, preferences: p, troubleshoot_until: until };
        if (request.switch_mode !== null) this.setStatus({ switch_mode: p.switch_mode });
        this.emit({ type: 'preferences_changed', preferences: clone(this.prefs) });
        return { type: 'preferences', preferences: clone(this.prefs) };
      }

      case 'list_activity': {
        const kinds = new Set(request.kinds);
        const limit = Math.min(200, Math.max(1, request.limit));
        const matching = this.activity
          .filter((e) => (request.before === null || e.seq < request.before) && (kinds.size === 0 || kinds.has(e.kind)))
          .sort((a, b) => b.seq - a.seq);
        const entries = matching.slice(0, limit);
        const more = matching.length > limit;
        return { type: 'activity', page: { entries: clone(entries), next_before: more ? (entries.at(-1)?.seq ?? null) : null } };
      }
      case 'tail_core_log': {
        const max = Math.min(500, Math.max(1, request.max_lines));
        const newer = this.coreLog.filter((l) => request.after === null || l.seq > request.after);
        const lines = newer.slice(-max);
        return { type: 'core_log', tail: { lines: clone(lines), skipped: newer.length > lines.length } };
      }
      case 'clear_core_log':
        this.coreLog = [];
        return ack;

      case 'export_diagnostics': {
        const exp = await this.prepareExport();
        return { type: 'diagnostics_exported', export: exp };
      }
      case 'read_diagnostics_chunk': {
        const held = this.exports.get(request.export_id);
        if (!held) throw serviceError('not_found', '诊断包已过期，请重新导出');
        const len = Math.min(request.max_len, MAX_DIAGNOSTICS_CHUNK_BYTES, this.chunkLimit);
        const part = held.bytes.subarray(request.offset, request.offset + len);
        return {
          type: 'diagnostics_chunk',
          chunk: { export_id: request.export_id, offset: request.offset, data: bytesToBase64(part), eof: request.offset + part.length >= held.bytes.length },
        };
      }

      // Access for accounts that do not manage Qingzhou; the interface has no page for it yet.
      case 'get_access':
        return { type: 'access', access: { ...this.access } };
      case 'set_shared_control':
        this.access = { ...this.access, managed: true, shared_control: request.allowed };
        // The shell sends the link again whenever the access changes.
        for (const l of this.linkListeners) l(this.linkInfo());
        return { type: 'access', access: { ...this.access } };

      case 'update_rules':
        // Same gate as the service: connected, and the exit IP confirmed by the last check.
        if (this.status.stage !== 'connected') throw serviceError('not_connected', '连接后才能更新国内网站名单。');
        if (!rulesUpdatable(this.status)) throw serviceError('not_connected', '出口 IP 核对通过后才能更新国内网站名单。');
        if (this.rulesUpdating) throw serviceError('busy', '国内网站名单正在更新，请稍候。');
        this.rulesUpdating = true;
        this.later(900, () => {
          this.rulesUpdating = false;
          this.info = { ...this.info, rules_updated_at: this.now() };
          this.record('rules_updated', 'info', '国内网站名单已更新：geoip-cn.srs、geosite-cn.srs');
        });
        return ack;

      case 'get_line_params':
        return { type: 'line_params', params: clone(this.lineParams(request.line_id)) };
      case 'set_line_params':
        return { type: 'line_params', params: clone(this.setLineParams(request)) };
      case 'get_line_fingerprints': {
        const p = this.lineParams(request.line_id);
        const secrets = p.secrets.filter((s) => s.set).map((s) => ({ slot: s.slot, fingerprint: sampleFingerprint(`${request.line_id}/${s.slot}`) }));
        const wireguard_public_key = p.protocol === 'wireguard' && secrets.some((s) => s.slot === 'private_key') ? samplePublicKey(request.line_id) : null;
        return { type: 'line_fingerprints', fingerprints: { line_id: request.line_id, secrets, wireguard_public_key } };
      }
      case 'get_routing_suggestions': {
        const missing = SAMPLE_ASSIST_PROGRAMS.filter((p) => !this.routing.direct_programs.some((d) => d.toLowerCase() === p));
        return {
          type: 'routing_suggestions',
          suggestions: this.flags.suggestAssist && missing.length ? [{ kind: 'awesun', programs: missing }] : [],
          // Offered whether detected or not: all of the group's names, listed ones included.
          groups: [{ kind: 'awesun', programs: [...SAMPLE_ASSIST_CATALOG] }],
        };
      }
      case 'run_self_test': {
        if (this.selfTestRunning) throw serviceError('busy', '另一次自检还在进行。');
        this.selfTestRunning = true;
        const started = this.now();
        try {
          await new Promise<void>((resolve) => this.later(1500, resolve));
        } finally {
          this.selfTestRunning = false;
        }
        const connected = !['idle', 'failed'].includes(this.status.stage);
        return { type: 'self_test', report: sampleSelfTest(started, this.now(), this.flags.selfTestFails === true, connected) };
      }
      case 'take_over_management':
        if (!this.flags.elevated) throw serviceError('not_authorized', '只有以管理员身份运行的轻舟才能接管管理。');
        this.access = { ...this.access, level: 'full', managed: true };
        for (const l of this.linkListeners) l(this.linkInfo());
        this.reloadAfterAccess();
        return { type: 'access', access: { ...this.access } };

      case 'export_backup': {
        const pass = request.passphrase || null;
        const bytes = new TextEncoder().encode(sampleBackupText(pass, this.now()));
        const file = { export_id: this.id('b'), file_name: BACKUP_FILE_NAME, size_bytes: bytes.length, sha256: await sha256Hex(bytes) };
        this.exports.set(file.export_id, { export: file, bytes });
        this.lastBackupUi = request.ui;
        const notes = this.lines.lines.some((l) => !l.has_secret) ? [SAMPLE_EXPORT_NOTE] : [];
        return {
          type: 'backup_exported',
          backup: {
            file,
            encrypted: pass !== null,
            summary: {
              lines: this.lines.lines.filter((l) => l.has_secret).length,
              subscriptions: this.lines.subscriptions.length,
              direct_programs: this.routing.direct_programs.length,
              program_lines: this.routing.program_lines.length,
              notes,
            },
          },
        };
      }
      case 'preview_restore': {
        if (!['idle', 'failed'].includes(this.status.stage)) throw serviceError('busy', BACKUP_MESSAGES.whileConnected);
        if (!request.text.trim()) throw serviceError('invalid_argument', BACKUP_MESSAGES.empty);
        const file = readSampleBackup(request.text);
        if (!file) throw serviceError('invalid_argument', BACKUP_MESSAGES.notBackup);
        const pass = request.passphrase || null;
        if (file.lock && !pass) return { type: 'restore_preview', preview: { state: 'needs_passphrase', created_at: file.created_at, app_version: file.app_version } };
        if (!passphraseFits(pass, file.lock)) throw serviceError('invalid_argument', BACKUP_MESSAGES.wrongPassphrase);
        const restore_id = this.id('r');
        this.restores.add(restore_id);
        return {
          type: 'restore_preview',
          preview: {
            state: 'ready',
            restore_id,
            expires_at: this.now() + 10 * 60_000,
            encrypted: file.lock !== null,
            created_at: file.created_at,
            app_version: file.app_version,
            summary: sampleRestoreSummary(),
          },
        };
      }
      case 'confirm_restore': {
        if (!['idle', 'failed'].includes(this.status.stage)) throw serviceError('busy', BACKUP_MESSAGES.whileConnected);
        if (!this.restores.delete(request.restore_id)) throw serviceError('not_found', '');
        if (this.flags.restoreConflict) throw serviceError('conflict', BACKUP_MESSAGES.changed);
        return { type: 'restore_result', result: sampleRestoreResult(this.flags.restorePartial === true) };
      }

      default:
        // Requests the interface does not use.
        throw serviceError('unsupported_request', '假后端还不支持这个请求');
    }
  }

  private lineParams(id: string): LineParams {
    const held = this.params.get(id);
    if (held) return held;
    let p = sampleLineParams(this.findLine(id));
    if (this.flags.oddFingerprint) p = { ...p, params: p.params.map((x) => (x.key === 'fingerprint' ? { ...x, value: 'netscape' } : x)) };
    this.params.set(id, p);
    return p;
  }

  /** Like the service: subscription lines are locked; certificate checking can only be turned on. */
  private setLineParams(update: { line_id: string; params: Array<{ key: LineParamKey; value: string }>; secrets: Array<{ slot: string; value: string }> }): LineParams {
    const line = this.findLine(update.line_id);
    const current = this.lineParams(update.line_id);
    if (!current.editable) throw serviceError('subscription_line', '这条线路来自订阅，参数以订阅为准，不能单独修改。');
    for (const p of update.params) {
      if (!current.params.some((c) => c.key === p.key)) throw serviceError('invalid_argument', '这条线路没有这个参数。');
      if (p.key === 'port' && !(Number(p.value) >= 1 && Number(p.value) <= 65535 && /^\d+$/.test(p.value.trim()))) {
        throw serviceError('invalid_argument', '端口要是 1 到 65535 之间的整数。');
      }
      if (p.key === 'server' && !p.value.trim()) throw serviceError('invalid_argument', '服务器地址不能为空。');
      if (p.key === 'fingerprint' && p.value && !(FINGERPRINTS as readonly string[]).includes(p.value)) throw serviceError('invalid_argument', '浏览器指纹的名字不对。');
      if (p.key === 'cert_check' && p.value.trim() !== 'system') {
        throw serviceError('invalid_argument', '证书校验方式只能在这里改为按系统证书校验（system），或填写公钥指纹');
      }
    }
    for (const s of update.secrets) if (!s.value.trim()) throw serviceError('invalid_argument', '新的密钥不能为空。');
    if (this.flags.paramsRefusedByCore && update.params.length) {
      // The service's sentence, with the core's own (sanitized, English) words as detail.
      throw serviceError(
        'invalid_argument',
        '网络核心不接受改动后的线路，没有保存。',
        'FATAL[0000] decode config at outbounds[0]: json: cannot unmarshal string into Go struct field Outbound.outbounds.server_port of type uint16',
      );
    }
    const next: LineParams = {
      ...current,
      params: current.params.map((c) => {
        const p = update.params.find((u) => u.key === c.key);
        return p ? { key: c.key, value: p.value.trim() } : c;
      }),
      secrets: current.secrets.map((c) => (update.secrets.some((s) => s.slot === c.slot) ? { slot: c.slot, set: true } : c)),
    };
    this.params.set(line.id, next);
    const host = next.params.find((p) => p.key === 'server')?.value ?? '';
    const port = next.params.find((p) => p.key === 'port')?.value ?? '';
    const insecure = next.params.find((p) => p.key === 'cert_check')?.value === 'insecure';
    // A line waiting for its login becomes usable once it has both halves.
    const loginDone =
      line.unusable_reason === 'missing_login' && !!next.params.find((p) => p.key === 'username')?.value && next.secrets.every((s) => s.slot !== 'password' || s.set);
    this.lines = {
      ...this.lines,
      revision: this.lines.revision + 1,
      lines: this.lines.lines.map((l) =>
        l.id === line.id
          ? { ...l, server: port ? `${host}:${port}` : host, insecure_tls: insecure, has_secret: l.has_secret || update.secrets.length > 0, ...(loginDone ? { usable: true, unusable_reason: null } : {}) }
          : l,
      ),
    };
    // The service's wording (params_changed): with a connection running, when the change applies.
    const active = ['starting', 'connected', 'switching', 'restarting'].includes(this.status.stage);
    this.record('lines_changed', 'info', active ? `已修改线路“${line.name}”的参数，下次连接或重新连接时生效` : `已修改线路“${line.name}”的参数`);
    this.emit({ type: 'lines_changed', list: clone(this.lines) });
    return next;
  }

  /** After a take-over the service sends the full status again (the guest one was reduced). */
  private reloadAfterAccess(): void {
    this.emit({ type: 'status', snapshot: clone(this.status) });
  }

  /** Per entry of program_lines: can its line be used now (the service's ProgramLineState). */
  private lineStates(entries: ProgramLine[]): ProgramLineState[] {
    return entries.map((p) => {
      const line = this.lines.lines.find((l) => l.id === p.line_id);
      if (!line) return { program: p.program, status: 'deleted', reason: null };
      if (!line.usable) return { program: p.program, status: 'unavailable', reason: line.unusable_reason === 'missing_secret' ? '线路缺少密钥' : line.unusable_reason === 'missing_login' ? '线路还没有填账号密码' : '线路参数有误' };
      return { program: p.program, status: 'usable', reason: null };
    });
  }

  private listed(program: string): boolean {
    return this.routing.direct_programs.includes(program) || this.routing.program_lines.some((p) => p.program === program);
  }

  private checkMode(mode: LineVerifyMode): void {
    if (mode.type === 'fixed') {
      if (mode.exits.length < 1 || mode.exits.length > 16 || mode.exits.some((e) => !IPV4_OR_NET.test(e))) {
        throw serviceError('invalid_argument', '固定出口要填 1 到 16 个 IPv4 地址或网段');
      }
    } else if (mode.type === 'follow_domain' && (!DOMAIN.test(mode.domain) || !mode.domain.includes('.'))) {
      throw serviceError('invalid_argument', '域名格式不对');
    } else if (mode.type === 'follow_domain' && mode.grace_minutes !== undefined && !(mode.grace_minutes >= 1 && mode.grace_minutes <= 1440)) {
      throw serviceError('invalid_argument', '宽限时间要在 1 到 1440 分钟之间');
    }
  }

  private preview(source: ImportSource): ImportPreview {
    let text: string;
    let fileName: string | null = null;
    let kind: ImportSourceKind = source.type;
    let groupName: string | null = null;

    if (source.type === 'subscription') {
      const url = source.url.trim();
      if (!url) throw serviceError('import_empty', '没有内容');
      if (!/^https:\/\/[^\s/@]+\/?\S*$/i.test(url)) throw serviceError('unsafe_url', '订阅地址只收 https，且不能带用户名密码');
      if (/fail/i.test(url)) throw serviceError('fetch_failed', '订阅地址打不开');
      text = SUBSCRIPTION_SAMPLE;
      groupName = source.name?.trim() || new URL(url).hostname;
    } else {
      text = source.type === 'text' ? source.text : source.content;
      fileName = source.type === 'file' ? source.file_name : null;
      if (!text.trim()) throw serviceError('import_empty', '没有内容');
      if (new TextEncoder().encode(text).length > 1572864) throw serviceError('import_too_large', '内容太大');
    }

    let found = recognizeOwnLines(text) ?? recognize(text, fileName);
    if (found.subscriptionUrl) {
      kind = 'subscription';
      if (!/^https:\/\//i.test(found.subscriptionUrl)) throw serviceError('unsafe_url', '订阅地址只收 https');
      if (/fail/i.test(found.subscriptionUrl)) throw serviceError('fetch_failed', '订阅地址打不开');
      groupName = new URL(found.subscriptionUrl).hostname;
      found = recognize(SUBSCRIPTION_SAMPLE);
    }
    if (!found.entries.length || found.entries.every((e) => e.rejection?.reason === 'unknown_format')) {
      throw serviceError('nothing_to_import', '没有找到可以导入的线路');
    }

    const entries: PreviewEntry[] = found.entries.map((e) => {
      const dup = e.rejection === null ? this.lines.lines.find((l) => l.kind === e.kind && l.server === e.server) : undefined;
      return dup ? { ...e, duplicate_of: dup.id } : e;
    });
    const preview: ImportPreview = {
      preview_id: this.id('p'),
      expires_at: this.now() + 10 * 60_000,
      source: kind,
      format: found.format,
      base64_wrapped: found.base64_wrapped,
      group_name: kind === 'subscription' ? groupName : null,
      entries,
      truncated: found.truncated,
    };
    this.previews.set(preview.preview_id, { preview, source: kind });
    return clone(preview);
  }

  private confirm(c: { preview_id: string; accept: number[]; allow_insecure: number[]; group_name: string | null }) {
    const held = this.previews.get(c.preview_id);
    if (!held || held.preview.expires_at < this.now()) throw serviceError('not_found', '预览已过期，请重新识别');
    const accept = new Set(c.accept);
    if (c.allow_insecure.some((i) => !accept.has(i))) throw serviceError('invalid_argument', 'allow_insecure 必须是 accept 的子集');
    this.previews.delete(c.preview_id);
    const allow = new Set(c.allow_insecure);

    let subscriptionId: string | null = null;
    if (held.source === 'subscription') {
      subscriptionId = this.id('s');
      this.lines.subscriptions.push({
        id: subscriptionId,
        name: c.group_name?.trim() || held.preview.group_name || 'subscription',
        host: held.preview.group_name ?? 'sub.example.com',
        line_count: 0,
        updated_at: this.now(),
        updating: false,
        last_error: null,
      });
    }

    const added: string[] = [];
    const updated: string[] = [];
    const failed: Array<{ index: number; name: string | null; rejection: ReturnType<typeof rejection> }> = [];
    for (const e of held.preview.entries) {
      if (!accept.has(e.index)) continue;
      if (e.rejection) {
        failed.push({ index: e.index, name: e.name, rejection: e.rejection });
        continue;
      }
      if (e.insecure_tls && !allow.has(e.index)) {
        failed.push({ index: e.index, name: e.name, rejection: rejection('insecure_not_allowed') });
        continue;
      }
      if (e.duplicate_of) {
        updated.push(e.duplicate_of);
        continue;
      }
      const id = this.id('l');
      const waiting = e.warnings.some((w) => w.code === 'login_missing');
      this.lines.lines.push({
        id,
        name: e.name ?? `${e.kind ?? 'line'} ${e.index + 1}`,
        kind: e.kind ?? 'trojan',
        transport: null,
        server: e.server ?? '',
        source: subscriptionId ? { type: 'subscription', subscription_id: subscriptionId } : { type: 'manual' },
        pinned: false,
        usable: !waiting,
        unusable_reason: waiting ? 'missing_login' : null,
        has_secret: true,
        insecure_tls: e.insecure_tls,
        verification: { mode: { type: 'learn' }, via_relay: false, remembered_exit: null, remembered_at: null },
        last_check: null,
      });
      added.push(id);
    }
    if (subscriptionId) {
      const sub = this.lines.subscriptions.find((s) => s.id === subscriptionId);
      if (sub) sub.line_count = added.length;
    }
    if (!this.lines.selected && this.lines.lines[0]) {
      this.lines.selected = this.lines.lines[0].id;
      this.setStatus({ selected_line: this.lines.selected });
    }
    this.changedLines();
    if (added.length) this.record('lines_imported', 'ok', `导入了 ${added.length} 条线路`);
    return { added, updated, unchanged: 0, failed, subscription_id: subscriptionId };
  }

  private async prepareExport(): Promise<DiagnosticsExport> {
    const lines = [
      'qingzhou diagnostics (sample)',
      `generated ${new Date(this.now()).toISOString()}`,
      ...Array.from({ length: 4000 }, (_, i) => `line ${i}: router ok ${SAMPLE_EXIT_IP}`),
    ];
    const bytes = new TextEncoder().encode(lines.join('\n'));
    const d = new Date(this.now());
    const p = (n: number) => String(n).padStart(2, '0');
    const exp: DiagnosticsExport = {
      export_id: this.id('x'),
      file_name: `qingzhou-diagnostics-${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}.zip`,
      size_bytes: bytes.length,
      sha256: await sha256Hex(bytes),
    };
    this.exports.set(exp.export_id, { export: exp, bytes });
    this.record('diagnostics_exported', 'info', `已准备诊断包 ${exp.file_name}`);
    return exp;
  }

  /** Mock only: corrupt a prepared package, to show that the checksum is verified. */
  corruptExport(exportId: string): void {
    const held = this.exports.get(exportId);
    if (held && held.bytes.length) held.bytes[0] = (held.bytes[0]! + 1) % 256;
  }

  /** Mock only: used by tests to stop timers between cases. */
  stop(): void {
    this.clearTimers();
  }
}

export type { ErrorCode };
