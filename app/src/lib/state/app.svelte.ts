/**
 * Application state shared by all pages: the link to the service, the latest protocol snapshots,
 * the clock, navigation and the import flow. Pages read from here and call actions; they never
 * talk to a concrete transport.
 */
import type {
  ActivityEntry,
  Alert,
  AppInfo,
  CoreLogLine,
  Event,
  ImportPreview,
  ImportResult,
  LineList,
  PreferencesPatch,
  PreferencesView,
  SelfTestReport,
  Routing,
  StatusSnapshot,
  Theme,
} from '@proto';
import { createBackend, preferencesPatch, type Backend } from '../backend';
import type { LinkInfo, ServiceProbe, Unsubscribe } from '../backend/types';
import { SCENARIO_PAGE, SCENARIO_PARAMS, type ScenarioId } from '../backend/scenario-ids';
import { copy } from '../copy';
import { presentStatus, type ActionId, type StatusView } from '../present/status';
import { buildConfirmation, initialSelection } from '../present/import';
import { errorText, isLinkError, isServiceCode, isTimeout, retryAfterTimeout, serviceMessage, timeoutText } from '../present/errors';
import { DiagnosticsError, downloadDiagnostics, saveDiagnosticsFile, type SaveOutcome } from '../diagnostics';
import { legacyChecker, type LegacyChecker } from '../shell/legacy';

export type PageId = 'home' | 'lines' | 'routing' | 'activity' | 'settings';
export const PAGES: PageId[] = ['home', 'lines', 'routing', 'activity', 'settings'];
export type ImportMethod = 'paste' | 'file' | 'subscription';

export interface ImportFlow {
  step: 'source' | 'preview' | 'result';
  method: ImportMethod;
  preview: ImportPreview | null;
  result: ImportResult | null;
}

export interface Notice {
  id: number;
  /** A second, quieter way in (e.g. "go to routing" next to "view line"). */
  secondary?: { label: string; run: () => void; page?: PageId } | null;
  /** Optional first line in the strong weight (alerts carry the service's own title). */
  title: string | null;
  text: string;
  tone: 'info' | 'warn' | 'danger';
  /** `page`: the button only takes you there, so it is hidden while that page is open. */
  action: { label: string; run: () => void; page?: PageId } | null;
}

export function isPage(value: string | null): value is PageId {
  return !!value && (PAGES as string[]).includes(value);
}

/** Alert code: a restore from a backup was interrupted (kept alert). */
const RESTORE_INTERRUPTED = 'RESTORE_INTERRUPTED';

/** Alert code: programs told to use a line that cannot be used now have no network. */
const PROGRAM_BLOCKED = 'PROGRAM_BLOCKED';

/** How long a plain confirmation stays. */
export const NOTICE_MS = 5000;
/** How long a notice stays that asks for something later, has a button, or reports a problem. */
export const NOTICE_LONG_MS = 20_000;
/** After the start-up answer paused the clock: when to ask the shell once more whether the window is shown. */
export const WINDOW_RECHECK_MS = 1000;

const EMPTY_LINES: LineList = { revision: 0, selected: null, lines: [], subscriptions: [] };

class AppStore {
  backend: Backend | null = null;
  loadScenario: ((id: ScenarioId) => void) | null = null;
  inShell = false;

  /** Link between shell and service; pages only render when it is `ready` and data is loaded. */
  link = $state<LinkInfo>({ state: 'connecting', service_version: null, access: null });
  loaded = $state(false);
  /** Increases after every full reload (link back to ready); pages refetch their own data then. */
  epoch = $state(0);
  status = $state<StatusSnapshot | null>(null);
  lines = $state<LineList>(EMPTY_LINES);
  prefs = $state<PreferencesView | null>(null);
  routing = $state<Routing | null>(null);
  appInfo = $state<AppInfo | null>(null);
  shellVersion = $state<string | null>(null);
  /** An older Qingzhou is running elsewhere on this machine (from qz_shell_info). */
  legacyRunning = $state(false);
  legacyChecking = $state(false);
  now = $state(Date.now());
  frozen = $state(false);
  page = $state<PageId>('home');
  importFlow = $state<ImportFlow | null>(null);
  notice = $state<Notice | null>(null);
  dismissed = $state<string[]>([]);
  /** Lines to draw attention to on the lines page (e.g. one the service says is not set up). */
  highlightLines = $state<string[]>([]);
  /** Programs the service suggests for the direct list (remote assistance), for the home hint. */
  suggestedDirect = $state<string[]>([]);
  /** What Windows says about the service while it cannot be reached (qz_service_probe). */
  serviceProbe = $state<ServiceProbe | null>(null);
  /** This interface runs as administrator (from qz_shell_info); only then may a guest take over. */
  elevated = $state(false);
  /** Opened with another administrator account's credentials (from the shell). */
  otherAccount = $state(false);
  /** The user guide is open over the page (guests can read it too). */
  guideOpen = $state(false);
  /** Open the parameter panel of this line once it is shown (preview scenarios). */
  openParams = $state<string | null>(null);
  /** The latest self-test result of this session, and whether one is running. */
  selfTest = $state<SelfTestReport | null>(null);
  selfTestRunning = $state(false);
  /** A demo state ran the self-test: the settings page brings its result into view once. */
  revealSelfTest = $state(false);
  /** The last mainland-list update asked for in this session failed. */
  rulesUpdateFailed = $state(false);
  busy = $state<ActionId | null>(null);
  /** Diagnostics download progress (0..1), null when idle. */
  exporting = $state<number | null>(null);
  /** Waiting for the saved file to be reported. */
  saving = $state(false);
  /** Theme forced by the URL or the dev panel; overrides the preference for this session. */
  themeOverride = $state<Theme | null>(null);
  systemDark = $state(false);
  scenario = $state<ScenarioId | null>(null);
  /** Preview aid from ?menu=last. */
  openLastMenu = $state(false);

  /**
   * Another Windows account manages Qingzhou here: only the stage of the connection may be read,
   * every other request is refused. Comes with the link (qz_link / qz:link), never asked for.
   */
  guest: boolean = $derived(this.link.state === 'ready' && this.link.access?.level === 'guest');
  view: StatusView | null = $derived(this.status ? presentStatus(this.status, this.lines, this.now) : null);
  resolvedTheme: 'light' | 'dark' = $derived.by(() => {
    const pref = this.themeOverride ?? this.prefs?.preferences.theme ?? 'system';
    return pref === 'system' ? (this.systemDark ? 'dark' : 'light') : pref;
  });

  private tick: ReturnType<typeof setInterval> | null = null;
  /**
   * The main window is hidden to the tray, so the clock is paused. Set only by a signal that it
   * is hidden (the shell's `qz:window`, its start-up answer, or the page turning hidden); any
   * sign that it is shown again clears it. Without such signals the clock runs as it always did.
   */
  private windowHidden = false;
  /**
   * Counts every sign of the window being shown or hidden (the shell's `qz:window`, focus, the
   * page turning visible), so an older start-up answer cannot undo a newer sign.
   */
  private windowSignals = 0;
  /** The single re-check after the start-up answer paused the clock (see `start`). */
  private windowRecheck: ReturnType<typeof setTimeout> | null = null;
  private noticeTimer: ReturnType<typeof setTimeout> | null = null;
  private noticeSeq = 0;
  private activityListeners = new Set<(e: ActivityEntry) => void>();
  private logListeners = new Set<(lines: CoreLogLine[]) => void>();
  private pendingScenario: { id: ScenarioId; movePage: boolean } | null = null;
  private legacy: LegacyChecker | null = null;

  async init(options: { scenario?: ScenarioId; freeze?: boolean; page?: PageId | null }): Promise<void> {
    const choice = await createBackend({ ...(options.scenario ? { scenario: options.scenario } : {}), freeze: !!options.freeze });
    await this.start(choice, options);
  }

  /** Wires a backend in and loads everything (separate from init so tests can pass a mock). */
  async start(
    choice: { backend: Backend; loadScenario: ((id: ScenarioId) => void) | null; inShell: boolean },
    options: { scenario?: ScenarioId; freeze?: boolean; page?: PageId | null },
  ): Promise<void> {
    this.frozen = !!options.freeze;
    this.windowHidden = false;
    this.clearWindowRecheck();
    if (options.page) this.page = options.page;
    this.link = { state: 'connecting', service_version: null, access: null };
    this.loaded = false;
    this.backend = choice.backend;
    this.loadScenario = choice.loadScenario;
    this.inShell = choice.inShell;
    this.now = Date.now();
    const b = choice.backend;
    b.onEvent((e) => this.handleEvent(e));
    b.onLink((l) => void this.setLink(l));
    b.onWindow((visible) => this.windowShown(visible));
    b.onNavigate((p, lineId) => {
      if (!isPage(p)) return;
      this.go(p);
      // The shell names the line it wants noticed (e.g. one that is not set up yet).
      if (p === 'lines' && lineId) this.showLine(lineId);
    });
    // The first answer also says whether the window starts hidden (at sign-in, after a crash);
    // it counts only if there was no sign of the window since it was asked. A `qz:window` sent
    // before the listener was registered is lost, so a pause on that answer is checked once more
    // a moment later. Every answer that says "shown" restarts a paused clock.
    const signalsAtStart = this.windowSignals;
    let firstAnswer = true;
    this.legacy = legacyChecker(
      () => b.shellInfo(),
      (s) => {
        this.shellVersion = s?.shell_version ?? null;
        this.legacyRunning = s?.legacy_running === true;
        this.elevated = s?.elevated === true;
        this.otherAccount = s?.other_account === true;
        if (s?.window_visible === true) this.resumeClock();
        if (firstAnswer) {
          firstAnswer = false;
          if (s?.window_visible === false && this.windowSignals === signalsAtStart) {
            this.pauseClock();
            this.windowRecheck = setTimeout(() => {
              this.windowRecheck = null;
              void this.legacy?.check(true);
            }, WINDOW_RECHECK_MS);
          }
        }
      },
    );
    void this.legacy.check(true);
    // Again when the window comes back (visible or focused), at most every 5 seconds. Either one
    // also restarts a paused clock; a page that turns hidden pauses it.
    if (typeof window !== 'undefined') {
      window.addEventListener('focus', () => {
        this.windowSeen();
        void this.legacy?.check();
      });
      document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'visible') {
          this.windowSeen();
          void this.legacy?.check();
        } else if (document.visibilityState === 'hidden') {
          this.pauseClock();
        }
      });
    }
    if (options.scenario) this.pendingScenario = { id: options.scenario, movePage: !options.page };
    await this.setLink(await b.getLink());
    if (!this.frozen) this.startClock();
  }

  /** Contract C: when the link becomes ready (again), everything is fetched anew. */
  private async setLink(link: LinkInfo): Promise<void> {
    const was = this.link.state;
    const wasGuest = this.guest;
    this.link = link;
    // Access switching between guest and full also means fetching anew: the views differ. Until
    // the new data is in, the window shows "loading" rather than a page built from the old data.
    const switched = wasGuest !== this.guest;
    if (link.state === 'unavailable') void this.probeService();
    else this.serviceProbe = null;
    if (switched) this.loaded = false;
    if (link.state === 'ready' && (was !== 'ready' || !this.loaded || switched)) {
      await this.reload();
      void (await import('./autostart.svelte')).autostart.load();
    }
  }

  /** The settings page, scrolled to "backup and restore" (no dialog opens by itself). */
  openBackupSection(): void {
    this.go('settings');
    if (typeof document !== 'undefined') queueMicrotask(() => document.getElementById('backup-title')?.scrollIntoView({ block: 'start' }));
  }

  /** A convenience: without an answer the home page just shows no hint. */
  async loadSuggestions(): Promise<void> {
    try {
      const list = (await this.backend?.getRoutingSuggestions()) ?? [];
      this.suggestedDirect = list.find((x) => x.kind === 'awesun')?.programs ?? [];
    } catch {
      this.suggestedDirect = [];
    }
  }

  /** Asks the shell how Windows sees the service, to explain the "unavailable" page. */
  async probeService(): Promise<void> {
    try {
      this.serviceProbe = (await this.backend?.serviceProbe()) ?? null;
    } catch {
      this.serviceProbe = null;
    }
  }

  async retryLink(): Promise<void> {
    this.link = { ...this.link, state: 'connecting', access: null };
    try {
      await this.backend?.retryLink();
    } catch {
      this.link = { ...this.link, state: 'unavailable', access: null };
      void this.probeService();
    }
  }

  async reload(): Promise<void> {
    const b = this.backend;
    if (!b) return;
    try {
      if (this.guest) {
        // A guest may read the stage and nothing else; nothing else is asked for.
        this.status = await b.getStatus();
        this.lines = EMPTY_LINES;
        this.prefs = null;
        this.routing = null;
        this.appInfo = null;
        this.importFlow = null;
        this.notice = null;
        this.loaded = true;
        this.epoch += 1;
        this.pendingScenario = null;
        return;
      }
      const [status, lines, prefs, routing, info] = await Promise.all([
        b.getStatus(),
        b.listLines(),
        b.getPreferences(),
        b.getRouting(),
        b.getAppInfo(),
      ]);
      void this.loadSuggestions();
      this.status = status;
      this.lines = lines;
      this.prefs = prefs;
      this.routing = routing;
      this.appInfo = info;
      this.loaded = true;
      this.epoch += 1;
      const pending = this.pendingScenario;
      this.pendingScenario = null;
      if (pending) await this.afterScenario(pending.id, pending.movePage);
    } catch (e) {
      this.reportError(e, () => void this.reload());
    }
  }

  /* ---------------- Events (contract B) ---------------- */

  handleEvent(e: Event): void {
    switch (e.type) {
      case 'status':
        this.status = e.snapshot;
        break;
      case 'lines_changed':
        if (e.list.revision >= this.lines.revision) this.lines = e.list;
        break;
      case 'routing_changed':
        if (!this.routing || e.routing.revision >= this.routing.revision) this.routing = e.routing;
        break;
      case 'preferences_changed':
        if (!this.prefs || e.preferences.revision >= this.prefs.revision) this.prefs = e.preferences;
        break;
      case 'activity':
        for (const l of this.activityListeners) l(e.entry);
        // App info is not pushed; the rule-set time changes when this entry arrives.
        if (e.entry.kind === 'rules_updated') void this.backend?.getAppInfo().then((i) => (this.appInfo = i), () => undefined);
        break;
      case 'core_log':
        for (const l of this.logListeners) l(e.lines);
        break;
      case 'alert':
        this.handleAlert(e.alert);
        break;
    }
  }

  /**
   * Danger is already on screen (status area, strip); the rest becomes a notice with the
   * service's own words. An offered switch becomes the notice's button.
   */
  private handleAlert(alert: Alert): void {
    // A line that is not set up: the shell brings the window to the lines page with qz:navigate,
    // naming the line (handled in init). Nothing to guess here.
    if (alert.level === 'danger') return;
    const offer = alert.offer_switch;
    const lineId = alert.line_id;
    // An offered switch wins; otherwise an alert about a line can take you to it, marked.
    const action = offer
      ? { label: copy.actions.switchTo(offer.short_name), run: () => void this.selectLine(offer.line_id) }
      : lineId && this.lines.lines.some((l) => l.id === lineId)
        ? { label: copy.actions.viewLine, run: () => this.showLine(lineId) }
        : null;
    // A warning from the service stays until closed or replaced; info and recovery read like a plain confirmation.
    const warn = alert.level === 'warn';
    // Programs on a line cut off: the routing page shows which; offer it too.
    const secondary = alert.code === PROGRAM_BLOCKED ? { label: copy.routing.goRouting, run: () => this.go('routing'), page: 'routing' as const } : null;
    // A restore that was cut off: offer to choose the backup file again (settings › restore).
    // Only the code is known, and one of its texts says "check the lines", so the button just opens the section.
    if (alert.code === RESTORE_INTERRUPTED && !action) {
      this.notify(alert.message, 'warn', { label: copy.backup.openSection, run: () => this.openBackupSection(), page: 'settings' }, { title: alert.title, sticky: true });
      return;
    }
    this.notify(alert.message, warn ? 'warn' : 'info', action ?? secondary, { title: alert.title, sticky: warn, quick: !warn });
    if (this.notice && action && secondary) this.notice = { ...this.notice, secondary };
  }

  onActivity(listener: (e: ActivityEntry) => void): Unsubscribe {
    this.activityListeners.add(listener);
    return () => this.activityListeners.delete(listener);
  }

  onCoreLog(listener: (lines: CoreLogLine[]) => void): Unsubscribe {
    this.logListeners.add(listener);
    return () => this.logListeners.delete(listener);
  }

  /* ---------------- Clock ---------------- */

  startClock(): void {
    if (this.tick || this.windowHidden) return;
    this.tick = setInterval(() => {
      if (!this.frozen) this.now = Date.now();
    }, 1000);
  }

  /**
   * The shell hid the main window to the tray (false) or showed it (true). Only what is drawn
   * reads `now`; timed actions (reconnect, checks, updates, the alert bubble) belong to the
   * service and the shell, so nothing needs the clock while the window is hidden.
   */
  windowShown(visible: boolean): void {
    this.windowSignals += 1;
    if (visible) this.resumeClock();
    else this.pauseClock();
  }

  /** The window is on screen (focus, the page turning visible): counts as a sign and resumes. */
  private windowSeen(): void {
    this.windowSignals += 1;
    this.resumeClock();
  }

  private clearWindowRecheck(): void {
    if (this.windowRecheck) {
      clearTimeout(this.windowRecheck);
      this.windowRecheck = null;
    }
  }

  private pauseClock(): void {
    this.windowHidden = true;
    if (this.tick) {
      clearInterval(this.tick);
      this.tick = null;
    }
  }

  /** Back on screen: the time is brought up to date at once and the clock runs again. */
  private resumeClock(): void {
    if (!this.windowHidden) return;
    this.windowHidden = false;
    this.clearWindowRecheck();
    if (this.frozen) return;
    this.now = Date.now();
    this.startClock();
  }

  /** Tests: whether the once-a-second clock is running. */
  get clockRunning(): boolean {
    return this.tick !== null;
  }

  setFrozen(frozen: boolean): void {
    this.frozen = frozen;
    if (!frozen) {
      this.now = Date.now();
      this.startClock();
    }
  }

  /* ---------------- Scenarios (mock only) ---------------- */

  async applyScenario(id: ScenarioId): Promise<void> {
    if (!this.loadScenario) return;
    this.importFlow = null;
    this.dismissed = [];
    this.now = Date.now();
    this.loadScenario(id);
    if (this.link.state === 'ready') await this.afterScenario(id, true);
    else this.pendingScenario = { id, movePage: true };
  }

  private async afterScenario(id: ScenarioId, movePage: boolean): Promise<void> {
    this.scenario = id;
    const page = SCENARIO_PAGE[id];
    if (movePage && page) this.page = page;
    this.openParams = SCENARIO_PARAMS[id] ?? null;
    this.guideOpen = id === 'guide' || id === 'guide-missing';
    this.selfTest = null;
    if (id === 'self-test' || id === 'self-test-failing' || id === 'self-test-connected') {
      this.revealSelfTest = true;
      void this.runSelfTest();
    }
    if (id.startsWith('backup-') || (id.startsWith('restore-') && !id.startsWith('restore-interrupted'))) {
      await (await import('./backup.svelte')).showBackupScenario(id);
    }
    if (['import-preview', 'import-success', 'import-partial', 'import-own', 'import-replaced', 'import-rejects'].includes(id)) {
      const b = this.backend;
      if (!b) return;
      this.page = 'lines';
      const samples = await import('../backend/mock-data');
      const text =
        id === 'import-success'
          ? samples.SAMPLE_IMPORT_CLEAN
          : id === 'import-own'
            ? samples.SAMPLE_IMPORT_OWN
            : id === 'import-replaced'
              ? samples.SAMPLE_IMPORT_REPLACED
              : id === 'import-rejects'
                ? samples.SAMPLE_IMPORT_REJECTS
                : samples.SAMPLE_IMPORT_MIXED;
      const preview = await b.previewImport({ type: 'text', text });
      if (id === 'import-preview' || id === 'import-own' || id === 'import-replaced' || id === 'import-rejects') {
        this.importFlow = { step: 'preview', method: 'paste', preview, result: null };
        return;
      }
      const sel = initialSelection(preview);
      const result = await b.confirmImport(buildConfirmation(preview, sel, null));
      this.importFlow = { step: 'result', method: 'paste', preview, result };
    }
  }

  /* ---------------- Navigation and notices ---------------- */

  /** The lines page with one line marked. */
  showLine(lineId: string): void {
    this.go('lines');
    this.importFlow = null;
    this.highlightLines = [lineId];
  }

  go(page: PageId): void {
    this.guideOpen = false;
    if (page !== this.page) this.highlightLines = [];
    this.page = page;
  }

  openImport(method: ImportMethod = 'paste'): void {
    this.page = 'lines';
    this.importFlow = { step: 'source', method, preview: null, result: null };
  }

  closeImport(): void {
    this.importFlow = null;
  }

  /**
   * Shows a notice. `sticky` (warnings pushed by the service) stays until closed or replaced;
   * `quick` (info and recovery alerts) is a plain 5 seconds. Otherwise a plain confirmation stays 5 seconds; one that asks for something later
   * (`followUp`, e.g. "applies after reconnecting"), one with a button, and warnings and errors
   * stay 20. The time stops while the pointer or the keyboard focus is in it; every notice can be
   * closed by hand.
   */
  notify(
    text: string,
    tone: Notice['tone'] = 'info',
    action: Notice['action'] = null,
    opts: { title?: string | null; followUp?: boolean; sticky?: boolean; quick?: boolean } = {},
  ): void {
    this.noticeSeq += 1;
    this.notice = { id: this.noticeSeq, title: opts.title ?? null, text, tone, action };
    this.noticeLeft = opts.quick ? NOTICE_MS : tone !== 'info' || action || opts.followUp ? NOTICE_LONG_MS : NOTICE_MS;
    this.noticePaused = false;
    // Warnings pushed by the service (alerts) stay until closed or replaced by the next notice.
    if (opts.sticky) {
      if (this.noticeTimer) clearTimeout(this.noticeTimer);
      this.noticeTimer = null;
      return;
    }
    this.startNoticeTimer();
  }

  private noticeLeft = 0;
  private noticeStarted = 0;
  private noticePaused = false;

  private startNoticeTimer(): void {
    if (this.noticeTimer) clearTimeout(this.noticeTimer);
    this.noticeStarted = Date.now();
    this.noticeTimer = setTimeout(() => this.dismissNotice(), this.noticeLeft);
  }

  /** Pointer or focus entered the notice: hold the time. */
  pauseNotice(): void {
    if (!this.notice || this.noticePaused || !this.noticeTimer) return;
    clearTimeout(this.noticeTimer);
    this.noticeTimer = null;
    this.noticeLeft = Math.max(0, this.noticeLeft - (Date.now() - this.noticeStarted));
    this.noticePaused = true;
  }

  /** Pointer and focus left: the rest of the time runs. */
  resumeNotice(): void {
    if (!this.notice || !this.noticePaused) return;
    this.noticePaused = false;
    this.startNoticeTimer();
  }

  dismissNotice(): void {
    if (this.noticeTimer) clearTimeout(this.noticeTimer);
    this.noticeTimer = null;
    this.noticePaused = false;
    this.notice = null;
  }

  dismissBanner(id: string): void {
    this.dismissed = [...this.dismissed, id];
  }

  /**
   * Contract A errors: shell `service_unavailable` / `incompatible_service` switch the window to
   * the link page; `timeout` offers a retry; everything else is a plain explanation by code.
   */
  reportError(e: unknown, retry?: () => void): void {
    // A request still under way when the account lost its access: the guest page replaces it all.
    if (isServiceCode(e, 'not_authorized') && this.guest) return;
    const link = isLinkError(e);
    if (link) {
      this.link = { ...this.link, state: link };
      return;
    }
    if (isTimeout(e)) {
      const text = timeoutText(e);
      if (text !== null) this.notify(text, 'warn', retry && retryAfterTimeout(e) ? { label: copy.common.retry, run: retry } : null);
      return;
    }
    // "Busy" with the service's own reason (e.g. a self-test is running): its words, not a generic line.
    const said = isServiceCode(e, 'busy') ? serviceMessage(e) : null;
    if (said) {
      this.notify(said, 'warn');
      return;
    }
    this.notify(errorText(e), 'danger');
  }

  /** Runs an operation; on failure reports it, with a retry that runs it again. */
  async run<T>(op: () => Promise<T>): Promise<T | undefined> {
    try {
      return await op();
    } catch (e) {
      this.reportError(e, () => void this.run(op));
      return undefined;
    }
  }

  /* ---------------- Actions ---------------- */

  /** The notice's check-again button: asks the shell right away. */
  async recheckLegacy(): Promise<void> {
    if (!this.legacy) return;
    this.legacyChecking = true;
    try {
      await this.legacy.check(true);
    } finally {
      this.legacyChecking = false;
    }
  }

  /** Run one of the status-area actions. */
  async act(id: ActionId): Promise<void> {
    const b = this.backend;
    const view = this.view;
    if (!b || !view) return;
    this.busy = id;
    try {
      await this.run(async () => {
        switch (id) {
          case 'connect':
          case 'reconnect':
            if (this.status?.stage === 'connected') await b.reconnectNow();
            else if (this.status?.stage === 'failed' && this.status.failure === 'restart_failed') await b.reconnectNow();
            else await b.connect();
            break;
          case 'cancel':
          case 'disconnect':
            await b.disconnect();
            break;
          case 'reconnect_now':
            await b.reconnectNow();
            break;
          case 'switch_to':
            if (view.switchTo) await b.selectLine(view.switchTo.id);
            break;
          case 'import':
            this.openImport('paste');
            break;
        }
      });
    } finally {
      this.busy = null;
    }
  }

  /** Prepare, read back in chunks, verify SHA-256, then hand over for saving. */
  async exportDiagnostics(): Promise<void> {
    const b = this.backend;
    if (!b || this.exporting !== null || this.saving) return;
    this.exporting = 0;
    try {
      const d = await downloadDiagnostics(b, (f) => (this.exporting = f));
      this.exporting = null;
      this.saving = true;
      const outcome = await saveDiagnosticsFile({ inShell: this.inShell, onDownload: b.onDownload }, d.export.file_name, d.bytes);
      await this.announceSave(outcome);
    } catch (e) {
      if (e instanceof DiagnosticsError) {
        this.notify(e.reason === 'checksum' ? copy.diagnostics.checksumMismatch : copy.diagnostics.sizeMismatch, 'danger');
      } else {
        this.reportError(e, () => void this.exportDiagnostics());
      }
    } finally {
      this.exporting = null;
      this.saving = false;
    }
  }

  /** Tells how saving went. A saved file is shown in Explorer at once; a failure to show it stays silent. */
  async announceSave(outcome: SaveOutcome): Promise<void> {
    const b = this.backend;
    if (!b) return;
    const t = copy.diagnostics;
    switch (outcome.kind) {
      case 'saved':
        // Show the file in Explorer right away, as the old version did; the notice keeps the button.
        void b.revealDownload(outcome.fileName).catch(() => undefined);
        this.notify(t.savedDownloads(outcome.fileName), 'info', {
          label: t.reveal,
          run: () => void b.revealDownload(outcome.fileName).catch(() => this.notify(t.revealFailed, 'warn')),
        });
        break;
      case 'failed':
        this.notify(t.saveFailed, 'danger', { label: copy.common.retry, run: () => void this.exportDiagnostics() });
        break;
      case 'unknown':
        this.notify(t.saveUnknown(outcome.fileName), 'warn');
        break;
      case 'browser':
        this.notify(t.saved(outcome.fileName));
        break;
      case 'busy':
        break;
    }
  }

  async recheck(): Promise<void> {
    await this.run(async () => this.backend?.verifyNow());
  }

  async selectLine(id: string): Promise<void> {
    await this.run(async () => this.backend?.selectLine(id));
  }

  /** Answers that return the whole line list are applied at once (events may come later). */
  applyLines(list: LineList | undefined): void {
    if (list && list.revision >= this.lines.revision) this.lines = list;
  }

  /** Runs the self-test (up to about 90 seconds); a second run while one is going says so. */
  async runSelfTest(): Promise<void> {
    const b = this.backend;
    if (!b || this.selfTestRunning) return;
    this.selfTestRunning = true;
    try {
      this.selfTest = await b.runSelfTest();
    } catch (e) {
      if (isServiceCode(e, 'busy')) this.notify(copy.settings.selfTestBusy);
      else this.reportError(e, () => void this.runSelfTest());
    } finally {
      this.selfTestRunning = false;
    }
  }

  /** A guest running as administrator makes this account the manager. */
  async takeOverManagement(): Promise<void> {
    const b = this.backend;
    if (!b) return;
    try {
      const access = await b.takeOverManagement();
      if (this.link.state === 'ready') await this.setLink({ ...this.link, access });
    } catch (e) {
      this.notify(serviceMessage(e) ?? errorText(e), 'warn');
    }
  }

  /** "Let other accounts control Qingzhou"; the shell sends the new access with the link. */
  async setSharedControl(allowed: boolean): Promise<void> {
    const b = this.backend;
    if (!b) return;
    try {
      const access = await b.setSharedControl(allowed);
      if (this.link.state === 'ready') this.link = { ...this.link, access };
    } catch (e) {
      this.reportError(e, () => void this.setSharedControl(allowed));
    }
  }

  async setPrefs(change: Partial<Omit<PreferencesPatch, 'base_revision'>>): Promise<void> {
    const b = this.backend;
    const current = this.prefs;
    if (!b || !current) return;
    try {
      this.prefs = await b.setPreferences(preferencesPatch(change, current.revision));
    } catch (e) {
      if (isServiceCode(e, 'conflict')) {
        this.prefs = await b.getPreferences().catch(() => current);
        this.notify(copy.settings.conflict, 'warn');
      } else {
        this.reportError(e, () => void this.setPrefs(change));
      }
    }
  }
}

export const app = new AppStore();
