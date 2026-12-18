/**
 * The interface's only way to reach the background service.
 *
 * `Transport` is the raw contract with the shell: one request command, one event stream, the
 * link state and a few shell-owned commands. `Backend` puts typed methods on top of it, one per
 * protocol request, and checks that each answer has the expected type. Pages use `Backend` only.
 */
import type {
  AccessInfo,
  BackupExport,
  RestorePreview,
  RestoreResult,
  LineFingerprints,
  LineParams,
  LineParamsUpdate,
  RoutingSuggestion,
  SelfTestReport,
  ActivityKind,
  ActivityPage,
  AppInfo,
  CoreLogTail,
  DiagnosticsChunk,
  DiagnosticsExport,
  ErrorCode,
  ErrorInfo,
  Event,
  ImportConfirmation,
  ImportPreview,
  ImportResult,
  ImportSource,
  LineId,
  LineList,
  LineVerifyMode,
  PreferencesPatch,
  PreferencesView,
  Request,
  Response,
  Routing,
  RoutingUpdate,
  RunningPrograms,
  StatusSnapshot,
  SubscriptionId,
} from '@proto';
import type { DownloadResult, LinkInfo, PickedFile, PickedProgram, ServiceProbe, ShellErrorCode, ShellInfo, Unsubscribe } from './types';

export interface Transport {
  /** A: `qz_request`. Rejects with a `BackendError`. */
  request(request: Request): Promise<Response>;
  /** B: `qz:event`. */
  onEvent(listener: (event: Event) => void): Unsubscribe;
  /** C: `qz_link` / `qz:link` / `qz_retry_link`. */
  getLink(): Promise<LinkInfo>;
  onLink(listener: (link: LinkInfo) => void): Unsubscribe;
  retryLink(): Promise<void>;
  /** D: `qz_shell_info` (null outside the shell) and `qz:navigate`. */
  shellInfo(): Promise<ShellInfo | null>;
  /** `qz:navigate`: a page of the main window, and on the lines page the line to point out. */
  onNavigate(listener: (page: string, lineId: string | null) => void): Unsubscribe;
  /** `qz:window`: the main window was hidden to the tray (false) or shown again (true). */
  onWindow(listener: (visible: boolean) => void): Unsubscribe;
  /** `qz:download`: result of a download the shell saved for this page. */
  onDownload(listener: (result: DownloadResult) => void): Unsubscribe;
  /** `qz_reveal_download`: show a file the shell saved in the Downloads folder, selected. */
  revealDownload(fileName: string): Promise<void>;
  /** `qz_pick_program`: the system file dialog for a program; null when cancelled. */
  pickProgram(): Promise<PickedProgram | null>;
  /** `qz_service_probe`: the background service as Windows sees it; null outside the shell. */
  serviceProbe(): Promise<ServiceProbe | null>;
  /** `qz_user_guide`: the user guide text; null when it cannot be read (e.g. not_found). */
  userGuide(): Promise<string | null>;
  /**
   * `qz_get_autostart` / `qz_set_autostart`: "start Qingzhou at sign-in" for the current Windows
   * account only, kept by the shell; setting answers the state read back afterwards.
   */
  launchAtLogin(): Promise<boolean>;
  setLaunchAtLogin(on: boolean): Promise<boolean>;
  /** `qz_pick_backup`: the open-file dialog for a backup; null when cancelled. */
  pickBackup(): Promise<PickedFile | null>;
  /**
   * `qz_save_backup`: the shell reads the prepared backup back, checks it and saves it into the
   * Downloads folder; returns the name it used. The content never passes through the page.
   */
  saveBackup(file: DiagnosticsExport): Promise<string>;
}

/* ---------------- Errors ---------------- */

export type BackendFailure =
  | { source: 'service'; code: ErrorCode; info: ErrorInfo }
  /** `message`: a sentence the shell wrote (file commands only); shown as it is when present. */
  | { source: 'shell'; code: ShellErrorCode; message?: string }
  /** The answer did not have the expected type, or the rejection was not in the agreed shape. */
  | { source: 'client'; code: 'bad_response' };

export class BackendError extends Error {
  readonly failure: BackendFailure;
  /** The request that failed, when known (set by Backend); slow requests explain a time-out differently. */
  request: Request['type'] | null = null;
  constructor(failure: BackendFailure) {
    super(failure.source === 'service' ? `${failure.code}: ${failure.info.message}` : `${failure.source}: ${failure.code}`);
    this.name = 'BackendError';
    this.failure = failure;
  }
  get source(): BackendFailure['source'] {
    return this.failure.source;
  }
  get code(): BackendFailure['code'] {
    return this.failure.code;
  }
}

export const SHELL_CODES: ReadonlySet<string> = new Set<ShellErrorCode>([
  'service_unavailable',
  'incompatible_service',
  'timeout',
  'invalid_request',
]);

/** Error codes of the shell's file commands (user guide, backup file dialog, saving a backup). */
export const FILE_SHELL_CODES: ReadonlySet<string> = new Set<ShellErrorCode>(['not_found', 'transfer_failed', 'save_failed', 'unreadable', 'too_large', 'not_text']);

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null;

/** Turns whatever `qz_request` rejected with into a `BackendError` (contract A). */
export function toBackendError(raw: unknown): BackendError {
  if (raw instanceof BackendError) return raw;
  if (isObject(raw)) {
    if (raw['source'] === 'service' && isObject(raw['error']) && typeof raw['error']['code'] === 'string') {
      const e = raw['error'];
      const info: ErrorInfo = {
        code: e['code'] as ErrorCode,
        message: typeof e['message'] === 'string' ? e['message'] : '',
        detail: typeof e['detail'] === 'string' ? e['detail'] : null,
      };
      return new BackendError({ source: 'service', code: info.code, info });
    }
    if (raw['source'] === 'shell' && typeof raw['code'] === 'string' && (SHELL_CODES.has(raw['code']) || FILE_SHELL_CODES.has(raw['code']))) {
      const code = raw['code'] as ShellErrorCode;
      return new BackendError(typeof raw['message'] === 'string' && raw['message'] ? { source: 'shell', code, message: raw['message'] } : { source: 'shell', code });
    }
  }
  return new BackendError({ source: 'client', code: 'bad_response' });
}

export function serviceError(code: ErrorCode, message = '', detail: string | null = null): BackendError {
  return new BackendError({ source: 'service', code, info: { code, message, detail } });
}

/* ---------------- Typed client ---------------- */

type ResponseOf<T extends Response['type']> = Extract<Response, { type: T }>;

export interface ActivityQuery {
  before: number | null;
  limit: number;
  kinds: ActivityKind[];
}

export class Backend {
  constructor(readonly transport: Transport) {}

  private async ask<T extends Response['type']>(request: Request, type: T): Promise<ResponseOf<T>> {
    let response: Response;
    try {
      response = await this.transport.request(request);
    } catch (e) {
      const err = toBackendError(e);
      err.request = request.type;
      throw err;
    }
    if (!isObject(response) || response.type !== type) throw new BackendError({ source: 'client', code: 'bad_response' });
    return response as ResponseOf<T>;
  }

  /* Link and shell */
  getLink = (): Promise<LinkInfo> => this.transport.getLink();
  onLink = (l: (link: LinkInfo) => void): Unsubscribe => this.transport.onLink(l);
  retryLink = (): Promise<void> => this.transport.retryLink();
  shellInfo = (): Promise<ShellInfo | null> => this.transport.shellInfo();
  onNavigate = (l: (page: string, lineId: string | null) => void): Unsubscribe => this.transport.onNavigate(l);
  onWindow = (l: (visible: boolean) => void): Unsubscribe => this.transport.onWindow(l);
  onEvent = (l: (event: Event) => void): Unsubscribe => this.transport.onEvent(l);
  onDownload = (l: (result: DownloadResult) => void): Unsubscribe => this.transport.onDownload(l);
  revealDownload = (fileName: string): Promise<void> => this.transport.revealDownload(fileName);
  pickProgram = (): Promise<PickedProgram | null> => this.transport.pickProgram();
  serviceProbe = (): Promise<ServiceProbe | null> => this.transport.serviceProbe();
  userGuide = (): Promise<string | null> => this.transport.userGuide();
  pickBackup = (): Promise<PickedFile | null> => this.transport.pickBackup();
  saveBackup = (file: DiagnosticsExport): Promise<string> => this.transport.saveBackup(file);

  /* Status */
  async getStatus(): Promise<StatusSnapshot> {
    return (await this.ask({ type: 'get_status' }, 'status')).snapshot;
  }
  async getAppInfo(): Promise<AppInfo> {
    return (await this.ask({ type: 'get_app_info' }, 'app_info')).info;
  }
  async connect(): Promise<void> {
    await this.ask({ type: 'connect' }, 'ack');
  }
  async disconnect(): Promise<void> {
    await this.ask({ type: 'disconnect' }, 'ack');
  }
  async reconnectNow(): Promise<void> {
    await this.ask({ type: 'reconnect_now' }, 'ack');
  }
  async verifyNow(): Promise<void> {
    await this.ask({ type: 'verify_now' }, 'ack');
  }
  async selectLine(line_id: LineId): Promise<void> {
    await this.ask({ type: 'select_line', line_id }, 'ack');
  }

  /* Lines and subscriptions */
  async listLines(): Promise<LineList> {
    return (await this.ask({ type: 'list_lines' }, 'lines')).list;
  }
  async renameLine(line_id: LineId, name: string): Promise<LineList> {
    return (await this.ask({ type: 'rename_line', line_id, name }, 'lines')).list;
  }
  async deleteLines(line_ids: LineId[]): Promise<LineList> {
    return (await this.ask({ type: 'delete_lines', line_ids }, 'lines')).list;
  }
  async reorderLines(line_ids: LineId[]): Promise<LineList> {
    return (await this.ask({ type: 'reorder_lines', line_ids }, 'lines')).list;
  }
  async setLinePinned(line_id: LineId, pinned: boolean): Promise<LineList> {
    return (await this.ask({ type: 'set_line_pinned', line_id, pinned }, 'lines')).list;
  }
  async setLineVerification(line_id: LineId, mode: LineVerifyMode, via_relay: boolean): Promise<LineList> {
    return (await this.ask({ type: 'set_line_verification', line_id, mode, via_relay }, 'lines')).list;
  }
  async refreshSubscriptions(subscription_id: SubscriptionId | null): Promise<void> {
    await this.ask({ type: 'refresh_subscriptions', subscription_id }, 'ack');
  }
  async removeSubscription(subscription_id: SubscriptionId): Promise<LineList> {
    return (await this.ask({ type: 'remove_subscription', subscription_id }, 'lines')).list;
  }

  /* Import: preview, then confirm */
  async previewImport(source: ImportSource): Promise<ImportPreview> {
    return (await this.ask({ type: 'preview_import', source }, 'import_preview')).preview;
  }
  async confirmImport(confirmation: ImportConfirmation): Promise<ImportResult> {
    return (await this.ask({ type: 'confirm_import', ...confirmation }, 'import_result')).result;
  }

  /* Routing */
  async getRouting(): Promise<Routing> {
    return (await this.ask({ type: 'get_routing' }, 'routing')).routing;
  }
  async setRouting(update: RoutingUpdate): Promise<Routing> {
    return (await this.ask({ type: 'set_routing', ...update }, 'routing')).routing;
  }
  async listRunningPrograms(): Promise<RunningPrograms> {
    return (await this.ask({ type: 'list_running_programs' }, 'running_programs')).programs;
  }

  /* Preferences */
  async getPreferences(): Promise<PreferencesView> {
    return (await this.ask({ type: 'get_preferences' }, 'preferences')).preferences;
  }
  async setPreferences(patch: PreferencesPatch): Promise<PreferencesView> {
    return (await this.ask({ type: 'set_preferences', ...patch }, 'preferences')).preferences;
  }

  /* Activity and core log */
  async listActivity(query: ActivityQuery): Promise<ActivityPage> {
    return (await this.ask({ type: 'list_activity', ...query }, 'activity')).page;
  }
  async tailCoreLog(after: number | null, max_lines: number): Promise<CoreLogTail> {
    return (await this.ask({ type: 'tail_core_log', after, max_lines }, 'core_log')).tail;
  }
  async clearCoreLog(): Promise<void> {
    await this.ask({ type: 'clear_core_log' }, 'ack');
  }

  /* Diagnostics */
  async exportDiagnostics(): Promise<DiagnosticsExport> {
    return (await this.ask({ type: 'export_diagnostics' }, 'diagnostics_exported')).export;
  }
  async readDiagnosticsChunk(export_id: string, offset: number, max_len: number): Promise<DiagnosticsChunk> {
    return (await this.ask({ type: 'read_diagnostics_chunk', export_id, offset, max_len }, 'diagnostics_chunk')).chunk;
  }

  /* Maintenance */
  // `prepare_quit` is sent by the shell only (explicit quit); the interface never sends it.
  async updateRules(): Promise<void> {
    await this.ask({ type: 'update_rules' }, 'ack');
  }

  /* Lines: parameters and secret fingerprints */
  async getLineParams(line_id: LineId): Promise<LineParams> {
    return (await this.ask({ type: 'get_line_params', line_id }, 'line_params')).params;
  }
  async setLineParams(update: LineParamsUpdate): Promise<LineParams> {
    return (await this.ask({ type: 'set_line_params', ...update }, 'line_params')).params;
  }
  async getLineFingerprints(line_id: LineId): Promise<LineFingerprints> {
    return (await this.ask({ type: 'get_line_fingerprints', line_id }, 'line_fingerprints')).fingerprints;
  }

  /* Routing suggestions and the self-test */
  /** "Start at sign-in" of this Windows account (the shell's, not the service's preference). */
  launchAtLogin = (): Promise<boolean> => this.transport.launchAtLogin();
  setLaunchAtLogin = (on: boolean): Promise<boolean> => this.transport.setLaunchAtLogin(on);

  /**
   * Suggestions (detected software) and the known program groups the add menu offers whether
   * detected or not (`groups`, empty from older services), in one request.
   */
  async getRoutingOffers(): Promise<{ suggestions: RoutingSuggestion[]; groups: RoutingSuggestion[] }> {
    const r = await this.ask({ type: 'get_routing_suggestions' }, 'routing_suggestions');
    return { suggestions: r.suggestions, groups: r.groups ?? [] };
  }
  async getRoutingSuggestions(): Promise<RoutingSuggestion[]> {
    return (await this.ask({ type: 'get_routing_suggestions' }, 'routing_suggestions')).suggestions;
  }
  async runSelfTest(): Promise<SelfTestReport> {
    return (await this.ask({ type: 'run_self_test' }, 'self_test')).report;
  }

  /* Backup and restore */
  async exportBackup(passphrase: string | null, ui: string | null): Promise<BackupExport> {
    return (await this.ask({ type: 'export_backup', passphrase, ui }, 'backup_exported')).backup;
  }
  async previewRestore(text: string, passphrase: string | null): Promise<RestorePreview> {
    return (await this.ask({ type: 'preview_restore', text, passphrase }, 'restore_preview')).preview;
  }
  async confirmRestore(restore_id: string): Promise<RestoreResult> {
    return (await this.ask({ type: 'confirm_restore', restore_id }, 'restore_result')).result;
  }

  /** Only an interface running as administrator may send this. */
  async takeOverManagement(): Promise<AccessInfo> {
    return (await this.ask({ type: 'take_over_management' }, 'access')).access;
  }

  /* Access. The current access comes with the link (qz_link / qz:link); get_access is not used. */
  async setSharedControl(allowed: boolean): Promise<AccessInfo> {
    return (await this.ask({ type: 'set_shared_control', allowed }, 'access')).access;
  }
}

/** Every patch field is required in the protocol type; this fills the untouched ones with null. */
export function preferencesPatch(change: Partial<Omit<PreferencesPatch, 'base_revision'>>, base_revision: number | null): PreferencesPatch {
  return {
    base_revision,
    theme: null,
    close_to_tray: null,
    launch_at_login: null,
    connect_on_launch: null,
    switch_mode: null,
    hide_after_connect: null,
    troubleshoot: null,
    ...change,
  };
}
