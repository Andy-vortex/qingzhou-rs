/**
 * Transport over the Tauri shell, following the shell contract:
 *
 * A. `invoke("qz_request", { request })` answers with the protocol response; it rejects with
 *    `{ source: "service", error }` or `{ source: "shell", code }`.
 * B. Event `qz:event` carries a protocol `Event`.
 * C. `qz_link` / event `qz:link` give `{ state, service_version }`; `qz_retry_link` reconnects now.
 * D. `qz_shell_info` gives `{ shell_version, legacy_running, elevated, other_account, window_visible }`
 *    (a missing flag reads as false, a missing `window_visible` as true); event `qz:navigate` gives
 *    `{ page }`; event `qz:download` gives `{ file_name, ok }` after the shell saved a download from
 *    this page; event `qz:window` gives `{ visible }` when the shell hides or shows the main window.
 *
 * `invoke` and `listen` are injected so the contract can be tested without a shell. The shapes
 * are checked against the shell's own samples in `fixtures/shell-contract/`.
 */
import type { DiagnosticsExport, Event, Request, Response } from '@proto';
import type { Transport } from './backend';
import { BackendError, toBackendError } from './backend';
import type { AccessInfo, AccessLevel } from '@proto';
import type { DownloadResult, LinkInfo, LinkState, NavigatePayload, PickedFile, PickedProgram, ServiceProbe, ShellInfo, Unsubscribe, WindowPayload } from './types';
import { STOP_REASONS, type StopReason } from './types';

export type InvokeFn = (cmd: string, args?: Record<string, unknown>) => Promise<unknown>;
export type ListenFn = <T>(event: string, handler: (event: { payload: T }) => void) => Promise<() => void>;

export const COMMANDS = {
  request: 'qz_request',
  link: 'qz_link',
  retryLink: 'qz_retry_link',
  shellInfo: 'qz_shell_info',
  revealDownload: 'qz_reveal_download',
  pickProgram: 'qz_pick_program',
  serviceProbe: 'qz_service_probe',
  userGuide: 'qz_user_guide',
  pickBackup: 'qz_pick_backup',
  saveBackup: 'qz_save_backup',
  getAutostart: 'qz_get_autostart',
  setAutostart: 'qz_set_autostart',
} as const;

export const EVENTS = {
  event: 'qz:event',
  link: 'qz:link',
  navigate: 'qz:navigate',
  download: 'qz:download',
  window: 'qz:window',
} as const;

export const LINK_STATES: ReadonlySet<string> = new Set<LinkState>(['connecting', 'ready', 'unavailable', 'incompatible']);

export const ACCESS_LEVELS: ReadonlySet<string> = new Set<AccessLevel>(['full', 'guest']);

/** `{ level, managed, shared_control }`, or null when the shape is not the agreed one. */
export function toAccessInfo(raw: unknown): AccessInfo | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const { level, managed, shared_control } = raw as Record<string, unknown>;
  if (typeof level !== 'string' || !ACCESS_LEVELS.has(level)) return null;
  if (typeof managed !== 'boolean' || typeof shared_control !== 'boolean') return null;
  return { level: level as AccessLevel, managed, shared_control };
}

/**
 * Accepts only the agreed link shape; anything else reads as "unavailable". A ready link without
 * a readable access is not usable either: the interface would not know what it may show.
 */
export function toLinkInfo(raw: unknown): LinkInfo {
  if (typeof raw === 'object' && raw !== null) {
    const r = raw as Record<string, unknown>;
    if (typeof r['state'] === 'string' && LINK_STATES.has(r['state'])) {
      const state = r['state'] as LinkState;
      const access = state === 'ready' ? toAccessInfo(r['access']) : null;
      if (state !== 'ready' || access) {
        return { state, service_version: typeof r['service_version'] === 'string' ? r['service_version'] : null, access };
      }
    }
  }
  return UNAVAILABLE;
}

const UNAVAILABLE: LinkInfo = { state: 'unavailable', service_version: null, access: null };

export class TauriTransport implements Transport {
  constructor(
    private readonly invoke: InvokeFn,
    private readonly listen: ListenFn,
  ) {}

  /** Registers a Tauri listener and returns a synchronous unsubscribe. */
  private subscribe<T>(name: string, handler: (payload: T) => void): Unsubscribe {
    let stop: (() => void) | null = null;
    let cancelled = false;
    void this.listen<T>(name, (e) => handler(e.payload)).then((unlisten) => {
      if (cancelled) unlisten();
      else stop = unlisten;
    });
    return () => {
      cancelled = true;
      stop?.();
    };
  }

  async request(request: Request): Promise<Response> {
    try {
      return (await this.invoke(COMMANDS.request, { request })) as Response;
    } catch (e) {
      throw toBackendError(e);
    }
  }

  onEvent(listener: (event: Event) => void): Unsubscribe {
    return this.subscribe<Event>(EVENTS.event, (payload) => {
      if (typeof payload === 'object' && payload !== null && typeof (payload as { type?: unknown }).type === 'string') listener(payload);
    });
  }

  async getLink(): Promise<LinkInfo> {
    try {
      return toLinkInfo(await this.invoke(COMMANDS.link));
    } catch {
      return UNAVAILABLE;
    }
  }

  onLink(listener: (link: LinkInfo) => void): Unsubscribe {
    return this.subscribe<unknown>(EVENTS.link, (payload) => listener(toLinkInfo(payload)));
  }

  async retryLink(): Promise<void> {
    await this.invoke(COMMANDS.retryLink);
  }

  async shellInfo(): Promise<ShellInfo | null> {
    try {
      return toShellInfo(await this.invoke(COMMANDS.shellInfo));
    } catch {
      return null;
    }
  }

  async pickProgram(): Promise<PickedProgram | null> {
    return toPickedProgram(await this.invoke(COMMANDS.pickProgram));
  }

  async serviceProbe(): Promise<ServiceProbe | null> {
    try {
      return toServiceProbe(await this.invoke(COMMANDS.serviceProbe));
    } catch {
      return null;
    }
  }

  async pickBackup(): Promise<PickedFile | null> {
    try {
      return toPickedFile(await this.invoke(COMMANDS.pickBackup));
    } catch (e) {
      throw toBackendError(e);
    }
  }

  async saveBackup(file: DiagnosticsExport): Promise<string> {
    let raw: unknown;
    try {
      raw = await this.invoke(COMMANDS.saveBackup, { file });
    } catch (e) {
      throw toBackendError(e);
    }
    const name = typeof raw === 'object' && raw !== null ? (raw as Record<string, unknown>)['file_name'] : null;
    if (typeof name !== 'string' || !name) throw new BackendError({ source: 'client', code: 'bad_response' });
    return name;
  }

  /** This Windows account's own "start at sign-in" entry. */
  async launchAtLogin(): Promise<boolean> {
    try {
      return (await this.invoke(COMMANDS.getAutostart)) === true;
    } catch (e) {
      throw toBackendError(e);
    }
  }

  /** Answers the entry's state afterwards. */
  async setLaunchAtLogin(on: boolean): Promise<boolean> {
    try {
      return (await this.invoke(COMMANDS.setAutostart, { enabled: on })) === true;
    } catch (e) {
      throw toBackendError(e);
    }
  }

  async userGuide(): Promise<string | null> {
    try {
      return toUserGuide(await this.invoke(COMMANDS.userGuide));
    } catch {
      return null;
    }
  }

  async revealDownload(fileName: string): Promise<void> {
    await this.invoke(COMMANDS.revealDownload, { file_name: fileName });
  }

  onDownload(listener: (result: DownloadResult) => void): Unsubscribe {
    return this.subscribe<unknown>(EVENTS.download, (payload) => {
      const r = toDownloadResult(payload);
      if (r) listener(r);
    });
  }

  onNavigate(listener: (page: string, lineId: string | null) => void): Unsubscribe {
    return this.subscribe<NavigatePayload>(EVENTS.navigate, (payload) => {
      if (payload && typeof payload.page === 'string') listener(payload.page, typeof payload.line_id === 'string' ? payload.line_id : null);
    });
  }

  /** Only a boolean `visible` counts; anything else is ignored (the clock then keeps running). */
  onWindow(listener: (visible: boolean) => void): Unsubscribe {
    return this.subscribe<WindowPayload>(EVENTS.window, (payload) => {
      if (payload && typeof payload.visible === 'boolean') listener(payload.visible);
    });
  }
}

/**
 * Accepts the agreed shell-info shape; a missing or non-boolean flag reads as false, except
 * `window_visible`, which reads as true unless it is exactly false.
 */
export function toShellInfo(raw: unknown): ShellInfo | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const r = raw as Record<string, unknown>;
  return typeof r['shell_version'] === 'string'
    ? {
        shell_version: r['shell_version'],
        legacy_running: r['legacy_running'] === true,
        elevated: r['elevated'] === true,
        other_account: r['other_account'] === true,
        window_visible: r['window_visible'] !== false,
      }
    : null;
}

const PLACES: ReadonlySet<string> = new Set(['local', 'windows', 'network']);
const SERVICE_STATES: ReadonlySet<string> = new Set(['running', 'stopped', 'start_pending', 'stop_pending', 'paused', 'unknown']);
const START_TYPES: ReadonlySet<string> = new Set(['auto', 'manual', 'disabled', 'unknown']);

/** `{name, place}`, or null (cancelled, or not the agreed shape). */
export function toPickedProgram(raw: unknown): PickedProgram | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const { name, place } = raw as Record<string, unknown>;
  return typeof name === 'string' && name && typeof place === 'string' && PLACES.has(place) ? { name, place: place as PickedProgram['place'] } : null;
}

/** `{installed, state, start_type, pipe}`; unknown values read as "unknown". */
export function toServiceProbe(raw: unknown): ServiceProbe | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const { installed, state, start_type, pipe, start_failure } = raw as Record<string, unknown>;
  if (typeof installed !== 'boolean') return null;
  return {
    installed,
    state: typeof state === 'string' && SERVICE_STATES.has(state) ? (state as ServiceProbe['state']) : 'unknown',
    start_type: typeof start_type === 'string' && START_TYPES.has(start_type) ? (start_type as ServiceProbe['start_type']) : 'unknown',
    pipe: pipe === true,
    // Why the service could not start; codes this version does not know read as "other".
    ...(typeof start_failure === 'string' && start_failure
      ? { start_failure: (STOP_REASONS as readonly string[]).includes(start_failure) ? (start_failure as StopReason) : 'other' }
      : {}),
  };
}

/** `{name, text}`, or null (cancelled, or not the agreed shape). */
export function toPickedFile(raw: unknown): PickedFile | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const { name, text } = raw as Record<string, unknown>;
  return typeof name === 'string' && typeof text === 'string' ? { name, text } : null;
}

/** `{text}` (no BOM, \n line breaks), or null. */
export function toUserGuide(raw: unknown): string | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const { text } = raw as Record<string, unknown>;
  return typeof text === 'string' ? text.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n') : null;
}

/** Accepts only the agreed download shape. */
export function toDownloadResult(raw: unknown): DownloadResult | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const r = raw as Record<string, unknown>;
  return typeof r['file_name'] === 'string' && typeof r['ok'] === 'boolean' ? { file_name: r['file_name'], ok: r['ok'] } : null;
}

/** True inside the Tauri webview. */
export function isTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

/** The real transport, using the official Tauri JavaScript API. */
export async function createTauriTransport(): Promise<TauriTransport> {
  const [{ invoke }, { listen }] = await Promise.all([import('@tauri-apps/api/core'), import('@tauri-apps/api/event')]);
  return new TauriTransport((cmd, args) => invoke(cmd, args), listen as ListenFn);
}
