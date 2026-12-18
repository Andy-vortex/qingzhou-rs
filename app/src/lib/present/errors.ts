/** Errors → plain explanations. The service's own message is not shown; every code has copy. */
import { BackendError } from '../backend/backend';
import { copy } from '../copy';
import type { ServiceProbe } from '../backend/types';

export function errorText(error: unknown): string {
  if (!(error instanceof BackendError)) return copy.errors.service.internal;
  const f = error.failure;
  switch (f.source) {
    case 'service':
      return copy.errors.service[f.code] ?? copy.errors.service.internal;
    case 'shell':
      return f.message ?? copy.errors.shell[f.code];
    case 'client':
      return copy.errors.badResponse;
  }
}

/** Errors that mean the whole window should show the link state instead of a page. */
export function isLinkError(error: unknown): 'unavailable' | 'incompatible' | null {
  if (!(error instanceof BackendError) || error.failure.source !== 'shell') return null;
  if (error.failure.code === 'service_unavailable') return 'unavailable';
  if (error.failure.code === 'incompatible_service') return 'incompatible';
  return null;
}

/**
 * The background service as Windows sees it, in plain words, for the "cannot reach the service"
 * page; null when there is nothing more to say than the general sentence.
 */
export function probeText(p: ServiceProbe | null): string | null {
  const t = copy.link.probe;
  if (!p) return null;
  if (!p.installed) return t.notInstalled;
  if (p.start_type === 'disabled') return t.disabled;
  switch (p.state) {
    case 'stopped':
      // The service's own reason, when it left one; else the general advice.
      return p.start_failure ? copy.link.stopReasons[p.start_failure] : t.stopped;
    case 'start_pending':
      return t.starting;
    case 'stop_pending':
      return t.stopping;
    case 'paused':
      return t.paused;
    case 'running':
      return p.pipe ? null : t.noAnswer;
    default:
      return null;
  }
}

export interface ServiceStateView {
  key: string;
  title: string;
  message: string;
  /** Starting or stopping: something is under way, the ring turns. */
  working: boolean;
}

/** The full-window view when the service cannot be used: same parts as the home status area. */
export function serviceStateView(state: 'unavailable' | 'incompatible', p: ServiceProbe | null): ServiceStateView {
  const t = copy.link.titles;
  if (state === 'incompatible') return { key: 'incompatible', title: t.incompatible, message: copy.link.incompatible, working: false };
  const message = probeText(p);
  if (!p || !message) return { key: 'unknown', title: t.unknown, message: message ?? copy.link.unavailable, working: false };
  const key: keyof typeof t = !p.installed
    ? 'notInstalled'
    : p.start_type === 'disabled'
      ? 'disabled'
      : p.state === 'stopped'
        ? 'stopped'
        : p.state === 'start_pending'
          ? 'starting'
          : p.state === 'stop_pending'
            ? 'stopping'
            : p.state === 'paused'
              ? 'paused'
              : 'noAnswer';
  return { key, title: t[key], message, working: key === 'starting' || key === 'stopping' };
}

/** Requests whose time-out says nothing: the service carries on and pushes the status. */
const SILENT_TIMEOUTS = new Set<string>(['connect', 'reconnect_now', 'select_line']);

/**
 * What to say when a request timed out: a request-specific sentence for slow ones, nothing (null)
 * for connecting and switching, the general sentence otherwise.
 */
export function timeoutText(error: unknown): string | null {
  const kind = error instanceof BackendError ? error.request : null;
  if (kind && SILENT_TIMEOUTS.has(kind)) return null;
  const table: Partial<Record<string, string>> = copy.errors.timeouts;
  return (kind && table[kind]) || copy.errors.shell.timeout;
}

/** Whether "retry" should be offered after a time-out (not for slow requests still under way). */
export const retryAfterTimeout = (error: unknown): boolean =>
  !(error instanceof BackendError && error.request && error.request in copy.errors.timeouts);

export const isTimeout = (error: unknown): boolean =>
  error instanceof BackendError && error.failure.source === 'shell' && error.failure.code === 'timeout';

/** The service's own words for a refusal (shown where the service explains a rule), or null. */
export function serviceMessage(error: unknown): string | null {
  if (!(error instanceof BackendError)) return null;
  const f = error.failure;
  return f.source === 'service' ? f.info.message || null : f.source === 'shell' ? (f.message ?? null) : null;
}

/** The service's technical detail of a refusal (sanitized; often the core's own words), or null. */
export function serviceDetail(error: unknown): string | null {
  return error instanceof BackendError && error.failure.source === 'service' ? error.failure.info.detail?.trim() || null : null;
}

export const isServiceCode = (error: unknown, code: string): boolean =>
  error instanceof BackendError && error.failure.source === 'service' && error.failure.code === code;
