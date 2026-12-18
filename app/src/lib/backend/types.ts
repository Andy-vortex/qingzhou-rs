/**
 * Types that are not part of the service protocol.
 *
 * Everything exchanged with the background service comes straight from the generated protocol
 * bindings (`@proto`). What remains here is the contract with the Tauri shell itself (link
 * state, shell errors, shell info, navigation, the alert bubble) and interface-only shapes.
 */
import type { AccessInfo, BackupNote, ErrorInfo, Level, RestoreSummary, ServiceStartFailure } from '@proto';

/* ---------------- Shell contract ---------------- */

/** State of the pipe between the shell and the background service (`qz_link`, `qz:link`). */
export type LinkState = 'connecting' | 'ready' | 'unavailable' | 'incompatible';

export interface LinkInfo {
  state: LinkState;
  service_version: string | null;
  /** This Windows account's access; always present when `ready`, null otherwise. */
  access: AccessInfo | null;
}

/** Errors raised by the shell itself, not by the service. */
export type ShellErrorCode =
  | 'service_unavailable'
  | 'incompatible_service'
  | 'timeout'
  | 'invalid_request'
  /* File commands (guide, backup file dialog, saving a backup); these may carry a message. */
  | 'not_found'
  | 'transfer_failed'
  | 'save_failed'
  | 'unreadable'
  | 'too_large'
  | 'not_text';

/** How `qz_request` rejects. */
export type RequestFailure = { source: 'service'; error: ErrorInfo } | { source: 'shell'; code: ShellErrorCode; message?: string };

/** `qz_shell_info`. */
export interface ShellInfo {
  shell_version: string;
  /** An older Qingzhou.exe from another folder is running on this machine (false when absent). */
  legacy_running: boolean;
  /** This interface runs as administrator (false when absent); only then may it take over management. */
  elevated: boolean;
  /**
   * Opened with another administrator account's credentials (false when absent): the start entry
   * here would be that account's, so the shell refuses to change it.
   */
  other_account: boolean;
  /**
   * The main window is shown (true when absent). False while the shell keeps it hidden in the
   * tray, for example after a start at sign-in; `qz:window` reports later changes.
   */
  window_visible: boolean;
}

/** `qz_pick_program`: a program chosen in the file dialog, and where it lives. */
export interface PickedProgram {
  name: string;
  /** `windows` and `network` cannot go on the routing lists. */
  place: 'local' | 'windows' | 'network';
}

/** `qz_pick_backup`: a file the user chose, read by the shell (the service never opens paths). */
export interface PickedFile {
  name: string;
  text: string;
}

/** `qz_service_probe`: what Windows says about the background service. */
export interface ServiceProbe {
  installed: boolean;
  state: 'running' | 'stopped' | 'start_pending' | 'stop_pending' | 'paused' | 'unknown';
  start_type: 'auto' | 'manual' | 'disabled' | 'unknown';
  /** The service's pipe exists. */
  pipe: boolean;
  /**
   * Why the service could not start (the protocol's ServiceStartFailure), when the shell passes it
   * on with a stopped service. `toServiceProbe` is the one place that reads it.
   */
  start_failure?: ServiceStartFailure | null;
}

export type StopReason = ServiceStartFailure;
export const STOP_REASONS: readonly ServiceStartFailure[] = ['core_missing', 'core_mismatch', 'install_dir_unsafe', 'data_dir_unusable', 'data_unreadable', 'other'];

/** A restore summary from an older service may lack `notices` (entries restored but differing from the file). */
export type RestoreSummaryWithNotices = Omit<RestoreSummary, 'notices'> & { notices?: BackupNote[] };

/** `qz:navigate`. */
export interface NavigatePayload {
  page: string;
  /** With page `lines`: the line to draw attention to. */
  line_id: string | null;
}

/** `qz:window`: the shell hid the main window to the tray or showed it again. */
export interface WindowPayload {
  visible: boolean;
}

/** `qz:download`: the shell finished saving a download into the user's Downloads folder. */
export interface DownloadResult {
  file_name: string;
  ok: boolean;
}

/**
 * The alert bubble as the shell hands it out (`toast_current`, `qz:toast`): the protocol's alert
 * level, the service's own title and message, the time in milliseconds and the shell's buttons.
 */
export type ToastLevel = Level;

export interface ShellToast {
  id: number;
  level: ToastLevel;
  title: string;
  message: string;
  at: number | null;
  primary: string | null;
  secondary: string | null;
  auto_hide_ms: number | null;
  /** Toasts waiting behind this one ("另有 N 条提醒 · 查看"); 0 when none. */
  pending: number;
}

/** `more`: the "查看" of the waiting-toasts row (opens the main window). */
export type ToastButton = 'primary' | 'secondary' | 'dismiss' | 'more';

/* ---------------- Interface only ---------------- */

export type Unsubscribe = () => void;
