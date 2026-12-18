/**
 * Backup and restore, as a small flow the settings page (and the empty lines page) opens.
 * Secrets in it: the passphrase (cleared as soon as a request has used it) and the backup file
 * text (dropped once restored or cancelled). Neither is ever written to local storage.
 */
import type { BackupSummary, RestorePreview, RestoreResult } from '@proto';
import { app, type PageId } from './app.svelte';
import { copy } from '../copy';
import { errorText, isLinkError, isServiceCode, isTimeout, serviceDetail, serviceMessage } from '../present/errors';
import { applyUiFromBackup, uiForBackup } from '../ui/local';

/** The service's limit for a passphrase, in UTF-8 bytes. */
export const MAX_PASSPHRASE_BYTES = 1024;

export type PassphraseProblem = 'mismatch' | 'too_long' | null;

/** Checked here before anything is sent: the two entries match and fit. */
export function checkPassphrases(first: string, second: string): PassphraseProblem {
  if (first !== second) return 'mismatch';
  if (new TextEncoder().encode(first).length > MAX_PASSPHRASE_BYTES) return 'too_long';
  return null;
}

/** Restoring changes lines, routing and settings: only without a connection (the service agrees). */
export const canRestore = (): boolean => !app.status || app.status.stage === 'idle' || app.status.stage === 'failed';

type Ready = Extract<RestorePreview, { state: 'ready' }>;

export interface Exported {
  /** The name the shell saved it under (may carry -2 and so on). */
  fileName: string;
  encrypted: boolean;
  summary: BackupSummary;
}

class BackupFlow {
  /** Which panel is open over the page. */
  view = $state<'export' | 'restore' | null>(null);

  /* Export */
  first = $state('');
  second = $state('');
  /** The user ticked "export without a passphrase" (needed when it is empty). */
  noPassphraseOk = $state(false);
  exporting = $state(false);
  exportError = $state<string | null>(null);
  /** Technical detail that came with the last error (folded on the page). */
  errorDetail = $state<string | null>(null);
  exported = $state<Exported | null>(null);

  /* Restore */
  step = $state<'reading' | 'passphrase' | 'checking' | 'preview' | 'confirming' | 'result' | 'error'>('reading');
  fileName = $state<string | null>(null);
  createdAt = $state<number | null>(null);
  passphrase = $state('');
  passphraseError = $state<string | null>(null);
  restoreError = $state<string | null>(null);
  /** The error means "choose the file again" (the preview changed or expired). */
  repick = $state(false);
  preview = $state<Ready | null>(null);
  result = $state<RestoreResult | null>(null);
  /** Preview scenarios: show the outcome without keeping anything on this computer. */
  demo = false;

  /** The file's text: kept only while the restore needs it. */
  private text: string | null = null;

  /** Esc does what "back" does, except while a request is under way (it would leave it half-seen). */
  escape(): boolean {
    const working = this.exporting || (this.view === 'restore' && (this.step === 'reading' || this.step === 'checking' || this.step === 'confirming'));
    if (!this.view || working) return false;
    this.close();
    return true;
  }

  /**
   * The panel belongs to the settings page: opening it shows settings (the navigation agrees),
   * and "back" returns to the page it was opened from. Leaving settings only hides it; a running
   * export or restore carries on and its result is there on return.
   */
  private returnTo: PageId | null = null;

  private show(view: 'export' | 'restore'): void {
    this.returnTo = app.page !== 'settings' ? app.page : null;
    if (app.page !== 'settings') app.go('settings');
    this.view = view;
  }

  openExport(): void {
    this.resetExport();
    this.show('export');
  }

  close(): void {
    const back = this.returnTo;
    this.returnTo = null;
    this.demo = false;
    this.resetExport();
    this.resetRestore();
    this.view = null;
    if (back && app.page === 'settings') app.go(back);
  }

  private resetExport(): void {
    this.first = '';
    this.second = '';
    this.noPassphraseOk = false;
    this.exporting = false;
    this.exportError = null;
    this.errorDetail = null;
    this.exported = null;
  }

  private resetRestore(): void {
    this.text = null;
    this.passphrase = '';
    this.passphraseError = null;
    this.restoreError = null;
    this.errorDetail = null;
    this.repick = false;
    this.preview = null;
    this.result = null;
    this.fileName = null;
    this.createdAt = null;
    this.step = 'reading';
  }

  /** What stops the export button now, or null. */
  get exportBlock(): string | null {
    const b = copy.backup;
    const problem = checkPassphrases(this.first, this.second);
    if (problem === 'mismatch') return b.mismatch;
    if (problem === 'too_long') return b.tooLong;
    return null;
  }

  async exportNow(): Promise<void> {
    const b = app.backend;
    if (!b || this.exporting) return;
    const problem = this.exportBlock;
    if (problem) {
      this.exportError = problem;
      return;
    }
    if (!this.first && !this.noPassphraseOk) {
      this.exportError = copy.backup.noPassphraseNeedsTick;
      return;
    }
    const passphrase = this.first || null;
    // The passphrase leaves the form with this request.
    this.first = '';
    this.second = '';
    this.exporting = true;
    this.exportError = null;
    try {
      const exp = await b.exportBackup(passphrase, uiForBackup());
      // The shell fetches, checks and saves it; the content never comes into the page.
      const fileName = await b.saveBackup(exp.file);
      if (app.inShell) void b.revealDownload(fileName).catch(() => undefined);
      this.exported = { fileName, encrypted: exp.encrypted, summary: exp.summary };
    } catch (e) {
      // The prepared file is kept 5 minutes and taken once: after a failed save, export again.
      this.exportError = isServiceCode(e, 'not_found') ? copy.backup.exportExpired : this.explain(e, 'export');
      this.errorDetail = serviceDetail(e);
    } finally {
      this.exporting = false;
    }
  }

  /** Opens the file dialog and reads what restoring would change. */
  async startRestore(): Promise<void> {
    const b = app.backend;
    this.resetRestore();
    this.show('restore');
    if (!b || !canRestore()) {
      this.step = 'error';
      this.restoreError = copy.backup.needDisconnect;
      return;
    }
    let picked: { name: string; text: string } | null;
    try {
      picked = await b.pickBackup();
    } catch (e) {
      this.step = 'error';
      this.restoreError = this.explain(e, 'preview');
      return;
    }
    if (!picked) {
      this.close();
      return;
    }
    this.fileName = picked.name;
    this.text = picked.text;
    await this.check(null);
  }

  /** Sends the passphrase the user typed; it is cleared whatever the answer. */
  async unlock(): Promise<void> {
    const p = this.passphrase;
    this.passphrase = '';
    await this.check(p || null);
  }

  private async check(passphrase: string | null): Promise<void> {
    const b = app.backend;
    if (!b || this.text === null) return;
    this.step = passphrase === null ? 'reading' : 'checking';
    this.passphraseError = null;
    try {
      const p = await b.previewRestore(this.text, passphrase);
      if (p.state === 'needs_passphrase') {
        this.createdAt = p.created_at;
        this.step = 'passphrase';
      } else {
        this.createdAt = p.created_at;
        this.preview = p;
        this.step = 'preview';
      }
    } catch (e) {
      // A wrong passphrase (or damaged file) keeps the passphrase box, with the service's words.
      if (passphrase !== null && isServiceCode(e, 'invalid_argument')) {
        this.passphraseError = serviceMessage(e) ?? errorText(e);
        this.step = 'passphrase';
      } else {
        this.restoreError = this.explain(e, 'preview');
        this.errorDetail = serviceDetail(e);
        this.step = 'error';
      }
    }
  }

  async confirm(): Promise<void> {
    const b = app.backend;
    const p = this.preview;
    if (!b || !p || this.step === 'confirming') return;
    this.step = 'confirming';
    try {
      const r = await b.confirmRestore(p.restore_id);
      this.text = null;
      this.result = r;
      if (!this.demo) applyUiFromBackup(r.ui);
      this.step = 'result';
    } catch (e) {
      // A preview that changed or expired is spent: drop it and offer to choose the file again.
      const stale = isServiceCode(e, 'conflict') || isServiceCode(e, 'not_found');
      if (stale) {
        this.text = null;
        this.preview = null;
        this.repick = true;
        this.restoreError = isServiceCode(e, 'conflict') ? (serviceMessage(e) ?? errorText(e)) : copy.backup.previewExpired;
      } else {
        this.restoreError = this.explain(e, 'confirm');
        this.errorDetail = serviceDetail(e);
      }
      this.step = 'error';
    }
  }

  /** The service's words where it gave them; a request-specific sentence for time-outs. */
  private explain(e: unknown, stage: 'export' | 'preview' | 'confirm'): string {
    if (isLinkError(e)) {
      app.reportError(e);
      return errorText(e);
    }
    if (isTimeout(e)) return copy.backup.timeouts[stage];
    return serviceMessage(e) ?? errorText(e);
  }
}

export const backup = new BackupFlow();

/** Preview scenarios: walk the flow with the mock to the state named. */
export async function showBackupScenario(id: string): Promise<void> {
  backup.close();
  // No download, no dialog, nothing written to local storage while previewing.
  backup.demo = true;
  if (id === 'backup-export') return backup.openExport();
  if (id === 'backup-exported') {
    backup.openExport();
    backup.first = backup.second = '示例口令';
    return backup.exportNow();
  }
  // The interrupted-restore states show the home page with the kept alert, no panel.
  if (!id.startsWith('restore-') || id === 'restore-connected' || id.startsWith('restore-interrupted')) return;
  await backup.startRestore();
  if (id === 'restore-passphrase') return;
  backup.passphrase = id === 'restore-wrong' ? '不对的口令' : '示例口令';
  await backup.unlock();
  if (id === 'restore-done' || id === 'restore-partial' || id === 'restore-conflict') await backup.confirm();
}
