/**
 * Stand-in backup files for previews and tests. The mock does not encrypt anything: a file says
 * whether it "is encrypted" and carries a fingerprint of its passphrase, enough to act out the
 * service's answers (needs a passphrase, wrong passphrase, ready). Messages are the service's
 * (crates/qz-backup, crates/qz-service and the protocol README).
 */
import type { BackupNote, RestoreResult, RestoreSummary } from '@proto';
import { sampleFingerprint } from './mock-extras';

const MARK = 'qingzhou-backup-sample';

export const SAMPLE_PASSPHRASE = '示例口令';
export const BACKUP_FILE_NAME = '轻舟备份-20261216-102105.qzbackup';

/** The text of a sample backup file. */
export function sampleBackupText(passphrase: string | null, createdAt: number): string {
  return JSON.stringify({ format: MARK, created_at: createdAt, app_version: '0.1.0', lock: passphrase ? sampleFingerprint(passphrase) : null });
}

export interface SampleBackup {
  created_at: number;
  app_version: string | null;
  lock: string | null;
}

/** Reads a sample file; null when it is not one. */
export function readSampleBackup(text: string): SampleBackup | null {
  try {
    const v = JSON.parse(text) as Partial<SampleBackup> & { format?: unknown };
    if (v.format !== MARK || typeof v.created_at !== 'number') return null;
    return { created_at: v.created_at, app_version: v.app_version ?? null, lock: v.lock ?? null };
  } catch {
    return null;
  }
}

export const passphraseFits = (p: string | null, lock: string | null): boolean => (lock === null ? true : p !== null && sampleFingerprint(p) === lock);

/** Word for word from crates/qz-service/src/text.rs, crates/qz-backup/src and crates/qz-proto/src. */
export const BACKUP_MESSAGES = {
  notBackup: '这个文件不是轻舟的备份文件。',
  wrongPassphrase: '口令不对，或者备份文件已损坏。',
  newerVersion: '这个备份文件来自更新版本的轻舟，请先把轻舟更新到最新版本再恢复。',
  newerCipher: '这个备份文件用了本版轻舟不认识的加密方式，请先把轻舟更新到最新版本再恢复。',
  whileConnected: '请先断开连接，再恢复备份。',
  restoreBusy: '正在恢复备份，请稍候再连接。',
  changed: '线路或设置在预览之后有变化，请重新选择备份文件再看一次。',
  notReached: '前面一步没有完成，这一项没有写入。',
  saveFailed: '没有写入：保存时出错。之后的各项都没有写入。',
  exportBusy: '正在准备另一个诊断包，请稍候再试。',
  empty: '备份文件是空的。',
};

/** A line whose key cannot be read on this computer is left out of the backup. */
export const SAMPLE_EXPORT_NOTE: BackupNote = {
  item: 'line',
  name: '线路 B',
  reason: 'missing_secrets',
  message: '这条线路的密钥在这台电脑上读不出来，没有放进备份。',
};

/** The four texts of the kept alert after an interrupted restore (restore_interrupted in the service). */
export const INTERRUPTED_TITLE = '上次从备份恢复被中断了';
export const INTERRUPTED_TEXTS = {
  partial: '已经写入：订阅 1 个、线路 10 条、所选线路；没有写入：分流、设置。可以重新选择备份文件再恢复一次，已经写入的线路不会重复。',
  none: '还没有写入任何内容；没有写入：线路 12 条、分流、设置。可以重新选择备份文件再恢复一次，已经写入的线路不会重复。',
  tail: '已经写入：订阅 1 个、线路 12 条、分流、设置；只是没来得及收尾。可以到线路页和分流页核对一下。',
  unknown: '不清楚写到了哪一步。可以重新选择备份文件再恢复一次，已经写入的线路不会重复。',
} as const;

export function sampleRestoreSummary(): RestoreSummary {
  return {
    new_lines: 2,
    updated_lines: 5,
    new_subscriptions: 1,
    updated_subscriptions: 0,
    direct_programs: 1,
    program_lines: 1,
    routing_removed: 1,
    settings: ['theme', 'launch_at_login', 'switch_mode'],
    changes_selection: true,
    has_ui: true,
    notices: [
      {
        item: 'line',
        name: '大阪 03',
        reason: 'value_replaced',
        message: '这条线路写的浏览器指纹“netscape”轻舟不认识，改用了 chrome。',
      },
      // Over the limit the service ends with a nameless summary line.
      { item: 'line', name: '', reason: 'value_replaced', message: '还有 3 条线路有类似情况。' },
    ],
    skipped: [
      {
        item: 'program',
        name: 'example-app.exe',
        reason: 'program_refused',
        message: '“example-app.exe”正在从Windows 目录运行，这类程序可能替别的程序联网，不能加入分流名单。',
      },
    ],
  };
}

/** `partial`: a write fails part-way; everything after it is "not reached". */
export function sampleRestoreResult(partial = false): RestoreResult {
  if (partial) {
    const not = (item: BackupNote['item'], name: string): BackupNote => ({ item, name, reason: 'not_reached', message: BACKUP_MESSAGES.notReached });
    return {
      added_lines: 2,
      updated_lines: 3,
      added_subscriptions: 0,
      updated_subscriptions: 0,
      routing_replaced: false,
      settings_applied: [],
      selection_changed: false,
      failed: [
        { item: 'line', name: '大阪 09', reason: 'save_failed', message: BACKUP_MESSAGES.saveFailed },
        not('line', '大阪 10'),
        not('line', '大阪 11'),
        not('subscription', '示例订阅 2'),
        not('routing', ''),
        not('settings', ''),
        not('selection', ''),
      ],
      ui: null,
    };
  }
  return {
    added_lines: 2,
    updated_lines: 4,
    added_subscriptions: 1,
    updated_subscriptions: 0,
    routing_replaced: true,
    settings_applied: ['theme', 'launch_at_login', 'switch_mode'],
    selection_changed: true,
    failed: [],
    ui: JSON.stringify({ closedSuggestions: ['example-assist-service.exe|example-assist.exe'], somethingNewer: 1 }),
  };
}
