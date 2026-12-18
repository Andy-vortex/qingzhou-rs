/**
 * Backup and restore: export with and without a passphrase, the restore flow through
 * passphrase, preview and result, what it says about losing routing entries, the interface's own
 * part, guests, connections, time-outs, and that no passphrase reaches local storage.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { render } from 'svelte/server';
import App from '../src/App.svelte';
import { app } from '../src/lib/state/app.svelte';
import { backup, canRestore, checkPassphrases, showBackupScenario } from '../src/lib/state/backup.svelte';
import { MockTransport } from '../src/lib/backend/mock';
import { Backend } from '../src/lib/backend/backend';
import type { ScenarioId } from '../src/lib/backend/scenario-ids';
import { copy } from '../src/lib/copy';
import { parseUrl } from '../src/lib/url';
import { SAMPLE_PASSPHRASE, sampleBackupText } from '../src/lib/backend/mock-backup';
import { applyUiFromBackup, suggestionClosed, uiForBackup } from '../src/lib/ui/local';
import { toPickedFile } from '../src/lib/backend/tauri';
import { failedRows } from '../src/lib/present/backup';

const settle = () => new Promise((r) => setTimeout(r, 0));
let transport: MockTransport | null = null;
const store = new Map<string, string>();
const written: string[] = [];

beforeEach(() => {
  store.clear();
  written.length = 0;
  (globalThis as unknown as { localStorage?: Storage }).localStorage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => {
      written.push(v);
      store.set(k, v);
    },
  } as Storage;
});

afterEach(() => {
  backup.close();
  transport?.dispose();
  transport = null;
  delete (globalThis as unknown as { localStorage?: Storage }).localStorage;
});

async function startWith(id: ScenarioId, page: 'settings' | 'lines' = 'settings') {
  transport = new MockTransport({ scenario: id, speed: 0, freeze: true });
  await app.start({ backend: new Backend(transport), loadScenario: null, inShell: false }, { freeze: true, page });
  await settle();
  app.dismissNotice();
  return transport;
}
const renderApp = () => render(App, { props: { options: parseUrl('') } }).body;

describe('export', () => {
  it('checks the two passphrases here: same, and at most 1024 bytes', () => {
    expect(checkPassphrases('a', 'b')).toBe('mismatch');
    expect(checkPassphrases('口'.repeat(342), '口'.repeat(342))).toBe('too_long'); // 1026 bytes
    expect(checkPassphrases('口'.repeat(341), '口'.repeat(341))).toBeNull();
    expect(checkPassphrases('', '')).toBeNull();
  });

  it('does not send mismatched passphrases', async () => {
    const t = await startWith('idle');
    backup.openExport();
    backup.first = 'one';
    backup.second = 'two';
    await backup.exportNow();
    expect(backup.exportError).toBe(copy.backup.mismatch);
    expect(t.received).not.toContain('export_backup');
  });

  it('without a passphrase: warns plainly and needs a tick before exporting', async () => {
    const t = await startWith('idle');
    backup.openExport();
    expect(renderApp()).toContain(copy.backup.noPassphraseWarning);
    await backup.exportNow();
    expect(backup.exportError).toBe(copy.backup.noPassphraseNeedsTick);
    expect(t.received).not.toContain('export_backup');
    backup.noPassphraseOk = true;
    await backup.exportNow();
    expect(backup.exported?.encrypted).toBe(false);
  });

  it('exports, reads the file back, shows the summary and every note, and sends the interface part', async () => {
    const t = await startWith('idle');
    backup.openExport();
    backup.first = backup.second = SAMPLE_PASSPHRASE;
    await backup.exportNow();
    expect(backup.first).toBe('');
    expect(backup.second).toBe('');
    const e = backup.exported!;
    expect(e).toMatchObject({ encrypted: true, fileName: '轻舟备份-20261216-102105.qzbackup' });
    // The shell saves it; the page never reads the backup's content.
    expect(t.received).toContain('export_backup');
    expect(t.received).not.toContain('read_diagnostics_chunk');
    expect(t.savedBackups).toEqual([e.fileName]);
    expect(JSON.parse(t.lastBackupUi!)).toEqual({ closedSuggestions: [] });
    const html = renderApp();
    expect(html).toContain(copy.backup.exportSummary(e.summary.lines, e.summary.subscriptions, e.summary.direct_programs, e.summary.program_lines));
    expect(e.summary.notes).toHaveLength(1);
    expect(html).toContain(e.summary.notes[0]!.message);
  });
});

describe('restore', () => {
  it('asks for the passphrase, keeps the box on a wrong one, then previews and restores', async () => {
    const t = await startWith('idle');
    await backup.startRestore();
    expect(backup.step).toBe('passphrase');
    expect(renderApp()).toContain('设了口令');
    backup.passphrase = '不对的口令';
    await backup.unlock();
    expect(backup.step).toBe('passphrase');
    expect(backup.passphraseError).toBe('口令不对，或者备份文件已损坏。');
    expect(backup.passphrase).toBe('');
    backup.passphrase = SAMPLE_PASSPHRASE;
    await backup.unlock();
    expect(backup.passphrase).toBe('');
    expect(backup.step).toBe('preview');
    const html = renderApp();
    expect(html).toContain(copy.backup.linesChange(2, 5));
    expect(html).toContain(copy.backup.routingRemoved(1));
    expect(html).toContain('class="t3 strong tone-warn removed');
    // The file carries launch_at_login, but it belongs to each Windows account now: never listed.
    expect(backup.preview?.summary.settings).toContain('launch_at_login');
    expect(html).toContain('会改这些设置：主题、无缝切换线路。');
    expect(html).not.toContain(copy.backup.settingNames.launch_at_login);
    expect(html).toContain('“example-app.exe”正在从Windows 目录运行，这类程序可能替别的程序联网，不能加入分流名单。');
    await backup.confirm();
    expect(backup.step).toBe('result');
    const done = renderApp();
    expect(done).toContain(copy.backup.resultLines(2, 4));
    expect(done).toContain('改了这些设置：主题、无缝切换线路。');
    expect(done).not.toContain(copy.backup.settingNames.launch_at_login);
    expect(t.received.filter((r) => r === 'preview_restore')).toHaveLength(3);
    expect(t.received).toContain('confirm_restore');
  });

  it('says "unchanged" for parts the backup does not have', async () => {
    await startWith('idle');
    await showBackupScenario('restore-preview');
    backup.preview = { ...backup.preview!, summary: { ...backup.preview!.summary, new_lines: 0, updated_lines: 0, direct_programs: null, program_lines: null, routing_removed: 0, settings: [], changes_selection: false } };
    const html = renderApp();
    for (const t of [copy.backup.linesKeep, copy.backup.routingKeep, copy.backup.settingsKeep, copy.backup.selectionKeep]) expect(html).toContain(t);
    expect(html).not.toContain('会消失');
  });

  it('takes back the interface part; a broken one is ignored without complaint', () => {
    expect(applyUiFromBackup(JSON.stringify({ closedSuggestions: ['a.exe'], other: 1 }))).toBe(true);
    expect(suggestionClosed(['a.exe'])).toBe(true);
    for (const bad of ['not json', '[]', '{"closedSuggestions":"x"}', null]) expect(applyUiFromBackup(bad)).toBe(false);
    expect(JSON.parse(uiForBackup())).toEqual({ closedSuggestions: ['a.exe'] });
  });

  it('a restored backup brings its closed suggestions back', async () => {
    await startWith('idle');
    await backup.startRestore();
    backup.passphrase = SAMPLE_PASSPHRASE;
    await backup.unlock();
    await backup.confirm();
    expect(suggestionClosed(['example-assist.exe', 'example-assist-service.exe'])).toBe(true);
  });

  it('other refusals show the service words; cancelling the dialog closes quietly', async () => {
    const t = await startWith('idle');
    t.setPickedBackup({ name: 'x.txt', text: 'hello' });
    await backup.startRestore();
    expect(backup.step).toBe('error');
    expect(backup.restoreError).toBe('这个文件不是轻舟的备份文件。');
    t.setPickedBackup({ name: 'p.qzbackup', text: sampleBackupText(null, 0) });
    await backup.startRestore();
    expect(backup.step).toBe('preview');
    t.setPickedBackup(null);
    // null from the mock means "use the default"; a cancelled dialog is the shell's null.
    expect(toPickedFile(null)).toBeNull();
    expect(toPickedFile({ name: 'a', text: 'b' })).toEqual({ name: 'a', text: 'b' });
  });

  it('is not available while connected, with the reason; the service refuses too', async () => {
    const t = await startWith('restore-connected');
    expect(canRestore()).toBe(false);
    const html = renderApp();
    expect(html).toContain(copy.backup.needDisconnect);
    expect(html).toMatch(/aria-disabled="true"[^>]*aria-describedby="backup-need-disconnect"/);
    await backup.startRestore();
    expect(backup.restoreError).toBe(copy.backup.needDisconnect);
    expect(t.received).not.toContain('preview_restore');
    const e = await app.backend!.previewRestore(sampleBackupText(null, 0), null).catch((x: unknown) => x);
    expect((e as { failure: { info: { message: string } } }).failure.info.message).toBe('请先断开连接，再恢复备份。');
  });
});

describe('shell file errors', () => {
  it('saving: the shell sentence, or the fallback for its code', async () => {
    const t = await startWith('idle');
    for (const [code, message] of [
      ['transfer_failed', '备份没有完整取回，请重新导出。'],
      ['save_failed', '备份没能存到下载文件夹。'],
    ] as const) {
      backup.openExport();
      backup.first = backup.second = 'x';
      t.failNextFile('save', code, message);
      await backup.exportNow();
      expect(backup.exportError, code).toBe(message);
      expect(backup.exported).toBeNull();
      backup.first = backup.second = 'x';
      t.failNextFile('save', code);
      await backup.exportNow();
      expect(backup.exportError, `${code} without message`).toBe(copy.errors.shell[code]);
    }
  });

  it('choosing a file: unreadable, too large, not text', async () => {
    const t = await startWith('idle');
    for (const [code, message] of [
      ['unreadable', '读不了这个文件，请确认它还在、没有被别的程序占用。'],
      ['too_large', '备份文件太大，不是轻舟做的备份。'],
      ['not_text', '这个文件不是文本，不是轻舟做的备份。'],
    ] as const) {
      t.failNextFile('pick', code, message);
      await backup.startRestore();
      expect(backup.step, code).toBe('error');
      expect(backup.restoreError, code).toBe(message);
      expect(copy.errors.shell[code]).toBe(message);
    }
    expect(t.received).not.toContain('preview_restore');
  });
});

describe('time-outs', () => {
  it('each request has its own sentence; confirming says it may be partly done', async () => {
    const t = await startWith('idle');
    backup.openExport();
    backup.first = backup.second = 'x';
    t.timeoutNext('export_backup');
    await backup.exportNow();
    expect(backup.exportError).toBe(copy.backup.timeouts.export);
    t.setPickedBackup({ name: 'p', text: sampleBackupText(null, 0) });
    t.timeoutNext('preview_restore');
    await backup.startRestore();
    expect(backup.restoreError).toBe(copy.backup.timeouts.preview);
    await backup.startRestore();
    t.timeoutNext('confirm_restore');
    await backup.confirm();
    expect(backup.restoreError).toBe('这次没有等到恢复的结果，可能已经恢复了一部分，请到线路页看看。');
  });
});

describe('where it shows', () => {
  it('in settings and in the empty lines page, never for a guest', async () => {
    await startWith('idle');
    expect(renderApp()).toContain(copy.backup.group);
    await startWith('empty', 'lines');
    expect(renderApp()).toContain(copy.backup.restoreEntry);
    await startWith('guest-connected');
    backup.openExport();
    const html = renderApp();
    expect(html).not.toContain(copy.backup.group);
    expect(html).not.toContain(copy.backup.exportTitle);
  });

  it('setting names match the settings page', () => {
    const s = copy.settings;
    expect(copy.backup.settingNames).toEqual({
      theme: s.theme,
      close_to_tray: s.closeToTray,
      launch_at_login: s.launchAtLogin,
      connect_on_launch: s.connectOnLaunch,
      switch_mode: s.seamless,
      hide_after_connect: s.hideAfterConnect,
    });
  });
});

describe('preview scenarios have no side effects', () => {
  it('no download, no dialog, nothing written to local storage', async () => {
    const t = await startWith('idle');
    for (const id of ['backup-export', 'backup-exported', 'restore-passphrase', 'restore-wrong', 'restore-preview', 'restore-done']) {
      await showBackupScenario(id);
    }
    // The pretend save only returned a name (a real download would need a document, which tests lack).
    expect(t.savedBackups).toEqual(['轻舟备份-20261216-102105.qzbackup']);
    expect(written).toEqual([]);
  });
});

describe('passphrases never reach local storage', () => {
  it('through a whole export and restore', async () => {
    await startWith('idle');
    backup.openExport();
    backup.first = backup.second = SAMPLE_PASSPHRASE;
    await backup.exportNow();
    await backup.startRestore();
    backup.passphrase = '不对的口令';
    await backup.unlock();
    backup.passphrase = SAMPLE_PASSPHRASE;
    await backup.unlock();
    await backup.confirm();
    expect(written.length).toBeGreaterThan(0);
    for (const v of written) {
      expect(v).not.toContain(SAMPLE_PASSPHRASE);
      expect(v).not.toContain('不对的口令');
    }
  });
});

describe('result title', () => {
  it('"restore completed" only when everything was written', async () => {
    await startWith('restore-done');
    await showBackupScenario('restore-done');
    expect(backup.result!.failed).toEqual([]);
    expect(renderApp()).toContain(`>${copy.backup.resultTitle}<`);
    await startWith('restore-partial');
    await showBackupScenario('restore-partial');
    const html = renderApp();
    expect(html).toContain(`>${copy.backup.resultPartialTitle}<`);
    expect(html).not.toContain(`>${copy.backup.resultTitle}<`);
    expect(copy.backup.resultPartialTitle).toBe('恢复没有全部完成');
  });
});

describe('service additions', () => {
  it('existing subscriptions are "already here, not added again", not "updated"', () => {
    expect(copy.backup.subsChange(1, 2)).toBe('会新增 1 个订阅；另有 2 个订阅这里已经有了，不重复添加。');
    expect(copy.backup.resultSubs(1, 2)).toBe('新增了 1 个订阅；另有 2 个订阅这里已经有了，没有重复添加。');
    expect(JSON.stringify(copy.backup)).not.toContain('更新了 ${');
  });

  it('a conflict or an expired preview on confirming leads back to choosing the file', async () => {
    const t = await startWith('restore-conflict');
    await showBackupScenario('restore-conflict');
    expect(backup.step).toBe('error');
    expect(backup.restoreError).toBe('线路或设置在预览之后有变化，请重新选择备份文件再看一次。');
    expect(backup.repick).toBe(true);
    expect(backup.preview).toBeNull();
    const html = renderApp();
    expect(html).toContain(copy.backup.pickAgain);
    expect(html).not.toContain(`>${copy.backup.doRestore}<`);
    await startWith('idle');
    await backup.startRestore();
    backup.passphrase = SAMPLE_PASSPHRASE;
    await backup.unlock();
    const id = backup.preview!.restore_id;
    await app.backend!.confirmRestore(id); // spends it
    await backup.confirm();
    expect(backup.restoreError).toBe(copy.backup.previewExpired);
    expect(backup.repick).toBe(true);
    void t;
  });

  it('a write that fails part-way: what was written, the failing step, and the rest folded', async () => {
    await startWith('restore-partial');
    await showBackupScenario('restore-partial');
    const r = backup.result!;
    const rows = failedRows(r.failed);
    expect(rows[0]).toEqual({ kind: 'one', text: '线路“大阪 09”：没有写入：保存时出错。之后的各项都没有写入。' });
    expect(rows[1]).toEqual({ kind: 'one', text: '线路“大阪 10”：前面一步没有完成，这一项没有写入。' });
    expect(rows[2]).toMatchObject({ kind: 'more', count: 5 });
    expect((rows[2] as { texts: string[] }).texts).toContain('分流：前面一步没有完成，这一项没有写入。');
    const html = renderApp();
    expect(html).toContain(copy.backup.resultLines(2, 3));
    expect(html).toContain(copy.backup.moreNotWritten(5));
    // A text button on its own line under the list, not a bullet.
    expect(html).toMatch(/<button[^>]*aria-expanded="false"[^>]*aria-controls="restore-more"/);
    expect(html).not.toMatch(/<li[^>]*>\s*(<!--[^>]*-->)*\s*<button[^>]*aria-expanded/);
    for (const kind of ['line', 'subscription', 'program', 'selection', 'routing', 'settings'] as const) expect(copy.backup.itemNames[kind]).toBeTruthy();
  });

  it('busy while restoring and a second export show the service words', async () => {
    await startWith('idle');
    const { serviceError } = await import('../src/lib/backend/backend');
    app.reportError(serviceError('busy', '正在恢复备份，请稍候再连接。'));
    expect(app.notice).toMatchObject({ tone: 'warn', text: '正在恢复备份，请稍候再连接。' });
    app.dismissNotice();
  });

  it('a save that lost its prepared file asks to export again', async () => {
    const t = await startWith('idle');
    backup.openExport();
    backup.first = backup.second = 'x';
    t.failNextFile('save', 'transfer_failed', '备份没有完整取回，请重新导出。');
    await backup.exportNow();
    expect(backup.exportError).toBe('备份没有完整取回，请重新导出。');
    expect(renderApp()).not.toMatch(/再试一次保存|重新保存/);
  });
});

describe("sample backup texts are the service's own", () => {
  it('match crates/qz-service/src/text.rs, crates/qz-backup/src and crates/qz-proto/src', async () => {
    const { readFileSync, readdirSync } = await import('node:fs');
    const { join } = await import('node:path');
    const { fileURLToPath } = await import('node:url');
    const crates = fileURLToPath(new URL('../../crates/', import.meta.url));
    const files = [
      join(crates, 'qz-service/src/text.rs'),
      join(crates, 'qz-proto/src/validate.rs'),
      ...readdirSync(join(crates, 'qz-backup/src')).filter((f) => f.endsWith('.rs')).map((f) => join(crates, 'qz-backup/src', f)),
    ];
    const escape = (l: string) => l.replace(/[.*+?^${}()|[\]\\]/g, (c) => `\\${c}`);
    const patterns = files.flatMap((f) =>
      [...readFileSync(f, 'utf8').matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => new RegExp(`^${escape(m[1]!).replace(/\\\{[a-z_]*\\\}/g, '.+')}$`)),
    );
    const found = (t: string) => patterns.some((p) => p.test(t));
    const { BACKUP_MESSAGES, SAMPLE_EXPORT_NOTE, sampleRestoreResult, sampleRestoreSummary } = await import('../src/lib/backend/mock-backup');
    const texts = [
      ...Object.values(BACKUP_MESSAGES),
      SAMPLE_EXPORT_NOTE.message,
      ...sampleRestoreSummary().skipped.map((s) => s.message),
      ...sampleRestoreResult(true).failed.map((f) => f.message),
    ];
    // The program refusal is assembled from program_refused and PLACE_WINDOWS.
    for (const t of texts) expect(found(t) || t.includes('这类程序可能替别的程序联网'), t).toBe(true);
    expect(texts.length).toBeGreaterThan(10);
  });
});

describe('the panel belongs to the settings page', () => {
  const navCurrent = (html: string) => /<button[^>]*aria-current="page"[^>]*>[\s\S]*?<span class="t4 label[^"]*">([^<]+)</.exec(html)?.[1];

  it('opening it shows settings; another page hides it, settings shows it again with its state', async () => {
    await startWith('idle', 'settings');
    app.go('home');
    backup.openExport();
    expect(app.page).toBe('settings');
    let html = renderApp();
    expect(navCurrent(html)).toBe(copy.nav.settings);
    expect(html).toContain(copy.backup.exportText);
    backup.first = 'abc';
    app.go('home');
    html = renderApp();
    expect(navCurrent(html)).toBe(copy.nav.home);
    expect(html).not.toContain(copy.backup.exportText);
    app.go('settings');
    expect(renderApp()).toContain(copy.backup.exportText);
    expect(backup.first).toBe('abc');
  });

  it('a running restore is not dropped by leaving settings; its result is there on return', async () => {
    await startWith('idle', 'settings');
    await backup.startRestore();
    backup.passphrase = SAMPLE_PASSPHRASE;
    await backup.unlock();
    const confirming = backup.confirm();
    app.go('lines');
    await confirming;
    expect(backup.step).toBe('result');
    app.go('settings');
    expect(renderApp()).toContain(`>${copy.backup.resultTitle}<`);
  });

  it('from the empty lines page: settings is highlighted, and back returns to lines', async () => {
    await startWith('empty', 'lines');
    await backup.startRestore();
    expect(app.page).toBe('settings');
    expect(navCurrent(renderApp())).toBe(copy.nav.settings);
    backup.close();
    expect(app.page).toBe('lines');
  });

  it('the interrupted-restore states show home with the alert and no restore panel', async () => {
    for (const id of ['restore-interrupted', 'restore-interrupted-none', 'restore-interrupted-tail', 'restore-interrupted-unknown'] as const) {
      const t = new MockTransport({ scenario: 'idle', speed: 0, freeze: true });
      transport = t;
      await app.start({ backend: new Backend(t), loadScenario: (s) => t.loadScenario(s), inShell: false }, { freeze: true });
      await app.applyScenario(id);
      await settle();
      expect(app.page, id).toBe('home');
      expect(backup.view, id).toBeNull();
      const html = renderApp();
      expect(html, id).not.toContain(copy.backup.previewTitle);
      expect(navCurrent(html), id).toBe(copy.nav.home);
      t.dispose();
    }
  });
});

describe('ways in on the empty home page', () => {
  it('are the same three as on the empty lines page; restore goes to settings and back to home', async () => {
    const entries = (html: string) => [...html.matchAll(/data-entry="([a-z]+)"/g)].map((m) => m[1]);
    await startWith('empty', 'lines');
    const lines = renderApp();
    app.go('home');
    const home = renderApp();
    expect(entries(home)).toEqual(['paste', 'file', 'restore']);
    expect(entries(home)).toEqual(entries(lines));
    for (const t of [copy.lines.emptyPaste, copy.home.emptyFile, copy.backup.restoreEntry, copy.backup.restoreEntryHint]) expect(home).toContain(t);
    await backup.startRestore();
    expect(app.page).toBe('settings');
    backup.close();
    expect(app.page).toBe('home');
    await startWith('guest-idle');
    expect(entries(renderApp())).toEqual([]);
  });
});
