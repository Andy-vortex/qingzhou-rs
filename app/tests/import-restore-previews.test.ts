/**
 * Replaced values in the import preview, notices in the restore preview, an interrupted restore,
 * and keyboard and focus on the backup pages.
 */
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';
import { render } from 'svelte/server';
import App from '../src/App.svelte';
import { app } from '../src/lib/state/app.svelte';
import { backup, showBackupScenario } from '../src/lib/state/backup.svelte';
import { MockTransport } from '../src/lib/backend/mock';
import { Backend } from '../src/lib/backend/backend';
import type { ScenarioId } from '../src/lib/backend/scenario-ids';
import { copy } from '../src/lib/copy';
import { parseUrl } from '../src/lib/url';
import { presentPreview } from '../src/lib/present/import';
import { SAMPLE_IMPORT_REPLACED } from '../src/lib/backend/mock-data';

const settle = () => new Promise((r) => setTimeout(r, 0));
let transport: MockTransport | null = null;
async function startWith(id: ScenarioId, page: 'home' | 'lines' | 'settings' = 'settings') {
  transport = new MockTransport({ scenario: id, speed: 0, freeze: true });
  await app.start({ backend: new Backend(transport), loadScenario: null, inShell: false }, { freeze: true, page });
  await settle();
  app.dismissNotice();
  return transport;
}
const renderApp = () => render(App, { props: { options: parseUrl('') } }).body;
afterEach(() => {
  backup.close();
  transport?.dispose();
  transport = null;
  app.dismissNotice();
  app.importFlow = null;
});

const FINGERPRINT_NOTE = '这条线路写的浏览器指纹“netscape”轻舟不认识，改用了 chrome。';

describe('replaced values in the import preview', () => {
  it('show the service sentence itself, each one, not wrapped in another phrase', async () => {
    await startWith('idle', 'lines');
    const p = await app.backend!.previewImport({ type: 'text', text: SAMPLE_IMPORT_REPLACED });
    const badges = presentPreview(p).ready[0]!.badges;
    expect(badges).toEqual([FINGERPRINT_NOTE, 'ALPN 里有写错或多出来的，只留了能用的。']);
    expect(badges.join('')).not.toContain(copy.importer.warnings.value_replaced);
    // Two identical notes stay two.
    const twice = { ...p, entries: p.entries.map((e) => ({ ...e, warnings: [e.warnings[0]!, e.warnings[0]!] })) };
    expect(presentPreview(twice).ready[0]!.badges).toEqual([FINGERPRINT_NOTE, FINGERPRINT_NOTE]);
    app.importFlow = { step: 'preview', method: 'paste', preview: twice, result: null };
    expect(renderApp().split(FINGERPRINT_NOTE).length - 1).toBe(2);
  });

  it('the sample sentences are the service ones (crates/qz-node/src/import/build.rs)', () => {
    const src = readFileSync(new URL('../../crates/qz-node/src/import/build.rs', import.meta.url), 'utf8');
    const escape = (l: string) => l.replace(/[.*+?^${}()|[\]\\]/g, (c) => `\\${c}`);
    const patterns = [...src.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => new RegExp(`^${escape(m[1]!).replace(/\\\{[a-z_]*\\\}/g, '.+')}$`));
    for (const t of [FINGERPRINT_NOTE, 'ALPN 里有写错或多出来的，只留了能用的。']) expect(patterns.some((p) => p.test(t)), t).toBe(true);
  });
});

describe('notices in the restore preview', () => {
  it('"needs attention" before "will not be restored"; absent notices show nothing', async () => {
    await startWith('idle');
    await showBackupScenario('restore-preview');
    const html = renderApp();
    const notes = html.indexOf(`>${copy.backup.notesTitle}<`);
    const skipped = html.indexOf(`>${copy.backup.skippedTitle}<`);
    expect(notes).toBeGreaterThan(0);
    expect(notes).toBeLessThan(skipped);
    expect(html).toContain(`线路“大阪 03”：${FINGERPRINT_NOTE}`);
    const summary = { ...backup.preview!.summary } as Record<string, unknown>;
    delete summary['notices'];
    backup.preview = { ...backup.preview!, summary: summary as never };
    expect(renderApp()).not.toContain(`>${copy.backup.notesTitle}<`);
  });
});

describe('an interrupted restore', () => {
  it('each of the four texts shows as a kept warning with a neutral way to the backup section', async () => {
    const { INTERRUPTED_TEXTS, INTERRUPTED_TITLE } = await import('../src/lib/backend/mock-backup');
    await startWith('idle', 'home');
    for (const text of Object.values(INTERRUPTED_TEXTS)) {
      app.handleEvent({ type: 'alert', alert: { code: 'RESTORE_INTERRUPTED', level: 'warn', title: INTERRUPTED_TITLE, message: text, at: 0, offer_switch: null, line_id: null } });
      expect(app.notice).toMatchObject({ tone: 'warn', title: INTERRUPTED_TITLE, text, action: { label: '打开备份与恢复' } });
      expect(renderApp()).toContain(text);
    }
    app.notice!.action!.run();
    expect(app.page).toBe('settings');
    // No dialog opens by itself.
    expect(backup.view).toBeNull();
  });

  it('the texts are the service ones (crates/qz-service/src/text.rs)', async () => {
    const { INTERRUPTED_TEXTS, INTERRUPTED_TITLE } = await import('../src/lib/backend/mock-backup');
    const src = readFileSync(new URL('../../crates/qz-service/src/text.rs', import.meta.url), 'utf8');
    expect(src).toContain(`"${INTERRUPTED_TITLE}"`);
    const again = '可以重新选择备份文件再恢复一次，已经写入的线路不会重复。';
    expect(src).toContain(again);
    expect(INTERRUPTED_TEXTS.partial).toMatch(new RegExp(`^已经写入：.+；没有写入：.+。${again}$`));
    expect(INTERRUPTED_TEXTS.none).toMatch(new RegExp(`^还没有写入任何内容；没有写入：.+。${again}$`));
    expect(INTERRUPTED_TEXTS.tail).toMatch(/^已经写入：.+；只是没来得及收尾。可以到线路页和分流页核对一下。$/);
    expect(INTERRUPTED_TEXTS.unknown).toBe(`不清楚写到了哪一步。${again}`);
    for (const frag of ['；只是没来得及收尾。可以到线路页和分流页核对一下。', '还没有写入任何内容；没有写入：', '不清楚写到了哪一步。']) expect(src).toContain(frag);
    for (const part of ['订阅 1 个', '线路 10 条', '所选线路', '分流', '设置']) expect(INTERRUPTED_TEXTS.partial).toContain(part);
    expect(src).toContain('format!("线路 {n} 条")');
    expect(src).toContain('format!("订阅 {n} 个")');
  });

  it('the activity filter "alerts" includes it', async () => {
    const { FILTER_KINDS } = await import('../src/lib/present/activity');
    expect(FILTER_KINDS.alert).toContain('restore_interrupted');
  });
});

describe('notes are whole sentences', () => {
  it('a note is shown as it is; only without one does the code pick the fallback, in the new wording', async () => {
    const { presentPreview: pp } = await import('../src/lib/present/import');
    const base = { index: 0, name: 'x', kind: 'trojan' as const, detected: 'trojan', server: '203.0.113.1:443', insecure_tls: false, duplicate_of: null, rejection: null, settings: null };
    const p = {
      preview_id: 'p', expires_at: 0, source: 'text' as const, format: null, base64_wrapped: false, group_name: null, truncated: false,
      entries: [{ ...base, warnings: [{ code: 'dropped_field' as const, note: '轻舟用不上“x”这一项，没有带进来。' }, { code: 'dropped_field' as const, note: null }] }],
    };
    expect(pp(p).ready[0]!.badges).toEqual(['轻舟用不上“x”这一项，没有带进来。', copy.importer.warnings.dropped_field]);
    expect(JSON.stringify(copy.importer.warnings)).not.toMatch(/已忽略|已丢弃/);
    expect(JSON.stringify(pp(p))).not.toMatch(/（.*）。?"/);
  });

  it('an insecure line still needs its own tick, however its warning is written', async () => {
    await startWith('idle', 'lines');
    const { SAMPLE_IMPORT_MIXED } = await import('../src/lib/backend/mock-data');
    const p = await app.backend!.previewImport({ type: 'text', text: SAMPLE_IMPORT_MIXED });
    const withNote = { ...p, entries: p.entries.map((e) => (e.insecure_tls ? { ...e, warnings: e.warnings.map((w) => (w.code === 'insecure_tls' ? { ...w, note: '这条线路不校验服务器证书。' } : w)) } : e)) };
    const v = presentPreview(withNote);
    const insecure = v.ready.find((r) => r.needsConfirm)!;
    expect(insecure.badges).toContain('这条线路不校验服务器证书。');
    // Still a line that must be ticked separately before it is imported.
    expect(insecure.needsConfirm).toBe(true);
    const { effectiveIndices } = await import('../src/lib/present/import');
    expect(effectiveIndices(withNote, { accept: new Set([insecure.index]), confirmed: new Set() })).toEqual([]);
  });

  it('a nameless restore notice is its own sentence, without empty quotes', () => {
    expect(copy.backup.noticeItem('线路', '', '还有 3 条线路有类似情况。')).toBe('还有 3 条线路有类似情况。');
  });
});

describe('backup pages: keyboard and focus', () => {
  it('Esc goes back like "back", but not while a request is under way', async () => {
    await startWith('idle');
    backup.openExport();
    expect(backup.escape()).toBe(true);
    expect(backup.view).toBeNull();
    await showBackupScenario('restore-preview');
    backup.step = 'confirming';
    expect(backup.escape()).toBe(false);
    expect(backup.view).toBe('restore');
    backup.step = 'preview';
    expect(backup.escape()).toBe(true);
  });

  it('the preview takes focus on its heading, never on "restore"; the passphrase error is tied to its box', async () => {
    await startWith('idle');
    await showBackupScenario('restore-preview');
    const html = renderApp();
    expect(html).toMatch(/<h2[^>]*id="restore-preview-title"[^>]*tabindex="-1"/);
    expect(html).not.toMatch(/autofocus/);
    const src = readFileSync(new URL('../src/pages/Backup.svelte', import.meta.url), 'utf8');
    expect(src).toContain("step === 'preview' ? 'restore-preview-title'");
    await showBackupScenario('restore-wrong');
    const wrong = renderApp();
    expect(wrong).toMatch(/<input[^>]*id="restore-pass"[^>]*aria-describedby="restore-pass-error"|<input[^>]*aria-describedby="restore-pass-error"[^>]*id="restore-pass"/);
    expect(wrong).toMatch(/id="restore-pass-error"[^>]*>口令不对，或者备份文件已损坏。</);
    expect(wrong).toMatch(/<input[^>]*type="password"/);
  });

  it('export: the mismatch message is tied to the second box; no extra show-passphrase gadget', async () => {
    await startWith('idle');
    backup.openExport();
    backup.first = 'a';
    backup.second = 'b';
    const html = renderApp();
    expect(html).toMatch(/aria-describedby="backup-pass-2-error"/);
    expect(html).toContain(copy.backup.mismatch);
    expect(html.match(/type="password"/g)).toHaveLength(2);
  });
});

describe('preview rows with notes', () => {
  it('notes sit in their own block under the row, tied to the line checkbox', async () => {
    await startWith('idle', 'lines');
    const p = await app.backend!.previewImport({ type: 'text', text: SAMPLE_IMPORT_REPLACED });
    app.importFlow = { step: 'preview', method: 'paste', preview: p, result: null };
    const html = renderApp();
    const rowStart = html.indexOf('class="cand-row');
    const rowEnd = html.indexOf('</div>', html.indexOf('</label>', rowStart));
    const row = html.slice(rowStart, rowEnd);
    expect(row).toContain('大阪 03');
    expect(row).not.toContain(FINGERPRINT_NOTE);
    const i = p.entries[0]!.index;
    expect(html).toMatch(new RegExp(`<ul class="notes[^"]*" id="notes-${i}"`));
    const notes = html.slice(html.indexOf(`id="notes-${i}"`));
    expect(notes.indexOf(FINGERPRINT_NOTE)).toBeGreaterThan(0);
    expect(notes.indexOf('ALPN 里有写错或多出来的，只留了能用的。')).toBeGreaterThan(notes.indexOf(FINGERPRINT_NOTE));
    expect(html).toMatch(new RegExp(`<input[^>]*id="keep-${i}"[^>]*aria-describedby="notes-${i}"|<input[^>]*aria-describedby="notes-${i}"[^>]*id="keep-${i}"`));
  });

  it('short warnings (no note) use the same block; rows without any have no description', async () => {
    await startWith('idle', 'lines');
    const { SAMPLE_IMPORT_MIXED } = await import('../src/lib/backend/mock-data');
    const p = await app.backend!.previewImport({ type: 'text', text: SAMPLE_IMPORT_MIXED });
    const view = presentPreview(p);
    app.importFlow = { step: 'preview', method: 'paste', preview: p, result: null };
    const html = renderApp();
    expect(html).not.toContain('class="badge');
    for (const item of view.ready) {
      if (item.badges.length) {
        expect(html, item.name).toContain(`id="notes-${item.index}"`);
        for (const b of item.badges) expect(html.slice(html.indexOf(`id="notes-${item.index}"`)), b).toContain(b);
      } else {
        expect(html, item.name).not.toContain(`id="notes-${item.index}"`);
        expect(html).not.toMatch(new RegExp(`id="keep-${item.index}"[^>]*aria-describedby`));
      }
    }
  });
});
