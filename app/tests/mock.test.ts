import { afterEach, describe, expect, it } from 'vitest';
import type { Event } from '@proto';
import { MockTransport } from '../src/lib/backend/mock';
import { Backend, BackendError, preferencesPatch } from '../src/lib/backend/backend';
import { SCENARIO_IDS, type ScenarioId } from '../src/lib/backend/scenario-ids';
import { SAMPLE_IMPORT_CLEAN, SAMPLE_IMPORT_MIXED } from '../src/lib/backend/mock-data';
import { buildConfirmation, initialSelection } from '../src/lib/present/import';
import { DiagnosticsError, downloadDiagnostics } from '../src/lib/diagnostics';

let mock: MockTransport;
afterEach(() => mock?.dispose());

function make(scenario: ScenarioId = 'idle', chunkLimit?: number) {
  mock = new MockTransport({ scenario, speed: 0, freeze: true, ...(chunkLimit ? { chunkLimit } : {}) });
  return new Backend(mock);
}

// Without a link, or as a guest account, only the status can be read (see guest.test.ts).
const LINKLESS = new Set<ScenarioId>(['service-down', 'service-incompatible', 'guest-idle', 'guest-connected', 'guest-elevated', 'service-not-installed', 'service-disabled', 'service-starting', 'service-stopping', 'service-paused', 'service-no-answer', ...SCENARIO_IDS.filter((id) => id.startsWith('service-stopped-'))]);

describe('MockTransport scenarios', () => {
  it('loads every scenario with a consistent protocol snapshot', async () => {
    const b = make();
    for (const id of SCENARIO_IDS) {
      if (LINKLESS.has(id)) continue;
      mock.loadScenario(id);
      const s = await b.getStatus();
      const lines = await b.listLines();
      if (id === 'empty') {
        expect(lines.lines).toHaveLength(0);
        expect(s.selected_line).toBeNull();
      } else {
        expect(lines.lines.some((l) => l.id === s.selected_line), id).toBe(true);
      }
      if (s.stage === 'restarting') expect(s.restart, id).not.toBeNull();
      if (s.stage === 'failed') expect(s.failure, id).not.toBeNull();
      if (s.line_retry) expect(s.stage, id).toBe('connected');
      expect(typeof s.updated_at).toBe('number');
    }
  });

  it('reports the link state the scenario asks for', async () => {
    const b = make('service-down');
    expect((await b.getLink()).state).toBe('unavailable');
    await expect(b.getStatus()).rejects.toMatchObject({ failure: { source: 'shell', code: 'service_unavailable' } });
    mock.loadScenario('service-incompatible');
    expect((await b.getLink()).state).toBe('incompatible');
    await expect(b.getStatus()).rejects.toMatchObject({ failure: { source: 'shell', code: 'incompatible_service' } });
  });

  it('comes back after retry and announces it on the link', async () => {
    const b = make('service-down');
    const seen: string[] = [];
    b.onLink((l) => seen.push(l.state));
    await b.retryLink();
    expect(seen).toEqual(['connecting', 'ready']);
    expect((await b.getStatus()).stage).toBe('idle');
  });

  it('only uses documentation addresses, and masked real addresses', async () => {
    const b = make();
    for (const id of SCENARIO_IDS) {
      if (LINKLESS.has(id)) continue;
      mock.loadScenario(id);
      const text = JSON.stringify([
        await b.getStatus(),
        await b.listLines(),
        await b.tailCoreLog(null, 500),
        await b.listActivity({ before: null, limit: 200, kinds: [] }),
      ]);
      const ips = text.match(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g) ?? [];
      for (const ip of ips) expect(ip).toMatch(/^(192\.0\.2|198\.51\.100|203\.0\.113)\./);
    }
    mock.loadScenario('danger-leak');
    expect((await b.getStatus()).verification?.exit_ip).toBe('198.51.x.x');
  });

  it('pushes protocol events', () => {
    make();
    const seen: Event['type'][] = [];
    mock.onEvent((e) => seen.push(e.type));
    mock.loadScenario('danger-leak');
    expect(seen).toEqual(expect.arrayContaining(['status', 'lines_changed', 'routing_changed', 'preferences_changed']));
  });
});

describe('MockTransport actions', () => {
  it('connects, verifies and disconnects', async () => {
    const b = make('idle');
    const stages: string[] = [];
    mock.onEvent((e) => {
      if (e.type === 'status') stages.push(e.snapshot.stage);
    });
    await b.connect();
    const s = await b.getStatus();
    expect(s.stage).toBe('connected');
    expect(s.verification?.overall).toBe('ok');
    expect(stages).toContain('starting');
    await b.disconnect();
    expect((await b.getStatus()).stage).toBe('idle');
  });

  it('refuses to connect with protocol error codes', async () => {
    const b = make('empty');
    await expect(b.connect()).rejects.toMatchObject({ failure: { source: 'service', code: 'no_usable_line' } });
    mock.loadScenario('idle-foreign');
    await expect(b.connect()).rejects.toMatchObject({ failure: { code: 'foreign_core' } });
  });

  it('switches lines while connected and selects while idle', async () => {
    const b = make('connected');
    await b.selectLine('l-sg-1');
    const s = await b.getStatus();
    expect(s.stage).toBe('connected');
    expect(s.active_line).toBe('l-sg-1');
    expect((await b.listLines()).selected).toBe('l-sg-1');
    await expect(b.selectLine('missing')).rejects.toMatchObject({ failure: { code: 'not_found' } });
  });

  it('reconnects from the danger state and raises a recovered alert', async () => {
    const b = make('danger-restarting');
    const alerts: string[] = [];
    mock.onEvent((e) => {
      if (e.type === 'alert') alerts.push(e.alert.code);
    });
    await b.reconnectNow();
    expect((await b.getStatus()).stage).toBe('connected');
    expect(alerts).toContain('RECOVERED');
  });

  it('renames, pins, reorders, deletes and sets the exit check, returning the new list', async () => {
    const b = make('idle');
    let list = await b.renameLine('l-a', '  办公 ');
    expect(list.lines.find((l) => l.id === 'l-a')?.name).toBe('办公');
    await expect(b.renameLine('l-a', '   ')).rejects.toMatchObject({ failure: { code: 'invalid_argument' } });
    list = await b.setLinePinned('l-b', true);
    expect(list.lines.find((l) => l.id === 'l-b')?.pinned).toBe(true);
    const ids = list.lines.map((l) => l.id).reverse();
    expect((await b.reorderLines(ids)).lines.map((l) => l.id)).toEqual(ids);
    list = await b.setLineVerification('l-a', { type: 'fixed', exits: ['198.51.100.0/24'] }, true);
    expect(list.lines.find((l) => l.id === 'l-a')?.verification).toMatchObject({ mode: { type: 'fixed' }, via_relay: true });
    await expect(b.setLineVerification('l-a', { type: 'fixed', exits: ['not-an-ip'] }, false)).rejects.toMatchObject({
      failure: { code: 'invalid_argument' },
    });
    const before = list.revision;
    list = await b.deleteLines(['l-tokyo-1']);
    expect(list.lines.some((l) => l.id === 'l-tokyo-1')).toBe(false);
    expect(list.revision).toBeGreaterThan(before);
  });

  it('refreshes and removes a subscription', async () => {
    const b = make('sub-error');
    await b.refreshSubscriptions('sub-1');
    expect((await b.listLines()).subscriptions[0]?.last_error).toBeNull();
    const list = await b.removeSubscription('sub-1');
    expect(list.subscriptions).toHaveLength(0);
    expect(list.lines.every((l) => l.source.type === 'manual')).toBe(true);
  });

  it('stores preferences with revisions and refuses stale ones', async () => {
    const b = make('idle');
    const p0 = await b.getPreferences();
    const p1 = await b.setPreferences(preferencesPatch({ theme: 'dark', switch_mode: 'restart', troubleshoot: true }, p0.revision));
    expect(p1.preferences).toMatchObject({ theme: 'dark', switch_mode: 'restart' });
    expect(p1.troubleshoot_until).not.toBeNull();
    await expect(b.setPreferences(preferencesPatch({ theme: 'light' }, p0.revision))).rejects.toMatchObject({
      failure: { code: 'conflict' },
    });
  });

  it('replaces routing with a revision and demonstrates a conflict', async () => {
    const b = make('routing-conflict');
    const r0 = await b.getRouting();
    await expect(
      b.setRouting({ base_revision: r0.revision, direct_programs: [...r0.direct_programs, 'tool.exe'], program_lines: r0.program_lines }),
    ).rejects.toMatchObject({ failure: { code: 'conflict' } });
    const r1 = await b.getRouting();
    const r2 = await b.setRouting({ base_revision: r1.revision, direct_programs: ['tool.exe'], program_lines: [] });
    expect(r2.revision).toBe(r1.revision + 1);
    expect((await b.getStatus()).direct_program_count).toBe(1);
    await expect(b.setRouting({ base_revision: null, direct_programs: ['a.exe', 'A.EXE'], program_lines: [] })).rejects.toMatchObject({
      failure: { code: 'invalid_argument' },
    });
    const running = await b.listRunningPrograms();
    expect(running.programs.every((p) => /^example-[a-z-]+\.exe$/.test(p))).toBe(true);
  });

  it('pages activity newest first and filters by kind', async () => {
    const b = make('connected');
    const first = await b.listActivity({ before: null, limit: 5, kinds: [] });
    expect(first.entries).toHaveLength(5);
    expect(first.entries[0]!.seq).toBeGreaterThan(first.entries[4]!.seq);
    expect(first.next_before).toBe(first.entries[4]!.seq);
    const next = await b.listActivity({ before: first.next_before, limit: 200, kinds: [] });
    expect(next.entries.every((e) => e.seq < first.next_before!)).toBe(true);
    expect(next.next_before).toBeNull();
    const checks = await b.listActivity({ before: null, limit: 200, kinds: ['check_passed'] });
    expect(checks.entries.length).toBeGreaterThan(0);
    expect(checks.entries.every((e) => e.kind === 'check_passed')).toBe(true);
  });

  it('updates the rules only while connected, like the service', async () => {
    const b = make('idle');
    await expect(b.updateRules()).rejects.toMatchObject({
      failure: { source: 'service', code: 'not_connected', info: { message: '连接后才能更新国内网站名单。' } },
    });
    mock.loadScenario('connected');
    await expect(b.updateRules()).resolves.toBeUndefined();
  });

  it('tails and clears the core log', async () => {
    const b = make('connected');
    const tail = await b.tailCoreLog(null, 5);
    expect(tail.lines).toHaveLength(5);
    expect(tail.skipped).toBe(true);
    const after = await b.tailCoreLog(tail.lines.at(-1)!.seq, 500);
    expect(after.lines).toHaveLength(0);
    await b.clearCoreLog();
    expect((await b.tailCoreLog(null, 500)).lines).toHaveLength(0);
  });

  it('times out each kind of action once in the request-timeout scenario', async () => {
    const b = make('request-timeout');
    await expect(b.verifyNow()).rejects.toMatchObject({ failure: { source: 'shell', code: 'timeout' } });
    await expect(b.verifyNow()).resolves.toBeUndefined();
    await expect(b.getStatus()).resolves.toBeTruthy();
  });
});

describe('MockTransport import (two steps)', () => {
  it('previews and confirms clean links', async () => {
    const b = make('empty');
    const p = await b.previewImport({ type: 'text', text: SAMPLE_IMPORT_CLEAN });
    expect(p.entries.every((e) => e.rejection === null)).toBe(true);
    expect(p.format).toBe('share_links');
    const r = await b.confirmImport(buildConfirmation(p, initialSelection(p), null));
    expect(r.added).toHaveLength(3);
    expect(r.failed).toHaveLength(0);
    expect((await b.getStatus()).selected_line).not.toBeNull();
  });

  it('rejects entries and requires allow_insecure for insecure ones', async () => {
    const b = make('idle');
    const p = await b.previewImport({ type: 'text', text: SAMPLE_IMPORT_MIXED });
    const rejected = p.entries.filter((e) => e.rejection);
    expect(rejected.map((e) => e.rejection!.reason).sort()).toEqual(['server_rejected', 'too_large', 'unsupported_protocol']);
    const insecure = p.entries.find((e) => e.insecure_tls)!;
    const ready = p.entries.filter((e) => !e.rejection).map((e) => e.index);
    const r = await b.confirmImport({ preview_id: p.preview_id, accept: ready, allow_insecure: [], group_name: null });
    expect(r.added).toHaveLength(2);
    expect(r.failed).toEqual([
      expect.objectContaining({ index: insecure.index, rejection: expect.objectContaining({ reason: 'insecure_not_allowed' }) }),
    ]);
  });

  it('refuses allow_insecure outside accept, and expired previews', async () => {
    const b = make('idle');
    const p = await b.previewImport({ type: 'text', text: SAMPLE_IMPORT_MIXED });
    await expect(b.confirmImport({ preview_id: p.preview_id, accept: [0], allow_insecure: [2], group_name: null })).rejects.toMatchObject({
      failure: { code: 'invalid_argument' },
    });
    await expect(b.confirmImport({ preview_id: 'gone', accept: [], allow_insecure: [], group_name: null })).rejects.toMatchObject({
      failure: { code: 'not_found' },
    });
  });

  it('imports a subscription into its own group and marks duplicates', async () => {
    const b = make('idle');
    const p = await b.previewImport({ type: 'subscription', url: 'https://sub.example.com/token', name: '我的订阅' });
    expect(p.source).toBe('subscription');
    const r = await b.confirmImport(buildConfirmation(p, initialSelection(p), '我的订阅'));
    const sub = (await b.listLines()).subscriptions.find((s) => s.id === r.subscription_id);
    expect(sub?.name).toBe('我的订阅');
    const again = await b.previewImport({ type: 'subscription', url: 'https://sub.example.com/token', name: null });
    expect(again.entries.filter((e) => !e.rejection).every((e) => e.duplicate_of !== null)).toBe(true);
  });

  it('answers with protocol error codes', async () => {
    const b = make('idle');
    await expect(b.previewImport({ type: 'text', text: '   ' })).rejects.toMatchObject({ failure: { code: 'import_empty' } });
    await expect(b.previewImport({ type: 'text', text: 'hello world' })).rejects.toMatchObject({ failure: { code: 'nothing_to_import' } });
    await expect(b.previewImport({ type: 'subscription', url: 'http://sub.example.com/x', name: null })).rejects.toMatchObject({
      failure: { code: 'unsafe_url' },
    });
    await expect(b.previewImport({ type: 'subscription', url: 'https://fail.example.com/x', name: null })).rejects.toMatchObject({
      failure: { code: 'fetch_failed' },
    });
  });
});

describe('diagnostics download', () => {
  it('reads the package in chunks and checks its SHA-256', async () => {
    const b = make('connected', 16 * 1024);
    const progress: number[] = [];
    const d = await downloadDiagnostics(b, (f) => progress.push(f));
    expect(d.bytes.length).toBe(d.export.size_bytes);
    expect(progress.length).toBeGreaterThan(3);
    expect(progress.at(-1)).toBe(1);
    expect(new TextDecoder().decode(d.bytes.subarray(0, 29))).toBe('qingzhou diagnostics (sample)');
  });

  it('refuses a package whose checksum does not match', async () => {
    const b = make('connected');
    const original = b.exportDiagnostics.bind(b);
    b.exportDiagnostics = async () => {
      const exp = await original();
      mock.corruptExport(exp.export_id);
      return exp;
    };
    await expect(downloadDiagnostics(b)).rejects.toBeInstanceOf(DiagnosticsError);
  });

  it('reports an expired package as not_found', async () => {
    const b = make('connected');
    await expect(b.readDiagnosticsChunk('nope', 0, 10)).rejects.toBeInstanceOf(BackendError);
  });
});
