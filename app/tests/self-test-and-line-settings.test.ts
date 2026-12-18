/**
 * Self-test items, settings carried by Qingzhou's own line text, the "go to routing" button on
 * the routing page, "busy" while a self-test runs, and alerts pushed right after the first status
 * read.
 */
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';
import { render } from 'svelte/server';
import App from '../src/App.svelte';
import { app } from '../src/lib/state/app.svelte';
import { MockTransport } from '../src/lib/backend/mock';
import { Backend } from '../src/lib/backend/backend';
import type { ScenarioId } from '../src/lib/backend/scenario-ids';
import { copy } from '../src/lib/copy';
import { parseUrl } from '../src/lib/url';
import { presentSelfTest } from '../src/lib/present/params';
import { sampleSelfTest } from '../src/lib/backend/mock-extras';
import { presentPreview, settingsText } from '../src/lib/present/import';
import { SAMPLE_IMPORT_OWN } from '../src/lib/backend/mock-data';

const settle = () => new Promise((r) => setTimeout(r, 0));
let transport: MockTransport | null = null;
async function startWith(id: ScenarioId, page: 'home' | 'routing' | 'settings' = 'home', speed = 0) {
  transport = new MockTransport({ scenario: id, speed, freeze: true });
  await app.start({ backend: new Backend(transport), loadScenario: null, inShell: false }, { freeze: true, page });
  await settle();
  app.dismissNotice();
  return transport;
}
const renderApp = () => render(App, { props: { options: parseUrl('') } }).body;
afterEach(() => {
  transport?.dispose();
  transport = null;
  app.dismissNotice();
  app.selfTest = null;
});

describe('self-test, new items', () => {
  it('names the trial run, connectivity, programs (and the console-only service item)', () => {
    const v = presentSelfTest(sampleSelfTest(0, 1, false));
    const names = v.items.map((i) => i.name);
    // The service's names come first.
    expect(names).toEqual(expect.arrayContaining(['核心试运行', '网络连通', '直连程序']));
    // 13 single checks plus one line in two modes.
    expect(v.items).toHaveLength(15);
    expect(v.items.filter((i) => i.key.startsWith('config-'))).toHaveLength(2);
    // An older service sends an empty name: ours then.
    const service = presentSelfTest({ started_at: 0, finished_at: 1, passed: true, items: [{ check: 'service', name: '', outcome: 'passed', summary: 's', details: [] }] });
    expect(service.items[0]?.name).toBe('后台服务');
    const trial = presentSelfTest({ started_at: 0, finished_at: 1, passed: true, items: [{ check: 'core_trial_run', name: '  ', outcome: 'passed', summary: 's', details: [] }] });
    expect(trial.items[0]?.name).toBe('核心试运行');
  });

  it('skips the trial run while connected; connectivity is skipped, never failed, when it does not get through', () => {
    const connected = sampleSelfTest(0, 1, false, true).items.find((i) => i.check === 'core_trial_run');
    expect(connected).toMatchObject({ outcome: 'skipped' });
    const failing = sampleSelfTest(0, 1, true).items.find((i) => i.check === 'connectivity');
    expect(failing?.outcome).toBe('skipped');
  });

  it('the mock follows the connection, and settings say it may take two or three minutes', async () => {
    await startWith('self-test-connected', 'settings');
    await app.runSelfTest();
    expect(app.selfTest?.items.find((i) => i.check === 'core_trial_run')?.outcome).toBe('skipped');
    await startWith('self-test', 'settings');
    await app.runSelfTest();
    expect(app.selfTest?.items.find((i) => i.check === 'core_trial_run')?.outcome).toBe('passed');
    app.selfTestRunning = true;
    expect(renderApp()).toContain(copy.settings.selfTestWait);
    app.selfTestRunning = false;
    expect(copy.settings.selfTestWait).toBe('自检最长约四分钟。自检期间请先不要连接。');
  });

  it('connecting during a self-test shows the service words, not a generic line', async () => {
    const t = await startWith('idle', 'home', 1);
    // Left running: dispose() below drops its timer.
    void app.backend!.runSelfTest().catch(() => undefined);
    await app.act('connect');
    const trialBusy = /pub const TRIAL_BUSY: &str = "([^"]*)";/.exec(readFileSync(new URL('../../crates/qz-service/src/text.rs', import.meta.url), 'utf8'))![1];
    expect(app.notice).toMatchObject({ tone: 'warn', text: trialBusy });
    t.dispose();
  });
});

describe('settings carried by imported lines', () => {
  it('describes the check, relay and star in the words of the line list', () => {
    expect(settingsText(null)).toBeNull();
    expect(settingsText({ verification: { type: 'follow_domain', domain: 'home.example.net', grace_minutes: 15 }, via_relay: true, pinned: true })).toBe(
      '带设置：跟随 home.example.net，宽限 15 分钟，服务器只是中转，星标',
    );
    expect(settingsText({ verification: { type: 'follow_domain', domain: 'a.example.com', grace_minutes: 10 }, via_relay: null, pinned: null })).toBe('带设置：跟随 a.example.com');
    expect(settingsText({ verification: { type: 'fixed', exits: ['198.51.100.7'] }, via_relay: false, pinned: false })).toBe('带设置：出口 IP 198.51.100.7');
    expect(settingsText({ verification: null, via_relay: null, pinned: null })).toBeNull();
  });

  it('the mock previews Qingzhou line text with each entry\'s settings', async () => {
    await startWith('idle');
    const p = await app.backend!.previewImport({ type: 'text', text: SAMPLE_IMPORT_OWN });
    expect(p.format).toBe('qingzhou_lines');
    const v = presentPreview(p);
    expect(v.format).toBe('识别为轻舟线路文本');
    expect(v.ready.map((c) => c.settings)).toEqual([
      '带设置：跟随 home.example.net，宽限 15 分钟，服务器只是中转，星标',
      '带设置：出口 IP 198.51.100.7、203.0.113.0/24',
      null,
    ]);
    app.importFlow = { step: 'preview', method: 'paste', preview: p, result: null };
    app.page = 'lines';
    expect(renderApp()).toContain('带设置：跟随 home.example.net');
    app.importFlow = null;
  });
});

describe('"go to routing" on the routing page', () => {
  it('is not shown while the routing page is open', async () => {
    await startWith('connected', 'routing');
    const alert = { code: 'PROGRAM_BLOCKED', level: 'warn' as const, title: 't', message: '说明。', at: 0, offer_switch: null };
    app.handleEvent({ type: 'alert', alert: { ...alert, line_id: 'l-a' } });
    expect(renderApp()).not.toContain(copy.routing.goRouting);
    expect(renderApp()).toContain(copy.actions.viewLine);
    app.handleEvent({ type: 'alert', alert: { ...alert, line_id: null } });
    expect(renderApp()).not.toContain(copy.routing.goRouting);
    app.page = 'home';
    expect(renderApp()).toContain(copy.routing.goRouting);
  });
});

describe('alerts pushed right after the first status read', () => {
  it('are handled as at any other time: a warning stays, a danger shows in the status area and strip', async () => {
    const t = await startWith('danger-leak');
    // Start-up has finished reading everything; the service now re-sends what is still in force.
    expect(app.loaded).toBe(true);
    app.handleEvent({ type: 'alert', alert: { code: 'PROGRAM_BLOCKED', level: 'warn', title: '有程序暂时不能联网', message: '补发的说明。', at: 0, offer_switch: null, line_id: null } });
    expect(app.notice).toMatchObject({ tone: 'warn', text: '补发的说明。' });
    // The same alert again (broadcast or re-sent) is shown again, not dropped.
    app.dismissNotice();
    app.handleEvent({ type: 'alert', alert: { code: 'PROGRAM_BLOCKED', level: 'warn', title: '有程序暂时不能联网', message: '补发的说明。', at: 0, offer_switch: null, line_id: null } });
    expect(app.notice?.text).toBe('补发的说明。');
    app.dismissNotice();
    // A danger alert is never a window notice: the status area and the top strip carry it.
    app.handleEvent({ type: 'alert', alert: { code: 'EXIT_LEAK', level: 'danger', title: '海外网站正在用你的真实 IP', message: '原文。', at: 0, offer_switch: null, line_id: null } });
    expect(app.notice).toBeNull();
    expect(app.view?.tone).toBe('danger');
    expect(app.view?.dangerStrip).toBeTruthy();
    t.dispose();
  });
});
