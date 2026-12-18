/**
 * Behaviour kept from the old interface: the danger strip's direct action, the
 * rail status explanation, the live tag on the activity page, the other core's program, the
 * Sunflower set in the add menu, and the full-window service states.
 */
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';
import { render } from 'svelte/server';
import App from '../src/App.svelte';
import Activity from '../src/pages/Activity.svelte';
import { app } from '../src/lib/state/app.svelte';
import { MockTransport } from '../src/lib/backend/mock';
import { Backend } from '../src/lib/backend/backend';
import { buildScenario } from '../src/lib/backend/scenarios';
import type { ScenarioId } from '../src/lib/backend/scenario-ids';
import { presentStatus, type StatusView } from '../src/lib/present/status';
import { serviceStateView } from '../src/lib/present/errors';
import { PICK_ITEM, groupFromMenu, programMenuItems, splitListed, withGroups } from '../src/lib/present/programs';
import { SAMPLE_ASSIST_CATALOG } from '../src/lib/backend/mock-extras';
import { copy } from '../src/lib/copy';
import { parseUrl } from '../src/lib/url';

const settle = () => new Promise((r) => setTimeout(r, 0));
const src = (p: string) => readFileSync(new URL(`../src/${p}`, import.meta.url), 'utf8');
let transport: MockTransport | null = null;
afterEach(() => {
  transport?.dispose();
  transport = null;
  app.busy = null;
  app.guideOpen = false;
});
afterEach(async () => {
  const { autostart } = await import('../src/lib/state/autostart.svelte');
  autostart.own = null;
  autostart.error = null;
});

async function startWith(id: ScenarioId, page: 'home' | 'routing' | 'settings' | 'activity' = 'home') {
  transport = new MockTransport({ scenario: id, speed: 0, freeze: true });
  await app.start({ backend: new Backend(transport), loadScenario: null, inShell: false }, { freeze: true, page });
  await settle();
  app.dismissNotice();
  return transport;
}
const renderApp = () => render(App, { props: { options: parseUrl('') } }).body;
const NOW = 1_800_000_000_000;
function view(id: ScenarioId): StatusView {
  const s = buildScenario(id, NOW);
  return presentStatus(s.status, s.lines, NOW);
}

describe('danger strip on other pages', () => {
  it('its direct action is the status area\'s first action for the same state (one set of rules)', () => {
    for (const id of ['failed-danger', 'danger-restarting', 'danger-exit-leak'] as ScenarioId[]) {
      let v: StatusView;
      try {
        v = view(id);
      } catch {
        continue;
      }
      if (!v.dangerStrip) continue;
      expect(v.stripAction, id).toEqual(v.actions[0]);
    }
    expect(view('failed-danger').stripAction).toMatchObject({ id: 'reconnect_now', label: copy.actions.reconnectNow });
    expect(view('connected').stripAction).toBeNull();
  });

  it('on the settings page: "reconnect now" and "go to it", with the busy state of the same action', async () => {
    await startWith('failed-danger-settings', 'settings');
    expect(app.page).toBe('settings');
    let html = renderApp();
    const strip = html.slice(html.indexOf('role="alert"'), html.indexOf('role="alert"') + 4000);
    expect(strip).toContain(copy.actions.reconnectNow);
    expect(strip).toContain(copy.status.dangerStripGo);
    expect(strip.indexOf(copy.status.dangerStripGo)).toBeLessThan(strip.indexOf(copy.actions.reconnectNow));
    app.busy = 'reconnect_now';
    html = renderApp();
    expect(html.slice(html.indexOf('role="alert"'), html.indexOf('role="alert"') + 4000)).toContain('aria-busy="true"');
  });

  it('the buttons stay together and move under the text when narrow, never squeezing it', () => {
    const b = src('components/Banner.svelte');
    expect(b).toMatch(/\.banner \{[^}]*flex-wrap: wrap/);
    expect(b).toMatch(/\.lead \{[^}]*flex: 1 1 var\(--banner-text-min\)/);
    expect(b).toMatch(/\.buttons \{[^}]*flex: none;[^}]*white-space: nowrap/);
  });
});

describe('rail status', () => {
  it('describes itself with the home status title, for hover, keyboard and screen readers', async () => {
    await startWith('connected', 'settings');
    const html = renderApp();
    expect(html).toContain('aria-describedby="rail-status-tip"');
    const tip = /<span class="tip[^"]*" role="tooltip" id="rail-status-tip">([^<]*)<\/span>/.exec(html);
    expect(tip?.[1]).toBe(app.view!.title);
    expect(src('components/Rail.svelte')).toContain('.status:focus-visible + .tip');
  });
});

describe('activity: live tag', () => {
  it('"live" beside the title; "paused" when the connections list is held by the pause button', async () => {
    await startWith('connected', 'activity');
    const html = render(Activity).body;
    expect(html).toMatch(/<h1[^>]*id="activity-title"[^>]*>[^<]*<\/h1>(\s|<!--[^>]*-->)*<span id="activity-live">/);
    expect(html).toContain(copy.activity.liveTag);
    const a = src('pages/Activity.svelte');
    expect(a).toContain("const live = $derived(!(tab === 'connections' && paused));");
    expect(a).toContain('live ? a.liveTag : a.pausedTag');
  });
});

describe('another sing-box running', () => {
  it('shows its program and process id when the service says, nothing otherwise', async () => {
    expect(view('idle-foreign').foreignProgram).toBeNull();
    await startWith('idle-foreign-path');
    const v = app.view!;
    expect(v.foreignProgram).toMatchObject({ file: 'sing-box.exe', pid: 4812 });
    expect(v.foreignProgram!.dir.endsWith('\\')).toBe(true);
    const s = buildScenario('idle-foreign-path', NOW);
    const noPath = presentStatus({ ...s.status, foreign_core_process: { pid: 7 } }, s.lines, NOW);
    expect(noPath.foreignProgram).toEqual({ dir: '', file: '', pid: 7, shortened: false });
    const cut = presentStatus({ ...s.status, foreign_core_process: { pid: 9, path: '…\\core\\sing-box.exe' } }, s.lines, NOW);
    expect(cut.foreignProgram).toMatchObject({ shortened: true, file: 'sing-box.exe' });
    expect(presentStatus({ ...s.status, foreign_core: false }, s.lines, NOW).foreignProgram).toBeNull();
    expect(v.actions[0]).toMatchObject({ id: 'connect', disabled: true });
    const html = renderApp();
    expect(html).toContain(copy.status.foreignPid(4812));
    expect(html).toContain('<span class="dir');
  });

  it('says that "connect" comes back by itself once it is closed, without restarting', () => {
    expect(copy.status.foreignMessage).toContain('自动恢复');
    expect(copy.status.foreignMessage).toContain('不用重启轻舟');
  });
});

describe('Sunflower in the add menu', () => {
  it('one item for the whole set, before "choose a file"; none without a list from the service', () => {
    const groups = [{ kind: 'awesun' as const, programs: SAMPLE_ASSIST_CATALOG }];
    const items = withGroups(programMenuItems(['a.exe'], []), groups);
    const at = items.findIndex((i) => i.id === 'group:awesun');
    expect(groupFromMenu('group:awesun', groups)).toEqual(SAMPLE_ASSIST_CATALOG);
    expect(items[at]).toMatchObject({ label: `向日葵（${SAMPLE_ASSIST_CATALOG.length} 个程序）`, section: copy.routing.bundleSection });
    expect(items[at + 1]?.id).toBe(PICK_ITEM);
    expect(withGroups(programMenuItems([], []), []).some((i) => i.id.startsWith('group:'))).toBe(false);
  });

  it('already listed names are skipped (same name rule), and the list comes from the service side', async () => {
    expect(splitListed(SAMPLE_ASSIST_CATALOG, [SAMPLE_ASSIST_CATALOG[0]!.toUpperCase()])).toEqual({
      add: SAMPLE_ASSIST_CATALOG.slice(1),
      skipped: [SAMPLE_ASSIST_CATALOG[0]],
    });
    await startWith('routing-awesun', 'routing');
    // Offered whether detected or not; the group lists every name, listed ones included.
    const offers = await app.backend!.getRoutingOffers();
    expect(offers.suggestions).toEqual([]);
    expect(offers.groups).toEqual([{ kind: 'awesun', programs: SAMPLE_ASSIST_CATALOG }]);
    expect(app.routing?.direct_programs).toContain(SAMPLE_ASSIST_CATALOG[0]);
    expect(copy.routing.awesunSkipped('x.exe')).toBe('x.exe 已在名单里，跳过。');
  });
});

describe('service states', () => {
  const cases: ScenarioId[] = ['service-not-installed', 'service-disabled', 'service-down', 'service-starting', 'service-stopping', 'service-paused', 'service-no-answer'];

  it('seven states with their own title, the same parts as the home status area', async () => {
    const titles = new Set<string>();
    for (const id of cases) {
      await startWith(id);
      const v = serviceStateView('unavailable', app.serviceProbe);
      titles.add(v.title);
      const html = renderApp();
      expect(html, id).toContain(`data-state="${v.key}"`);
      expect(html, id).toContain('<svg');
      expect(html, id).toMatch(new RegExp(`<h1 class="t1" id="service-state-title">${v.title}</h1>`));
      expect(html, id).toContain(v.message);
      expect(html, id).toContain(copy.link.retry);
      expect(html, id).toContain(copy.guide.open);
    }
    expect(titles.size).toBe(7);
    expect(serviceStateView('incompatible', null)).toMatchObject({ title: copy.link.titles.incompatible, message: copy.link.incompatible });
    expect(serviceStateView('unavailable', null)).toMatchObject({ title: copy.link.titles.unknown, message: copy.link.unavailable });
  });

  it('the user guide opens without the service', async () => {
    await startWith('service-down');
    app.guideOpen = true;
    expect(renderApp()).toContain(copy.guide.title);
  });
});

describe('toast: others waiting behind it (shell contract)', () => {
  it('the row matches the shell: its height, its "more" button and the window size', async () => {
    const shell = readFileSync(new URL('../src-tauri/src/toast.rs', import.meta.url), 'utf8');
    const row = Number(/pub const TOAST_PENDING_ROW: f64 = ([\d.]+);/.exec(shell)?.[1]);
    const { TOAST_WINDOW } = await import('../src/lib/present/toast');
    expect(TOAST_WINDOW.pendingRow).toBe(row);
    const v = src('views/ToastView.svelte');
    expect(v).toContain("report(shellToast.id, 'more')");
    expect(v).toContain('{#if toast.pending > 0}');
    expect(copy.toast.pending(2)).toBe('另有 2 条提醒');
    expect(parseUrl('?view=toast&pending=2').toastPending).toBe(2);
    expect(parseUrl('?view=toast&pending=x').toastPending).toBe(0);
  });
});

describe('why the service stopped', () => {
  const ids: Array<[ScenarioId, keyof typeof copy.link.stopReasons]> = [
    ['service-stopped-core-missing', 'core_missing'],
    ['service-stopped-core-mismatch', 'core_mismatch'],
    ['service-stopped-install-access', 'install_dir_unsafe'],
    ['service-stopped-data-dir', 'data_dir_unusable'],
    ['service-stopped-data-unreadable', 'data_unreadable'],
    ['service-stopped-other', 'other'],
  ];

  it('each reason has its own sentence, with "retry" and the guide; none keeps the general one', async () => {
    for (const [id, reason] of ids) {
      await startWith(id);
      const html = renderApp();
      expect(html, id).toContain(copy.link.stopReasons[reason]);
      expect(html, id).toContain(copy.link.titles.stopped);
      expect(html, id).toContain(copy.link.retry);
      expect(html, id).toContain(copy.guide.open);
    }
    await startWith('service-down');
    expect(renderApp()).toContain(copy.link.probe.stopped);
  });

  it('reads the code in one place; codes it does not know read as "other"', async () => {
    const { toServiceProbe } = await import('../src/lib/backend/tauri');
    const base = { installed: true, state: 'stopped', start_type: 'auto', pipe: false };
    expect(toServiceProbe({ ...base, start_failure: 'core_missing' })?.start_failure).toBe('core_missing');
    expect(toServiceProbe({ ...base, start_failure: 'something_new' })?.start_failure).toBe('other');
    expect(toServiceProbe(base)?.start_failure).toBeUndefined();
    // The six codes are the protocol's ServiceStartFailure.
    const binding = readFileSync(new URL('../../crates/qz-proto/bindings/ServiceStartFailure.ts', import.meta.url), 'utf8');
    for (const k of Object.keys(copy.link.stopReasons)) expect(binding).toContain(`"${k}"`);
  });
});

describe('start at sign-in, per Windows account', () => {
  it('reads and writes the shell\'s entry, never the service preference', async () => {
    const { autostart } = await import('../src/lib/state/autostart.svelte');
    const t = await startWith('idle', 'settings');
    await autostart.load();
    expect(autostart.on).toBe(false);
    await autostart.set(true);
    expect(autostart.on).toBe(true);
    expect(t.received).toContain('set_launch_at_login');
    expect(t.received).not.toContain('set_preferences');
    expect(renderApp()).toContain(copy.settings.launchAtLoginHint);
    for (const p of ['lib/state/autostart.svelte.ts', 'pages/Settings.svelte', 'pages/Guest.svelte']) expect(src(p), p).not.toContain('launch_at_login');
  });

  it('shows the value read back when it differs from the one asked for', async () => {
    const { autostart } = await import('../src/lib/state/autostart.svelte');
    await startWith('autostart-stuck', 'settings');
    await autostart.load();
    await autostart.set(true);
    expect(autostart.on).toBe(false);
    expect(autostart.error).toBeNull();
  });

  it('a refusal moves the switch back and shows the shell\'s sentence', async () => {
    const { autostart } = await import('../src/lib/state/autostart.svelte');
    await startWith('autostart-refused', 'settings');
    await autostart.load();
    await autostart.set(true);
    expect(autostart.on).toBe(false);
    expect(autostart.error).toBe('没能修改开机启动设置，请稍后再试。');
    const html = renderApp();
    expect(html).toContain('没能修改开机启动设置，请稍后再试。');
    expect(html).toMatch(/id="launch-note" aria-live="polite"/);
  });

  it('a guest may change their own', async () => {
    const { autostart } = await import('../src/lib/state/autostart.svelte');
    await startWith('guest-idle');
    expect(app.guest).toBe(true);
    const html = renderApp();
    expect(html).toContain('id="guest-launch-label"');
    expect(html).toContain(copy.settings.launchAtLoginHint);
    expect(html.slice(html.indexOf('guest-launch-label'))).not.toMatch(/^[^]*?<button[^>]*role="switch"[^>]*disabled/);
    await autostart.set(true);
    expect(autostart.on).toBe(true);
  });
});

describe('self-test with more and unknown checks', () => {
  it('folds the per-line configuration checks into one line, listing only the failures', async () => {
    const { presentSelfTest } = await import('../src/lib/present/params');
    const { sampleSelfTest } = await import('../src/lib/backend/mock-extras');
    const v = presentSelfTest(sampleSelfTest(0, 1000, true));
    for (const n of ['核心文件防替换', '核心意外退出识别']) expect(v.items.map((i) => i.name)).toContain(n);
    const group = v.entries.find((e) => e.type === 'group');
    expect(group).toMatchObject({ type: 'group', state: 'fail', text: '32 项配置检查中有 2 项未通过' });
    expect(group?.type === 'group' && group.failed.map((f) => f.summary)).toEqual([
      '线路“示例线路 5”（重启切换）的配置没有通过网络核心的检查。',
      '线路“示例线路 12”（无缝切换）的配置没有通过网络核心的检查。',
    ]);
    // The Windows version as given, and who ran it.
    expect(v.system).toBe('系统：Windows 10.0.26100 · 后台服务运行的自检');
    expect(presentSelfTest(sampleSelfTest(0, 1000, false)).system).toBeNull();
    expect(presentSelfTest({ ...sampleSelfTest(0, 1000, false), run_as: 'user' }).system).toBe('以普通身份运行的自检');
  });

  it('a check it does not know still shows; two or three of one kind stay as rows that say which line and mode', async () => {
    const { presentSelfTest } = await import('../src/lib/present/params');
    const odd = presentSelfTest({ started_at: 0, finished_at: 1, passed: true, items: [{ check: 'brand_new' as never, name: '', outcome: 'passed', summary: 's', details: [] }] });
    expect(odd.entries[0]).toMatchObject({ type: 'item', name: copy.settings.selfTestOther, summary: 's' });
    const cfg = (summary: string) => ({ check: 'config' as const, name: '配置检查', outcome: 'passed' as const, summary, details: [] });
    const three = presentSelfTest({ started_at: 0, finished_at: 1, passed: true, items: [cfg('线路 1（模式 A）'), cfg('线路 1（模式 B）'), cfg('线路 2（模式 A）')] });
    expect(three.entries.map((e) => e.type)).toEqual(['item', 'item', 'item']);
    expect(new Set(three.entries.map((e) => e.key)).size).toBe(3);
    expect(three.entries.map((e) => (e.type === 'item' ? e.summary : ''))).toEqual(['线路 1（模式 A）', '线路 1（模式 B）', '线路 2（模式 A）']);
    // Two lines in two modes: exactly four, folded.
    const four = presentSelfTest({ started_at: 0, finished_at: 1, passed: true, items: [cfg('a'), cfg('b'), cfg('c'), cfg('d')] });
    expect(four.entries).toEqual([{ type: 'group', key: 'group-config', state: 'pass', text: '4 项配置检查全部通过', failed: [] }]);
  });

  it('after a run, the result scrolls into view and its summary takes focus', async () => {
    const s = src('pages/Settings.svelte');
    expect(s).toMatch(/async function runSelfTest\(\) \{\s*await app\.runSelfTest\(\);\s*await revealSelfTest\(\);/);
    expect(s).toContain("document.getElementById('self-test-summary')");
    expect(s).toMatch(/scrollIntoView[\s\S]*focus\(\{ preventScroll: true \}\)/);
    expect(src('components/SelfTestResult.svelte')).toContain('id="self-test-summary" tabindex="-1"');
    await startWith('self-test-failing', 'settings');
    await app.runSelfTest();
    expect(app.selfTest).not.toBeNull();
    // Demo states that run it on their own ask the settings page to bring the result into view.
    expect(src('lib/state/app.svelte.ts')).toMatch(/this\.revealSelfTest = true;\s*void this\.runSelfTest\(\);/);
    const html = renderApp();
    expect(html).toContain('5 项未通过。');
    expect(html).toContain('32 项配置检查中有 2 项未通过');
  });
});

describe('toast: danger line and waiting row', () => {
  it('danger says the work goes on after the time; other levels show the time only', async () => {
    const { presentShellToast } = await import('../src/lib/present/toast');
    const t = { id: 1, title: 't', message: 'm', at: NOW, primary: null, secondary: null, auto_hide_ms: null, pending: 2 };
    expect(presentShellToast({ ...t, level: 'danger' }).meta).toMatch(/^\d\d:\d\d:\d\d · 轻舟会持续处理$/);
    expect(presentShellToast({ ...t, level: 'warn', auto_hide_ms: 5000 }).meta).toMatch(/^\d\d:\d\d:\d\d$/);
    expect(src('views/ToastView.svelte')).toContain('aria-describedby="toast-pending"');
  });
});

describe('backup lists and the start-at-sign-in setting', () => {
  it('skips launch_at_login when listing settings; a list of only that reads as "unchanged"', async () => {
    const { shownSettings } = await import('../src/lib/present/backup');
    expect(shownSettings(['theme', 'launch_at_login', 'switch_mode'])).toEqual(['theme', 'switch_mode']);
    expect(shownSettings(['launch_at_login'])).toEqual([]);
    const b = src('pages/Backup.svelte');
    expect(b).toContain('shownSettings(p.settings).length ? b.settingsChange(settingNames(shownSettings(p.settings))) : b.settingsKeep');
    expect(b).toContain('shownSettings(r.settings_applied)');
  });

  it('a failed change of "start at sign-in" is in the failure color, not the accent', async () => {
    const { autostart } = await import('../src/lib/state/autostart.svelte');
    await startWith('autostart-refused', 'settings');
    await autostart.set(true);
    const html = renderApp();
    expect(html).toMatch(/class="t4 note[^"]*error[^"]*" id="launch-note"/);
    expect(src('components/SettingRow.svelte')).toMatch(/\.note\.error \{\s*color: var\(--danger-text\);/);
  });
});

describe('start at sign-in when opened as another administrator account', () => {
  it('greyed out, neither on nor off, focusable, with the shell\'s sentence as its description', async () => {
    const { autostart } = await import('../src/lib/state/autostart.svelte');
    const t = await startWith('autostart-other-account', 'settings');
    expect(app.otherAccount).toBe(true);
    expect(autostart.locked).toBe(true);
    const html = renderApp();
    const row = html.slice(html.indexOf('id="launch-label"'), html.indexOf('id="launch-label"') + 3000);
    expect(row).toContain(copy.settings.launchAtLoginOtherAccount);
    const sw = /<button[^>]*role="switch"[^>]*>/.exec(row)?.[0] ?? '';
    expect(sw).toContain('aria-checked="mixed"');
    expect(sw).toContain('aria-disabled="true"');
    expect(sw).not.toMatch(/\sdisabled(=|\s|>)/);
    expect(sw).toMatch(/aria-describedby="[^"]*launch-note/);
    await autostart.set(true);
    expect(t.received).not.toContain('set_launch_at_login');
  });

  it('the sentence is the shell\'s own; other_account reads from qz_shell_info (absent means false)', async () => {
    const shell = readFileSync(new URL('../src-tauri/src/text.rs', import.meta.url), 'utf8');
    expect(/AUTOSTART_OTHER_ACCOUNT: &str =\s*"([^"]*)"/.exec(shell)?.[1]).toBe(copy.settings.launchAtLoginOtherAccount);
    const { toShellInfo } = await import('../src/lib/backend/tauri');
    expect(toShellInfo({ shell_version: '1', elevated: true, other_account: true })?.other_account).toBe(true);
    expect(toShellInfo({ shell_version: '1' })?.other_account).toBe(false);
    await startWith('idle', 'settings');
    expect(app.otherAccount).toBe(false);
    const html = renderApp();
    expect(html).not.toContain(copy.settings.launchAtLoginOtherAccount);
    expect(html).not.toContain('aria-checked="mixed"');
  });
});

describe('self-test check names', () => {
  it('the fallback names are exactly SelfTestCheck::name() in crates/qz-proto (and "other" too)', () => {
    const source = readFileSync(new URL('../../crates/qz-proto/src/selftest.rs', import.meta.url), 'utf8');
    const body = source.slice(source.indexOf('pub const fn name(self)'));
    const arms = [...body.slice(0, body.indexOf('\n    }\n')).matchAll(/Self::([A-Za-z]+) => "([^"]*)"/g)];
    const snake = (v: string) => v.replace(/[A-Z]/g, (ch, i: number) => (i ? '_' : '') + ch.toLowerCase());
    const fromRust = Object.fromEntries(arms.map((m) => [snake(m[1]!), m[2]!]));
    const { other, ...checks } = fromRust;
    expect(other).toBe(copy.settings.selfTestOther);
    expect(copy.settings.selfTestChecks).toEqual(checks);
    // The sample data uses the same names.
    return import('../src/lib/backend/mock-extras').then(({ SAMPLE_CHECK_NAMES }) => expect(SAMPLE_CHECK_NAMES).toEqual(checks));
  });
});
