/**
 * "An older Qingzhou is still running" notice, from qz_shell_info.legacy_running.
 */
import { describe, expect, it, vi } from 'vitest';
import { render } from 'svelte/server';
import App from '../src/App.svelte';
import { app } from '../src/lib/state/app.svelte';
import { parseUrl } from '../src/lib/url';
import { buildScenario } from '../src/lib/backend/scenarios';
import { sampleAppInfo, samplePreferences, sampleRouting } from '../src/lib/backend/mock-data';
import { TauriTransport, type InvokeFn, type ListenFn } from '../src/lib/backend/tauri';
import { MockTransport } from '../src/lib/backend/mock';
import { legacyChecker, LEGACY_CHECK_GAP_MS } from '../src/lib/shell/legacy';
import type { ShellInfo } from '../src/lib/backend/types';

const listen = (async () => () => undefined) as unknown as ListenFn;

describe('qz_shell_info.legacy_running', () => {
  it('reads true, false, and a missing field as false', async () => {
    for (const [answer, expected] of [
      [{ shell_version: '0.2.0', legacy_running: true }, true],
      [{ shell_version: '0.2.0', legacy_running: false }, false],
      [{ shell_version: '0.2.0' }, false],
      [{ shell_version: '0.2.0', legacy_running: 'yes' }, false],
    ] as const) {
      const invoke: InvokeFn = async () => answer;
      expect((await new TauriTransport(invoke, listen).shellInfo())?.legacy_running).toBe(expected);
    }
  });

  it('is offered by the mock only in the legacy-running scenario', async () => {
    const mock = new MockTransport({ scenario: 'legacy-running', speed: 0, freeze: true });
    expect((await mock.shellInfo())?.legacy_running).toBe(true);
    mock.loadScenario('idle');
    expect((await mock.shellInfo())?.legacy_running).toBe(false);
    mock.dispose();
  });
});

describe('when to ask', () => {
  it('asks at most every 5 seconds, unless forced by the check-again button', async () => {
    let t = 0;
    const fetch = vi.fn(async (): Promise<ShellInfo> => ({ shell_version: 'x', legacy_running: true, elevated: false, other_account: false, window_visible: true }));
    const seen: Array<boolean | undefined> = [];
    const c = legacyChecker(fetch, (s) => seen.push(s?.legacy_running), () => t);
    await c.check(true); // start-up
    await c.check(); // focus right after: throttled
    expect(fetch).toHaveBeenCalledTimes(1);
    t = LEGACY_CHECK_GAP_MS - 1;
    await c.check();
    expect(fetch).toHaveBeenCalledTimes(1);
    t = LEGACY_CHECK_GAP_MS;
    await c.check(); // visible again after the gap
    expect(fetch).toHaveBeenCalledTimes(2);
    await c.check(true); // "I have quit it, check again"
    expect(fetch).toHaveBeenCalledTimes(3);
    expect(seen).toEqual([true, true, true]);
  });

  it('the check-again button asks the shell again and the notice follows the answer', async () => {
    let running = true;
    const fetch = vi.fn(async (): Promise<ShellInfo> => ({ shell_version: 'x', legacy_running: running, elevated: false, other_account: false, window_visible: true }));
    let shown = false;
    const c = legacyChecker(fetch, (s) => (shown = s?.legacy_running === true), () => 0);
    await c.check(true);
    expect(shown).toBe(true);
    running = false;
    await c.check(true);
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(shown).toBe(false);
  });
});

describe('home notice', () => {
  function renderHome(legacy: boolean) {
    const now = Date.now();
    const s = buildScenario('idle', now);
    app.status = s.status;
    app.lines = s.lines;
    app.prefs = samplePreferences();
    app.routing = sampleRouting();
    app.appInfo = sampleAppInfo(now);
    app.link = { state: 'ready', service_version: '0.1.0', access: { level: 'full', managed: true, shared_control: false } };
    app.loaded = true;
    app.page = 'home';
    app.importFlow = null;
    app.legacyRunning = legacy;
    return render(App, { props: { options: parseUrl('') } }).body.replace(/<!--[\s\S]*?-->/g, '');
  }

  it('shows the warning with its check-again button when true', () => {
    const html = renderHome(true);
    expect(html).toContain('旧版轻舟还在运行');
    expect(html).toContain('新旧两版不能同时接管网络。请先在旧版里断开连接并退出，再使用这一版。');
    expect(html).toContain('我已退出，重新检查');
    expect(html).toMatch(/banner frosted tone-warn/);
  });

  it('does not show it when false or missing', () => {
    expect(renderHome(false)).not.toContain('旧版轻舟还在运行');
  });

  it('keeps the connect button available while it shows', () => {
    const html = renderHome(true);
    const connect = /<button[^>]*>(?:(?!<\/button>)[\s\S])*?连接<\/span>/.exec(html.replace(/取消连接|未连接/g, ''));
    expect(connect).not.toBeNull();
    expect(connect![0]).not.toMatch(/\sdisabled[\s=>]|aria-disabled="true"/);
  });
});
