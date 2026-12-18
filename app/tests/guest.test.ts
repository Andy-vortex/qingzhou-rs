/**
 * Accounts that do not manage Qingzhou (access level "guest"): a single read-only page, and not
 * one request the service would refuse. The access comes with the link, never from get_access.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { render } from 'svelte/server';
import App from '../src/App.svelte';
import { app } from '../src/lib/state/app.svelte';
import { MockTransport } from '../src/lib/backend/mock';
import { Backend } from '../src/lib/backend/backend';
import type { ScenarioId } from '../src/lib/backend/scenario-ids';
import { copy } from '../src/lib/copy';
import { parseUrl } from '../src/lib/url';
import { presentGuest } from '../src/lib/present/status';
import { buildScenario } from '../src/lib/backend/scenarios';

const GUEST_OK = new Set(['ping', 'get_status']);
const settle = () => new Promise((r) => setTimeout(r, 0));
let transport: MockTransport | null = null;

async function startWith(id: ScenarioId) {
  transport = new MockTransport({ scenario: id, speed: 0, freeze: true });
  await app.start({ backend: new Backend(transport), loadScenario: null, inShell: false }, { freeze: true });
  await settle();
  return transport;
}

const renderApp = () => render(App, { props: { options: parseUrl('') } }).body;

afterEach(() => {
  transport?.dispose();
  transport = null;
});

describe('guest account', () => {
  it('asks only for the status, and never for get_access', async () => {
    const t = await startWith('guest-connected');
    expect(app.guest).toBe(true);
    expect(t.received.length).toBeGreaterThan(0);
    expect(t.received.filter((r) => !GUEST_OK.has(r))).toEqual([]);
    expect(t.received).not.toContain('get_access');
  });

  it('shows one read-only page: the stage, who manages Qingzhou and what to do', async () => {
    await startWith('guest-connected');
    const html = renderApp();
    expect(html).toContain('已连接');
    expect(html).toContain(copy.guest.managedElsewhere);
    expect(html).toContain('允许这台电脑上的其他账户控制轻舟');
    // No navigation, no pages that would need refused data.
    expect(html).not.toContain(copy.nav.label);
    expect(html).not.toContain(copy.routing.directGroup);
    expect(html).not.toContain(copy.checks.group);
    await startWith('guest-idle');
    expect(renderApp()).toMatch(/id="guest-title"[^>]*>未连接</);
  });

  it('receives only reduced status snapshots', async () => {
    await startWith('guest-connected');
    expect(app.status?.active_line).toBeNull();
    expect(app.status?.verification).toBeNull();
    expect(app.lines.lines).toEqual([]);
    expect(app.prefs).toBeNull();
  });

  it('switches at once when the access changes, both ways', async () => {
    const t = await startWith('guest-connected');
    t.setAccess('full');
    await settle();
    expect(app.guest).toBe(false);
    expect(t.received).toContain('list_lines');
    expect(app.lines.lines.length).toBeGreaterThan(0);
    expect(renderApp()).toContain(copy.nav.label);
    const before = t.received.length;
    t.setAccess('guest');
    await settle();
    expect(app.guest).toBe(true);
    expect(t.received.slice(before).filter((r) => !GUEST_OK.has(r))).toEqual([]);
    expect(app.lines.lines).toEqual([]);
    expect(app.notice).toBeNull();
  });

  it('names every stage', () => {
    for (const id of ['idle', 'starting', 'connected', 'switching', 'stopping', 'danger-restarting', 'failed', 'failed-danger'] as const) {
      expect(presentGuest(buildScenario(id, 0).status).title, id).not.toBe('');
    }
    expect(presentGuest(buildScenario('failed-danger', 0).status).title).toBe('自动重连失败');
  });
});

describe('sharing control with other accounts', () => {
  it('is a switch in advanced settings that follows the link and sends set_shared_control', async () => {
    const t = await startWith('connected');
    app.page = 'settings';
    expect(renderApp()).toContain(copy.settings.sharedControl);
    expect(app.link.access?.shared_control).toBe(false);
    await app.setSharedControl(true);
    expect(t.received.at(-1)).toBe('set_shared_control');
    expect(app.link.access?.shared_control).toBe(true);
    expect(t.received).not.toContain('get_access');
  });
});

describe('qz:navigate with a line', () => {
  it('passes the line_id of every shell sample through', async () => {
    const { readFileSync } = await import('node:fs');
    const { TauriTransport } = await import('../src/lib/backend/tauri');
    const sample = JSON.parse(readFileSync(new URL('../../fixtures/shell-contract/events/qz-navigate.json', import.meta.url), 'utf8')) as {
      payloads: Array<{ page: string; line_id: string | null }>;
    };
    let handler: ((e: { payload: unknown }) => void) | null = null;
    const listen = (async (_name: string, h: (e: { payload: unknown }) => void) => {
      handler = h;
      return () => undefined;
    }) as never;
    const got: Array<{ page: string; line_id: string | null }> = [];
    new TauriTransport(async () => null, listen).onNavigate((page, line_id) => got.push({ page, line_id }));
    await settle();
    for (const p of sample.payloads) handler!({ payload: p });
    expect(got).toEqual(sample.payloads);
  });
});
