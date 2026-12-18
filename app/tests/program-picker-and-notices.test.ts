/**
 * Checked against the old version entry by entry: subscription interval, home lines, notices,
 * showing the saved file, the home hint for a routing suggestion, choosing a program from a file,
 * and what Windows says about the background service.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { render } from 'svelte/server';
import App from '../src/App.svelte';
import { app } from '../src/lib/state/app.svelte';
import { MockTransport } from '../src/lib/backend/mock';
import { Backend } from '../src/lib/backend/backend';
import type { ScenarioId } from '../src/lib/backend/scenario-ids';
import { copy } from '../src/lib/copy';
import { parseUrl } from '../src/lib/url';
import { probeText } from '../src/lib/present/errors';
import { PICK_ITEM, pickedProgram, programMenuItems } from '../src/lib/present/programs';
import { toPickedProgram, toServiceProbe } from '../src/lib/backend/tauri';
import { closeSuggestion, suggestionClosed, suggestionKey } from '../src/lib/ui/local';

const SRC = fileURLToPath(new URL('../src/', import.meta.url));
const settle = () => new Promise((r) => setTimeout(r, 0));
let transport: MockTransport | null = null;

async function startWith(id: ScenarioId, page: 'home' | 'routing' = 'home', t?: MockTransport) {
  transport = t ?? new MockTransport({ scenario: id, speed: 0, freeze: true });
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
});

describe('subscriptions update every 12 hours', () => {
  it('says 12 and nowhere 24', () => {
    expect(copy.importer.subHint).toContain('每 12 小时');
    const walk = (d: string): string[] =>
      readdirSync(d).flatMap((n) => (statSync(join(d, n)).isDirectory() ? walk(join(d, n)) : /\.(ts|svelte)$/.test(n) ? [join(d, n)] : []));
    for (const f of walk(SRC)) expect(readFileSync(f, 'utf8'), f).not.toMatch(/24 ?小时/);
  });
});

describe('the saved diagnostics file is shown at once', () => {
  class Reveal extends MockTransport {
    calls: string[] = [];
    fail = false;
    override async revealDownload(name: string): Promise<void> {
      this.calls.push(name);
      if (this.fail) throw new Error('refused');
    }
  }

  it('reveals it once, keeps the notice and its button, and stays quiet when that fails', async () => {
    const t = new Reveal({ scenario: 'connected', speed: 0, freeze: true });
    await startWith('connected', 'home', t);
    await app.announceSave({ kind: 'saved', fileName: 'qz.zip' });
    await settle();
    expect(t.calls).toEqual(['qz.zip']);
    expect(app.notice).toMatchObject({ text: copy.diagnostics.savedDownloads('qz.zip'), action: { label: copy.diagnostics.reveal } });
    app.dismissNotice();
    t.fail = true;
    await app.announceSave({ kind: 'saved', fileName: 'qz-2.zip' });
    await settle();
    expect(t.calls).toEqual(['qz.zip', 'qz-2.zip']);
    expect(app.notice?.text).toBe(copy.diagnostics.savedDownloads('qz-2.zip'));
  });
});

describe('home hint for a routing suggestion', () => {
  it('shows a quiet hint with "go and see" until closed, remembered per suggestion group', async () => {
    await startWith('routing-suggestions');
    expect(app.suggestedDirect.length).toBeGreaterThan(0);
    const html = renderApp();
    expect(html).toContain(copy.home.suggestAssist);
    expect(html).toContain(copy.home.suggestGo);
    await startWith('connected');
    expect(renderApp()).not.toContain(copy.home.suggestAssist);
  });

  it('remembers closed groups regardless of order and case', () => {
    const store = new Map<string, string>();
    const g = globalThis as unknown as { localStorage?: Storage };
    g.localStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => void store.set(k, v),
    } as Storage;
    try {
      expect(suggestionKey(['B.exe', 'a.exe'])).toBe(suggestionKey(['a.exe', 'b.exe']));
      expect(suggestionClosed(['a.exe'])).toBe(false);
      closeSuggestion(['A.exe']);
      expect(suggestionClosed(['a.exe'])).toBe(true);
      expect(suggestionClosed(['a.exe', 'b.exe'])).toBe(false);
    } finally {
      delete g.localStorage;
    }
  });

  it('is not shown to a guest', async () => {
    await startWith('guest-connected');
    expect(renderApp()).not.toContain(copy.home.suggestAssist);
  });
});

describe('choosing a program from a file', () => {
  it('offers "choose from a file" before "type a name"', () => {
    const items = programMenuItems([], []);
    expect(items.at(-2)).toMatchObject({ id: PICK_ITEM, label: '从文件选择…' });
    expect(items.at(-1)?.id).toBe('manual');
  });

  it('refuses programs from the Windows folder or a network place without asking the service', () => {
    expect(pickedProgram({ name: 'tool.exe', place: 'windows' }, [])).toEqual({ ok: false, error: copy.routing.programRefused('tool.exe', 'windows') });
    expect(pickedProgram({ name: 'tool.exe', place: 'network' }, []).ok).toBe(false);
    expect(copy.routing.programRefused('a.exe', 'network')).toContain('网络位置');
    expect(pickedProgram({ name: 'Tool.exe', place: 'local' }, [])).toEqual({ ok: true, program: 'Tool.exe' });
    expect(pickedProgram({ name: 'tool.exe', place: 'local' }, ['TOOL.exe']).ok).toBe(false);
  });

  it('reads the shell answer: null is cancelled, anything odd too', async () => {
    expect(toPickedProgram(null)).toBeNull();
    expect(toPickedProgram({ name: 'a.exe', place: 'local' })).toEqual({ name: 'a.exe', place: 'local' });
    expect(toPickedProgram({ name: 'a.exe', place: 'moon' })).toBeNull();
    const t = await startWith('connected', 'routing');
    t.setPickedProgram(null);
    expect(await app.backend!.pickProgram()).toBeNull();
    t.setPickedProgram({ name: 'x.exe', place: 'windows' });
    expect(await app.backend!.pickProgram()).toEqual({ name: 'x.exe', place: 'windows' });
  });
});

describe('what Windows says about the service', () => {
  const cases: Array<[ScenarioId, string]> = [
    ['service-not-installed', copy.link.probe.notInstalled],
    ['service-disabled', copy.link.probe.disabled],
    ['service-down', copy.link.probe.stopped],
    ['service-starting', copy.link.probe.starting],
    ['service-stopping', copy.link.probe.stopping],
    ['service-paused', copy.link.probe.paused],
    ['service-no-answer', copy.link.probe.noAnswer],
  ];

  it('each case is shown in plain words next to "retry", with no English state names', async () => {
    for (const [id, text] of cases) {
      await startWith(id);
      await settle();
      expect(app.link.state, id).toBe('unavailable');
      expect(probeText(app.serviceProbe), id).toBe(text);
      const html = renderApp();
      expect(html, id).toContain(text);
      expect(html, id).toContain(copy.link.retry);
      expect(text, id).not.toMatch(/running|stopped|pending|paused|disabled|manual|auto/);
    }
  });

  it('says nothing extra when Windows reports a healthy or unknown service', () => {
    expect(probeText({ installed: true, state: 'running', start_type: 'auto', pipe: true })).toBeNull();
    expect(probeText({ installed: true, state: 'unknown', start_type: 'unknown', pipe: false })).toBeNull();
    expect(probeText(null)).toBeNull();
    expect(toServiceProbe({ installed: true, state: 'weird', start_type: 'x', pipe: 1 })).toEqual({ installed: true, state: 'unknown', start_type: 'unknown', pipe: false });
    expect(toServiceProbe({ state: 'running' })).toBeNull();
  });
});

describe('notices from the service', () => {
  it('a warning alert stays until closed or replaced; a recovery reads like a plain confirmation', async () => {
    const { vi } = await import('vitest');
    const { NOTICE_MS, NOTICE_LONG_MS } = await import('../src/lib/state/app.svelte');
    await startWith('connected');
    vi.useFakeTimers();
    try {
      app.handleEvent({ type: 'alert', alert: { code: 'X', level: 'warn', title: 't', message: '警告。', at: 0, offer_switch: null, line_id: 'l-a' } });
      vi.advanceTimersByTime(NOTICE_LONG_MS * 5);
      expect(app.notice?.text).toBe('警告。');
      app.handleEvent({ type: 'alert', alert: { code: 'RECOVERED', level: 'ok', title: '已恢复连接', message: '海外网站重新走“东京 01”。', at: 0, offer_switch: null, line_id: 'l-tokyo-1' } });
      expect(app.notice?.text).toBe('海外网站重新走“东京 01”。');
      vi.advanceTimersByTime(NOTICE_MS + 1);
      expect(app.notice).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });
});
