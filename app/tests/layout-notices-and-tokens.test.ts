/**
 * Alert bubble layout budget, paste-to-subscription,
 * notices that stay, switching information, line details, the mainland-list gate, busy buttons,
 * control contrast, token usage and the size lint.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render } from 'svelte/server';
import Button from '../src/components/Button.svelte';
import App from '../src/App.svelte';
import { buildScenario } from '../src/lib/backend/scenarios';
import type { ScenarioId } from '../src/lib/backend/scenario-ids';
import { sampleAppInfo, samplePreferences, sampleRouting } from '../src/lib/backend/mock-data';
import { presentStatus, rulesUpdatable, switchNote } from '../src/lib/present/status';
import { TOAST_WINDOW, presentShellToast, toastWindowSize } from '../src/lib/present/toast';
import { singleSubscriptionUrl } from '../src/lib/present/import';
import { expectedExit, lastCheckText, lineSecondary } from '../src/lib/present/lines';
import { app, NOTICE_LONG_MS, NOTICE_MS, type PageId } from '../src/lib/state/app.svelte';
import { MockTransport } from '../src/lib/backend/mock';
import { Backend } from '../src/lib/backend/backend';
import { copy } from '../src/lib/copy';
import { checkDeclaration } from '../scripts/token-lint.mjs';
import { parseUrl } from '../src/lib/url';
import { dateTimeShort } from '../src/lib/format';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const tokens = readFileSync(join(ROOT, 'src/styles/tokens.css'), 'utf8');
const NOW = new Date(2026, 11, 16, 10, 30, 0).getTime();

/** A pixel token from the :root block (first definition). */
function px(name: string): number {
  const m = new RegExp(`${name}:\\s*([\\d.]+)px;`).exec(tokens);
  if (!m?.[1]) throw new Error(`no px token ${name}`);
  return Number(m[1]);
}

const view = (id: ScenarioId, now = NOW) => {
  const s = buildScenario(id, now);
  return presentStatus(s.status, s.lines, now);
};

function setScenario(id: ScenarioId, page: PageId) {
  const s = buildScenario(id, NOW);
  app.status = s.status;
  app.lines = s.lines;
  app.prefs = samplePreferences();
  app.routing = sampleRouting();
  app.appInfo = sampleAppInfo(NOW);
  app.link = { state: 'ready', service_version: '0.1.0', access: { level: 'full', managed: true, shared_control: false } };
  app.now = NOW;
  app.loaded = true;
  app.page = page;
  app.importFlow = null;
}

describe('alert bubble window', () => {
  it('the card layout adds up to the window sizes the shell uses', () => {
    const margin = px('--space-4'); // --toast-margin
    const pad = px('--space-4');
    const title = px('--lh-2');
    const body = 2 * px('--lh-3');
    const card = pad + title + px('--space-1') + body + pad;
    expect(card + 2 * margin).toBe(TOAST_WINDOW.height); // 136
    expect(px('--space-3') + px('--control-h')).toBe(TOAST_WINDOW.buttons); // +44 → 180
    expect(px('--lh-2')).toBe(TOAST_WINDOW.timeRow); // +24
    // Width: 392 - 2 × 16 = 360; the text column is 360 - 32 - 20 - 8 = 300.
    expect(TOAST_WINDOW.width - 2 * margin).toBe(360);
    // The close button (32) centred on the title row: 12 + 16 = 16 + 12.
    expect(px('--space-3') + px('--control-h') / 2).toBe(pad + title / 2);
  });

  it('asks for the window size that matches the bubble', () => {
    const base = { id: 1, level: 'info' as const, title: 't', message: 'm', at: null, primary: null, secondary: null, auto_hide_ms: 5000, pending: 0 };
    expect(toastWindowSize(presentShellToast(base))).toEqual({ width: 392, height: 136 });
    expect(toastWindowSize(presentShellToast({ ...base, primary: '打开轻舟' }))).toEqual({ width: 392, height: 180 });
    expect(toastWindowSize(presentShellToast({ ...base, primary: '打开轻舟', at: NOW }))).toEqual({ width: 392, height: 204 });
    // Toasts waiting behind it: the shell's 28px row (4 + one 24px line).
    expect(toastWindowSize(presentShellToast({ ...base, primary: '打开轻舟', at: NOW, pending: 2 }))).toEqual({ width: 392, height: 232 });
    expect(px('--space-1') + px('--lh-2')).toBe(TOAST_WINDOW.pendingRow);
  });

  it('keeps the shadow inside the 16px margin', () => {
    const m = /--shadow-toast:\s*0 (\d+)px (\d+)px/.exec(tokens)!;
    expect(Number(m[1]) + Number(m[2])).toBeLessThanOrEqual(px('--space-4'));
  });
});

describe('import', () => {
  it('recognises a pasted subscription address', () => {
    expect(singleSubscriptionUrl('  https://sub.example.com/abc?x=1 \n')).toBe('https://sub.example.com/abc?x=1');
    expect(singleSubscriptionUrl('http://sub.example.com/abc')).toBeNull();
    expect(singleSubscriptionUrl('https://a.example.com\nhttps://b.example.com')).toBeNull();
    expect(singleSubscriptionUrl('ss://abc')).toBeNull();
  });
});

describe('notices', () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => {
    vi.useRealTimers();
    app.dismissNotice();
  });

  it('a plain confirmation stays 5 seconds; follow-ups, buttons, warnings and errors 20', () => {
    app.notify('info');
    vi.advanceTimersByTime(NOTICE_MS - 1);
    expect(app.notice?.text).toBe('info');
    vi.advanceTimersByTime(2);
    expect(app.notice).toBeNull();
    const long: Array<() => void> = [
      () => app.notify('warn', 'warn'),
      () => app.notify('danger', 'danger'),
      () => app.notify('button', 'info', { label: 'x', run: () => undefined }),
      () => app.notify('later', 'info', null, { followUp: true }),
    ];
    for (const show of long) {
      show();
      vi.advanceTimersByTime(NOTICE_LONG_MS - 1);
      expect(app.notice).not.toBeNull();
      vi.advanceTimersByTime(2);
      expect(app.notice).toBeNull();
    }
  });

  it('holds the time while the pointer or focus is in the notice, and can always be closed', () => {
    app.notify('info');
    vi.advanceTimersByTime(NOTICE_MS - 1000);
    app.pauseNotice();
    vi.advanceTimersByTime(NOTICE_LONG_MS * 3);
    expect(app.notice?.text).toBe('info');
    app.resumeNotice();
    vi.advanceTimersByTime(999);
    expect(app.notice?.text).toBe('info');
    vi.advanceTimersByTime(2);
    expect(app.notice).toBeNull();
    app.notify('warn', 'warn');
    app.dismissNotice();
    expect(app.notice).toBeNull();
  });

  it('shows an alert with its own title and an offered switch as the button', () => {
    setScenario('connected', 'home');
    app.handleEvent({
      type: 'alert',
      alert: { code: 'X', level: 'warn', title: '标题', message: '说明。', at: NOW, offer_switch: { line_id: 'l-tokyo-2', short_name: '东京 02' }, line_id: 'l-tokyo-1' },
    });
    expect(app.notice).toMatchObject({ title: '标题', text: '说明。', tone: 'warn' });
    expect(app.notice?.action?.label).toBe('改用“东京 02”');
  });

  it('a line the shell names in qz:navigate is marked on the lines page', async () => {
    const transport = new MockTransport({ scenario: 'idle', speed: 0, freeze: true });
    await app.start({ backend: new Backend(transport), loadScenario: null, inShell: false }, { freeze: true });
    app.go('home');
    transport.navigate('lines', 'l-b');
    expect(app.page).toBe('lines');
    expect(app.highlightLines).toEqual(['l-b']);
    app.go('home');
    expect(app.highlightLines).toEqual([]);
    transport.dispose();
  });
});

describe('switching information', () => {
  it('marks the line being left and counts closed connections after a seamless switch', () => {
    expect(view('switching').lineTags['l-tokyo-1']).toEqual({ text: '旧线路', tone: 'idle' });
    expect(view('switched').stats.map((s) => [s.label, s.value])).toContainEqual(['已关闭旧连接', '12 条']);
  });

  it('shows the line while connecting, and the switch mode once connected', () => {
    expect(view('starting').stats.map((s) => s.label)).toEqual(['线路', '海外出口 IP']);
    expect(view('starting').stats[1]?.value).toBe('核对中…');
    expect(view('connected').stats.map((s) => [s.label, s.value])).toContainEqual(['切换方式', '无缝切换']);
  });

  it('says under the line list what switching does to the real IP', () => {
    expect(switchNote(buildScenario('connected', NOW).status)).toBe(copy.home.switchSeamless);
    expect(switchNote(buildScenario('switch-mode-pending', NOW).status)).toBe(copy.home.switchPending);
    const restart = { ...buildScenario('idle', NOW).status, switch_mode: 'restart' as const };
    expect(switchNote(restart)).toBe(copy.home.switchRestart);
  });

  it('does not repeat the line name in the connected title and message', () => {
    const v = view('connected');
    expect(v.title).toBe('已连接“东京 01”');
    expect(v.message).not.toContain('东京 01');
  });
});

describe('line details', () => {
  const lines = buildScenario('idle', NOW).lines.lines;
  const byId = (id: string) => lines.find((l) => l.id === id)!;

  it('shows the server and what the exit IP is checked against', () => {
    expect(lineSecondary(byId('l-a'))).toBe('198.51.100.20:8388 · 出口 IP 198.51.100.20');
    expect(lineSecondary(byId('l-tokyo-1'))).toBe('203.0.113.10:443 · 出口 IP 203.0.113.24');
    expect(expectedExit(byId('l-sg-1'))).toBe('跟随 home.example.com（上次 198.51.100.40）');
    expect(lineSecondary(byId('l-tokyo-2'))).toBe('203.0.113.11:443');
  });

  it('tells when and how the line was last checked', () => {
    const at = byId('l-tokyo-1').last_check!.at;
    expect(lastCheckText(byId('l-tokyo-1'))).toBe(`上次核对 ${dateTimeShort(at)}：正常`);
    expect(lastCheckText(byId('l-tokyo-2'))).toBe('还没核对过');
    expect(dateTimeShort(NOW)).toBe('12 月 16 日 10:30');
  });
});

describe('mainland list', () => {
  it('can be updated only when connected with the exit IP confirmed, as in the service', () => {
    const st = (id: ScenarioId) => buildScenario(id, NOW).status;
    expect(rulesUpdatable(st('connected'))).toBe(true);
    expect(rulesUpdatable(st('warn-dns'))).toBe(true);
    for (const id of ['idle', 'starting', 'checking', 'switching', 'danger-leak', 'warn-line-down'] as const) {
      expect(rulesUpdatable(st(id)), id).toBe(false);
    }
  });
});

describe('controls', () => {
  it('a busy button stays enabled and opaque, shows a spinner and says it is busy', () => {
    const html = render(Button, { props: { busy: true, variant: 'glass' } }).body;
    expect(html).not.toMatch(/\sdisabled[\s=>]/);
    expect(html).toContain('aria-busy="true"');
    expect(html).toContain('spinner');
  });

  it('the routing page says how many programs use the real IP', () => {
    setScenario('connected', 'routing');
    const n = sampleRouting().direct_programs.length;
    expect(n).toBeGreaterThan(0);
    expect(render(App, { props: { options: parseUrl('') } }).body).toContain(`${n} 个程序直连（真实 IP）`);
    expect(copy.routing.confirmDirect('a.exe')).toContain('Google 和 AI 网站');
  });

  it('control borders reach 3:1 and placeholders 4.5:1 (values in tokens.css)', () => {
    const hex = (h: string) => [0, 2, 4].map((i) => parseInt(h.slice(1 + i, 3 + i), 16)) as [number, number, number];
    const lum = ([r, g, b]: [number, number, number]) => {
      const lin = (c: number) => ((c /= 255) <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
      return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
    };
    const ratio = (a: string, b: string) => {
      const [x, y] = [lum(hex(a)), lum(hex(b))].sort((p, q) => q - p) as [number, number];
      return (x + 0.05) / (y + 0.05);
    };
    const block = (marker: string) => tokens.slice(tokens.indexOf(marker), tokens.indexOf('}', tokens.indexOf(marker)));
    const read = (b: string, n: string) => new RegExp(`${n}:\\s*(#[0-9a-f]{6})`).exec(b)![1]!;
    const light = block(':root[data-theme="light"] {');
    const dark = block(':root[data-theme="dark"] {');
    // Panel and input surfaces as composited over the window color (see the comments in tokens.css).
    expect(ratio(read(light, '--control-line'), '#fbfbfa')).toBeGreaterThanOrEqual(3);
    expect(ratio(read(light, '--control-line'), '#f3f2ee')).toBeGreaterThanOrEqual(3);
    expect(ratio(read(light, '--placeholder'), '#fdfdfc')).toBeGreaterThanOrEqual(4.5);
    expect(ratio(read(light, '--placeholder'), '#f7f7f4')).toBeGreaterThanOrEqual(4.5);
    expect(ratio(read(dark, '--control-line'), '#1a1f1e')).toBeGreaterThanOrEqual(3);
    expect(ratio(read(dark, '--placeholder'), '#282c2b')).toBeGreaterThanOrEqual(4.5);
  });
});

describe('design tokens', () => {
  it('every token is used somewhere', () => {
    const files: string[] = [];
    const walk = (d: string) => {
      for (const n of readdirSync(d)) {
        const p = join(d, n);
        if (statSync(p).isDirectory()) walk(p);
        else if (/\.(svelte|css|ts)$/.test(n)) files.push(p);
      }
    };
    walk(join(ROOT, 'src'));
    const all = files.map((f) => readFileSync(f, 'utf8').replace(/^\s*--[a-z0-9-]+:/gm, '')).join('\n');
    const names = new Set([...tokens.matchAll(/^\s*(--[a-z0-9-]+):/gm)].map((m) => m[1]!));
    const unused = [...names].filter((n) => !new RegExp(`${n}(?![a-z0-9-])`).test(all));
    expect(unused).toEqual([]);
  });

  it('the lint also checks widths, heights, column widths and offsets', () => {
    expect(checkDeclaration('width', '208px')).not.toBeNull();
    expect(checkDeclaration('max-width', '60em')).not.toBeNull();
    expect(checkDeclaration('grid-template-columns', '72px minmax(0, 1fr)')).not.toBeNull();
    expect(checkDeclaration('top', '3px')).not.toBeNull();
    expect(checkDeclaration('width', 'var(--search-w)')).toBeNull();
    expect(checkDeclaration('height', '100%')).toBeNull();
    expect(checkDeclaration('grid-template-columns', 'var(--col-time) minmax(0, 1fr)')).toBeNull();
  });

  it('under reduced motion spinners stop turning and pulse instead', () => {
    const reduce = tokens.slice(tokens.indexOf(':root[data-motion="reduce"]'));
    expect(/--dur-spin:\s*0ms/.test(reduce)).toBe(true);
    expect(/--dur-pulse:\s*[1-9]\d*ms/.test(reduce)).toBe(true);
  });
});

describe('opening the Downloads folder after saving', () => {
  it('sends the shell sample arguments for qz_reveal_download and passes its refusal on', async () => {
    const { TauriTransport, COMMANDS } = await import('../src/lib/backend/tauri');
    const sample = JSON.parse(readFileSync(join(ROOT, '../fixtures/shell-contract/commands/qz_reveal_download.json'), 'utf8')) as {
      args: Array<{ file_name: string }>;
      rejects: unknown[];
    };
    const calls: Array<[string, unknown]> = [];
    let refuse = false;
    const invoke = async (cmd: string, args?: Record<string, unknown>) => {
      calls.push([cmd, args]);
      if (refuse) throw sample.rejects[0];
      return null;
    };
    const listen = (async () => () => undefined) as never;
    const t = new TauriTransport(invoke, listen);
    for (const a of sample.args) await t.revealDownload(a.file_name);
    expect(calls).toEqual(sample.args.map((a) => [COMMANDS.revealDownload, a]));
    refuse = true;
    await expect(t.revealDownload('x.zip')).rejects.toBeDefined();
  });
});
