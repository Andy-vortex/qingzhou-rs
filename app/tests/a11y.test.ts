/**
 * Every interactive element must have an accessible name (its text, aria-label, aria-labelledby,
 * a <label for>, or a labelled image inside it). Pages are rendered with Svelte's server renderer
 * for many states, then the HTML is scanned.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { render } from 'svelte/server';
import App from '../src/App.svelte';
import ToastView from '../src/views/ToastView.svelte';
import { app, type ImportMethod, type PageId } from '../src/lib/state/app.svelte';
import { buildScenario } from '../src/lib/backend/scenarios';
import type { ScenarioId } from '../src/lib/backend/scenario-ids';
import { SAMPLE_IMPORT_MIXED, sampleAppInfo, samplePreferences, sampleRouting } from '../src/lib/backend/mock-data';
import { MockTransport } from '../src/lib/backend/mock';
import { Backend } from '../src/lib/backend/backend';
import { buildConfirmation, initialSelection } from '../src/lib/present/import';
import { parseUrl } from '../src/lib/url';

const INTERACTIVE_ROLES = 'button|switch|radio|checkbox|menuitem|menuitemradio|menuitemcheckbox|tab|link|textbox|combobox|slider';

interface Found {
  tag: string;
  name: string;
  html: string;
}

const attr = (attrs: string, name: string): string | null => {
  const m = new RegExp(`\\s${name}="([^"]*)"`).exec(attrs);
  return m ? (m[1] ?? '') : null;
};

const decode = (s: string) =>
  s.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'");

/** Visible text plus names of labelled images inside a fragment. */
function textOf(fragment: string): string {
  const imgNames = [...fragment.matchAll(/<[^>]*\srole="img"[^>]*\saria-label="([^"]+)"[^>]*>/g)].map((m) => m[1]);
  const visible = fragment.replace(/<[^>]*\saria-hidden="true"[^>]*>[\s\S]*?<\/(svg|span)>/g, ' ').replace(/<[^>]+>/g, ' ');
  return decode([visible, ...imgNames].join(' ')).replace(/\s+/g, ' ').trim();
}

function textById(html: string, id: string): string {
  const m = new RegExp(`<(\\w+)[^>]*\\sid="${id}"[^>]*>([\\s\\S]*?)</\\1>`).exec(html);
  return m ? textOf(m[2] ?? '') : '';
}

export function interactiveNames(rawHtml: string): Found[] {
  const html = rawHtml.replace(/<!--[\s\S]*?-->/g, '');
  const out: Found[] = [];
  const re = new RegExp(`<(button|a|input|textarea|select)\\b([^>]*)>|<(\\w+)\\b([^>]*\\srole="(?:${INTERACTIVE_ROLES})"[^>]*)>`, 'g');
  let m: RegExpExecArray | null;
  while ((m = re.exec(html))) {
    const tag = (m[1] ?? m[3] ?? '').toLowerCase();
    const attrs = m[2] ?? m[4] ?? '';
    if (m[3] && /^(button|a|input|textarea|select)$/i.test(m[3])) continue; // handled by the first branch
    if (attr(attrs, 'aria-hidden') === 'true' || attr(attrs, 'type') === 'hidden') continue;
    if (tag === 'a' && attr(attrs, 'href') === null) continue;

    let name = attr(attrs, 'aria-label') ?? '';
    const labelledby = attr(attrs, 'aria-labelledby');
    if (!name && labelledby) name = labelledby.split(/\s+/).map((id) => textById(html, id)).join(' ').trim();
    if (!name && /^(input|textarea|select)$/.test(tag)) {
      const id = attr(attrs, 'id');
      if (id) {
        const lab = new RegExp(`<label[^>]*\\sfor="${id}"[^>]*>([\\s\\S]*?)</label>`).exec(html);
        if (lab) name = textOf(lab[1] ?? '');
      }
    }
    if (!name && !/^(input|textarea|select)$/.test(tag)) {
      const close = html.indexOf(`</${tag}>`, re.lastIndex);
      if (close > 0) name = textOf(html.slice(re.lastIndex, close));
    }
    if (!name) name = attr(attrs, 'title') ?? '';
    out.push({ tag, name: name.trim(), html: m[0] });
  }
  return out;
}

const NOW = Date.now();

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

function renderApp(): string {
  return render(App, { props: { options: parseUrl('') } }).body;
}

function expectNamed(html: string, where: string) {
  const found = interactiveNames(html);
  expect(found.length, `${where}: no interactive elements found`).toBeGreaterThan(0);
  const unnamed = found.filter((f) => !f.name).map((f) => f.html);
  expect(unnamed, where).toEqual([]);
}

afterEach(() => {
  app.importFlow = null;
});

describe('accessible names', () => {
  it('detects a nameless control', () => {
    const names = interactiveNames('<button class="x"><svg aria-hidden="true"></svg></button><button aria-label="关闭"></button>');
    expect(names.map((n) => n.name)).toEqual(['', '关闭']);
  });

  it('finds the controls it is supposed to check', () => {
    setScenario('connected', 'home');
    const names = interactiveNames(renderApp()).map((f) => f.name);
    for (const n of ['最小化', '关闭', '主页', '设置', '断开', '管理线路', '再检查一次', '使用“东京 01”']) expect(names).toContain(n);
    setScenario('danger-restarting', 'home');
    const toast = interactiveNames(render(ToastView, { props: { options: parseUrl('?view=toast&kind=danger') } }).body).map((f) => f.name);
    // The main action sits on the right, so it comes second.
    expect(toast).toEqual(['切换到“东京 02”', '立即重连', '关闭']);
    setScenario('idle', 'settings');
    const settings = interactiveNames(renderApp());
    expect(settings.filter((f) => f.html.includes('role="switch"')).every((f) => f.name.length > 0)).toBe(true);
    expect(settings.some((f) => f.name === '关闭窗口后在托盘继续运行')).toBe(true);
  });

  const pages: PageId[] = ['home', 'lines', 'routing', 'activity', 'settings'];
  const states: ScenarioId[] = [
    'empty',
    'idle',
    'idle-foreign',
    'starting',
    'connected',
    'switching',
    'warn-line-down',
    'warn-ports',
    'danger-restarting',
    'danger-leak',
    'failed',
    'failed-config',
    'exit-changed',
    'danger-unreachable',
    'failed-danger',
    'sub-error',
    'many-lines',
  ];

  for (const page of pages) {
    it(`every control on ${page} has a name in every state`, () => {
      for (const id of states) {
        setScenario(id, page);
        expectNamed(renderApp(), `${page}/${id}`);
      }
    });
  }

  it('offers "update now" for the mainland list only when it is a week old or the last try failed', () => {
    setScenario('connected', 'settings');
    expect(renderApp()).not.toContain('立即更新');
    app.appInfo = { ...sampleAppInfo(NOW), rules_updated_at: NOW - 8 * 24 * 3600_000 };
    expect(renderApp()).toContain('立即更新');
    app.appInfo = sampleAppInfo(NOW);
    app.rulesUpdateFailed = true;
    expect(renderApp()).toContain('立即更新');
    app.rulesUpdateFailed = false;
  });

  it('the rule update button stays reachable with its reason until the exit IP is confirmed', () => {
    const stale = () => (app.appInfo = { ...sampleAppInfo(NOW), rules_updated_at: NOW - 8 * 24 * 3600_000 });
    for (const id of ['idle', 'danger-leak', 'starting'] as const) {
      setScenario(id, 'settings');
      stale();
      const html = renderApp().replace(/<!--[\s\S]*?-->/g, '');
      const btn = /<button[^>]*aria-disabled="true"[^>]*aria-describedby="([^"]+)"[^>]*>(?:(?!<\/button>)[\s\S])*?立即更新/.exec(html);
      expect(btn, `${id}: aria-disabled rule button`).not.toBeNull();
      expect(btn![0]).not.toMatch(/\sdisabled[\s=>]/);
      expect(btn![1]!.split(' ')).toContain('rules-note');
      expect(html).toMatch(/id="rules-note"[^>]*>连接成功并通过线路检查后才能更新国内网站名单。</);
    }
    setScenario('connected', 'settings');
    stale();
    expect(renderApp()).not.toContain('rules-note');
  });

  it('the link pages have named controls', () => {
    for (const state of ['unavailable', 'incompatible'] as const) {
      setScenario('idle', 'home');
      app.link = { state, service_version: null, access: null };
      const found = interactiveNames(renderApp());
      expect(found.some((f) => f.name === '重试'), state).toBe(true);
      expect(found.filter((f) => !f.name)).toEqual([]);
    }
  });

  it('every control in the import flow has a name', async () => {
    for (const method of ['paste', 'file', 'subscription'] as ImportMethod[]) {
      setScenario('idle', 'lines');
      app.importFlow = { step: 'source', method, preview: null, result: null };
      expectNamed(renderApp(), `import/source/${method}`);
    }
    const transport = new MockTransport({ scenario: 'idle', speed: 0, freeze: true });
    const mock = new Backend(transport);
    const preview = await mock.previewImport({ type: 'text', text: SAMPLE_IMPORT_MIXED });
    setScenario('idle', 'lines');
    app.importFlow = { step: 'preview', method: 'paste', preview, result: null };
    expectNamed(renderApp(), 'import/preview');
    const result = await mock.confirmImport(buildConfirmation(preview, initialSelection(preview), null));
    app.importFlow = { step: 'result', method: 'paste', preview, result };
    expectNamed(renderApp(), 'import/result');
    transport.dispose();
  });

  it('every control in the alert bubble has a name', () => {
    for (const [kind, id] of [
      ['danger', 'danger-restarting'],
      ['danger', 'danger-leak'],
      ['danger', 'failed-danger'],
      ['recovered', 'connected'],
      ['tray', 'idle'],
    ] as const) {
      setScenario(id, 'home');
      const html = render(ToastView, { props: { options: parseUrl(`?view=toast&kind=${kind}`) } }).body;
      expectNamed(html, `toast/${kind}/${id}`);
    }
  });
});

describe('import preview notes', () => {
  it('each line with notes points its checkbox at them (aria-describedby to an existing block)', async () => {
    const transport = new MockTransport({ scenario: 'idle', speed: 0, freeze: true });
    const mock = new Backend(transport);
    const preview = await mock.previewImport({ type: 'text', text: SAMPLE_IMPORT_MIXED });
    setScenario('idle', 'lines');
    app.importFlow = { step: 'preview', method: 'paste', preview, result: null };
    const html = renderApp();
    const ids = [...html.matchAll(/id="keep-\d+"[^>]*aria-describedby="([^"]+)"|aria-describedby="([^"]+)"[^>]*id="keep-\d+"/g)].map((m) => m[1] ?? m[2]!);
    expect(ids.length).toBeGreaterThan(0);
    for (const id of ids) expect(html, id).toContain(`id="${id}"`);
    app.importFlow = null;
    transport.dispose();
  });
});

describe('select-like menus', () => {
  it('a trigger named by an outside label carries aria-labelledby with that label and its own value', async () => {
    const { default: Menu } = await import('../src/components/Menu.svelte');
    const html = render(Menu, {
      props: { id: 'fp', labelledby: 'fp-label', label: '浏览器指纹', text: 'chrome', chevron: true, items: [{ id: 'chrome', label: 'chrome', checked: true }], onselect: () => undefined },
    }).body;
    expect(html).toMatch(/<button[^>]*id="fp"[^>]*aria-labelledby="fp-label fp"/);
    expect(html).toContain('aria-haspopup="menu"');
    expect(html).not.toMatch(/aria-label="浏览器指纹"/);
  });
});
