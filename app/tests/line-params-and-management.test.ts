/**
 * Line parameters and fingerprints, routing suggestions and unchecked names, the self-test,
 * taking over management, alerts about a line, wording of the samples, and the browser
 * fingerprint choice.
 */
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';
import { render } from 'svelte/server';
import type { LineParams } from '@proto';
import App from '../src/App.svelte';
import { app } from '../src/lib/state/app.svelte';
import { MockTransport } from '../src/lib/backend/mock';
import { Backend, BackendError } from '../src/lib/backend/backend';
import { toShellInfo } from '../src/lib/backend/tauri';
import type { ScenarioId } from '../src/lib/backend/scenario-ids';
import { copy } from '../src/lib/copy';
import { parseUrl } from '../src/lib/url';
import { localCheck, missingSecrets, paramRows, paramsUpdate, presentSelfTest } from '../src/lib/present/params';
import { sampleSelfTest } from '../src/lib/backend/mock-extras';
import SelfTestResult from '../src/components/SelfTestResult.svelte';

const BINDINGS = new URL('../../crates/qz-proto/bindings/', import.meta.url);
/** The string literals of `export type Name = "a" | "b" | …;` in a generated binding. */
const union = (name: string): string[] => {
  const text = readFileSync(new URL(`${name}.ts`, BINDINGS), 'utf8');
  const m = new RegExp(`export type ${name} = ([^;]+);`).exec(text);
  return [...(m?.[1] ?? '').matchAll(/"([a-z_0-9]+)"/g)].map((x) => x[1]!);
};

const settle = () => new Promise((r) => setTimeout(r, 0));
let transport: MockTransport | null = null;
async function startWith(id: ScenarioId, page: 'home' | 'lines' | 'routing' | 'settings' = 'home') {
  transport = new MockTransport({ scenario: id, speed: 0, freeze: true });
  await app.start({ backend: new Backend(transport), loadScenario: null, inShell: false }, { freeze: true, page });
  await settle();
  return { t: transport, b: app.backend! };
}
const renderApp = () => render(App, { props: { options: parseUrl('') } }).body;

afterEach(() => {
  transport?.dispose();
  transport = null;
  app.selfTest = null;
  app.dismissNotice();
});

describe('wording tables', () => {
  it('every parameter key has a name and a one-line explanation', () => {
    const keys = union('LineParamKey');
    expect(keys.length).toBe(22);
    for (const k of keys) {
      const entry = (copy.params.keys as Record<string, { label: string; hint: string }>)[k];
      expect(entry?.label, k).toBeTruthy();
      expect(entry?.hint, k).toMatch(/。$/);
    }
  });

  it('every secret slot, self-test check and outcome has a name', () => {
    for (const s of union('SecretSlotName')) expect((copy.params.secrets as Record<string, string>)[s], s).toBeTruthy();
    const checks = union('SelfTestCheck');
    expect(checks).toEqual(expect.arrayContaining(['core_tamper', 'core_crash']));
    expect(checks).toHaveLength(15);
    for (const c of checks) expect((copy.settings.selfTestChecks as Record<string, string>)[c], c).toBeTruthy();
    for (const o of union('SelfTestOutcome')) expect((copy.settings.selfTestOutcomes as Record<string, string>)[o], o).toBeTruthy();
  });
});

describe('line parameters', () => {
  const sample: LineParams = {
    line_id: 'l',
    protocol: 'tuic',
    editable: true,
    locked_reason: null,
    params: [
      { key: 'alpn', value: 'h3' },
      { key: 'port', value: '443' },
      { key: 'cert_check', value: 'insecure' },
      { key: 'server', value: 'a.example.com' },
    ],
    secrets: [
      { slot: 'uuid', set: true },
      { slot: 'password', set: false },
    ],
  };

  it('puts server and port first, the rest under "more", and the certificate mode apart', () => {
    const r = paramRows(sample);
    expect(r.common.map((p) => p.key)).toEqual(['server', 'port']);
    expect(r.more.map((p) => p.key)).toEqual(['alpn']);
    expect(r.insecure).toBe(true);
    expect(paramRows({ ...sample, params: [{ key: 'cert_check', value: 'system' }] }).insecure).toBe(false);
  });

  it('sends only what changed', () => {
    const values = { server: 'a.example.com', port: '8443', alpn: 'h3' };
    expect(paramsUpdate(sample, { values, secrets: {}, certOn: false })).toEqual({ line_id: 'l', params: [{ key: 'port', value: '8443' }], secrets: [] });
    const u = paramsUpdate(sample, { values: {}, secrets: { password: 'new' }, certOn: true });
    expect(u.params).toEqual([{ key: 'cert_check', value: 'system' }]);
    expect(u.secrets).toEqual([{ slot: 'password', value: 'new' }]);
    expect(localCheck({ line_id: 'l', params: [{ key: 'port', value: 'x' }], secrets: [] })).toEqual({ place: 'param:port', text: '端口要是 1 到 65535 之间的整数。' });
    expect(localCheck({ line_id: 'l', params: [{ key: 'port', value: '8389' }], secrets: [] })).toBeNull();
    expect(localCheck(u)).toBeNull();
  });

  it('the mock behaves like the service: locked subscriptions, certificate checks only turned on', async () => {
    const { b } = await startWith('idle', 'lines');
    const sub = await b.getLineParams('l-tokyo-1');
    expect(sub.editable).toBe(false);
    expect(sub.locked_reason).toBeTruthy();
    await expect(b.setLineParams({ line_id: 'l-tokyo-1', params: [{ key: 'port', value: '1' }], secrets: [] })).rejects.toMatchObject({
      failure: { code: 'subscription_line' },
    });
    const insecure = await b.getLineParams('l-hk-3');
    expect(insecure.params.find((p) => p.key === 'cert_check')?.value).toBe('insecure');
    await expect(b.setLineParams({ line_id: 'l-hk-3', params: [{ key: 'cert_check', value: 'insecure' }], secrets: [] })).rejects.toBeInstanceOf(BackendError);
    const fixed = await b.setLineParams({ line_id: 'l-hk-3', params: [{ key: 'cert_check', value: 'system' }], secrets: [] });
    expect(fixed.params.find((p) => p.key === 'cert_check')?.value).toBe('system');
    expect(app.lines.lines.find((l) => l.id === 'l-hk-3')?.insecure_tls).toBe(false);
    const bad = await b.setLineParams({ line_id: 'l-a', params: [{ key: 'port', value: '70000' }], secrets: [] }).catch((e: unknown) => e);
    expect((bad as BackendError).failure).toMatchObject({ code: 'invalid_argument', info: { message: '端口要是 1 到 65535 之间的整数。' } });
  });

  it('gives 8-digit fingerprints for set secrets only, and a WireGuard public key; never a secret', async () => {
    const { b } = await startWith('idle', 'lines');
    const wg = await b.getLineFingerprints('l-wg');
    expect(wg.secrets.map((s) => s.slot)).toEqual(['private_key']);
    for (const s of wg.secrets) expect(s.fingerprint).toMatch(/^[0-9a-f]{8}$/);
    expect(wg.wireguard_public_key).toMatch(/^[A-Za-z0-9+/]{43}=$/);
    expect((await b.getLineFingerprints('l-a')).wireguard_public_key).toBeNull();
    await b.setLineParams({ line_id: 'l-a', params: [], secrets: [{ slot: 'password', value: 'typed-secret' }] });
    expect(JSON.stringify(await b.getLineParams('l-a'))).not.toContain('typed-secret');
  });

  it('asks for a missing OpenVPN login, and makes the line usable once it has both halves', async () => {
    const { b } = await startWith('params-openvpn', 'lines');
    const line = () => app.lines.lines.find((l) => l.id === 'l-ovpn')!;
    const p = await b.getLineParams('l-ovpn');
    // The user name is shown at the top; only the password box opens, never one for a key file.
    expect(paramRows(p).common.map((x) => x.key)).toEqual(['server', 'port', 'username']);
    expect(missingSecrets(p, line())).toEqual(['password']);
    expect(missingSecrets(p, { unusable_reason: null })).toEqual([]);
    await b.setLineParams({ line_id: 'l-ovpn', params: [{ key: 'username', value: 'alice' }], secrets: [] });
    await settle();
    expect(line().unusable_reason).toBe('missing_login');
    await b.setLineParams({ line_id: 'l-ovpn', params: [], secrets: [{ slot: 'password', value: 'typed-secret' }] });
    await settle();
    expect(line()).toMatchObject({ usable: true, unusable_reason: null });
  });

  it('opens the parameter panel from the preview scenario, read-only for a subscription line', async () => {
    await startWith('idle', 'lines');
    app.openParams = 'l-tokyo-1';
    const html = renderApp();
    expect(html).toContain(copy.params.label('东京 01'));
  });
});

describe('routing', () => {
  it('suggests the remote-assistance programs only when the scenario has them, and adds nothing by itself', async () => {
    const { b, t } = await startWith('routing-suggestions', 'routing');
    const s = await b.getRoutingSuggestions();
    expect(s).toEqual([{ kind: 'awesun', programs: ['example-assist.exe', 'example-assist-service.exe'] }]);
    expect(t.received).not.toContain('set_routing');
    await startWith('connected', 'routing');
    expect(await app.backend!.getRoutingSuggestions()).toEqual([]);
  });

  it('marks names whose location is not checked yet', async () => {
    await startWith('routing-suggestions', 'routing');
    expect(app.routing?.unchecked_programs).toEqual(['example-remote.exe']);
    const html = renderApp();
    expect(html).toContain(copy.routing.unchecked);
    expect(html).toContain(copy.routing.uncheckedHint);
  });

  it('shows the service words when a name is refused', async () => {
    const { b } = await startWith('connected', 'routing');
    const e = await b
      .setRouting({ base_revision: null, direct_programs: ['example-system-tool.exe'], program_lines: [] })
      .catch((x: unknown) => x);
    expect((e as BackendError).failure).toMatchObject({ code: 'invalid_argument' });
    expect(((e as BackendError).failure as { info: { message: string } }).info.message).toContain('Windows 目录');
  });
});

describe('self-test', () => {
  it('runs, keeps the result, and says so when one is already running', async () => {
    const { b } = await startWith('self-test-failing', 'settings');
    const first = b.runSelfTest();
    await expect(b.runSelfTest()).rejects.toMatchObject({ failure: { code: 'busy' } });
    const report = await first;
    expect(report.passed).toBe(false);
    await app.runSelfTest();
    expect(app.selfTest?.passed).toBe(false);
    const html = renderApp();
    expect(html).toContain('5 项未通过。');
    expect(html).toContain('未通过');
  });

  it('summarises with words, not color only', () => {
    const ok = presentSelfTest(sampleSelfTest(0, 1000, false));
    expect(ok.summary).toBe('全部通过，1 项跳过。');
    expect(ok.items.map((i) => i.outcome)).toContain('通过');
    expect(presentSelfTest(sampleSelfTest(0, 1000, true)).items.filter((i) => i.state === 'fail')).toHaveLength(5);
  });

  it("the sample texts are the service's own (crates/qz-service/src/text.rs)", () => {
    const source = readFileSync(new URL('../../crates/qz-service/src/text.rs', import.meta.url), 'utf8');
    // Every string literal in the file; format!() placeholders such as {version} match any text.
    const literals = [...source.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]!);
    const escape = (l: string) => l.replace(/[.*+?^${}()|[\]\\]/g, (c) => `\\${c}`);
    const patterns = literals.map((l) => new RegExp(`^${escape(l).replace(/\\\{[a-z_]*\\\}/g, '.+')}$`));
    const found = (t: string) => patterns.some((p) => p.test(t));
    for (const failing of [false, true]) {
      const r = sampleSelfTest(0, 1, failing);
      for (const i of r.items) {
        expect(found(i.summary), i.summary).toBe(true);
        // Details are either service sentences or data (an adapter name).
        for (const d of i.details) if (/[一-鿿]/.test(d)) expect(found(d), d).toBe(true);
      }
    }
  });
});

describe('taking over management', () => {
  it('reads "elevated" from the shell, false when absent', () => {
    expect(toShellInfo({ shell_version: '1', legacy_running: false })).toEqual({ shell_version: '1', legacy_running: false, elevated: false, other_account: false, window_visible: true });
    expect(toShellInfo({ shell_version: '1', legacy_running: false, elevated: true })?.elevated).toBe(true);
  });

  it('offers the button only to an elevated guest; otherwise says how to get it', async () => {
    await startWith('guest-elevated');
    expect(app.elevated).toBe(true);
    expect(renderApp()).toMatch(/接管管理(<!--[^>]*-->)*<\/span>/);
    await startWith('guest-connected');
    expect(app.elevated).toBe(false);
    const html = renderApp();
    expect(html).not.toMatch(/接管管理(<!--[^>]*-->)*<\/span>/);
    expect(html).toContain('以管理员身份打开后可以在这里接管管理');
  });

  it('take_over_management turns the guest into the manager', async () => {
    const { t } = await startWith('guest-elevated');
    await app.takeOverManagement();
    await settle();
    expect(t.received).toContain('take_over_management');
    expect(app.guest).toBe(false);
    expect(t.received).toContain('list_lines');
  });
});

describe('alerts about a line', () => {
  it('offer a button that shows the line, marked', async () => {
    await startWith('connected');
    app.handleEvent({ type: 'alert', alert: { code: 'PROGRAM_SKIPPED', level: 'warn', title: '程序被跳过', message: '服务写的说明。', at: 0, offer_switch: null, line_id: 'l-a' } });
    expect(app.notice).toMatchObject({ title: '程序被跳过', text: '服务写的说明。' });
    expect(app.notice?.action?.label).toBe(copy.actions.viewLine);
    app.notice?.action?.run();
    expect(app.page).toBe('lines');
    expect(app.highlightLines).toEqual(['l-a']);
  });
});

describe('samples', () => {
  it('use the service wording', () => {
    const text = ['mock.ts', 'mock-data.ts', 'mock-extras.ts', 'scenarios.ts']
      .map((f) => readFileSync(new URL(`../src/lib/backend/${f}`, import.meta.url), 'utf8'))
      .join('\n');
    // "网络核心" stays: the service's self-test texts use it, and the samples follow the service.
    expect(text).not.toMatch(/规则集|海外流量|「|更新规则|连接服务/);
  });

  it('give a version, so settings shows one in the preview', async () => {
    await startWith('connected', 'settings');
    expect(app.shellVersion).toBe('0.1.0');
  });
});

describe('follow-ups', () => {
  it('says when line changes apply: after reconnecting, whenever a connection runs or is being set up', async () => {
    const { connectionRunning } = await import('../src/lib/present/status');
    const { buildScenario } = await import('../src/lib/backend/scenarios');
    for (const id of ['starting', 'connected', 'switching', 'danger-restarting'] as const) expect(connectionRunning(buildScenario(id, 0).status), id).toBe(true);
    for (const id of ['idle', 'failed', 'stopping'] as const) expect(connectionRunning(buildScenario(id, 0).status), id).toBe(false);
    expect(copy.params.savedReconnect('A')).toContain(copy.params.appliesOnReconnect);
  });

  it('shows read-only parameters as text, without "replace"', async () => {
    const { default: Panel } = await import('../src/pages/lines/LineParamsPanel.svelte');
    await startWith('idle', 'lines');
    const line = app.lines.lines.find((l) => l.id === 'l-tokyo-1')!;
    // Server rendering shows the loading state only; check the template itself.
    expect(render(Panel, { props: { line, onclose: () => undefined } }).body).toContain(copy.common.reading);
    const src = readFileSync(new URL('../src/pages/lines/LineParamsPanel.svelte', import.meta.url), 'utf8');
    expect(src).toMatch(/\{#if !editable\}[\s\S]*?class="t3 num value"/);
    expect(src).toMatch(/\{#if editable\}\s*<Button variant="text" onclick=\{\(\) => toggleReplace/);
    // The WireGuard public key is drawn inside the private key's row.
    expect(src).toMatch(/s\.slot === 'private_key' && prints\?\.wireguard_public_key/);
  });

  it('marks skipped checks with a dash in the secondary text color', () => {
    const v = presentSelfTest(sampleSelfTest(0, 1000, false));
    expect(v.items.find((i) => i.key.startsWith('other_vpn-'))?.state).toBe('skip');
    const src = readFileSync(new URL('../src/components/CheckIcon.svelte', import.meta.url), 'utf8');
    expect(src).toMatch(/\.s-skip \{\s*color: var\(--ink-2\);/);
    const html = render(SelfTestResult, { props: { report: sampleSelfTest(0, 1000, false) } }).body;
    expect(html).toContain('s-skip');
  });
});

describe('browser fingerprint choice', () => {
  it('the 15 names are those of crates/qz-node/src/model.rs, in its order', async () => {
    const { FINGERPRINTS } = await import('../src/lib/present/params');
    const src = readFileSync(new URL('../../crates/qz-node/src/model.rs', import.meta.url), 'utf8');
    const block = src.slice(src.indexOf('pub enum Fingerprint'), src.indexOf('}', src.indexOf('pub enum Fingerprint')));
    const names = [...block.matchAll(/\/\/\/ `([^`]+)`/g)].map((m) => m[1]);
    expect(names).toHaveLength(15);
    expect([...FINGERPRINTS]).toEqual(names);
  });

  it('offers every name, "none" only where allowed, and keeps an unknown current value until changed', async () => {
    const { fingerprintChoices, FINGERPRINTS } = await import('../src/lib/present/params');
    const plain = fingerprintChoices('chrome', true);
    expect(plain[0]).toMatchObject({ id: '', label: '不设' });
    expect(plain.slice(1, 5).map((c) => c.id)).toEqual(['chrome', 'firefox', 'safari', 'edge']);
    expect(new Set(plain.map((c) => c.id))).toEqual(new Set(['', ...FINGERPRINTS]));
    expect(plain.find((c) => c.checked)?.id).toBe('chrome');
    expect(fingerprintChoices('chrome', false).some((c) => c.id === '')).toBe(false);
    const odd = fingerprintChoices('netscape', false);
    expect(odd[0]).toEqual({ id: 'netscape', label: 'netscape（轻舟不认识）', checked: true });
    expect(fingerprintChoices('firefox', false).some((c) => c.id === 'netscape')).toBe(false);
  });

  it('the panel shows a labelled drop-down, not a text box; REALITY lines have no "none"', async () => {
    await startWith('params-fingerprint', 'lines');
    app.openParams = 'l-tokyo-2';
    const { b } = { b: app.backend! };
    const p = await b.getLineParams('l-tokyo-2');
    expect(p.editable).toBe(true);
    expect(p.params.find((x) => x.key === 'fingerprint')?.value).toBe('netscape');
    const { fingerprintRequired } = await import('../src/lib/present/params');
    expect(fingerprintRequired(p)).toBe(false);
    expect(fingerprintRequired(await b.getLineParams('l-sg-1'))).toBe(true);
    // The panel source uses the menu with a visible label for this key.
    const src = readFileSync(new URL('../src/pages/lines/LineParamsPanel.svelte', import.meta.url), 'utf8');
    expect(src).toMatch(/key === 'fingerprint'[\s\S]*?<Menu[\s\S]*?labelledby="\{fid\(key\)\}-label"/);
    expect(copy.params.keys.fingerprint.hint).toBe('握手时模仿的浏览器。不确定就用 chrome。');
    await expect(b.setLineParams({ line_id: 'l-tokyo-2', params: [{ key: 'fingerprint', value: 'netscape' }], secrets: [] })).rejects.toBeInstanceOf(BackendError);
    const saved = await b.setLineParams({ line_id: 'l-tokyo-2', params: [{ key: 'fingerprint', value: 'firefox' }], secrets: [] });
    expect(saved.params.find((x) => x.key === 'fingerprint')?.value).toBe('firefox');
  });
});
