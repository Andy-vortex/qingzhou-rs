/**
 * The service's plain sentences for failures: which ones the interface shows as they are, the
 * folded technical details, failed subscription updates, and that every sentence the samples
 * use can be found word for word in crates/qz-node or crates/qz-service.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { render } from 'svelte/server';
import TechDetails from '../src/components/TechDetails.svelte';
import App from '../src/App.svelte';
import { app } from '../src/lib/state/app.svelte';
import { MockTransport } from '../src/lib/backend/mock';
import { Backend, BackendError } from '../src/lib/backend/backend';
import { copy } from '../src/lib/copy';
import { parseUrl } from '../src/lib/url';
import { presentPreview, rejectionText } from '../src/lib/present/import';
import { subscriptionErrorText } from '../src/lib/present/lines';
import { serviceDetail } from '../src/lib/present/errors';
import { REJECT_TEXTS } from '../src/lib/backend/mock-import';
import { SAMPLE_IMPORT_REJECTS } from '../src/lib/backend/mock-data';

const settle = () => new Promise((r) => setTimeout(r, 0));
let transport: MockTransport | null = null;
afterEach(() => {
  transport?.dispose();
  transport = null;
  app.importFlow = null;
});

describe('reasons for entries that are not imported', () => {
  it('the service sentence first for most codes; ours when it sent none or an empty one', () => {
    expect(rejectionText({ reason: 'missing_field', message: '没有写服务器地址。' })).toBe('没有写服务器地址。');
    expect(rejectionText({ reason: 'missing_field', message: '' })).toBe(copy.importer.reasons.missing_field);
    expect(rejectionText({ reason: 'missing_field', message: '   ' })).toBe(copy.importer.reasons.missing_field);
    for (const reason of ['invalid_field', 'malformed', 'unsupported_feature', 'unsupported_protocol', 'server_rejected', 'unknown_format', 'duplicate', 'not_text', 'too_large', 'subscription_address'] as const) {
      expect(rejectionText({ reason, message: '服务的话。' }), reason).toBe('服务的话。');
    }
  });

  it('"not allowed (insecure)" keeps ours, which goes with the allow tick', () => {
    expect(rejectionText({ reason: 'insecure_not_allowed', message: REJECT_TEXTS.insecure })).toBe(copy.importer.reasons.insecure_not_allowed);
    expect(JSON.stringify(copy.importer.reasons)).not.toMatch(/无效|应为|不合法/);
  });

  it('several reasons from the samples, each sentence in its own block under the line', async () => {
    transport = new MockTransport({ scenario: 'idle', speed: 0, freeze: true });
    await app.start({ backend: new Backend(transport), loadScenario: null, inShell: false }, { freeze: true, page: 'lines' });
    await settle();
    const p = await app.backend!.previewImport({ type: 'text', text: SAMPLE_IMPORT_REJECTS });
    const v = presentPreview(p);
    const reasons = v.rejected.map((r) => r.reason);
    expect(reasons).toEqual(
      expect.arrayContaining([REJECT_TEXTS.ssr, `${REJECT_TEXTS.loopback}。`, REJECT_TEXTS.plainVless, REJECT_TEXTS.unknownScheme('foo'), REJECT_TEXTS.unrecognised]),
    );
    expect(Math.max(...reasons.map((r) => r!.length))).toBeGreaterThan(80);
    for (const r of reasons) expect(r!.length).toBeLessThanOrEqual(128);
    app.importFlow = { step: 'preview', method: 'paste', preview: p, result: null };
    const html = render(App, { props: { options: parseUrl('') } }).body;
    expect(html).toContain(`<p class="t4 reason`);
    // The reason is not inside the row that holds the name.
    const at = html.indexOf(REJECT_TEXTS.ssr);
    const main = html.lastIndexOf('cand-main', at);
    expect(html.lastIndexOf('</div>', at)).toBeGreaterThan(main);
    expect(html.slice(html.lastIndexOf('<p', at), at)).toContain('reason');
  });
});

describe('technical details', () => {
  it('folded by default, with aria-expanded; rendered only when there is a detail', () => {
    const html = render(TechDetails, { props: { id: 'd', detail: 'FATAL[0000] decode config' } }).body;
    expect(html).toContain('aria-expanded="false"');
    expect(html).toContain('aria-controls="d"');
    expect(html).not.toContain('FATAL');
    const err = new BackendError({ source: 'service', code: 'invalid_argument', info: { code: 'invalid_argument', message: 'm', detail: 'FATAL x' } });
    expect(serviceDetail(err)).toBe('FATAL x');
    expect(serviceDetail(new BackendError({ source: 'service', code: 'invalid_argument', info: { code: 'invalid_argument', message: 'm', detail: null } }))).toBeNull();
  });

  it('a refused parameter change keeps the service sentence and carries the core words as detail', async () => {
    transport = new MockTransport({ scenario: 'params-refused', speed: 0, freeze: true });
    await app.start({ backend: new Backend(transport), loadScenario: null, inShell: false }, { freeze: true });
    const e = (await app.backend!.setLineParams({ line_id: 'l-a', params: [{ key: 'server', value: 'example.com' }], secrets: [] }).catch((x: unknown) => x)) as BackendError;
    expect(e.failure).toMatchObject({ code: 'invalid_argument', info: { message: '网络核心不接受改动后的线路，没有保存。' } });
    expect(serviceDetail(e)).toMatch(/^FATAL/);
    const src = readFileSync(new URL('../src/pages/lines/LineParamsPanel.svelte', import.meta.url), 'utf8');
    // (b) A service refusal names no field: it goes to the block above the buttons, never onto a field.
    const save = src.slice(src.indexOf('async function save'));
    const catchPart = save.slice(save.indexOf('} catch (e) {'), save.indexOf('} finally {'));
    expect(catchPart).toContain('place: null');
    expect(catchPart).not.toMatch(/localCheck|errorPlace|update\.params/);
    expect(src).toContain('error && error.place === place');
    // The sentence and its details sit together in one alert block, just above the buttons.
    const block = src.slice(src.indexOf('<div class="refusal"'), src.indexOf('<div class="actions">'));
    expect(block).toContain('role="alert"');
    expect(block.indexOf('{error.text}')).toBeLessThan(block.indexOf('<TechDetails'));
    expect(block.replace(/\s+/g, ' ')).toMatch(/<\/p> \{#if error\.detail\}<TechDetails[^>]*\/>\{\/if\} <\/div> \{\/if\} $/);
    expect(catchPart).toMatch(/scrollIntoView[\s\S]*focus\(/);
  });

  it('(a) the page\'s own checks stay under their field', async () => {
    const { localCheck } = await import('../src/lib/present/params');
    expect(localCheck({ line_id: 'l-a', params: [{ key: 'port', value: '70000' }], secrets: [] })?.place).toBe('param:port');
    expect(localCheck({ line_id: 'l-a', params: [{ key: 'port', value: ' 8389 ' }], secrets: [] })).toBeNull();
    expect(localCheck({ line_id: 'l-a', params: [{ key: 'server', value: 'x' }], secrets: [{ slot: 'password', value: '' }] })).toBeNull();
  });
});

describe('failed subscription updates', () => {
  it('our sentence by code, then the service reason when it adds something, then what to do', () => {
    expect(subscriptionErrorText('http_status', '订阅服务器返回状态码 503。')).toBe('上次更新没成功：订阅服务器返回状态码 503。请稍后再试，或向服务商确认。');
    expect(subscriptionErrorText('network', '订阅服务器的证书未通过校验。')).toBe('上次更新没成功：连不上订阅地址。订阅服务器的证书未通过校验。请检查网络后再点“更新”。');
    expect(subscriptionErrorText('network', '无法连接到订阅服务器。')).toBe('上次更新没成功：无法连接到订阅服务器。请检查网络后再点“更新”。');
    expect(subscriptionErrorText('network', '这个订阅的地址缺失，请重新添加订阅。')).toBe('上次更新没成功：连不上订阅地址。这个订阅的地址缺失，请重新添加订阅。');
    expect(subscriptionErrorText('too_large', '订阅内容超过 2048 KiB 的上限。')).toBe('上次更新没成功：订阅内容超过 2048 KiB 的上限。请向服务商确认订阅地址。');
    expect(subscriptionErrorText('unrecognized', null)).toBe('上次更新没成功：认不出订阅返回的内容。请向服务商确认订阅地址。');
  });
});

describe('sample sentences are the service ones', () => {
  it('each can be found word for word in crates/qz-node or crates/qz-service', () => {
    const crates = fileURLToPath(new URL('../../crates/', import.meta.url));
    const files: string[] = [];
    const walk = (d: string) => {
      for (const n of readdirSync(d)) {
        const p = join(d, n);
        if (statSync(p).isDirectory()) walk(p);
        else if (n.endsWith('.rs')) files.push(p);
      }
    };
    walk(join(crates, 'qz-node/src'));
    walk(join(crates, 'qz-service/src'));
    walk(join(crates, 'qz-net/src'));
    const escape = (l: string) => l.replace(/[.*+?^${}()|[\]\\]/g, (c) => `\\${c}`);
    const patterns = files.flatMap((f) =>
      [...readFileSync(f, 'utf8').matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => new RegExp(`^${escape(m[1]!).replace(/\\\{[a-z_0-9]*(:[^}]*)?\\\}/g, '.+')}$`)),
    );
    // The service adds the full stop to some sentences when it sends them.
    const found = (t: string) => patterns.some((p) => p.test(t) || p.test(t.replace(/。$/, '')));
    const texts = [
      ...Object.values(REJECT_TEXTS).map((v) => (typeof v === 'function' ? (v as (x: never) => string)(1 as never) : v)),
      REJECT_TEXTS.unknownScheme('foo'),
      '网络核心不接受改动后的线路，没有保存。',
      '端口要是 1 到 65535 之间的整数。',
      '订阅服务器返回状态码 503。',
      'ALPN 里有写错或多出来的，只留了能用的。',
    ];
    for (const t of texts) expect(found(t), t).toBe(true);
  });
});

describe('about', () => {
  it('says the project licence first, then the third parties', () => {
    expect(copy.settings.licenses).toBe('轻舟按 Apache License 2.0 开源。网络核心是独立的 sing-box 程序（GPL-3.0-or-later），轻舟与 sing-box 项目没有关联；国内 IP 名单含 chnroutes2 数据（CC BY-SA 4.0）。');
  });
});
