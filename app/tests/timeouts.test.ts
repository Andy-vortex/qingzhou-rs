/**
 * Time-outs by request kind: slow requests explain that the service is still working, connecting
 * and switching say nothing (the status events tell), everything else keeps the general sentence.
 */
import { afterEach, describe, expect, it } from 'vitest';
import type { Request } from '@proto';
import { app } from '../src/lib/state/app.svelte';
import { MockTransport } from '../src/lib/backend/mock';
import { Backend, BackendError } from '../src/lib/backend/backend';
import type { ScenarioId } from '../src/lib/backend/scenario-ids';
import { copy } from '../src/lib/copy';
import { timeoutText } from '../src/lib/present/errors';

const settle = () => new Promise((r) => setTimeout(r, 0));
let transport: MockTransport | null = null;

async function startWith(id: ScenarioId, speed = 0) {
  transport = new MockTransport({ scenario: id, speed, freeze: true });
  await app.start({ backend: new Backend(transport), loadScenario: null, inShell: false }, { freeze: true });
  await settle();
  app.dismissNotice();
  return { t: transport, b: app.backend! };
}

afterEach(() => {
  transport?.dispose();
  transport = null;
  app.dismissNotice();
});

/** The error a request of this kind ends with after the mock times it out. */
async function timedOut(b: Backend, t: MockTransport, kind: Request['type'], call: () => Promise<unknown>) {
  t.timeoutNext(kind);
  const e = await call().catch((x: unknown) => x);
  expect(e, kind).toBeInstanceOf(BackendError);
  expect((e as BackendError).failure, kind).toEqual({ source: 'shell', code: 'timeout' });
  expect((e as BackendError).request, kind).toBe(kind);
  return e;
}

describe('time-outs by request kind', () => {
  it('slow requests say the service is still working, with no "retry"', async () => {
    const { b, t } = await startWith('connected');
    const cases: Array<[Request['type'], () => Promise<unknown>, string]> = [
      ['export_diagnostics', () => b.exportDiagnostics(), '诊断包还在生成，请稍后再点一次导出。'],
      ['run_self_test', () => b.runSelfTest(), '自检还没有做完，请稍后再试。'],
      ['update_rules', () => b.updateRules(), '名单还在下载，稍后在这里可以看到更新时间。'],
      ['set_line_params', () => b.setLineParams({ line_id: 'l-a', params: [{ key: 'port', value: '8443' }], secrets: [] }), '这次没有等到结果。请重新打开这条线路的参数，确认修改有没有保存。'],
    ];
    for (const [kind, call, text] of cases) {
      const e = await timedOut(b, t, kind, call);
      expect(timeoutText(e), kind).toBe(text);
      app.reportError(e, () => undefined);
      expect(app.notice?.text, kind).toBe(text);
      expect(app.notice?.action, kind).toBeNull();
      app.dismissNotice();
    }
  });

  it('the app shows them for its own slow actions', async () => {
    const { t } = await startWith('connected');
    t.timeoutNext('export_diagnostics');
    await app.exportDiagnostics();
    expect(app.notice?.text).toBe(copy.errors.timeouts.export_diagnostics);
    app.dismissNotice();
    t.timeoutNext('run_self_test');
    await app.runSelfTest();
    expect(app.notice?.text).toBe(copy.errors.timeouts.run_self_test);
    expect(app.selfTest).toBeNull();
  });

  it('connecting, reconnecting and switching lines say nothing; the status tells', async () => {
    const { t } = await startWith('idle');
    t.timeoutNext('connect');
    await app.act('connect');
    expect(app.notice).toBeNull();
    t.timeoutNext('select_line');
    await app.selectLine('l-tokyo-2');
    expect(app.notice).toBeNull();
    await startWith('danger-restarting');
    transport!.timeoutNext('reconnect_now');
    await app.act('reconnect_now');
    expect(app.notice).toBeNull();
  });

  it('every other request keeps the general sentence and its "retry"', async () => {
    const { b, t } = await startWith('idle');
    const e = await timedOut(b, t, 'rename_line', () => b.renameLine('l-a', '新名字'));
    expect(timeoutText(e)).toBe(copy.errors.shell.timeout);
    app.reportError(e, () => undefined);
    expect(app.notice).toMatchObject({ text: copy.errors.shell.timeout, action: { label: copy.common.retry } });
  });
});

describe('updating the mainland list twice', () => {
  it('answers busy with the service words while an update runs', async () => {
    const { b } = await startWith('connected', 1);
    await b.updateRules();
    const e = await b.updateRules().catch((x: unknown) => x);
    expect((e as BackendError).failure).toMatchObject({ code: 'busy', info: { message: '国内网站名单正在更新，请稍候。' } });
  });
});
