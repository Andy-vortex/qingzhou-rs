/**
 * Programs cut off by an unusable line, the grace minutes of "follow a domain", and what deleting
 * a line does to programs told to use it.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { render } from 'svelte/server';
import App from '../src/App.svelte';
import { app } from '../src/lib/state/app.svelte';
import { MockTransport } from '../src/lib/backend/mock';
import { Backend, BackendError } from '../src/lib/backend/backend';
import type { ScenarioId } from '../src/lib/backend/scenario-ids';
import { copy } from '../src/lib/copy';
import { parseUrl } from '../src/lib/url';
import { DEFAULT_GRACE_MINUTES, draftFromLine, modeFromDraft, programsOnLines } from '../src/lib/present/lines';

const settle = () => new Promise((r) => setTimeout(r, 0));
let transport: MockTransport | null = null;
async function startWith(id: ScenarioId, page: 'home' | 'lines' | 'routing' = 'home') {
  transport = new MockTransport({ scenario: id, speed: 0, freeze: true });
  await app.start({ backend: new Backend(transport), loadScenario: null, inShell: false }, { freeze: true, page });
  await settle();
  app.dismissNotice();
  return { t: transport, b: app.backend! };
}
const renderApp = () => render(App, { props: { options: parseUrl('') } }).body;

afterEach(() => {
  transport?.dispose();
  transport = null;
  app.dismissNotice();
});

describe('programs on a line that cannot be used', () => {
  it('marks the entry with the service reason, in the same place as other row notes', async () => {
    await startWith('routing-blocked', 'routing');
    expect(app.routing?.program_line_states).toEqual([{ program: 'example-game.exe', status: 'unavailable', reason: '线路缺少密钥' }]);
    const html = renderApp();
    expect(html).toContain(copy.routing.lineBlocked('线路缺少密钥'));
    expect(copy.routing.lineBlocked('线路缺少密钥')).toBe('这条线路现在用不了（线路缺少密钥），这个程序暂时不能联网。');
  });

  it('a deleted line keeps the existing wording; a usable one says nothing', async () => {
    await startWith('connected', 'routing');
    expect(renderApp()).not.toContain('暂时不能联网');
    app.routing = { ...app.routing!, program_line_states: [{ program: 'example-game.exe', status: 'deleted', reason: null }] };
    expect(renderApp()).toContain(copy.routing.lineMissingHint);
  });

  it('PROGRAM_BLOCKED stays until closed and offers the line and the routing page', async () => {
    await startWith('connected');
    const alert = { code: 'PROGRAM_BLOCKED', level: 'warn' as const, title: '有程序暂时不能联网', message: '服务写的说明。', at: 0, offer_switch: null };
    app.handleEvent({ type: 'alert', alert: { ...alert, line_id: 'l-a' } });
    expect(app.notice).toMatchObject({ tone: 'warn', title: '有程序暂时不能联网', action: { label: copy.actions.viewLine }, secondary: { label: copy.routing.goRouting } });
    app.notice?.secondary?.run();
    expect(app.page).toBe('routing');
    app.handleEvent({ type: 'alert', alert: { ...alert, line_id: null } });
    expect(app.notice?.action?.label).toBe(copy.routing.goRouting);
    expect(app.notice?.secondary ?? null).toBeNull();
  });
});

describe('grace minutes of "follow a domain"', () => {
  it('shows the line value (10 by default), and builds the mode with the minutes', async () => {
    await startWith('idle', 'lines');
    const sg = app.lines.lines.find((l) => l.id === 'l-sg-1')!;
    const d = draftFromLine(sg);
    expect(d.grace).toBe(String(DEFAULT_GRACE_MINUTES));
    expect(modeFromDraft({ ...d, grace: '30' })).toEqual({ ok: true, mode: { type: 'follow_domain', domain: 'home.example.com', grace_minutes: 30 } });
    for (const bad of ['0', '1441', '2.5', 'abc', '']) {
      expect(modeFromDraft({ ...d, grace: bad }), bad).toMatchObject({ ok: false, field: 'grace', error: copy.lines.verifyGraceInvalid });
    }
    const learn = draftFromLine(app.lines.lines.find((l) => l.id === 'l-tokyo-1')!);
    expect(learn.grace).toBe('10');
  });

  it('saves the minutes; the service refuses out-of-range values (the editor never sends them)', async () => {
    const { b, t } = await startWith('idle', 'lines');
    const list = await b.setLineVerification('l-sg-1', { type: 'follow_domain', domain: 'home.example.com', grace_minutes: 45 }, false);
    expect(list.lines.find((l) => l.id === 'l-sg-1')?.verification.mode).toEqual({ type: 'follow_domain', domain: 'home.example.com', grace_minutes: 45 });
    const filled = await b.setLineVerification('l-sg-1', { type: 'follow_domain', domain: 'home.example.com' }, false);
    expect(filled.lines.find((l) => l.id === 'l-sg-1')?.verification.mode).toMatchObject({ grace_minutes: 10 });
    await expect(b.setLineVerification('l-sg-1', { type: 'follow_domain', domain: 'home.example.com', grace_minutes: 2000 }, false)).rejects.toBeInstanceOf(BackendError);
    const before = t.received.length;
    const built = modeFromDraft({ ...draftFromLine(app.lines.lines.find((l) => l.id === 'l-sg-1')!), grace: '2000' });
    expect(built.ok).toBe(false);
    expect(t.received.length).toBe(before);
  });
});

describe('deleting a line that programs are told to use', () => {
  it('names those programs in the confirmation', () => {
    expect(copy.lines.deleteProgramsHint(['X', 'Y'])).toBe('“X”“Y”指定走这条线路，删除后它们不再走指定线路。');
    const routing = { revision: 1, direct_programs: [], program_lines: [{ program: 'a.exe', line_id: 'l1' }, { program: 'b.exe', line_id: 'l2' }], unchecked_programs: [], program_line_states: [] };
    expect(programsOnLines(routing, ['l1'])).toEqual(['a.exe']);
    expect(programsOnLines(routing, ['l1', 'l2'])).toEqual(['a.exe', 'b.exe']);
    expect(programsOnLines(null, ['l1'])).toEqual([]);
  });

  it('the mock, like the service, takes those entries off the routing and pushes it', async () => {
    // Not connected: a line that is only chosen can be deleted.
    const { b } = await startWith('idle', 'routing');
    expect(programsOnLines(app.routing, ['l-tokyo-1'])).toEqual(['example-game.exe']);
    await b.deleteLines(['l-tokyo-1']);
    await settle();
    expect(app.routing?.program_lines).toEqual([]);
  });
});
