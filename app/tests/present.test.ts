import { describe, expect, it } from 'vitest';
import { buildScenario } from '../src/lib/backend/scenarios';
import { SCENARIO_IDS, type ScenarioId } from '../src/lib/backend/scenario-ids';
import { presentStatus, summarize, worstFinding, type StatusView } from '../src/lib/present/status';
import { draftFromLine, groupLines, homeLines, lineDescriptor, lineProblem, modeFromDraft, moveLine } from '../src/lib/present/lines';
import { eventRows, logRows, mergeEntries, mergeLog } from '../src/lib/present/activity';
import { sampleActivity, sampleCoreLog, sampleLines } from '../src/lib/backend/mock-data';
import { duration } from '../src/lib/format';

const NOW = new Date(2026, 11, 16, 10, 30, 0).getTime();
const LINKLESS = new Set<ScenarioId>(['service-down', 'service-incompatible']);
const IDS = SCENARIO_IDS.filter((id) => !LINKLESS.has(id));

function view(id: ScenarioId, now = NOW): StatusView {
  const s = buildScenario(id, NOW);
  return presentStatus(s.status, s.lines, now);
}

describe('presentStatus', () => {
  it('maps every scenario to a title, a message and a nav status', () => {
    for (const id of IDS) {
      const v = view(id);
      expect(v.title, id).not.toBe('');
      expect(v.message, id).not.toBe('');
      expect(v.nav.text, id).not.toBe('');
      expect(v.checks, id).toHaveLength(5);
      expect(v.actions.filter((a) => a.kind === 'primary' || a.kind === 'danger').length, id).toBeLessThanOrEqual(1);
    }
  });

  it('never uses the old technical wording or asks to accept an exit IP', () => {
    for (const id of IDS) {
      const text = JSON.stringify(view(id));
      expect(text, id).not.toMatch(/出口核对|网络核心|热切换|核对通过|分流依据|记下新 IP/);
    }
  });

  it('shows the empty state with an import action', () => {
    const v = view('empty');
    expect(v.hasLines).toBe(false);
    expect(v.title).toBe('还没有线路');
    expect(v.actions.map((a) => a.id)).toEqual(['import']);
  });

  it('describes idle with the selected line', () => {
    const v = view('idle');
    expect(v.message).toContain('“东京 01”');
    expect(v.actions[0]).toMatchObject({ id: 'connect', kind: 'primary', disabled: false });
    expect(v.lineTags['l-tokyo-1']?.text).toBe('将使用');
    expect(v.checkSummary.text).toBe('未开始');
  });

  it('blocks connecting while another proxy core runs', () => {
    const v = view('idle-foreign');
    expect(v.title).toBe('另一个代理或加速软件正在运行');
    expect(v.actions[0]?.disabled).toBe(true);
  });

  it('counts the connection time from connected_since on the client clock', () => {
    const ok = view('connected');
    expect(ok.ring).toMatchObject({ mode: 'full', tone: 'ok', icon: 'check' });
    expect(ok.nav).toEqual({ text: '已连接', tone: 'ok' });
    expect(ok.checkSummary).toEqual({ text: '全部正常', tone: 'ok' });
    expect(ok.stats[0]?.value).toBe('01:23:45');
    expect(view('connected', NOW + 15_000).stats[0]?.value).toBe('01:24:00');
    expect(ok.lineTags['l-tokyo-1']?.text).toBe('当前');
  });

  it('spins while connecting and checking', () => {
    expect(view('starting').ring.mode).toBe('spin');
    const checking = view('checking');
    expect(checking.ring.mode).toBe('spin');
    expect(checking.checkSummary.text).toMatch(/^检查中 \d\/5$/);
    expect(checking.canRecheck).toBe(false);
  });

  it('uses switching_seamless, not the preference, for the switching text', () => {
    expect(view('switching').message).toBe('海外网站会暂停几秒，不会用真实 IP。');
    expect(view('switching-restart').message).toContain('2–5 秒可能用真实 IP');
    expect(view('switching').lineTags['l-tokyo-2']?.text).toBe('切换中');
  });

  it('maps warning findings to their messages', () => {
    const dns = view('warn-dns');
    expect(dns.tone).toBe('warn');
    expect(dns.nav.text).toBe('需留意');
    expect(dns.message).toContain('网址解析可能被别的软件绕开了');
    expect(dns.checks.find((c) => c.key === 'dns')).toMatchObject({ state: 'warn' });
    expect(view('warn-dns-unknown').checks[0]?.detail).toBe('暂时无法检测');
  });

  it('treats exit_ip_changed as info: fine, with a remark and no button', () => {
    const v = view('exit-changed');
    expect(v.tone).toBe('ok');
    expect(v.message).toBe('这条线路的出口 IP 换了（203.0.113.24 → 203.0.113.88），已自动记下新的。');
    expect(v.actions.map((a) => a.id)).toEqual(['disconnect']);
    expect(v.checks.find((c) => c.key === 'expected')).toMatchObject({ state: 'pass', detail: '已记下新的 IP' });
  });

  it('shows line_retry as "not answering, retrying the check" with a client-side countdown', () => {
    const v = view('warn-line-down');
    expect(v.tone).toBe('warn');
    expect(v.title).toBe('“东京 01”没有应答');
    expect(v.message).toBe('正在第 2 次重试核对，5 秒后再试。');
    expect(view('warn-line-down', NOW + 3000).message).toBe('正在第 2 次重试核对，2 秒后再试。');
    expect(v.message).not.toMatch(/暂停/);
    expect(v.lineTags['l-tokyo-1']?.text).toBe('重试中');
    expect(v.actions[0]?.id).toBe('switch_to');
  });

  it('keeps the retry line under a danger headline after three minutes', () => {
    const v = view('danger-unreachable');
    expect(v.tone).toBe('danger');
    expect(v.title).toBe('这条线路打不开海外网站');
    expect(v.meta).toBe('正在第 7 次重试核对，20 秒后再试。');
  });

  it('counts down in the restarting state from reconnect_at', () => {
    const v = view('danger-restarting');
    expect(v.ring).toMatchObject({ mode: 'countdown', countdown: 7 });
    expect(v.ring.fraction).toBeCloseTo(0.7, 1);
    expect(v.message).toBe('海外网站正在用你的真实 IP 访问，7 秒后自动重连“东京 01”。');
    expect(v.meta).toMatch(/^\d{2}:\d{2}:\d{2} 中断，第 1 次重连$/);
    expect(v.actions.map((a) => a.id)).toEqual(['reconnect_now', 'switch_to', 'disconnect']);
    expect(view('danger-restarting', NOW + 3000).ring.countdown).toBe(4);
    expect(view('danger-reconnecting').message).toContain('正在重连');
  });

  it('shows the already masked exit IP as it is', () => {
    const v = view('danger-leak');
    expect(v.title).toBe('海外网站正在用你的真实 IP');
    expect(v.caution).not.toBeNull();
    expect(v.stats[1]?.value).toBe('198.51.x.x');
    expect(v.checks.find((c) => c.key === 'exit')?.detail).toBe('198.51.x.x（真实 IP）');
    expect(view('danger-relay').title).toBe('流量停在了中转服务器');
  });

  it('explains failures by code', () => {
    expect(view('failed').message).toBe('连接没能建立。请到“活动”里查看原因，或换一条线路再试。');
    expect(view('failed-other-vpn').message).toContain('其他 VPN');
    expect(view('failed-config').actions.map((a) => a.id)).toEqual(['reconnect', 'switch_to']);
    const fd = view('failed-danger');
    expect(fd.tone).toBe('danger');
    expect(fd.dangerStrip).toContain('自动重连失败');
  });

  it('turns system notices into banners', () => {
    expect(view('warn-ports').banners[0]).toMatchObject({ id: '1', text: expect.stringContaining('TCP 端口用完了') });
  });

  it('summarizes rows and picks the worst finding by verdict', () => {
    expect(summarize([{ key: 'dns', title: '', detail: '', state: 'fail', alert: true }]).text).toBe('1 项不正常');
    const v = buildScenario('warn-dns', NOW).status.verification!;
    expect(
      worstFinding({
        ...v,
        findings: [
          { code: 'china_unreachable', verdict: 'warning' },
          { code: 'exit_leak', verdict: 'danger' },
        ],
      })?.code,
    ).toBe('exit_leak');
  });
});

describe('lines presentation', () => {
  const list = sampleLines(NOW);

  it('describes kind and transport, or the reason a line cannot be used', () => {
    expect(lineDescriptor(list.lines.find((l) => l.id === 'l-sg-1')!)).toBe('VLESS · Reality');
    expect(lineProblem(list.lines.find((l) => l.id === 'l-b')!)).toBe('缺少密码或密钥，请重新导入。');
  });

  it('shows the selected, active and starred lines first, then fills up to 5 in list order', () => {
    const st = buildScenario('idle', NOW).status;
    expect(homeLines(list, { ...st, selected_line: 'l-sg-1' }).map((l) => l.id)).toEqual(['l-tokyo-1', 'l-tokyo-2', 'l-sg-1', 'l-hk-3', 'l-a']);
    // Nothing starred (carried over from the old version): the first five, the selected one kept.
    const plain = { ...list, lines: list.lines.map((l) => ({ ...l, pinned: false })) };
    expect(homeLines(plain, { ...st, selected_line: 'l-wg' }).map((l) => l.id)).toEqual(['l-tokyo-1', 'l-tokyo-2', 'l-sg-1', 'l-hk-3', 'l-wg']);
    // Five lines or fewer: all of them.
    const few = { ...plain, lines: plain.lines.slice(0, 4) };
    expect(homeLines(few, st)).toHaveLength(4);
    // More starred than room: the selected one still shows.
    const starred = { ...list, lines: list.lines.map((l) => ({ ...l, pinned: true })) };
    expect(homeLines(starred, { ...st, selected_line: 'l-wg' }).map((l) => l.id)).toContain('l-wg');
    expect(homeLines(starred, st)).toHaveLength(5);
  });

  it('groups manual lines and keeps every subscription', () => {
    const groups = groupLines({ ...list, lines: list.lines.filter((l) => l.source.type === 'manual') });
    expect(groups.map((g) => g.id)).toEqual(['manual', 'sub-1']);
    expect(groups[0]?.title).toBe('手动添加');
    expect(groups[1]?.lines).toHaveLength(0);
  });

  it('moves a line within its group only', () => {
    expect(moveLine(list, 'l-tokyo-1', -1)).toBeNull();
    expect(moveLine(list, 'l-hk-3', -1)).toBeNull();
    expect(moveLine(list, 'l-tokyo-2', -1)!.slice(0, 2)).toEqual(['l-tokyo-2', 'l-tokyo-1']);
  });

  it('builds exit check modes from the editor', () => {
    const fixed = draftFromLine(list.lines.find((l) => l.id === 'l-a')!);
    expect(fixed).toMatchObject({ type: 'fixed', exits: '198.51.100.20' });
    expect(modeFromDraft({ ...fixed, exits: '198.51.100.7、198.51.100.0/24' })).toEqual({
      ok: true,
      mode: { type: 'fixed', exits: ['198.51.100.7', '198.51.100.0/24'] },
    });
    expect(modeFromDraft({ ...fixed, exits: '999.1.1.1' })).toMatchObject({ ok: false, field: 'exits' });
    expect(modeFromDraft({ ...fixed, type: 'follow_domain', domain: 'Home.Example.com.' })).toEqual({
      ok: true,
      mode: { type: 'follow_domain', domain: 'home.example.com', grace_minutes: 10 },
    });
    expect(modeFromDraft({ ...fixed, type: 'follow_domain', domain: 'localhost' })).toMatchObject({ ok: false, field: 'domain' });
    expect(modeFromDraft({ ...fixed, type: 'learn' })).toEqual({ ok: true, mode: { type: 'learn' } });
  });
});

describe('activity presentation', () => {
  it('shows the service message, newest first, with day headers', () => {
    const rows = eventRows(sampleActivity(NOW), NOW);
    expect(rows[0]).toMatchObject({ type: 'day', text: '12 月 16 日（今天）' });
    expect(rows[1]).toMatchObject({ type: 'event', text: '线路检查全部正常，出口 IP 203.0.113.24' });
    expect(rows.some((r) => r.type === 'day' && r.text.endsWith('（昨天）'))).toBe(true);
  });

  it('merges pages and events by sequence number without duplicates', () => {
    const all = sampleActivity(NOW);
    const merged = mergeEntries(all.slice(0, 5), all.slice(3));
    expect(merged).toHaveLength(all.length);
    expect(merged[0]!.seq).toBe(all.at(-1)!.seq);
  });

  it('labels connections with the service reason and keeps plain log lines', () => {
    const log = sampleCoreLog(NOW, 'l-tokyo-1');
    const lines = sampleLines(NOW);
    const direct = logRows(log, lines, 'direct', '');
    expect(direct.every((r) => r.label === '直连')).toBe(true);
    expect(direct[0]?.reason).not.toBe('');
    expect(logRows(log, lines, 'line', '')[0]?.label).toBe('东京 01');
    expect(logRows(log, lines, 'all', '').some((r) => r.route === 'system')).toBe(true);
    expect(logRows(log, lines, 'all', 'EXAMPLE.org').every((r) => r.target.includes('example.org'))).toBe(true);
    expect(mergeLog(log, log, 10)).toHaveLength(10);
  });
});

describe('format', () => {
  it('formats durations', () => {
    expect(duration(3_725_000)).toBe('01:02:05');
    expect(duration(-5)).toBe('00:00:00');
  });
});
