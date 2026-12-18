/**
 * The user guide: the small reader, the page, a missing guide, and the in-use delete and the
 * typed program name hint.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { render } from 'svelte/server';
import App from '../src/App.svelte';
import Guide from '../src/pages/Guide.svelte';
import InlineText from '../src/components/guide/InlineText.svelte';
import GuideList from '../src/components/guide/GuideList.svelte';
import { app } from '../src/lib/state/app.svelte';
import { MockTransport } from '../src/lib/backend/mock';
import { Backend, BackendError } from '../src/lib/backend/backend';
import type { ScenarioId } from '../src/lib/backend/scenario-ids';
import { copy } from '../src/lib/copy';
import { parseUrl } from '../src/lib/url';
import { guideContents, parseGuide, parseInline } from '../src/lib/present/guide';
import { SAMPLE_GUIDE } from '../src/lib/backend/mock-guide';
import { toUserGuide } from '../src/lib/backend/tauri';
import { buildScenario } from '../src/lib/backend/scenarios';
import { lineInUse } from '../src/lib/present/lines';

const settle = () => new Promise((r) => setTimeout(r, 0));
let transport: MockTransport | null = null;
async function startWith(id: ScenarioId) {
  transport = new MockTransport({ scenario: id, speed: 0, freeze: true });
  await app.start({ backend: new Backend(transport), loadScenario: null, inShell: false }, { freeze: true });
  await settle();
  return transport;
}
afterEach(() => {
  transport?.dispose();
  transport = null;
  app.guideOpen = false;
});

describe('guide reader', () => {
  it('reads headings, paragraphs, lists, bold, code and rules', () => {
    const b = parseGuide('# 一\n\n段落第一行\n第二行\n\n## 二\n\n- 甲\n  1. 子一\n  2. 子二\n- **乙** 和 `code`\n\n---\n\n### 三\n\n1. 第一\n2. 第二');
    expect(b.map((x) => x.kind)).toEqual(['heading', 'paragraph', 'heading', 'list', 'rule', 'heading', 'list']);
    expect(b[0]).toMatchObject({ kind: 'heading', level: 1, text: '一' });
    expect(b[1]).toMatchObject({ kind: 'paragraph', inline: [{ kind: 'text', text: '段落第一行第二行' }] });
    const list = b[3]!.kind === 'list' ? b[3]!.list : null;
    expect(list?.ordered).toBe(false);
    expect(list?.items[0]?.children).toMatchObject({ ordered: true, items: [{ inline: [{ text: '子一' }] }, { inline: [{ text: '子二' }] }] });
    expect(list?.items[1]?.inline).toEqual([
      { kind: 'strong', text: '乙' },
      { kind: 'text', text: ' 和 ' },
      { kind: 'code', text: 'code' },
    ]);
    expect(b[6]).toMatchObject({ kind: 'list', list: { ordered: true } });
    expect(guideContents(b)).toEqual([{ id: b[2]!.kind === 'heading' ? b[2]!.id : '', text: '二' }]);
  });

  it('keeps English words apart when joining wrapped lines', () => {
    expect(parseGuide('open the\nwindow')[0]).toMatchObject({ inline: [{ text: 'open the window' }] });
  });

  it('treats everything else as plain text: deeper headings, tables, single stars, tags', () => {
    const b = parseGuide('#### 四级\n\n| a | b |\n\n*单* __下__ <b>x</b>');
    expect(b.every((x) => x.kind === 'paragraph')).toBe(true);
    expect(parseInline('`**不加粗**`')).toEqual([{ kind: 'code', text: '**不加粗**' }]);
    expect(parseInline('a ** b')).toEqual([{ kind: 'text', text: 'a ** b' }]);
  });

  it('renders text as text: special characters never become tags', () => {
    const html = render(InlineText, { props: { inline: parseInline('<script>alert("x")</script> & **<b>粗</b>** `<i>`') } }).body;
    expect(html).not.toContain('<script>');
    expect(html).not.toContain('<b>');
    expect(html).not.toContain('<i>');
    expect(html).toContain('&lt;script>');
    expect(html).toContain('<strong');
    expect(html).toContain('<code');
    const list = render(GuideList, { props: { list: { ordered: true, items: [{ inline: [{ kind: 'text', text: '<u>' }], children: null }] } } }).body;
    expect(list).toContain('<ol');
    expect(list).not.toContain('<u>');
  });

  it('the sample guide uses every form', () => {
    const kinds = new Set(parseGuide(SAMPLE_GUIDE).map((b) => (b.kind === 'heading' ? `h${b.level}` : b.kind)));
    expect([...kinds].sort()).toEqual(['h1', 'h2', 'h3', 'list', 'paragraph', 'rule']);
  });
});

describe('guide page', () => {
  it('opens from settings, for guests too, and reads the shell answer', async () => {
    await startWith('connected');
    app.page = 'settings';
    expect(render(App, { props: { options: parseUrl('') } }).body).toContain(copy.guide.open);
    app.guideOpen = true;
    expect(render(App, { props: { options: parseUrl('') } }).body).toContain(copy.guide.title);
    expect(await app.backend!.userGuide()).toBe(SAMPLE_GUIDE);
    await startWith('guest-connected');
    expect(render(App, { props: { options: parseUrl('') } }).body).toContain(copy.guide.open);
  });

  it('a missing guide reads as not found, and the shell answer is cleaned', async () => {
    await startWith('guide-missing');
    expect(await app.backend!.userGuide()).toBeNull();
    expect(render(Guide).body).toContain(copy.common.reading);
    expect(copy.guide.missing).toBe('没有找到使用说明。重新安装轻舟可以恢复它。');
    expect(toUserGuide({ text: '﻿# 标题\r\n正文' })).toBe('# 标题\n正文');
    expect(toUserGuide({})).toBeNull();
  });
});

describe('deleting a line in use', () => {
  it('is refused, like the service: the line in use, or the chosen one while connecting', async () => {
    const st = (id: ScenarioId) => buildScenario(id, 0).status;
    expect(lineInUse(st('connected'), ['l-tokyo-1'])).toBe(true);
    expect(lineInUse(st('starting'), ['l-tokyo-1'])).toBe(true);
    expect(lineInUse(st('idle'), ['l-tokyo-1'])).toBe(false);
    expect(lineInUse(st('connected'), ['l-tokyo-2'])).toBe(false);
    const t = await startWith('connected');
    const e = await app.backend!.deleteLines(['l-tokyo-1']).catch((x: unknown) => x);
    expect((e as BackendError).failure).toMatchObject({ code: 'busy' });
    expect(t.received).toContain('delete_lines');
    expect(copy.lines.inUse).toBe('这条线路正在使用，不能删除。请先断开，或换到别的线路。');
    expect(JSON.stringify(copy.lines)).not.toContain('删除后会断开');
  });

  it('the typed program name hint no longer warns about letter case', () => {
    expect(copy.routing.exeHint).toBe('填程序的文件名，比如 example.exe。程序运行起来后，轻舟会自动核对名字的大小写和它所在的位置。');
  });
});
