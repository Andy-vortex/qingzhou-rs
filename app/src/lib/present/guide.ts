/**
 * A very small reader for the user guide. It understands only: `#` to `###` headings,
 * paragraphs, unordered and ordered lists (two levels at most), **bold**, `inline code` and
 * horizontal rules. Everything else is plain text. The result is data; the view renders every
 * piece as a text node, so nothing in the guide can become markup.
 */

export type Inline = { kind: 'text' | 'strong' | 'code'; text: string };

export interface ListItem {
  inline: Inline[];
  /** A second level, at most. */
  children: GuideList | null;
}

export interface GuideList {
  ordered: boolean;
  items: ListItem[];
}

export type Block =
  | { kind: 'heading'; level: 1 | 2 | 3; id: string; text: string; inline: Inline[] }
  | { kind: 'paragraph'; inline: Inline[] }
  | { kind: 'list'; list: GuideList }
  | { kind: 'rule' };

const HEADING = /^(#{1,3})\s+(.*?)\s*#*\s*$/;
const RULE = /^\s{0,3}([-*_])(\s*\1){2,}\s*$/;
const ITEM = /^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$/;

/** `code` first (its content stays as typed), then **bold** in the rest. */
export function parseInline(text: string): Inline[] {
  const out: Inline[] = [];
  const push = (kind: Inline['kind'], t: string) => {
    if (!t) return;
    const last = out[out.length - 1];
    if (last && last.kind === kind && kind === 'text') last.text += t;
    else out.push({ kind, text: t });
  };
  const bold = (t: string) => {
    const re = /\*\*(.+?)\*\*/g;
    let at = 0;
    for (let m = re.exec(t); m; m = re.exec(t)) {
      push('text', t.slice(at, m.index));
      push('strong', m[1]!);
      at = m.index + m[0].length;
    }
    push('text', t.slice(at));
  };
  const re = /`([^`]+)`/g;
  let at = 0;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    bold(text.slice(at, m.index));
    push('code', m[1]!);
    at = m.index + m[0].length;
  }
  bold(text.slice(at));
  return out;
}

/** Inline content as plain text (for the table of contents and accessible names). */
export const plain = (inline: Inline[]): string => inline.map((i) => i.text).join('');

/** Joins wrapped lines of one paragraph: no space between Chinese characters, one between words. */
function joinLines(lines: string[]): string {
  return lines.reduce((acc, line) => {
    const t = line.trim();
    if (!acc) return t;
    const wordy = /[A-Za-z0-9.,;:!?)]$/.test(acc) && /^[A-Za-z0-9(]/.test(t);
    return acc + (wordy ? ' ' : '') + t;
  }, '');
}

export function parseGuide(source: string): Block[] {
  const lines = source.replace(/\r\n?/g, '\n').split('\n');
  const blocks: Block[] = [];
  let para: string[] = [];
  let list: { top: GuideList; indent: number } | null = null;
  let headings = 0;

  const endPara = () => {
    if (para.length) blocks.push({ kind: 'paragraph', inline: parseInline(joinLines(para)) });
    para = [];
  };
  const endList = () => {
    if (list) blocks.push({ kind: 'list', list: list.top });
    list = null;
  };

  for (const raw of lines) {
    const line = raw.replace(/\t/g, '    ');
    if (!line.trim()) {
      endPara();
      endList();
      continue;
    }
    const h = HEADING.exec(line);
    if (h) {
      endPara();
      endList();
      headings += 1;
      const inline = parseInline(h[2]!);
      blocks.push({ kind: 'heading', level: h[1]!.length as 1 | 2 | 3, id: `guide-${headings}`, text: plain(inline), inline });
      continue;
    }
    if (RULE.test(line)) {
      endPara();
      endList();
      blocks.push({ kind: 'rule' });
      continue;
    }
    const it = ITEM.exec(line);
    if (it) {
      endPara();
      const indent = it[1]!.length;
      const ordered = /\d/.test(it[2]!);
      const item: ListItem = { inline: parseInline(it[3]!), children: null };
      if (!list) list = { top: { ordered, items: [] }, indent };
      const top = list.top;
      const parent = top.items[top.items.length - 1];
      if (indent > list.indent && parent) {
        // Second level (deeper indents stay on the second level).
        parent.children ??= { ordered, items: [] };
        parent.children.items.push(item);
      } else {
        top.items.push(item);
      }
      continue;
    }
    if (list) {
      // A wrapped line of the last item.
      const top = list.top;
      const last = top.items[top.items.length - 1]!;
      const target = last.children ? last.children.items[last.children.items.length - 1]! : last;
      target.inline = parseInline(joinLines([plainSource(target.inline), line]));
      continue;
    }
    para.push(line);
  }
  endPara();
  endList();
  return blocks;
}

/** Back to the written form, to re-read an item that continues on the next line. */
function plainSource(inline: Inline[]): string {
  return inline.map((i) => (i.kind === 'strong' ? `**${i.text}**` : i.kind === 'code' ? `\`${i.text}\`` : i.text)).join('');
}

/** Level-two headings, for the table of contents at the top. */
export function guideContents(blocks: Block[]): Array<{ id: string; text: string }> {
  return blocks.flatMap((b) => (b.kind === 'heading' && b.level === 2 ? [{ id: b.id, text: b.text }] : []));
}
