import { describe, expect, it } from 'vitest';
import { buildScenario } from '../src/lib/backend/scenarios';
import { SCENARIO_IDS, type ScenarioId } from '../src/lib/backend/scenario-ids';
import { presentStatus } from '../src/lib/present/status';
import { presentShellToast, presentToast, type ToastKind } from '../src/lib/present/toast';
import { copy } from '../src/lib/copy';
import { checkExeName, listedPrograms, programFromMenu, programMenuItems } from '../src/lib/present/programs';
import { SAMPLE_RUNNING_PROGRAMS, sampleRouting } from '../src/lib/backend/mock-data';
import { fadeThrough } from '../src/lib/ui/motion';
import { placeMenu } from '../src/lib/ui/placement';

const NOW = new Date(2026, 11, 16, 10, 30, 0).getTime();
const ids = SCENARIO_IDS.filter((id) => id !== 'service-down' && id !== 'service-incompatible');

function toastFor(kind: ToastKind, id: ScenarioId) {
  const s = buildScenario(id, NOW);
  const view = presentStatus(s.status, s.lines, NOW);
  return { view, toast: presentToast(kind, view, s.status, s.lines) };
}

describe('alert bubble (browser preview)', () => {
  it('danger bubbles repeat the status title, text and buttons of the same event', () => {
    for (const id of ids) {
      const { view, toast } = toastFor('danger', id);
      if (view.tone !== 'danger') {
        expect(toast, id).toBeNull();
        continue;
      }
      expect(toast!.title, id).toBe(view.title);
      expect(toast!.text, id).toBe(view.message);
      // The shell's buttons: reconnect now, then switch to the offered line or open Qingzhou.
      expect(toast!.actions.map((a) => a.id), id).toEqual(['reconnect_now', view.switchTo ? 'switch_to' : 'open']);
      expect(toast!.sticky).toBe(true);
    }
  });

  it('shows "recovered" only when connected, and the tray hint always', () => {
    for (const id of ids) {
      const rec = toastFor('recovered', id);
      if (rec.toast) expect(buildScenario(id, NOW).status.stage, id).toBe('connected');
      expect(toastFor('tray', id).toast?.title).toBe('轻舟在托盘里继续运行');
    }
    expect(toastFor('recovered', 'danger-restarting').toast).toBeNull();
    expect(toastFor('recovered', 'connected').toast).toMatchObject({ title: '出口 IP 已恢复正常', text: '“东京 01”出口 IP 已核对：203.0.113.24。国内网站直连正常。' });
  });
});

describe('alert bubble (shell)', () => {
  it('shows the shell bubble as it is, with its buttons', () => {
    const t = presentShellToast({
      id: 3,
      level: 'danger',
      title: '服务写的标题',
      message: '服务写的说明',
      at: NOW,
      primary: '打开轻舟',
      secondary: null,
      auto_hide_ms: null,
      pending: 0,
    });
    expect(t).toMatchObject({ tone: 'danger', title: '服务写的标题', text: '服务写的说明', sticky: true, meta: '10:30:00 · 轻舟会持续处理' });
    expect(t.actions).toEqual([{ id: 'primary', label: '打开轻舟', kind: 'danger' }]);
    expect(presentShellToast({ id: 4, level: 'ok', title: 't', message: 'm', at: null, primary: null, secondary: null, auto_hide_ms: 5000, pending: 0 })).toMatchObject({
      tone: 'ok',
      sticky: false,
      actions: [],
    });
  });
});

describe('wording for the service architecture', () => {
  it('never asks to run as administrator or to reopen the app (except on the guest page)', () => {
    // The guest page is the one place where running as administrator is a real way out.
    const { guest, ...rest0 } = copy;
    expect(guest.whatToDo).toContain('以管理员身份运行轻舟');
    // The self-test header only says who ran it ("以管理员身份运行的自检"); it asks nothing.
    // Nor does the note that this window was opened as another administrator account.
    const { selfTestRunAs, launchAtLoginOtherAccount, ...settings } = rest0.settings;
    expect(selfTestRunAs.administrator).toBe('以管理员身份运行的自检');
    expect(launchAtLoginOtherAccount).not.toMatch(/请|以管理员身份运行轻舟/);
    const rest = { ...rest0, settings };
    const all = [
      JSON.stringify(rest, (_k, v) => {
        if (typeof v !== 'function') return v;
        // Text functions take names or lists of names.
        try {
          return String(v('X', 'Y'));
        } catch {
          return String(v(['X'], 'Y'));
        }
      }),
      ...ids.map((id) => JSON.stringify(toastFor('danger', id).view)),
    ].join('\n');
    expect(all).not.toMatch(/管理员|提权|重新打开轻舟|以管理员身份/);
    // Not running: retry, then restart the computer, then reinstall. Mismatch: quit and reopen first.
    expect(copy.link.unavailable).toBe('后台服务没有运行。请先点“重试”；还不行就重启电脑；仍然不行再重新安装轻舟。');
    expect(copy.link.incompatible).toBe('后台服务和界面的版本不一致。请退出轻舟再重新打开；仍然不行再重新安装轻舟。');
  });
});

describe('adding programs', () => {
  it('offers running programs, disables listed ones (both lists) and ends with "type a name"', () => {
    const listed = listedPrograms(sampleRouting());
    expect(listed).toEqual(['example-remote.exe', 'example-game.exe']);
    const items = programMenuItems(SAMPLE_RUNNING_PROGRAMS, listed);
    expect(items[0]?.section).toBe('正在运行的程序');
    expect(items.find((i) => i.id === 'run:example-game.exe')?.disabled).toBe(true);
    expect(items.at(-1)).toMatchObject({ id: 'manual', label: '手动输入程序名…' });
    expect(programFromMenu('run:example-browser.exe', SAMPLE_RUNNING_PROGRAMS)).toBe('example-browser.exe');
    expect(programMenuItems([], [])[0]).toMatchObject({ disabled: true, label: '没有找到正在运行的程序' });
    expect(programMenuItems(SAMPLE_RUNNING_PROGRAMS, [], true)[0]?.section).toContain('一部分');
  });

  it('contains no specific third-party software (the service names the one it suggests)', () => {
    // The suggestion card names the software the service detected, and the add menu's Sunflower set
    // (shown only when the service supplies that set's program list); nothing else does.
    const { suggestAwesun, awesunItem, awesunAllListed, ...routing } = copy.routing;
    expect(suggestAwesun).toContain('向日葵');
    expect(awesunItem(3) + awesunAllListed).toContain('向日葵');
    expect(JSON.stringify(SAMPLE_RUNNING_PROGRAMS) + JSON.stringify(routing)).not.toMatch(/向日葵|Sunlogin|TeamViewer|ToDesk/i);
  });

  it('accepts only bare .exe names', () => {
    expect(checkExeName(' tool.exe ', [])).toEqual({ ok: true, program: 'tool.exe' });
    expect(checkExeName('C:\\x\\tool.exe', []).ok).toBe(false);
    expect(checkExeName('tool', []).ok).toBe(false);
    expect(checkExeName('Tool.EXE', ['tool.exe'])).toEqual({ ok: false, error: '这个程序已经在列表里了。' });
  });
});

describe('motion and placement', () => {
  it('fade-through never overlaps and keeps the total duration', () => {
    for (const total of [200, 80, 0]) {
      const t = fadeThrough(total);
      expect(t.in.delay).toBeGreaterThanOrEqual(t.out.delay + t.out.duration);
      expect(t.in.delay + t.in.duration).toBeLessThanOrEqual(total);
    }
  });

  it('flips a menu up inside its scroll container and never lets it overflow', () => {
    const bounds = { top: 100, bottom: 600 };
    const nearBottom = placeMenu({ top: 560, bottom: 592 }, bounds, 150, 4);
    expect(nearBottom.up).toBe(true);
    expect(560 - 4 - nearBottom.maxHeight).toBeGreaterThanOrEqual(bounds.top);
    expect(placeMenu({ top: 120, bottom: 152 }, bounds, 150, 4).up).toBe(false);
    expect(placeMenu({ top: 300, bottom: 332 }, { top: 250, bottom: 420 }, 400, 4).maxHeight).toBeLessThanOrEqual(420 - 332 - 4);
  });
});
