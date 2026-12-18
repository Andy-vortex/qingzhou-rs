/**
 * The shell contract, checked against the shell's own samples.
 *
 * `fixtures/shell-contract/` is written by the shell's tests from its real types (see
 * app/src-tauri/src/bridge/contract.rs). Every sample goes through the parser or guard this
 * frontend really uses, and must come out unchanged: a field renamed, a value added to an enum
 * or a nullable field changed on either side turns this red.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { Event, Request } from '@proto';
import { COMMANDS, EVENTS, LINK_STATES, TauriTransport, toDownloadResult, toLinkInfo, toShellInfo, type InvokeFn, type ListenFn } from '../src/lib/backend/tauri';
import { SHELL_CODES, toBackendError } from '../src/lib/backend/backend';
import { TOAST_BUTTONS, TOAST_COMMANDS, TOAST_EVENT, TOAST_LEVELS, shellToastSource, toShellToast } from '../src/lib/shell/toast';
import { presentShellToast } from '../src/lib/present/toast';
import { isPage } from '../src/lib/state/app.svelte';
import type { ToastButton } from '../src/lib/backend/types';

const DIR = fileURLToPath(new URL('../../fixtures/shell-contract/', import.meta.url));
const SRC = fileURLToPath(new URL('../src/', import.meta.url));

interface Index {
  format: string;
  commands: Array<{ name: string; windows: string[] }>;
  events: Array<{ name: string; file: string; window: string }>;
}
interface CommandFile {
  name: string;
  windows: string[];
  args: Array<Record<string, unknown>>;
  refused_args: Array<Record<string, unknown>>;
  returns: unknown[];
  rejects: unknown[];
}
interface EventFile {
  name: string;
  window: string;
  payloads: unknown[];
}

const read = <T>(relative: string): T => JSON.parse(readFileSync(join(DIR, relative), 'utf8')) as T;
const index = read<Index>('index.json');
const command = (name: string) => read<CommandFile>(`commands/${name}.json`);
const event = (name: string) => {
  const entry = index.events.find((e) => e.name === name);
  if (!entry) throw new Error(`no event ${name} in the contract`);
  return read<EventFile>(`events/${entry.file}`);
};

type Handler = (e: { payload: unknown }) => void;

/** A fake shell that answers every command with `answer` and records the calls. */
function fakeShell(answer: (cmd: string) => unknown = () => null) {
  const calls: Array<{ cmd: string; args?: Record<string, unknown> }> = [];
  const handlers = new Map<string, Set<Handler>>();
  const invoke: InvokeFn = async (cmd, args) => {
    calls.push(args === undefined ? { cmd } : { cmd, args });
    return answer(cmd);
  };
  const listen = (async (name: string, handler: Handler) => {
    const set = handlers.get(name) ?? new Set<Handler>();
    set.add(handler);
    handlers.set(name, set);
    return () => set.delete(handler);
  }) as unknown as ListenFn;
  const emit = (name: string, payload: unknown) => handlers.get(name)?.forEach((h) => h({ payload }));
  return { invoke, listen, calls, emit };
}

/**
 * Agreed in writing (qz_pick_program, qz_service_probe) and used by the frontend before the
 * shell's samples exist. Each one is checked like any other command as soon as its sample appears.
 */
const PENDING_COMMANDS = new Set<string>(['qz_pick_program', 'qz_service_probe', 'qz_user_guide']);

const tick = () => new Promise((r) => setTimeout(r, 0));

/** Field values of an array of objects, as a set. */
const valuesOf = (items: unknown[], key: string) => new Set(items.map((i) => (i as Record<string, unknown>)[key]));

describe('the contract index', () => {
  it('has the format this test reads', () => {
    expect(index.format).toBe('qingzhou-shell-contract/1');
  });

  it('lists exactly the commands and events the frontend uses, for the same windows', () => {
    // Commands agreed with the shell whose samples are not published yet: required once they are.
    const published = new Set(index.commands.map((c) => c.name));
    const mainCommands = (Object.values(COMMANDS) as string[]).filter((c) => published.has(c) || !PENDING_COMMANDS.has(c));
    const toastCommands = Object.values(TOAST_COMMANDS) as string[];
    expect(new Set(index.commands.map((c) => c.name))).toEqual(new Set([...mainCommands, ...toastCommands]));
    for (const c of index.commands) {
      expect(c.windows, c.name).toEqual(mainCommands.includes(c.name) ? ['main'] : ['toast']);
      expect(command(c.name).windows, c.name).toEqual(c.windows);
    }
    const mainEvents = Object.values(EVENTS) as string[];
    expect(new Set(index.events.map((e) => e.name))).toEqual(new Set([...mainEvents, TOAST_EVENT]));
    for (const e of index.events) expect(e.window, e.name).toBe(e.name === TOAST_EVENT ? 'toast' : 'main');
  });

  it('has a file for every listed item and nothing else', () => {
    expect(new Set(readdirSync(join(DIR, 'commands')))).toEqual(new Set(index.commands.map((c) => `${c.name}.json`)));
    expect(new Set(readdirSync(join(DIR, 'events')))).toEqual(new Set(index.events.map((e) => e.file)));
  });

  it('names no other shell command or event anywhere in the frontend sources', () => {
    const known = new Set([...index.commands.map((c) => c.name), ...index.events.map((e) => e.name), ...PENDING_COMMANDS]);
    const found = new Set<string>();
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) {
          walk(path);
          continue;
        }
        if (!/\.(ts|svelte)$/.test(name) || /^mock/.test(name)) continue;
        const text = readFileSync(path, 'utf8');
        for (const m of text.matchAll(/['"`](qz_[a-z_]+|toast_[a-z_]+|qz:[a-z_]+)['"`]/g)) found.add(m[1]!);
        // Only the shell asks the service to prepare for quitting.
        expect(text.includes("type: 'prepare_quit'"), path).toBe(false);
      }
    };
    walk(SRC);
    for (const name of found) expect(known.has(name), name).toBe(true);
  });
});

describe('commands', () => {
  it('qz_request: sends the agreed arguments, passes answers through, reads every rejection', async () => {
    const c = command('qz_request');
    expect(c.args.length).toBeGreaterThan(0);
    for (const args of c.args) {
      const shell = fakeShell(() => ({ type: 'ack' }));
      await new TauriTransport(shell.invoke, shell.listen).request(args['request'] as Request);
      expect(shell.calls).toEqual([{ cmd: 'qz_request', args }]);
    }
    for (const answer of c.returns) {
      const shell = fakeShell(() => answer);
      expect(await new TauriTransport(shell.invoke, shell.listen).request({ type: 'ping' })).toEqual(answer);
    }
    const shellCodes = new Set<string>();
    for (const raw of c.rejects) {
      const shell = fakeShell(() => {
        throw raw;
      });
      const e = await new TauriTransport(shell.invoke, shell.listen).request({ type: 'ping' }).catch((x: unknown) => x);
      const failure = toBackendError(e).failure;
      const r = raw as { source: string; code?: string; error?: unknown };
      if (r.source === 'service') {
        expect(failure).toEqual({ source: 'service', code: (r.error as { code: string }).code, info: r.error });
      } else {
        expect(failure).toEqual({ source: 'shell', code: r.code });
        shellCodes.add(r.code!);
      }
    }
    // Every shell error code, both ways.
    expect(shellCodes).toEqual(new Set(SHELL_CODES));
    // A service error with and without its detail.
    expect(new Set(c.rejects.filter((r) => (r as { source: string }).source === 'service').map((r) => (r as { error: { detail: unknown } }).error.detail === null))).toEqual(
      new Set([true, false]),
    );
  });

  it('qz_link: every state, with and without a service version, reads back unchanged', async () => {
    const c = command('qz_link');
    expect(c.args).toEqual([]);
    for (const answer of c.returns) {
      const shell = fakeShell(() => answer);
      const t = new TauriTransport(shell.invoke, shell.listen);
      expect(await t.getLink()).toEqual(answer);
      expect(shell.calls).toEqual([{ cmd: 'qz_link' }]);
    }
    expect(valuesOf(c.returns, 'state')).toEqual(new Set(LINK_STATES));
    expect(new Set(c.returns.map((r) => (r as { service_version: unknown }).service_version === null))).toEqual(new Set([true, false]));
  });

  it('qz_retry_link: takes nothing and answers nothing', async () => {
    const c = command('qz_retry_link');
    expect(c.args).toEqual([]);
    expect(c.returns).toEqual([null]);
    const shell = fakeShell(() => null);
    await new TauriTransport(shell.invoke, shell.listen).retryLink();
    expect(shell.calls).toEqual([{ cmd: 'qz_retry_link' }]);
  });

  it('qz_shell_info: both values of legacy_running read back unchanged', async () => {
    const c = command('qz_shell_info');
    expect(c.args).toEqual([]);
    for (const answer of c.returns) {
      expect(toShellInfo(answer)).toEqual(answer);
      const shell = fakeShell(() => answer);
      expect(await new TauriTransport(shell.invoke, shell.listen).shellInfo()).toEqual(answer);
    }
    expect(valuesOf(c.returns, 'legacy_running')).toEqual(new Set([true, false]));
    expect(valuesOf(c.returns, 'other_account')).toEqual(new Set([true, false]));
    expect(valuesOf(c.returns, 'window_visible')).toEqual(new Set([true, false]));
  });

  it('qz_service_probe: every sample reads back unchanged, start_failure included', async () => {
    const c = command('qz_service_probe');
    expect(c.args).toEqual([]);
    for (const answer of c.returns) {
      const shell = fakeShell(() => answer);
      expect(await new TauriTransport(shell.invoke, shell.listen).serviceProbe()).toEqual(answer);
    }
    expect(valuesOf(c.returns, 'start_failure')).toEqual(new Set([undefined, 'core_missing', 'core_mismatch', 'install_dir_unsafe', 'data_dir_unusable', 'data_unreadable', 'other']));
  });

  it('qz_get_autostart / qz_set_autostart: this account\'s entry, { enabled }, and the shell\'s refusal', async () => {
    const get = command('qz_get_autostart');
    expect(get.args).toEqual([]);
    for (const answer of get.returns) {
      const shell = fakeShell(() => answer);
      expect(await new TauriTransport(shell.invoke, shell.listen).launchAtLogin()).toBe(answer);
      expect(shell.calls).toEqual([{ cmd: 'qz_get_autostart' }]);
    }
    const set = command('qz_set_autostart');
    for (const args of set.args) {
      const shell = fakeShell(() => (args as { enabled: boolean }).enabled);
      expect(await new TauriTransport(shell.invoke, shell.listen).setLaunchAtLogin((args as { enabled: boolean }).enabled)).toBe((args as { enabled: boolean }).enabled);
      expect(shell.calls).toEqual([{ cmd: 'qz_set_autostart', args }]);
    }
    for (const r of set.rejects) {
      const shell = fakeShell();
      const invoke: InvokeFn = async () => {
        throw r;
      };
      const e = await new TauriTransport(invoke, shell.listen).setLaunchAtLogin(true).catch((x: unknown) => x);
      expect(e).toEqual(toBackendError(r));
    }
  });

  it('toast_current: every level and both forms of every nullable field read back unchanged', async () => {
    const c = command('toast_current');
    expect(c.args).toEqual([]);
    for (const answer of c.returns) {
      const shell = fakeShell(() => answer);
      expect(await shellToastSource(shell.invoke, shell.listen).current()).toEqual(answer);
      expect(shell.calls).toEqual([{ cmd: 'toast_current' }]);
      if (answer !== null) expect(toShellToast(answer)).not.toBeNull();
    }
    const bubbles = c.returns.filter((r) => r !== null);
    expect(c.returns).toContain(null);
    expect(valuesOf(bubbles, 'level')).toEqual(new Set(TOAST_LEVELS));
    for (const key of ['at', 'primary', 'secondary', 'auto_hide_ms']) {
      expect(new Set(bubbles.map((b) => (b as Record<string, unknown>)[key] === null)), key).toEqual(new Set([true, false]));
    }
    for (const b of bubbles) {
      const t = toShellToast(b)!;
      const view = presentShellToast(t);
      expect(view.tone).toBe(t.level);
      expect(view.sticky).toBe(t.auto_hide_ms === null);
    }
  });

  it('toast_action: sends { id, button } for every button the shell accepts', async () => {
    const c = command('toast_action');
    expect(c.args.map((a) => a['button'])).toEqual([...TOAST_BUTTONS]);
    for (const args of c.args) {
      const shell = fakeShell();
      await shellToastSource(shell.invoke, shell.listen).act(args['id'] as number, args['button'] as ToastButton);
      expect(shell.calls).toEqual([{ cmd: 'toast_action', args }]);
    }
    for (const args of c.refused_args) expect(TOAST_BUTTONS).not.toContain(args['button']);
    expect(c.returns).toEqual([null]);
    for (const raw of c.rejects) {
      const shell = fakeShell(() => {
        throw raw;
      });
      await expect(shellToastSource(shell.invoke, shell.listen).act(1, 'dismiss')).rejects.toEqual(raw);
      expect(toBackendError(raw).failure.source).toBe('shell');
    }
  });

  it('only the shell sends prepare_quit', () => {
    expect(command('qz_request').refused_args).toContainEqual({ request: { type: 'prepare_quit' } });
  });
});

describe('events', () => {
  it('qz:event: protocol events arrive unchanged', async () => {
    const e = event('qz:event');
    const shell = fakeShell();
    const seen: Event[] = [];
    new TauriTransport(shell.invoke, shell.listen).onEvent((x) => seen.push(x));
    await tick();
    for (const p of e.payloads) shell.emit('qz:event', p);
    expect(seen).toEqual(e.payloads);
  });

  it('qz:link: every sample reads back unchanged', async () => {
    const e = event('qz:link');
    const shell = fakeShell();
    const seen: unknown[] = [];
    new TauriTransport(shell.invoke, shell.listen).onLink((x) => seen.push(x));
    await tick();
    for (const p of e.payloads) {
      expect(toLinkInfo(p)).toEqual(p);
      shell.emit('qz:link', p);
    }
    expect(seen).toEqual(e.payloads);
    expect(valuesOf(e.payloads, 'state')).toEqual(new Set(LINK_STATES));
  });

  it('qz:navigate: every page the shell asks for is a page of the main window', async () => {
    const e = event('qz:navigate');
    const shell = fakeShell();
    const pages: string[] = [];
    new TauriTransport(shell.invoke, shell.listen).onNavigate((p) => pages.push(p));
    await tick();
    for (const p of e.payloads) shell.emit('qz:navigate', p);
    expect(pages).toEqual(e.payloads.map((p) => (p as { page: string }).page));
    for (const page of pages) expect(isPage(page), page).toBe(true);
  });

  it('qz:window: both values arrive unchanged', async () => {
    const e = event('qz:window');
    const shell = fakeShell();
    const seen: boolean[] = [];
    new TauriTransport(shell.invoke, shell.listen).onWindow((v) => seen.push(v));
    await tick();
    for (const p of e.payloads) shell.emit('qz:window', p);
    expect(seen).toEqual(e.payloads.map((p) => (p as { visible: boolean }).visible));
    expect(new Set(seen)).toEqual(new Set([true, false]));
  });

  it('qz:toast: every sample reaches the bubble unchanged', async () => {
    const e = event('qz:toast');
    const shell = fakeShell();
    const seen: unknown[] = [];
    shellToastSource(shell.invoke, shell.listen).onToast((t) => seen.push(t));
    await tick();
    for (const p of e.payloads) shell.emit('qz:toast', p);
    expect(seen).toEqual(e.payloads);
    expect(valuesOf(e.payloads, 'level')).toEqual(new Set(TOAST_LEVELS));
  });

  it('qz:download: saved, failed and nameless refusals read back unchanged', async () => {
    const e = event('qz:download');
    const shell = fakeShell();
    const seen: unknown[] = [];
    new TauriTransport(shell.invoke, shell.listen).onDownload((r) => seen.push(r));
    await tick();
    for (const p of e.payloads) {
      expect(toDownloadResult(p)).toEqual(p);
      shell.emit('qz:download', p);
    }
    expect(seen).toEqual(e.payloads);
    expect(valuesOf(e.payloads, 'ok')).toEqual(new Set([true, false]));
    expect(valuesOf(e.payloads, 'file_name')).toContain('');
  });
});
