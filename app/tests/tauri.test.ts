/**
 * The shell contract (A–D) with fake `invoke` / `listen`.
 */
import { describe, expect, it } from 'vitest';
import type { Event, StatusSnapshot } from '@proto';
import { TauriTransport, toLinkInfo, toShellInfo, type InvokeFn, type ListenFn } from '../src/lib/backend/tauri';
import { Backend, BackendError, preferencesPatch } from '../src/lib/backend/backend';
import { shellToastSource } from '../src/lib/shell/toast';
import { idleStatus } from '../src/lib/backend/mock-data';
import { errorText, isLinkError, isTimeout } from '../src/lib/present/errors';

type Handler = (e: { payload: unknown }) => void;

function fakeShell(answer: (cmd: string, args?: Record<string, unknown>) => unknown) {
  const calls: Array<{ cmd: string; args?: Record<string, unknown> }> = [];
  const handlers = new Map<string, Set<Handler>>();
  const invoke: InvokeFn = async (cmd, args) => {
    calls.push(args === undefined ? { cmd } : { cmd, args });
    return answer(cmd, args);
  };
  const listen = (async (event: string, handler: Handler) => {
    const set = handlers.get(event) ?? new Set<Handler>();
    set.add(handler);
    handlers.set(event, set);
    return () => set.delete(handler);
  }) as unknown as ListenFn;
  const emit = (event: string, payload: unknown) => handlers.get(event)?.forEach((h) => h({ payload }));
  return { invoke, listen, calls, emit, handlers };
}

const tick = () => new Promise((r) => setTimeout(r, 0));

describe('A: qz_request', () => {
  it('sends the protocol request as { request } and returns the protocol response', async () => {
    const status: StatusSnapshot = idleStatus('l-1', 1);
    const shell = fakeShell(() => ({ type: 'status', snapshot: status }));
    const b = new Backend(new TauriTransport(shell.invoke, shell.listen));
    expect(await b.getStatus()).toEqual(status);
    expect(shell.calls).toEqual([{ cmd: 'qz_request', args: { request: { type: 'get_status' } } }]);
  });

  it('flattens struct requests the way the protocol tags them', async () => {
    const shell = fakeShell((_cmd, args) => {
      const req = (args as { request: { type: string } }).request;
      return req.type === 'set_preferences' ? { type: 'preferences', preferences: { revision: 2, preferences: {}, troubleshoot_until: null } } : { type: 'ack' };
    });
    const b = new Backend(new TauriTransport(shell.invoke, shell.listen));
    await b.setPreferences(preferencesPatch({ theme: 'dark' }, 1));
    await b.confirmImport({ preview_id: 'p', accept: [0], allow_insecure: [], group_name: null }).catch(() => undefined);
    expect(shell.calls[0]?.args).toEqual({
      request: {
        type: 'set_preferences',
        base_revision: 1,
        theme: 'dark',
        close_to_tray: null,
        launch_at_login: null,
        connect_on_launch: null,
        switch_mode: null,
        hide_after_connect: null,
        troubleshoot: null,
      },
    });
    expect(shell.calls[1]?.args).toEqual({ request: { type: 'confirm_import', preview_id: 'p', accept: [0], allow_insecure: [], group_name: null } });
  });

  it('rejects with the service error body as it was sent', async () => {
    const shell = fakeShell(() => {
      throw { source: 'service', error: { code: 'conflict', message: '服务的话', detail: null } };
    });
    const b = new Backend(new TauriTransport(shell.invoke, shell.listen));
    const e = await b.verifyNow().catch((x: unknown) => x);
    expect(e).toBeInstanceOf(BackendError);
    expect((e as BackendError).failure).toEqual({ source: 'service', code: 'conflict', info: { code: 'conflict', message: '服务的话', detail: null } });
    expect(errorText(e)).toBe('刚在别处被改过，已换成最新的，请再改一次。');
  });

  it('turns the four shell errors into their own handling', async () => {
    for (const code of ['service_unavailable', 'incompatible_service', 'timeout', 'invalid_request'] as const) {
      const shell = fakeShell(() => {
        throw { source: 'shell', code };
      });
      const e = await new Backend(new TauriTransport(shell.invoke, shell.listen)).connect().catch((x: unknown) => x);
      expect((e as BackendError).failure).toEqual({ source: 'shell', code });
      expect(errorText(e)).not.toBe('');
    }
    const unavailable = new BackendError({ source: 'shell', code: 'service_unavailable' });
    expect(isLinkError(unavailable)).toBe('unavailable');
    expect(isLinkError(new BackendError({ source: 'shell', code: 'incompatible_service' }))).toBe('incompatible');
    expect(isTimeout(new BackendError({ source: 'shell', code: 'timeout' }))).toBe(true);
  });

  it('treats unexpected rejections and answers of the wrong type as bad responses', async () => {
    const weird = fakeShell(() => {
      throw 'boom';
    });
    expect(((await new Backend(new TauriTransport(weird.invoke, weird.listen)).connect().catch((x: unknown) => x)) as BackendError).failure).toEqual({
      source: 'client',
      code: 'bad_response',
    });
    const wrong = fakeShell(() => ({ type: 'pong' }));
    await expect(new Backend(new TauriTransport(wrong.invoke, wrong.listen)).listLines()).rejects.toMatchObject({
      failure: { source: 'client', code: 'bad_response' },
    });
  });
});

describe('B: qz:event', () => {
  it('passes protocol events through and can stop listening', async () => {
    const shell = fakeShell(() => null);
    const t = new TauriTransport(shell.invoke, shell.listen);
    const seen: Event[] = [];
    const off = t.onEvent((e) => seen.push(e));
    await tick();
    const event: Event = { type: 'core_log', lines: [] };
    shell.emit('qz:event', event);
    shell.emit('qz:event', 'not an event');
    expect(seen).toEqual([event]);
    off();
    shell.emit('qz:event', event);
    expect(seen).toHaveLength(1);
  });

  it('unsubscribes even when stopped before the listener was registered', async () => {
    const shell = fakeShell(() => null);
    const off = new TauriTransport(shell.invoke, shell.listen).onEvent(() => undefined);
    off();
    await tick();
    expect(shell.handlers.get('qz:event')?.size ?? 0).toBe(0);
  });
});

describe('C: link', () => {
  it('reads qz_link, follows qz:link and retries with qz_retry_link', async () => {
    const shell = fakeShell((cmd) => (cmd === 'qz_link' ? { state: 'ready', service_version: '0.1.0', access: { level: 'full', managed: true, shared_control: false } } : null));
    const t = new TauriTransport(shell.invoke, shell.listen);
    expect(await t.getLink()).toEqual({ state: 'ready', service_version: '0.1.0', access: { level: 'full', managed: true, shared_control: false } });
    const states: string[] = [];
    t.onLink((l) => states.push(l.state));
    await tick();
    shell.emit('qz:link', { state: 'unavailable', service_version: null, access: null });
    shell.emit('qz:link', { state: 'ready', service_version: '0.1.0', access: { level: 'full', managed: true, shared_control: false } });
    expect(states).toEqual(['unavailable', 'ready']);
    await t.retryLink();
    expect(shell.calls.at(-1)).toEqual({ cmd: 'qz_retry_link' });
  });

  it('reads anything unexpected as unavailable', () => {
    expect(toLinkInfo({ state: 'odd' })).toEqual({ state: 'unavailable', service_version: null, access: null });
    expect(toLinkInfo(null)).toEqual({ state: 'unavailable', service_version: null, access: null });
    expect(toLinkInfo({ state: 'incompatible', service_version: '9.0.0' })).toEqual({ state: 'incompatible', service_version: '9.0.0', access: null });
    // Ready without a readable access is not usable.
    expect(toLinkInfo({ state: 'ready', service_version: '9.0.0', access: { level: 'boss' } })).toEqual({ state: 'unavailable', service_version: null, access: null });
  });
});

describe('D: shell-owned commands', () => {
  it('reads qz_shell_info and follows qz:navigate', async () => {
    const shell = fakeShell((cmd) => (cmd === 'qz_shell_info' ? { shell_version: '0.2.0' } : null));
    const t = new TauriTransport(shell.invoke, shell.listen);
    expect(await t.shellInfo()).toEqual({ shell_version: '0.2.0', legacy_running: false, elevated: false, other_account: false, window_visible: true });
    const pages: string[] = [];
    t.onNavigate((p) => pages.push(p));
    await tick();
    shell.emit('qz:navigate', { page: 'activity' });
    expect(pages).toEqual(['activity']);
  });

  it('reads window_visible (true unless exactly false) and follows qz:window, ignoring other shapes', async () => {
    expect(toShellInfo({ shell_version: '1', window_visible: false })?.window_visible).toBe(false);
    expect(toShellInfo({ shell_version: '1', window_visible: 'no' })?.window_visible).toBe(true);
    const shell = fakeShell(() => null);
    const seen: boolean[] = [];
    new TauriTransport(shell.invoke, shell.listen).onWindow((v) => seen.push(v));
    await tick();
    for (const p of [{ visible: false }, null, { visible: 'false' }, {}, { visible: true }]) shell.emit('qz:window', p);
    expect(seen).toEqual([false, true]);
  });

  it('uses toast_current and toast_action for the bubble', async () => {
    const shell = fakeShell((cmd) =>
      cmd === 'toast_current'
        ? { id: 7, level: 'danger', title: 't', message: 'm', at: null, primary: '打开', secondary: null, auto_hide_ms: null, pending: 0 }
        : null,
    );
    const src = shellToastSource(shell.invoke, shell.listen);
    expect((await src.current())?.id).toBe(7);
    await src.act(7, 'primary');
    expect(shell.calls.at(-1)).toEqual({ cmd: 'toast_action', args: { id: 7, button: 'primary' } });
  });
});
