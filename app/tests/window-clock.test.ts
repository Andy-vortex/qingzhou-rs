/**
 * The once-a-second display clock pauses while the shell keeps the main window hidden in the
 * tray, and comes back up to date at once when the window is shown again. Without any signal it
 * runs as before.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { WINDOW_RECHECK_MS, app } from '../src/lib/state/app.svelte';
import { MockTransport } from '../src/lib/backend/mock';
import { Backend } from '../src/lib/backend/backend';

import type { ScenarioId } from '../src/lib/backend/scenario-ids';

/** Lets pending promises and zero-delay timers run (timeouts are faked in this file). */
const settle = () => vi.advanceTimersByTimeAsync(0);
let transport: MockTransport | null = null;

/** A stand-in for the page's `window` and `document`, so focus and visibility can be sent. */
function fakePage() {
  const win = new EventTarget();
  const doc = Object.assign(new EventTarget(), { visibilityState: 'visible' as DocumentVisibilityState });
  vi.stubGlobal('window', win);
  vi.stubGlobal('document', doc);
  return {
    focus: () => win.dispatchEvent(new Event('focus')),
    visibility: (state: DocumentVisibilityState) => {
      doc.visibilityState = state;
      doc.dispatchEvent(new Event('visibilitychange'));
    },
  };
}

interface StartOptions {
  freeze?: boolean;
  hiddenAtStart?: boolean;
  scenario?: ScenarioId;
}

function begin(options: StartOptions = {}) {
  transport = new MockTransport({ scenario: options.scenario ?? 'connected', speed: 0, freeze: true });
  if (options.hiddenAtStart) transport.setWindowHidden(true);
  return app.start({ backend: new Backend(transport), loadScenario: null, inShell: false }, { freeze: !!options.freeze, page: 'home' });
}

async function startApp(options: StartOptions = {}) {
  await begin(options);
  await settle();
  return transport!;
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', 'setTimeout', 'clearTimeout', 'Date'] });
});

afterEach(() => {
  // The app is shared by the tests of this file: leave no clock behind.
  app.windowShown(false);
  transport?.dispose();
  transport = null;
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('display clock and the hidden main window', () => {
  it('runs while shown, as before', async () => {
    await startApp();
    expect(app.clockRunning).toBe(true);
    const before = app.now;
    vi.advanceTimersByTime(3000);
    expect(app.now).toBe(before + 3000);
  });

  it('stops when the shell hides the window, and catches up at once when it is shown', async () => {
    const t = await startApp();
    t.showWindow(false);
    expect(app.clockRunning).toBe(false);
    const hiddenAt = app.now;
    vi.advanceTimersByTime(60_000);
    expect(app.now).toBe(hiddenAt);
    t.showWindow(true);
    expect(app.now).toBe(Date.now());
    expect(app.clockRunning).toBe(true);
    const shownAt = app.now;
    vi.advanceTimersByTime(2000);
    expect(app.now).toBe(shownAt + 2000);
  });

  it('never stacks clocks over repeated hiding and showing', async () => {
    const t = await startApp();
    const base = vi.getTimerCount();
    for (let i = 0; i < 5; i += 1) {
      t.showWindow(false);
      t.showWindow(true);
      t.showWindow(true);
    }
    expect(vi.getTimerCount()).toBe(base);
    t.showWindow(false);
    t.showWindow(false);
    expect(vi.getTimerCount()).toBe(base - 1);
    t.showWindow(true);
    expect(vi.getTimerCount()).toBe(base);
  });

  it('starts paused when the shell says the window starts hidden, until it is shown', async () => {
    const t = await startApp({ hiddenAtStart: true });
    expect(app.clockRunning).toBe(false);
    t.showWindow(true);
    expect(app.clockRunning).toBe(true);
  });

  it('ignores a start-up "hidden" when the shell showed the window meanwhile', async () => {
    const started = begin({ hiddenAtStart: true });
    // The window is shown before the answer to the start-up question arrives.
    transport!.showWindow(true);
    await started;
    await settle();
    expect(app.clockRunning).toBe(true);
  });

  it('a show lost before the listener was registered, then a stale "hidden" answer: running again within the re-check', async () => {
    const started = begin({ hiddenAtStart: true });
    // The start-up question is out; the window is opened from the tray, but its qz:window is
    // lost and no focus arrives.
    transport!.setWindowHidden(false);
    await started;
    await settle();
    expect(app.clockRunning).toBe(false);
    await vi.advanceTimersByTimeAsync(WINDOW_RECHECK_MS);
    expect(app.clockRunning).toBe(true);
    expect(app.now).toBe(Date.now());
  });

  it('a focus before the start-up answer arrives makes a stale "hidden" answer count for nothing', async () => {
    const page = fakePage();
    const started = begin({ hiddenAtStart: true });
    page.focus();
    await started;
    await settle();
    expect(app.clockRunning).toBe(true);
  });

  it('really hidden: one re-check keeps it paused, and afterwards no timer is left', async () => {
    await startApp({ hiddenAtStart: true, scenario: 'idle' });
    expect(app.clockRunning).toBe(false);
    await vi.advanceTimersByTimeAsync(WINDOW_RECHECK_MS);
    expect(app.clockRunning).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(app.clockRunning).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('focus or the page turning visible restarts it; the page turning hidden stops it', async () => {
    const page = fakePage();
    const t = await startApp();
    t.showWindow(false);
    page.focus();
    expect(app.clockRunning).toBe(true);
    expect(app.now).toBe(Date.now());
    page.visibility('hidden');
    expect(app.clockRunning).toBe(false);
    vi.advanceTimersByTime(5000);
    page.visibility('visible');
    expect(app.now).toBe(Date.now());
    expect(app.clockRunning).toBe(true);
  });

  it('frozen stays frozen: hiding and showing neither start the clock nor move the time', async () => {
    const t = await startApp({ freeze: true });
    expect(app.clockRunning).toBe(false);
    const frozenAt = app.now;
    t.showWindow(false);
    t.showWindow(true);
    vi.advanceTimersByTime(5000);
    expect(app.clockRunning).toBe(false);
    expect(app.now).toBe(frozenAt);
    // Unfreezing while hidden waits for the window to come back.
    t.showWindow(false);
    app.setFrozen(false);
    expect(app.clockRunning).toBe(false);
    t.showWindow(true);
    expect(app.clockRunning).toBe(true);
  });
});
