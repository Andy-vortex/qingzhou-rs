/**
 * Saving the diagnostics package (`qz:download`), the failure detail and the pending switch mode.
 */
import { describe, expect, it, vi } from 'vitest';
import { saveDiagnosticsFile, SAVE_TIMEOUT_MS } from '../src/lib/diagnostics';
import type { DownloadResult } from '../src/lib/backend/types';
import { TauriTransport, toDownloadResult, type InvokeFn, type ListenFn } from '../src/lib/backend/tauri';
import { buildScenario } from '../src/lib/backend/scenarios';
import { presentStatus, switchModePending } from '../src/lib/present/status';

function downloads() {
  const listeners = new Set<(r: DownloadResult) => void>();
  return {
    onDownload: (l: (r: DownloadResult) => void) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    emit: (r: DownloadResult) => listeners.forEach((l) => l(r)),
    count: () => listeners.size,
  };
}

const bytes = new Uint8Array([1, 2, 3]);

describe('saveDiagnosticsFile', () => {
  it('reports "saved" when the shell says ok, with the name it used', async () => {
    const d = downloads();
    const start = vi.fn(() => queueMicrotask(() => d.emit({ file_name: 'qz-diag.zip', ok: true })));
    const out = await saveDiagnosticsFile({ inShell: true, onDownload: d.onDownload, start }, 'qz-diag.zip', bytes);
    expect(out).toEqual({ kind: 'saved', fileName: 'qz-diag.zip' });
    expect(start).toHaveBeenCalledWith('qz-diag.zip', bytes);
    expect(d.count()).toBe(0);
  });

  it('reports "failed" when the shell says so', async () => {
    const d = downloads();
    const out = await saveDiagnosticsFile(
      { inShell: true, onDownload: d.onDownload, start: () => d.emit({ file_name: 'x.zip', ok: false }) },
      'x.zip',
      bytes,
    );
    expect(out.kind).toBe('failed');
  });

  it('gives an unknown result after the time-out instead of waiting forever', async () => {
    vi.useFakeTimers();
    const d = downloads();
    const pending = saveDiagnosticsFile({ inShell: true, onDownload: d.onDownload, start: () => undefined }, 'y.zip', bytes);
    await vi.advanceTimersByTimeAsync(SAVE_TIMEOUT_MS);
    await expect(pending).resolves.toEqual({ kind: 'unknown', fileName: 'y.zip' });
    expect(d.count()).toBe(0);
    vi.useRealTimers();
    expect(SAVE_TIMEOUT_MS).toBe(30_000);
  });

  it('uses the name from the event and revokes the blob only after the report', async () => {
    const d = downloads();
    const cleanup = vi.fn();
    let startedName = '';
    const pending = saveDiagnosticsFile(
      {
        inShell: true,
        onDownload: d.onDownload,
        start: (name) => {
          startedName = name;
          return cleanup;
        },
      },
      'qingzhou-diagnostics-20261216-1030.zip',
      bytes,
    );
    expect(startedName).toBe('qingzhou-diagnostics-20261216-1030.zip');
    expect(cleanup).not.toHaveBeenCalled();
    d.emit({ file_name: 'qingzhou-diagnostics-20261216-1030-2.zip', ok: true });
    await expect(pending).resolves.toEqual({ kind: 'saved', fileName: 'qingzhou-diagnostics-20261216-1030-2.zip' });
    expect(cleanup).toHaveBeenCalledOnce();
  });

  it('revokes after the time-out too, and allows one download at a time', async () => {
    vi.useFakeTimers();
    const d = downloads();
    const cleanup = vi.fn();
    const first = saveDiagnosticsFile({ inShell: true, onDownload: d.onDownload, start: () => cleanup }, 'a.zip', bytes);
    await expect(saveDiagnosticsFile({ inShell: true, onDownload: d.onDownload, start: () => cleanup }, 'b.zip', bytes)).resolves.toEqual({
      kind: 'busy',
      fileName: 'b.zip',
    });
    await vi.advanceTimersByTimeAsync(SAVE_TIMEOUT_MS - 1);
    expect(cleanup).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    await expect(first).resolves.toMatchObject({ kind: 'unknown' });
    expect(cleanup).toHaveBeenCalledOnce();
    vi.useRealTimers();
  });

  it('handles a report that arrives while the download is being started', async () => {
    const d = downloads();
    const cleanup = vi.fn();
    const out = await saveDiagnosticsFile(
      {
        inShell: true,
        onDownload: d.onDownload,
        start: () => {
          d.emit({ file_name: 'r.zip', ok: false });
          return cleanup;
        },
      },
      'r.zip',
      bytes,
    );
    expect(out.kind).toBe('failed');
    expect(cleanup).toHaveBeenCalledOnce();
  });

  it('in a plain browser just starts the download', async () => {
    const start = vi.fn();
    const out = await saveDiagnosticsFile({ inShell: false, onDownload: () => () => undefined, start }, 'z.zip', bytes);
    expect(out).toEqual({ kind: 'browser', fileName: 'z.zip' });
    expect(start).toHaveBeenCalledOnce();
  });
});

describe('qz:download from the shell', () => {
  it('passes only the agreed shape', async () => {
    const handlers = new Map<string, (e: { payload: unknown }) => void>();
    const listen = (async (event: string, h: (e: { payload: unknown }) => void) => {
      handlers.set(event, h);
      return () => handlers.delete(event);
    }) as unknown as ListenFn;
    const invoke: InvokeFn = async () => null;
    const seen: DownloadResult[] = [];
    new TauriTransport(invoke, listen).onDownload((r) => seen.push(r));
    await new Promise((r) => setTimeout(r, 0));
    handlers.get('qz:download')?.({ payload: { file_name: 'a.zip', ok: true } });
    handlers.get('qz:download')?.({ payload: { file_name: 1, ok: true } });
    expect(seen).toEqual([{ file_name: 'a.zip', ok: true }]);
    expect(toDownloadResult({ ok: false })).toBeNull();
  });
});

describe('failure detail and pending switch mode', () => {
  const NOW = Date.now();
  const view = (id: Parameters<typeof buildScenario>[0]) => {
    const s = buildScenario(id, NOW);
    return presentStatus(s.status, s.lines, NOW);
  };

  it('shows the technical detail only for failures that have one', () => {
    expect(view('failed-config').detail).toBe('route rule 3: unknown field');
    expect(view('failed').detail).toBeNull();
    expect(view('connected').detail).toBeNull();
  });

  it('flags a switch mode that applies at the next connection', () => {
    expect(switchModePending(buildScenario('switch-mode-pending', NOW).status)).toBe(true);
    expect(switchModePending(buildScenario('connected', NOW).status)).toBe(false);
    expect(switchModePending(buildScenario('idle', NOW).status)).toBe(false);
  });
});
