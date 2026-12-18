/**
 * Diagnostics package: the service prepares it in its own storage, the interface reads it back in
 * chunks, checks size and SHA-256, then hands it to the user.
 *
 * Saving is one replaceable step (`saveDiagnosticsFile`): today a browser download (Blob +
 * a[download]); inside the shell the download goes to the user's Downloads folder and the shell
 * reports the result with `qz:download`. If the shell later offers a save command instead, only
 * that function changes.
 */
import type { DiagnosticsExport } from '@proto';
import { MAX_DIAGNOSTICS_CHUNK_BYTES } from '@proto';
import type { Backend } from './backend';
import type { DownloadResult, Unsubscribe } from './backend/types';

export class DiagnosticsError extends Error {
  constructor(readonly reason: 'checksum' | 'size') {
    super(reason);
    this.name = 'DiagnosticsError';
  }
}

export function base64ToBytes(data: string): Uint8Array {
  const bin = atob(data);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', bytes as Uint8Array<ArrayBuffer>);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

export interface Downloaded {
  export: DiagnosticsExport;
  bytes: Uint8Array;
}

/** Prepares and reads back the whole package; rejects with `DiagnosticsError` on a mismatch. */
export async function downloadDiagnostics(backend: Backend, onProgress?: (fraction: number) => void): Promise<Downloaded> {
  return readExport(backend, await backend.exportDiagnostics(), onProgress);
}

/** Reads back one prepared file (diagnostics package or backup) in chunks and checks it. */
export async function readExport(backend: Backend, exp: DiagnosticsExport, onProgress?: (fraction: number) => void): Promise<Downloaded> {
  const out = new Uint8Array(exp.size_bytes);
  let offset = 0;
  onProgress?.(0);
  for (;;) {
    const chunk = await backend.readDiagnosticsChunk(exp.export_id, offset, MAX_DIAGNOSTICS_CHUNK_BYTES);
    if (chunk.offset !== offset) throw new DiagnosticsError('size');
    const part = base64ToBytes(chunk.data);
    if (offset + part.length > out.length) throw new DiagnosticsError('size');
    out.set(part, offset);
    offset += part.length;
    onProgress?.(exp.size_bytes ? offset / exp.size_bytes : 1);
    if (chunk.eof) break;
    if (part.length === 0) throw new DiagnosticsError('size');
  }
  if (offset !== exp.size_bytes) throw new DiagnosticsError('size');
  if ((await sha256Hex(out)) !== exp.sha256.toLowerCase()) throw new DiagnosticsError('checksum');
  return { export: exp, bytes: out };
}

/**
 * Hands the bytes to the browser's download under the name the service gave (no renaming, no
 * path; the shell only accepts names ending in .zip that pass the protocol's file-name rules).
 * Returns the cleanup that revokes the blob address; call it only once the download is reported
 * or given up on, because the download may not have started reading yet.
 */
export function saveWithBrowser(fileName: string, bytes: Uint8Array): () => void {
  const blob = new Blob([bytes as Uint8Array<ArrayBuffer>], { type: 'application/zip' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  a.rel = 'noopener';
  document.body.append(a);
  a.click();
  a.remove();
  return () => URL.revokeObjectURL(url);
}

export type SaveOutcome =
  /** The shell saved it into the Downloads folder (under the name it reports, maybe name-2.zip). */
  | { kind: 'saved'; fileName: string }
  /** The shell reported a failure, or refused the download. */
  | { kind: 'failed'; fileName: string }
  /** No report from the shell in time; the result is not known. */
  | { kind: 'unknown'; fileName: string }
  /** A plain browser took it; it shows its own download UI. */
  | { kind: 'browser'; fileName: string }
  /** Another download is still waiting for its report. */
  | { kind: 'busy'; fileName: string };

export interface SaveContext {
  inShell: boolean;
  onDownload: (listener: (result: DownloadResult) => void) => Unsubscribe;
  /** Starts the download and returns its cleanup; defaults to the browser download. */
  start?: (fileName: string, bytes: Uint8Array) => (() => void) | void;
  /** How long to wait for `qz:download` (and, in a plain browser, before revoking). */
  timeoutMs?: number;
}

export const SAVE_TIMEOUT_MS = 30_000;

let inFlight = false;

/**
 * The one step that hands the package over for saving. Inside the shell it waits for
 * `qz:download` (or the time-out); one download at a time. Replace this function if the shell
 * offers a save command instead.
 */
export function saveDiagnosticsFile(ctx: SaveContext, fileName: string, bytes: Uint8Array): Promise<SaveOutcome> {
  if (inFlight) return Promise.resolve({ kind: 'busy', fileName });
  const start = ctx.start ?? saveWithBrowser;
  const timeout = ctx.timeoutMs ?? SAVE_TIMEOUT_MS;
  if (!ctx.inShell) {
    const cleanup = start(fileName, bytes);
    if (cleanup) setTimeout(cleanup, timeout);
    return Promise.resolve({ kind: 'browser', fileName });
  }
  inFlight = true;
  return new Promise<SaveOutcome>((resolve) => {
    let done = false;
    let cleanup: (() => void) | void = undefined;
    const finish = (outcome: SaveOutcome) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      off();
      cleanup?.();
      inFlight = false;
      resolve(outcome);
    };
    // Subscribe first so a fast report is not missed. The event's name wins (the shell may
    // have renamed a duplicate).
    const off = ctx.onDownload((r) => finish({ kind: r.ok ? 'saved' : 'failed', fileName: r.file_name || fileName }));
    const timer = setTimeout(() => finish({ kind: 'unknown', fileName }), timeout);
    cleanup = start(fileName, bytes);
    // A report that arrived during start() already finished; release the blob now.
    if (done) cleanup?.();
  });
}
