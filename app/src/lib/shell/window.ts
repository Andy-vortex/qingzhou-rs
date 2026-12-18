/**
 * Window controls for the custom title bar. Inside the shell they use the official window API
 * (permissions `core:window:allow-minimize`, `allow-toggle-maximize`, `allow-is-maximized`,
 * `allow-close`); in a plain browser they do nothing. Dragging uses `data-tauri-drag-region`.
 * Closing the window is handled by the shell (tray or quit, per the close-to-tray preference).
 */
import { isTauri } from '../backend/tauri';

export interface WindowControls {
  minimize(): Promise<void>;
  toggleMaximize(): Promise<void>;
  close(): Promise<void>;
  isMaximized(): Promise<boolean>;
}

async function current() {
  const { getCurrentWindow } = await import('@tauri-apps/api/window');
  return getCurrentWindow();
}

export const windowControls: WindowControls = {
  async minimize() {
    if (isTauri()) await (await current()).minimize();
  },
  async toggleMaximize() {
    if (isTauri()) await (await current()).toggleMaximize();
  },
  async close() {
    if (isTauri()) await (await current()).close();
  },
  async isMaximized() {
    return isTauri() ? (await current()).isMaximized() : false;
  },
};
