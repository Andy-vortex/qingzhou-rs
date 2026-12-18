/**
 * "Start Qingzhou at sign-in", read and written in one place. The shell keeps it per Windows
 * account (qz_get_autostart / qz_set_autostart), so it is that account's own entry and guests may
 * change theirs. The service's own start preference is no longer read or written here.
 */
import { app } from './app.svelte';
import { errorText } from '../present/errors';

class Autostart {
  /** The entry as last read back from the shell; null until read. */
  own = $state<boolean | null>(null);
  busy = $state(false);
  /** The shell's sentence when the last change failed; cleared by the next change. */
  error = $state<string | null>(null);

  /** What the switch shows: always the value read back, never the one asked for. */
  get on(): boolean {
    return this.own ?? false;
  }

  /**
   * Opened as another administrator account: the entry here is not the user's own, so it can
   * neither be changed nor shown (on or off would describe that other account).
   */
  get locked(): boolean {
    return app.otherAccount;
  }

  async load(): Promise<void> {
    const b = app.backend;
    if (!b) return;
    try {
      this.own = await b.launchAtLogin();
    } catch {
      this.own = null;
    }
  }

  async set(on: boolean): Promise<void> {
    const b = app.backend;
    if (!b || this.busy || this.locked) return;
    const was = this.own;
    this.own = on;
    this.busy = true;
    this.error = null;
    try {
      // The shell answers the state it reads back after writing; that is what shows.
      this.own = await b.setLaunchAtLogin(on);
    } catch (e) {
      // Back to where it was, with the shell's own sentence under the switch.
      this.own = was;
      this.error = errorText(e);
    } finally {
      this.busy = false;
    }
  }
}

export const autostart = new Autostart();
