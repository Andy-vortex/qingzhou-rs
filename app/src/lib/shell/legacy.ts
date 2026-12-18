/**
 * "An older Qingzhou is still running" check, from `qz_shell_info.legacy_running`.
 *
 * Asked at start-up, again whenever the window becomes visible or gains focus (at most once
 * every 5 seconds), and on demand from the notice's "check again" button. It only informs:
 * the service itself checks before connecting and gives its own reason.
 */
import type { ShellInfo } from '../backend/types';

export const LEGACY_CHECK_GAP_MS = 5_000;

export interface LegacyChecker {
  /** Queries the shell unless the last query was less than the gap ago; `force` skips the gap. */
  check(force?: boolean): Promise<void>;
}

export function legacyChecker(
  fetch: () => Promise<ShellInfo | null>,
  apply: (info: ShellInfo | null) => void,
  now: () => number = () => Date.now(),
  gapMs = LEGACY_CHECK_GAP_MS,
): LegacyChecker {
  let last = -Infinity;
  let running: Promise<void> | null = null;
  return {
    async check(force = false) {
      if (running) return running;
      if (!force && now() - last < gapMs) return;
      last = now();
      running = fetch()
        .then(apply, () => undefined)
        .finally(() => {
          running = null;
        });
      return running;
    },
  };
}
