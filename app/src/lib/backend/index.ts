import { Backend } from './backend';
import { createTauriTransport, isTauri } from './tauri';
import type { ScenarioId } from './scenario-ids';

export { Backend, BackendError, preferencesPatch } from './backend';

export interface BackendChoice {
  backend: Backend;
  /** Present only when running on the mock: lets the state panel jump between scenarios. */
  loadScenario: ((id: ScenarioId) => void) | null;
  inShell: boolean;
}

/**
 * Inside the Tauri window the shell transport is used. In a plain browser (development, previews,
 * screenshots) the mock is loaded on demand, so it stays out of the code path the shell runs.
 */
export async function createBackend(options: { scenario?: ScenarioId; freeze?: boolean } = {}): Promise<BackendChoice> {
  if (isTauri()) return { backend: new Backend(await createTauriTransport()), loadScenario: null, inShell: true };
  const { MockTransport } = await import('./mock');
  const mock = new MockTransport(options);
  return { backend: new Backend(mock), loadScenario: (id) => mock.loadScenario(id), inShell: false };
}
