<script lang="ts">
  import type { ServiceProbe } from '../lib/backend/types';
  import StatusRing from '../components/StatusRing.svelte';
  import Button from '../components/Button.svelte';
  import { app } from '../lib/state/app.svelte';
  import { copy } from '../lib/copy';
  import { serviceStateView } from '../lib/present/errors';

  /*
   * The window when the background service cannot be used: the same parts as the home status
   * area (ring, title, what to do, one main button) plus the user guide, which needs no service.
   */
  let { kind, probe }: { kind: 'unavailable' | 'incompatible'; probe: ServiceProbe | null } = $props();
  const view = $derived(serviceStateView(kind, probe));
  let retrying = $state(false);

  async function retry() {
    retrying = true;
    try {
      await app.retryLink();
    } finally {
      retrying = false;
    }
  }
</script>

<div class="scroll body">
  <section class="hero frosted" role="alert" aria-labelledby="service-state-title" data-state={view.key}>
    <StatusRing mode={view.working ? 'spin' : 'idle'} tone={view.working ? 'working' : 'warn'} fraction={0.25} countdown={null} icon={view.working ? 'power' : 'alert'} />
    <div class="main">
      <h1 class="t1" id="service-state-title">{view.title}</h1>
      <p class="t3 muted">{view.message}</p>
      <div class="actions">
        <Button variant="primary" size="hero" busy={retrying} onclick={retry}>{copy.link.retry}</Button>
        <Button variant="text" onclick={() => (app.guideOpen = true)}>{copy.guide.open}</Button>
      </div>
    </div>
  </section>
</div>

<style>
  .body {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    padding: var(--space-4) var(--pad-page) var(--space-6);
  }
  .hero {
    display: flex;
    align-items: center;
    gap: var(--space-6);
    padding: var(--space-6);
  }
  .main {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    min-width: 0;
    max-width: var(--reading-max-w);
  }
  .muted {
    color: var(--ink-2);
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
    margin-top: var(--space-2);
  }
  @container window (width < 860px) {
    .body {
      padding: var(--space-3) var(--space-4) var(--space-4);
    }
    .hero {
      gap: var(--space-4);
      padding: var(--space-4);
    }
  }
</style>
