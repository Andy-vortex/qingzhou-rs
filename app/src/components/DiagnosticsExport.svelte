<script lang="ts">
  import type { Snippet } from 'svelte';
  import Button from './Button.svelte';
  import InlineConfirm from './InlineConfirm.svelte';
  import { app } from '../lib/state/app.svelte';
  import { copy } from '../lib/copy';

  /*
   * The diagnostics export, the same everywhere it appears: the button, then the same inline
   * confirmation with the same text, then the export. `lead` is what sits left of the button.
   */
  interface Props {
    id: string;
    lead?: Snippet;
  }
  let { id, lead }: Props = $props();

  let confirming = $state(false);
  const d = copy.diagnostics;
  const busy = $derived(app.exporting !== null || app.saving);

  function confirm() {
    confirming = false;
    void app.exportDiagnostics();
  }
</script>

<div class="diag">
  {#if confirming}
    <InlineConfirm {id} text={d.confirmText} confirmLabel={d.confirm} onconfirm={confirm} oncancel={() => (confirming = false)} />
  {:else}
    {#if lead}<div class="lead">{@render lead()}</div>{/if}
    <Button variant="glass" {busy} onclick={() => (confirming = true)}>
      {app.saving ? d.saving : app.exporting !== null ? d.downloading(Math.round(app.exporting * 100)) : d.export}
    </Button>
  {/if}
</div>

<style>
  .diag {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    flex: 1;
    min-width: 0;
  }
  .lead {
    flex: 1;
    min-width: 0;
  }
</style>
