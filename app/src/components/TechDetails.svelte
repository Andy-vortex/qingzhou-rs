<script lang="ts">
  import Icon from './Icon.svelte';
  import { copy } from '../lib/copy';
  import { press } from '../lib/ui/press';
  import { collapse } from '../lib/ui/motion';

  /*
   * Raw technical words that came with an error (sanitized, often English): folded away by
   * default, monospace, selectable, wrapping, scrolling past a fixed height.
   */
  let { id, detail }: { id: string; detail: string } = $props();
  let open = $state(false);
</script>

<div class="details">
  <button type="button" class="toggle hoverable" aria-expanded={open} aria-controls={id} onclick={() => (open = !open)} {@attach press}>
    <span class="chev" class:open><Icon name="chevronRight" size={16} /></span>
    <span class="t4">{copy.status.detailsToggle}</span>
  </button>
  {#if open}
    <div class="expand" out:collapse>
      <pre class="t4 text" {id}>{detail}</pre>
    </div>
  {/if}
</div>

<style>
  .details {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-1);
    min-width: 0;
    max-width: 100%;
  }
  .toggle {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
    margin-left: calc(var(--space-2) * -1);
    padding: 0 var(--space-2);
    min-height: var(--tag-h);
    border: 0;
    border-radius: var(--radius-control);
    background: transparent;
    color: var(--ink-2);
  }
  .chev {
    display: flex;
    transition: transform var(--dur-mid) var(--ease-out);
  }
  .chev.open {
    transform: rotate(90deg);
  }
  .text {
    margin: 0;
    max-height: var(--detail-max-h);
    overflow: auto;
    padding: var(--space-2) var(--space-3);
    border-radius: var(--radius-control);
    background: var(--hover);
    font-family: var(--font-mono);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    user-select: text;
    cursor: text;
  }
</style>
