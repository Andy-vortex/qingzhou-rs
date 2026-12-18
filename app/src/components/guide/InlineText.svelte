<script lang="ts">
  import type { Inline } from '../../lib/present/guide';
  /* Every piece is a text node: nothing in the guide can become markup. */
  let { inline }: { inline: Inline[] } = $props();
</script>

{#each inline as piece, i (i)}{#if piece.kind === 'strong'}<strong class="strong">{piece.text}</strong>{:else if piece.kind === 'code'}<code class="code">{piece.text}</code>{:else}{piece.text}{/if}{/each}

<style>
  .code {
    padding: 0 var(--space-1);
    border-radius: var(--radius-control);
    background: var(--hover);
    font-family: inherit;
    font-size: var(--fs-4);
    line-height: var(--lh-4);
  }
</style>
