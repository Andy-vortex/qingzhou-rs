<script lang="ts">
  import type { Snippet } from 'svelte';

  interface Props {
    /** Group title (L2), placed 8px above the panel, outside it. */
    title?: string;
    /** Right side of the title row: a tag or a text button. */
    aside?: Snippet;
    /** Short description under the title, outside the panel. */
    hint?: string;
    /** Rows go edge to edge (the panel keeps its radius, rows handle their own padding). */
    flush?: boolean;
    id?: string;
    children: Snippet;
  }

  let { title, aside, hint, flush = false, id, children }: Props = $props();
  const headingId = $derived(id ? `${id}-title` : undefined);
</script>

<section class="group" aria-labelledby={title ? headingId : undefined}>
  {#if title || aside}
    <header class="head">
      {#if title}<h2 class="t2 truncate" id={headingId}>{title}</h2>{/if}
      {#if aside}<div class="aside">{@render aside()}</div>{/if}
    </header>
  {/if}
  {#if hint}<p class="t4 hint">{hint}</p>{/if}
  <div class="frosted panel" class:flush>
    {@render children()}
  </div>
</section>

<style>
  .group {
    position: relative;
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  /* Each frosted panel is its own stacking context; lift the group whose menu is open above its neighbours. */
  .group:has(:global([aria-expanded='true'])) {
    z-index: 2;
  }
  .head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    min-height: var(--control-h);
    margin-bottom: var(--gap-title);
  }
  .aside {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    flex: none;
  }
  .hint {
    margin-top: calc(var(--gap-title) * -1);
    margin-bottom: var(--gap-title);
    max-width: var(--hint-max-w);
  }
  .panel {
    padding: var(--pad-panel);
    min-width: 0;
  }
  .panel.flush {
    padding: var(--space-1) 0;
  }
  @container window (width < 860px) {
    .panel {
      padding: var(--space-3);
    }
  }
</style>
