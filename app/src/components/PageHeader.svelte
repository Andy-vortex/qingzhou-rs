<script lang="ts">
  import type { Snippet } from 'svelte';

  interface Props {
    title: string;
    /** Element id for aria-labelledby. */
    id: string;
    actions?: Snippet;
    lead?: Snippet;
    /** Small status right after the title (e.g. a tag). */
    badge?: Snippet;
  }

  let { title, id, actions, lead, badge }: Props = $props();
</script>

<header class="page-header">
  {#if lead}{@render lead()}{/if}
  <div class="title">
    <h1 class="t1 truncate" {id}>{title}</h1>
    {#if badge}{@render badge()}{/if}
  </div>
  {#if actions}<div class="actions">{@render actions()}</div>{/if}
</header>

<style>
  .page-header {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-height: var(--control-h-hero);
    padding: var(--space-4) var(--pad-page) var(--space-2);
    flex: none;
  }
  .title {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    flex: 1;
    min-width: 0;
  }
  .actions {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    flex: none;
  }
  @container window (width < 860px) {
    .page-header {
      padding: var(--space-3) var(--space-4) var(--space-2);
    }
  }
</style>
