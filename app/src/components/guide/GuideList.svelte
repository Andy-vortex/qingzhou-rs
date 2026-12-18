<script lang="ts">
  import type { GuideList } from '../../lib/present/guide';
  import InlineText from './InlineText.svelte';
  import Self from './GuideList.svelte';

  let { list, nested = false }: { list: GuideList; nested?: boolean } = $props();
</script>

{#if list.ordered}
  <ol class="list ordered t3" class:nested>
    {#each list.items as item, i (i)}
      <li><InlineText inline={item.inline} />{#if item.children}<Self list={item.children} nested />{/if}</li>
    {/each}
  </ol>
{:else}
  <ul class="list t3" class:nested>
    {#each list.items as item, i (i)}
      <li><InlineText inline={item.inline} />{#if item.children}<Self list={item.children} nested />{/if}</li>
    {/each}
  </ul>
{/if}

<style>
  .list {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    padding-left: var(--space-5);
    list-style: disc;
  }
  .ordered {
    list-style: decimal;
  }
  .nested {
    margin-top: var(--space-1);
    list-style: circle;
  }
  .ordered.nested {
    list-style: lower-alpha;
  }
</style>
