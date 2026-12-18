<script lang="ts">
  import { onMount } from 'svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import Button from '../components/Button.svelte';
  import InlineText from '../components/guide/InlineText.svelte';
  import GuideList from '../components/guide/GuideList.svelte';
  import { app } from '../lib/state/app.svelte';
  import { copy } from '../lib/copy';
  import { guideContents, parseGuide, type Block } from '../lib/present/guide';
  import { press } from '../lib/ui/press';

  /* The user guide, read from the shell (qz_user_guide) and shown as text, never as markup. */
  const g = copy.guide;
  let blocks = $state<Block[] | null>(null);
  let missing = $state(false);
  const contents = $derived(blocks ? guideContents(blocks) : []);

  onMount(() => {
    void load();
  });

  async function load() {
    const text = await app.backend?.userGuide().catch(() => null);
    if (text == null) missing = true;
    else blocks = parseGuide(text);
  }

  function jump(id: string) {
    const el = document.getElementById(id);
    el?.scrollIntoView({ block: 'start' });
    el?.focus({ preventScroll: true });
  }
</script>

<PageHeader title={g.title} id="guide-title">
  {#snippet lead()}
    <Button variant="quiet" size="square" icon="back" aria-label={copy.actions.back} onclick={() => (app.guideOpen = false)} />
  {/snippet}
</PageHeader>

<div class="scroll body">
  <article class="article" aria-labelledby="guide-title">
    {#if missing}
      <p class="t3" role="status">{g.missing}</p>
    {:else if !blocks}
      <p class="t4" role="status">{copy.common.reading}</p>
    {:else}
      {#if contents.length > 1}
        <nav class="toc frosted" aria-label={g.contents}>
          <p class="t4 strong">{g.contents}</p>
          <ul>
            {#each contents as c (c.id)}
              <li><button type="button" class="toc-link hoverable" onclick={() => jump(c.id)} {@attach press}>{c.text}</button></li>
            {/each}
          </ul>
        </nav>
      {/if}
      {#each blocks as b, i (i)}
        {#if b.kind === 'heading'}
          {#if b.level === 1}
            <h2 class="t1 h" id={b.id} tabindex="-1"><InlineText inline={b.inline} /></h2>
          {:else if b.level === 2}
            <h3 class="t2 h" id={b.id} tabindex="-1"><InlineText inline={b.inline} /></h3>
          {:else}
            <h4 class="t3 strong h" id={b.id} tabindex="-1"><InlineText inline={b.inline} /></h4>
          {/if}
        {:else if b.kind === 'paragraph'}
          <p class="t3 para"><InlineText inline={b.inline} /></p>
        {:else if b.kind === 'list'}
          <GuideList list={b.list} />
        {:else}
          <hr class="rule" />
        {/if}
      {/each}
    {/if}
  </article>
</div>

<style>
  .body {
    flex: 1;
    min-height: 0;
  }
  /* A comfortable reading width; the text can be selected and copied. */
  .article {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    max-width: var(--article-max-w);
    padding: var(--space-2) var(--pad-page) var(--space-6);
    user-select: text;
  }
  .h {
    margin-top: var(--space-3);
    outline: none;
    scroll-margin-top: var(--space-4);
  }
  .para {
    color: var(--ink-1);
  }
  .rule {
    width: 100%;
    margin: var(--space-2) 0;
    border: 0;
    border-top: var(--hairline) solid var(--divider);
  }
  .toc {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    padding: var(--space-3) var(--space-4);
  }
  .toc ul {
    display: flex;
    flex-direction: column;
  }
  .toc-link {
    display: block;
    width: 100%;
    min-height: var(--control-h);
    padding: 0 var(--space-2);
    margin-left: calc(var(--space-2) * -1);
    border: 0;
    border-radius: var(--radius-control);
    background: transparent;
    color: var(--accent-text);
    text-align: left;
    font-size: var(--fs-3);
    line-height: var(--lh-3);
  }
  @container window (width < 860px) {
    .article {
      padding: var(--space-2) var(--space-4) var(--space-5);
    }
  }
</style>
