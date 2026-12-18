<script lang="ts">
  import type { SelfTestReport } from '@proto';
  import CheckIcon from './CheckIcon.svelte';
  import Icon from './Icon.svelte';
  import { copy } from '../lib/copy';
  import { presentSelfTest, type SelfTestRow } from '../lib/present/params';
  import { press } from '../lib/ui/press';
  import { collapse } from '../lib/ui/motion';

  /* Self-test result: one line overall, then every check with an icon and a word (never color alone). */
  let { report }: { report: SelfTestReport } = $props();
  const v = $derived(presentSelfTest(report));
  let open = $state<string[]>([]);
  /** Folded groups the user closed (groups with failures start open). */
  let closed = $state<string[]>([]);
  const toggle = (key: string) => (open = open.includes(key) ? open.filter((k) => k !== key) : [...open, key]);
</script>

{#snippet row(item: SelfTestRow)}
  <li class="item">
    <span class="mark"><CheckIcon state={item.state} /></span>
    <div class="text">
      <p class="t3"><span>{item.name}</span> <span class="t4 outcome s-{item.state}">{item.outcome}</span></p>
      <p class="t4">{item.summary}</p>
      {#if item.details.length}
        <button
          type="button"
          class="toggle hoverable"
          aria-expanded={open.includes(item.key)}
          aria-controls="st-{item.key}"
          onclick={() => toggle(item.key)}
          {@attach press}
        >
          <span class="chev" class:open={open.includes(item.key)}><Icon name="chevronRight" size={16} /></span>
          <span class="t4">{copy.settings.selfTestDetails}</span>
        </button>
        {#if open.includes(item.key)}
          <div class="expand" out:collapse>
            <ul class="details" id="st-{item.key}">
              {#each item.details as d, i (i)}<li class="t4">{d}</li>{/each}
            </ul>
          </div>
        {/if}
      {/if}
    </div>
  </li>
{/snippet}

<div class="result" role="status">
  <!-- Focused after a run (tabindex -1) so the summary is read out and in view. -->
  <p class="t3 strong summary" id="self-test-summary" tabindex="-1" class:tone-warn={v.tone === 'warn'} class:tone-ok={v.tone === 'ok'}>
    {v.summary} <span class="t4 muted">{v.at}</span>
  </p>
  {#if v.system}<p class="t4 muted">{v.system}</p>{/if}
  <ul class="items">
    {#each v.entries as entry (entry.key)}
      {#if entry.type === 'item'}
        {@render row(entry)}
      {:else}
        <!-- Many checks of one kind: one line; with failures, only those are listed (open at first). -->
        <li class="item">
          <span class="mark"><CheckIcon state={entry.state} /></span>
          <div class="text">
            <p class="t3">{entry.text}</p>
            {#if entry.failed.length}
              <button
                type="button"
                class="toggle hoverable"
                aria-expanded={!closed.includes(entry.key)}
                aria-controls="st-{entry.key}"
                onclick={() => (closed = closed.includes(entry.key) ? closed.filter((k) => k !== entry.key) : [...closed, entry.key])}
                {@attach press}
              >
                <span class="chev" class:open={!closed.includes(entry.key)}><Icon name="chevronRight" size={16} /></span>
                <span class="t4">{copy.settings.selfTestShowFailed}</span>
              </button>
              {#if !closed.includes(entry.key)}
                <div class="expand" out:collapse>
                  <ul class="items nested" id="st-{entry.key}">
                    {#each entry.failed as f (f.key)}{@render row(f)}{/each}
                  </ul>
                </div>
              {/if}
            {/if}
          </div>
        </li>
      {/if}
    {/each}
  </ul>
</div>

<style>
  .result {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }
  .items {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }
  .item {
    display: flex;
    align-items: flex-start;
    gap: var(--space-3);
  }
  /* The mark sits on the first line. */
  .mark {
    display: flex;
    align-items: center;
    height: var(--lh-3);
  }
  .text {
    display: flex;
    flex-direction: column;
    min-width: 0;
    flex: 1;
  }
  .outcome {
    font-weight: var(--fw-strong);
  }
  .s-pass {
    color: var(--ok-text);
  }
  .s-fail {
    color: var(--danger-text);
  }
  .s-skip {
    color: var(--ink-2);
  }
  .toggle {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
    align-self: flex-start;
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
  .summary:focus {
    outline: none;
  }
  .nested {
    margin-top: var(--space-2);
  }
  .details {
    padding-left: var(--space-4);
    list-style: disc;
    color: var(--ink-2);
  }
</style>
