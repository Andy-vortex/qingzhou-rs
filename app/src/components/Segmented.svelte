<script lang="ts" generics="T extends string">
  import { press } from '../lib/ui/press';

  interface Props {
    /** `reserve`: the widest text this option can show (e.g. with a count), so the control never changes width. */
    options: ReadonlyArray<{ value: T; label: string; reserve?: string }>;
    value: T;
    label: string;
    onchange?: (value: T) => void;
  }

  let { options, value = $bindable(), label, onchange }: Props = $props();
  let buttons: HTMLButtonElement[] = $state([]);
  const index = $derived(Math.max(0, options.findIndex((o) => o.value === value)));

  function choose(i: number, focus = false) {
    const opt = options[i];
    if (!opt) return;
    if (opt.value !== value) {
      value = opt.value;
      onchange?.(opt.value);
    }
    if (focus) buttons[i]?.focus();
  }

  function onkeydown(e: KeyboardEvent) {
    const n = options.length;
    let next = -1;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = (index + 1) % n;
    else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = (index - 1 + n) % n;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = n - 1;
    if (next >= 0) {
      e.preventDefault();
      choose(next, true);
    }
  }
</script>

<div class="seg" role="radiogroup" aria-label={label} style:--count={options.length} style:--index={index}>
  <span class="thumb glass" aria-hidden="true"></span>
  {#each options as opt, i (opt.value)}
    <button
      bind:this={buttons[i]}
      type="button"
      role="radio"
      class="opt"
      class:active={i === index}
      aria-checked={i === index}
      tabindex={i === index ? 0 : -1}
      onclick={() => choose(i)}
      {onkeydown}
      {@attach press}
    >
      <span class="text">
        <span>{opt.label}</span>
        {#if opt.reserve}<span class="reserve" aria-hidden="true">{opt.reserve}</span>{/if}
      </span>
    </button>
  {/each}
</div>

<style>
  .seg {
    position: relative;
    display: inline-grid;
    grid-auto-flow: column;
    grid-auto-columns: 1fr;
    height: var(--control-h);
    padding: var(--space-1);
    gap: 0;
    /* Frame and slider are concentric: 12 outside, 4 padding, 8 inside. */
    border-radius: var(--radius-panel);
    background: var(--hover);
    border: var(--hairline) solid var(--frosted-line);
  }
  /* The selected slider is the only glass piece here; it moves, the labels stay. */
  .thumb {
    position: absolute;
    top: var(--space-1);
    bottom: var(--space-1);
    left: var(--space-1);
    width: calc((100% - 2 * var(--space-1)) / var(--count));
    border-radius: var(--radius-row);
    transform: translateX(calc(100% * var(--index)));
    transition: transform var(--dur-mid) var(--ease-out);
  }
  .opt {
    position: relative;
    z-index: 1;
    min-width: 0;
    padding: 0 var(--pad-control-x);
    border: 0;
    border-radius: var(--radius-row);
    background: transparent;
    color: var(--ink-2);
    font-size: var(--fs-3);
    line-height: var(--lh-3);
    font-weight: var(--fw-regular);
    white-space: nowrap;
    cursor: pointer;
    transition: color var(--dur-mid) var(--ease-out);
  }
  .opt:focus-visible {
    outline-offset: calc(var(--focus-width) * -1);
  }
  /* The label and its widest form share one cell; the hidden one only holds the width. */
  .text {
    display: inline-grid;
  }
  .text > * {
    grid-area: 1 / 1;
  }
  .reserve {
    visibility: hidden;
  }
  .opt:hover {
    color: var(--ink-1);
  }
  .opt.active {
    color: var(--ink-1);
  }
  @media (forced-colors: active) {
    .opt.active {
      outline: var(--hairline) solid Highlight;
    }
  }
</style>
