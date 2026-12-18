<script lang="ts">
  import type { HTMLInputAttributes } from 'svelte/elements';
  import Icon from './Icon.svelte';
  import type { IconName } from './icons';

  interface Props extends Omit<HTMLInputAttributes, 'value' | 'class'> {
    value: string;
    /** Visible label on the left, 96px wide, centered on the input (not on the row). */
    label?: string;
    /** Label for assistive tech when there is no visible label. */
    ariaLabel?: string;
    icon?: IconName;
    hint?: string;
    error?: string | null;
    id: string;
    input?: HTMLInputElement | null;
  }

  let {
    value = $bindable(),
    label,
    ariaLabel,
    icon,
    hint,
    error = null,
    id,
    input = $bindable(null),
    ...rest
  }: Props = $props();
</script>

<div class="field" class:labelled={!!label}>
  {#if label}<label class="t3 label" for={id}>{label}</label>{/if}
  <div class="control">
    <div class="box glass" class:has-icon={!!icon} class:invalid={!!error}>
      {#if icon}<span class="lead"><Icon name={icon} size={16} /></span>{/if}
      <input
        {...rest}
        bind:this={input}
        bind:value
        {id}
        aria-label={label ? undefined : ariaLabel}
        aria-invalid={error ? 'true' : undefined}
        aria-describedby={error ? `${id}-error` : hint ? `${id}-hint` : undefined}
      />
    </div>
    {#if error}
      <p class="t4 tone-danger msg" id="{id}-error">{error}</p>
    {:else if hint}
      <p class="t4 msg" id="{id}-hint">{hint}</p>
    {/if}
  </div>
</div>

<style>
  .field {
    display: grid;
    grid-template-columns: 1fr;
    align-items: start;
    gap: var(--space-3);
  }
  .field.labelled {
    grid-template-columns: var(--field-label-w) 1fr;
  }
  /* The label box is exactly as tall as the input box, so it centers on the input, not the row. */
  .label {
    display: flex;
    align-items: center;
    height: var(--control-h);
    color: var(--ink-1);
  }
  .control {
    min-width: 0;
  }
  .box {
    display: flex;
    align-items: center;
    height: var(--control-h);
    border-radius: var(--radius-control);
    border-color: var(--control-line);
    transition: border-color var(--dur-fast) var(--ease-out);
  }
  /* Focus shows one ring only; the border keeps its color. */
  .box:focus-within {
    outline: var(--focus-width) solid var(--accent);
    outline-offset: var(--focus-offset);
  }
  .box.invalid {
    border-color: var(--danger);
  }
  .lead {
    display: flex;
    padding-left: var(--pad-control-x);
    color: var(--ink-2);
  }
  input {
    flex: 1;
    min-width: 0;
    height: 100%;
    padding: 0 var(--pad-control-x);
    border: 0;
    background: transparent;
    font-size: var(--fs-3);
    line-height: var(--lh-3);
    color: var(--ink-1);
    user-select: text;
  }
  .has-icon input {
    padding-left: var(--space-2);
  }
  input::placeholder {
    color: var(--placeholder);
  }
  input:focus-visible {
    outline: none;
  }
  .msg {
    margin-top: var(--space-1);
  }
</style>
