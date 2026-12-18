<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';

  interface Props {
    checked: boolean;
    id: string;
    disabled?: boolean;
    describedby?: string;
    onchange?: (checked: boolean) => void;
    children: Snippet;
  }

  let { checked = $bindable(), id, disabled = false, describedby, onchange, children }: Props = $props();
</script>

<label class="check" class:disabled for={id}>
  <span class="box-wrap">
    <input
      type="checkbox"
      {id}
      {disabled}
      bind:checked
      aria-describedby={describedby}
      onchange={() => onchange?.(checked)}
    />
    <span class="box glass" aria-hidden="true">
      {#if checked}<Icon name="check" size={16} />{/if}
    </span>
  </span>
  <span class="text">{@render children()}</span>
</label>

<style>
  .check {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-width: 0;
    cursor: pointer;
  }
  .check.disabled {
    opacity: var(--disabled-opacity);
    cursor: default;
  }
  .box-wrap {
    position: relative;
    display: grid;
    flex: none;
    width: var(--icon-inline);
    height: var(--icon-inline);
    transform: translateY(var(--icon-optical-y));
  }
  input {
    position: absolute;
    inset: 0;
    margin: 0;
    opacity: 0;
    cursor: inherit;
  }
  .box {
    display: grid;
    place-items: center;
    border-radius: var(--radius-control);
    border-color: var(--control-line);
    color: var(--on-fill);
    transition:
      background-color var(--dur-fast) var(--ease-out),
      border-color var(--dur-fast) var(--ease-out);
    pointer-events: none;
  }
  input:checked + .box {
    background: var(--accent);
    border-color: var(--accent);
    box-shadow: var(--edge-fill);
  }
  input:focus-visible + .box {
    outline: var(--focus-width) solid var(--accent);
    outline-offset: var(--focus-offset);
  }
  .text {
    min-width: 0;
    flex: 1;
  }
  @media (forced-colors: active) {
    input:checked + .box {
      background: Highlight;
    }
  }
</style>
