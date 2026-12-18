<script lang="ts">
  import { onMount } from 'svelte';
  import Button from './Button.svelte';
  import { copy } from '../lib/copy';

  /*
   * One inline confirmation: the question on the left, "取消" (weakest, focused first) and the
   * confirming action (glass, on the right). Used wherever a step needs a second look.
   */
  interface Props {
    id: string;
    text: string;
    confirmLabel: string;
    onconfirm: () => void;
    oncancel: () => void;
    /** The confirming action removes or exposes something: danger color. */
    danger?: boolean;
  }

  let { id, text, confirmLabel, onconfirm, oncancel, danger = false }: Props = $props();
  let box: HTMLDivElement | undefined = $state();

  onMount(() => {
    box?.querySelector<HTMLButtonElement>('button')?.focus();
  });

  function onkeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      oncancel();
    }
  }
</script>

<div class="confirm" role="alertdialog" aria-labelledby="{id}-text" bind:this={box} {onkeydown} tabindex="-1">
  <p class="t4 text" id="{id}-text">{text}</p>
  <span class="actions">
    <Button variant="quiet" onclick={oncancel}>{copy.actions.cancelPlain}</Button>
    <Button variant={danger ? 'remove' : 'glass'} onclick={onconfirm}>{confirmLabel}</Button>
  </span>
</div>

<style>
  .confirm {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-width: 0;
    flex: 1;
    outline: none;
  }
  .text {
    flex: 1;
    min-width: 0;
    color: var(--ink-1);
  }
  .actions {
    display: flex;
    gap: var(--space-2);
    flex: none;
  }
</style>
