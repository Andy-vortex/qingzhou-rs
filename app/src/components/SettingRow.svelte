<script lang="ts">
  import type { Snippet } from 'svelte';

  interface Props {
    id: string;
    label: string;
    hint?: string | undefined;
    /** A second line under the hint, e.g. when a change waits for the next connection. */
    note?: string | null | undefined;
    /** `error`: the note says something failed (same color as other save failures). */
    noteTone?: 'info' | 'plain' | 'error';
    /** The control on the right; receives the label and hint ids. */
    control: Snippet<[{ labelId: string; hintId: string | undefined }]>;
  }

  let { id, label, hint, note, noteTone = 'info', control }: Props = $props();
  const labelId = $derived(`${id}-label`);
  const hintId = $derived([hint ? `${id}-hint` : null, note ? `${id}-note` : null].filter(Boolean).join(' ') || undefined);
</script>

<li class="setting">
  <div class="text">
    <span class="t3" id={labelId}>{label}</span>
    {#if hint}<span class="t4 clamp-2" id="{id}-hint">{hint}</span>{/if}
    {#if note}<span class="t4 note" class:error={noteTone === 'error'} class:plain={noteTone === 'plain'} id="{id}-note" aria-live="polite">{note}</span>{/if}
  </div>
  <div class="control">{@render control({ labelId, hintId })}</div>
</li>

<style>
  .setting {
    display: flex;
    align-items: center;
    gap: var(--space-4);
    min-height: var(--row-h);
    padding: var(--space-2) var(--space-4);
  }
  .text {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-width: 0;
  }
  .note {
    color: var(--accent-text);
  }
  .note.plain {
    color: var(--ink-2);
  }
  .note.error {
    color: var(--danger-text);
  }
  .control {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    flex: none;
  }
</style>
