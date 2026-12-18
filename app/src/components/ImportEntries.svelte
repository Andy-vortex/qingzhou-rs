<script lang="ts">
  import Icon from './Icon.svelte';
  import { app } from '../lib/state/app.svelte';
  import { backup } from '../lib/state/backup.svelte';
  import { copy } from '../lib/copy';
  import { pressRow } from '../lib/ui/press';

  /*
   * The ways to get the first lines in, shared by the empty home page and the empty lines page:
   * paste (links and subscription addresses alike), a file, or a backup (also how people coming
   * from the old version arrive: its migration tool makes a backup file).
   */
  const entries = [
    { id: 'paste', label: copy.lines.emptyPaste, hint: copy.lines.emptyPasteHint, run: () => app.openImport('paste') },
    { id: 'file', label: copy.home.emptyFile, hint: copy.home.emptyFileHint, run: () => app.openImport('file') },
    { id: 'restore', label: copy.backup.restoreEntry, hint: copy.backup.restoreEntryHint, run: () => void backup.startRestore() },
  ];
</script>

<ul class="rows">
  {#each entries as entry (entry.id)}
    <li>
      <button type="button" class="entry hoverable" data-entry={entry.id} onclick={entry.run} {@attach pressRow}>
        <span class="entry-text">
          <span class="t3">{entry.label}</span>
          <span class="t4 clamp-2">{entry.hint}</span>
        </span>
        <Icon name="chevronRight" size={16} />
      </button>
    </li>
  {/each}
</ul>

<style>
  .rows {
    display: flex;
    flex-direction: column;
  }
  .rows > li + li {
    border-top: var(--hairline) solid var(--divider);
  }
  .entry {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    width: calc(100% - 2 * var(--space-1));
    min-height: calc(var(--row-h) + var(--space-4));
    margin: 0 var(--space-1);
    padding: var(--space-2) var(--space-3);
    border: 0;
    border-radius: var(--radius-row);
    background: transparent;
    color: var(--ink-1);
    text-align: left;
  }
  .entry-text {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-width: 0;
  }
</style>
