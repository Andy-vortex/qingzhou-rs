<script lang="ts">
  import PageHeader from '../components/PageHeader.svelte';
  import Button from '../components/Button.svelte';
  import TextField from '../components/TextField.svelte';
  import Checkbox from '../components/Checkbox.svelte';
  import TechDetails from '../components/TechDetails.svelte';
  import { app } from '../lib/state/app.svelte';
  import { backup } from '../lib/state/backup.svelte';
  import { copy } from '../lib/copy';
  import { dateTimeShort } from '../lib/format';
  import { failedRows, noticeText, shownSettings } from '../lib/present/backup';
  import type { RestoreSummaryWithNotices } from '../lib/backend/types';

  /* Export a backup, or restore one: a panel over the settings page, with "back". */
  const b = copy.backup;
  let moreOpen = $state(false);

  /*
   * Focus follows the step: the passphrase box when one is needed; the heading (not the
   * "restore" button, which can lose routing entries) when the preview, result or a problem shows.
   */
  $effect(() => {
    const step = backup.view === 'restore' ? backup.step : backup.exported ? 'exported' : null;
    const target =
      step === 'passphrase' ? 'restore-pass' : step === 'preview' ? 'restore-preview-title' : step === 'result' ? 'restore-result-title' : step === 'error' ? 'restore-error' : step === 'exported' ? 'backup-exported-title' : null;
    if (target) queueMicrotask(() => document.getElementById(target)?.focus());
  });

  function onkeydown(e: KeyboardEvent) {
    if (e.key === 'Escape' && backup.escape()) e.preventDefault();
  }
  const p = $derived((backup.preview?.summary ?? null) as RestoreSummaryWithNotices | null);
  /** Will be restored, but differently from the file (absent means none). */
  const notices = $derived(p?.notices ?? []);
  const settingNames = (keys: Array<keyof typeof b.settingNames>) => keys.map((k) => b.settingNames[k]).join(copy.common.listSeparator);
  const savedText = $derived(backup.exported ? b.savedDownloads(backup.exported.fileName) : '');
</script>

<svelte:window {onkeydown} />

<PageHeader title={backup.view === 'export' ? b.exportTitle : b.restoreTitle} id="backup-title">
  {#snippet lead()}
    <Button variant="quiet" size="square" icon="back" aria-label={copy.actions.back} onclick={() => backup.close()} />
  {/snippet}
</PageHeader>

<div class="scroll body">
  <section class="column" aria-labelledby="backup-title">
    {#if backup.view === 'export'}
      {#if backup.exported}
        {@const e = backup.exported}
        <div class="frosted card" role="status">
          <h2 class="t2 focus-target" id="backup-exported-title" tabindex="-1">{b.exportedTitle}</h2>
          <p class="t3">{savedText}</p>
          <p class="t3">{b.exportSummary(e.summary.lines, e.summary.subscriptions, e.summary.direct_programs, e.summary.program_lines)}</p>
          <p class="t4">{e.encrypted ? b.encrypted : b.notEncrypted}</p>
          {#if e.summary.notes.length}
            <p class="t4 strong">{b.notesTitle}</p>
            <ul class="items">
              {#each e.summary.notes as n, i (i)}<li class="t3 tone-warn">{n.message}</li>{/each}
            </ul>
          {/if}
        </div>
        <div class="bar"><Button variant="glass" onclick={() => backup.close()}>{copy.actions.done}</Button></div>
      {:else}
        <div class="frosted card">
          <p class="t3">{b.exportText}</p>
          <TextField id="backup-pass-1" type="password" autocomplete="new-password" label={b.passphrase} bind:value={backup.first} hint={b.passphraseHint} />
          <TextField
            id="backup-pass-2"
            type="password"
            autocomplete="new-password"
            label={b.passphraseAgain}
            bind:value={backup.second}
            error={backup.first || backup.second ? backup.exportBlock : null}
          />
          {#if !backup.first}
            <!-- Without a passphrase the file opens for anyone: say so, and ask for a tick. -->
            <div class="warn" role="note">
              <p class="t3 tone-warn" id="backup-no-pass">{b.noPassphraseWarning}</p>
              <Checkbox id="backup-no-pass-ok" describedby="backup-no-pass" bind:checked={backup.noPassphraseOk}>
                <span class="t3">{b.noPassphraseOk}</span>
              </Checkbox>
            </div>
          {/if}
          {#if backup.exportError}<p class="t4 tone-danger" role="alert">{backup.exportError}</p>{/if}
          {#if backup.exportError && backup.errorDetail}<TechDetails id="backup-export-detail" detail={backup.errorDetail} />{/if}
        </div>
        <div class="bar">
          <Button variant="quiet" onclick={() => backup.close()}>{copy.actions.cancelPlain}</Button>
          <Button
            variant="glass"
            busy={backup.exporting}
            aria-disabled={!backup.first && !backup.noPassphraseOk ? 'true' : undefined}
            onclick={() => backup.exportNow()}
          >
            {backup.exporting ? b.exporting : b.doExport}
          </Button>
        </div>
      {/if}
    {:else if backup.view === 'restore'}
      {#if backup.fileName}<p class="t4">{b.file(backup.fileName)}</p>{/if}
      {#if backup.step === 'reading'}
        <p class="t3" role="status">{b.reading}</p>
      {:else if backup.step === 'passphrase' || backup.step === 'checking'}
        <div class="frosted card">
          <p class="t3">{b.needPassphrase(dateTimeShort(backup.createdAt ?? 0))}</p>
          <TextField
            id="restore-pass"
            type="password"
            autocomplete="current-password"
            label={b.passphrase}
            bind:value={backup.passphrase}
            error={backup.passphraseError}
            onkeydown={(e) => {
              if (e.key === 'Enter') void backup.unlock();
            }}
          />
        </div>
        <div class="bar">
          <Button variant="quiet" onclick={() => backup.close()}>{copy.actions.cancelPlain}</Button>
          <Button variant="glass" busy={backup.step === 'checking'} onclick={() => backup.unlock()}>
            {backup.step === 'checking' ? b.checking : b.unlock}
          </Button>
        </div>
      {:else if (backup.step === 'preview' || backup.step === 'confirming') && p}
        <div class="frosted card">
          <h2 class="t2 focus-target" id="restore-preview-title" tabindex="-1">{b.previewTitle}</h2>
          <p class="t4">{b.madeAt(dateTimeShort(backup.createdAt ?? 0))}</p>
          <ul class="items">
            <li class="t3">{p.new_lines || p.updated_lines ? b.linesChange(p.new_lines, p.updated_lines) : b.linesKeep}</li>
            <li class="t3">{p.new_subscriptions || p.updated_subscriptions ? b.subsChange(p.new_subscriptions, p.updated_subscriptions) : b.subsKeep}</li>
            <li class="t3">{p.direct_programs !== null && p.program_lines !== null ? b.routingChange(p.direct_programs, p.program_lines) : b.routingKeep}</li>
            {#if p.routing_removed > 0}
              <!-- The step that loses something: stated on its own, in the warning color. -->
              <li class="t3 strong tone-warn removed" role="note">{b.routingRemoved(p.routing_removed)}</li>
            {/if}
            <li class="t3">{shownSettings(p.settings).length ? b.settingsChange(settingNames(shownSettings(p.settings))) : b.settingsKeep}</li>
            <li class="t3">{p.changes_selection ? b.selectionChange : b.selectionKeep}</li>
          </ul>
          {#if notices.length}
            <p class="t4 strong">{b.notesTitle}</p>
            <ul class="items">
              {#each notices as n, i (i)}<li class="t3 tone-warn">{noticeText(n)}</li>{/each}
            </ul>
          {/if}
          {#if p.skipped.length}
            <p class="t4 strong">{b.skippedTitle}</p>
            <ul class="items">
              {#each p.skipped as s, i (i)}<li class="t3 tone-warn">{s.message}</li>{/each}
            </ul>
          {/if}
        </div>
        <div class="bar">
          <Button variant="quiet" onclick={() => backup.close()}>{copy.actions.cancelPlain}</Button>
          <Button variant="glass" busy={backup.step === 'confirming'} onclick={() => backup.confirm()}>
            {backup.step === 'confirming' ? b.restoring : b.doRestore}
          </Button>
        </div>
      {:else if backup.step === 'result' && backup.result}
        {@const r = backup.result}
        <div class="frosted card" role="status">
          <h2 class="t2 focus-target" id="restore-result-title" tabindex="-1">{r.failed.length ? b.resultPartialTitle : b.resultTitle}</h2>
          <ul class="items">
            <li class="t3">{b.resultLines(r.added_lines, r.updated_lines)}</li>
            {#if r.added_subscriptions || r.updated_subscriptions}<li class="t3">{b.resultSubs(r.added_subscriptions, r.updated_subscriptions)}</li>{/if}
            {#if r.routing_replaced}<li class="t3">{b.resultRouting}</li>{/if}
            {#if shownSettings(r.settings_applied).length}<li class="t3">{b.resultSettings(settingNames(shownSettings(r.settings_applied)))}</li>{/if}
            {#if r.selection_changed}<li class="t3">{b.resultSelection}</li>{/if}
          </ul>
          {#if r.failed.length}
            <!-- What was not written, in order: the step that failed, then what it kept from being written. -->
            <p class="t4 strong">{b.failedTitle}</p>
            {@const rows = failedRows(r.failed)}
            {@const folded = rows.flatMap((row) => (row.kind === 'more' ? row.texts : []))}
            <ul class="items">
              {#each rows as row, i (i)}
                {#if row.kind === 'one'}<li class="t3 tone-danger">{row.text}</li>{/if}
              {/each}
            </ul>
            {#if folded.length}
              <!-- The long tail of "not written" entries, on its own line under the list. -->
              <div>
                <Button variant="text" aria-expanded={moreOpen} aria-controls="restore-more" onclick={() => (moreOpen = !moreOpen)}>
                  {b.moreNotWritten(folded.length)}
                </Button>
              </div>
              {#if moreOpen}
                <ul class="items" id="restore-more">
                  {#each folded as t, j (j)}<li class="t3 tone-danger">{t}</li>{/each}
                </ul>
              {/if}
            {/if}
          {/if}
        </div>
        <div class="bar">
          <Button variant="quiet" onclick={() => { backup.close(); app.go('lines'); }}>{copy.nav.lines}</Button>
          <Button variant="glass" onclick={() => backup.close()}>{copy.actions.done}</Button>
        </div>
      {:else if backup.step === 'error'}
        <div class="frosted card" role="alert">
          <p class="t3 focus-target" id="restore-error" tabindex="-1">{backup.restoreError}</p>
          {#if backup.errorDetail}<TechDetails id="restore-error-detail" detail={backup.errorDetail} />{/if}
        </div>
        <div class="bar">
          {#if backup.repick}
            <Button variant="quiet" onclick={() => backup.close()}>{copy.actions.back}</Button>
            <Button variant="glass" onclick={() => backup.startRestore()}>{b.pickAgain}</Button>
          {:else}
            <Button variant="glass" onclick={() => backup.close()}>{copy.actions.back}</Button>
          {/if}
        </div>
      {/if}
    {/if}
  </section>
</div>

<style>
  .body {
    flex: 1;
    min-height: 0;
  }
  .column {
    display: flex;
    flex-direction: column;
    gap: var(--gap-panel);
    max-width: var(--form-max-w);
    padding: var(--space-2) var(--pad-page) var(--pad-page);
  }
  .card {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    padding: var(--pad-panel);
  }
  .items {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    padding-left: var(--space-5);
    list-style: disc;
  }
  /* Headings that take focus programmatically show no ring (they are not controls). */
  .focus-target:focus {
    outline: none;
  }
  .removed {
    list-style: none;
    margin-left: calc(var(--space-5) * -1);
    padding: var(--space-2) var(--space-3);
    border-radius: var(--radius-control);
    background: var(--warn-soft);
  }
  .warn {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    padding: var(--space-3);
    border-radius: var(--radius-control);
    background: var(--warn-soft);
  }
  .bar {
    display: flex;
    justify-content: flex-end;
    gap: var(--space-2);
  }
  @container window (width < 860px) {
    .column {
      padding: var(--space-2) var(--space-4) var(--space-4);
    }
  }
</style>
