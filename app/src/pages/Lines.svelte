<script lang="ts">
  import PageHeader from '../components/PageHeader.svelte';
  import Panel from '../components/Panel.svelte';
  import Button from '../components/Button.svelte';
  import Icon from '../components/Icon.svelte';
  import Menu from '../components/Menu.svelte';
  import LineRow from './lines/LineRow.svelte';
  import ImportEntries from '../components/ImportEntries.svelte';
  import ImportFlow from './lines/ImportFlow.svelte';
  import { app } from '../lib/state/app.svelte';
  import { backup } from '../lib/state/backup.svelte';
  import { copy } from '../lib/copy';
  import { groupLines, lineInUse, programsOnLines } from '../lib/present/lines';
  import { isServiceCode, serviceMessage } from '../lib/present/errors';
  import { pressRow } from '../lib/ui/press';
  import { collapse } from '../lib/ui/motion';

  const groups = $derived(groupLines(app.lines));
  const isEmpty = $derived(app.lines.lines.length === 0 && app.lines.subscriptions.length === 0);
  let confirmGroup: string | null = $state(null);
  /** Programs told to use one of these lines; deleting them removes those entries too. */
  const groupInUse = (lines: Array<{ id: string }>) => lineInUse(app.status, lines.map((l) => l.id));
  const boundTo = (lines: Array<{ id: string }>) => programsOnLines(app.routing, lines.map((l) => l.id));

  async function groupAction(groupId: string, id: string) {
    if (id === 'delete') confirmGroup = groupId;
  }

  async function deleteGroup(groupId: string) {
    confirmGroup = null;
    try {
      app.applyLines(await app.backend?.removeSubscription(groupId));
    } catch (e) {
      if (isServiceCode(e, 'busy')) app.notify(serviceMessage(e) ?? copy.lines.groupInUse, 'warn');
      else app.reportError(e, () => void deleteGroup(groupId));
    }
  }

  async function updateGroup(groupId: string) {
    await app.run(async () => app.backend?.refreshSubscriptions(groupId));
  }
</script>

{#if app.importFlow}
  <ImportFlow />
{:else}
  <PageHeader title={copy.lines.title} id="lines-title">
    {#snippet actions()}
      {#if !isEmpty}
        <Button variant="primary" onclick={() => app.openImport('paste')}>{copy.actions.importLines}</Button>
      {/if}
    {/snippet}
  </PageHeader>

  <div class="scroll body">
    <div class="stack">
      {#if isEmpty}
        <Panel id="lines-empty" title={copy.lines.emptyTitle} hint={copy.lines.emptyText} flush>
          <ImportEntries />
        </Panel>
      {:else}
        {#each groups as g, gi (g.id)}
          <Panel id="group-{g.id}" title={g.title} flush>
            {#snippet aside()}
              <span class="t4 num meta">{g.meta}</span>
              {#if g.subscription}
                {@const sub = g.subscription}
                <Button variant="text" busy={sub.updating} onclick={() => updateGroup(sub.id)}>
                  {copy.lines.update}
                </Button>
                <Menu
                  label={copy.actions.more}
                  icon="more"
                  variant="quiet"
                  items={[{ id: 'delete', label: copy.lines.deleteGroup, danger: true }]}
                  onselect={(id) => groupAction(sub.id, id)}
                />
              {/if}
            {/snippet}
            {#if g.error}
              <p class="t4 tone-warn group-error" role="status">
                <span class="gicon"><Icon name="alert" size={16} /></span><span>{g.error}</span>
              </p>
            {/if}
            {#if confirmGroup === g.id}
              <div class="expand" out:collapse>
                {#if groupInUse(g.lines)}
                <div class="confirm" role="alert">
                  <span class="t3 confirm-text">{copy.lines.groupInUse}</span>
                  <span class="confirm-actions">
                    <Button variant="glass" onclick={() => (confirmGroup = null)}>{copy.lines.understood}</Button>
                  </span>
                </div>
                {:else}
                <div class="confirm" role="alertdialog" aria-label={copy.lines.deleteGroup}>
                  <span class="t3 confirm-text">
                    <span>{copy.lines.deleteGroupConfirm(g.title, g.lines.length)}</span>
                    {#if boundTo(g.lines).length}<span class="t4 tone-warn">{copy.lines.deleteGroupProgramsHint(boundTo(g.lines))}</span>{/if}
                  </span>
                  <span class="confirm-actions">
                    <Button variant="quiet" onclick={() => (confirmGroup = null)}>{copy.actions.cancelPlain}</Button>
                    <Button variant="remove" onclick={() => deleteGroup(g.id)}>{copy.actions.delete}</Button>
                  </span>
                </div>
                {/if}
              </div>
            {/if}
            <ul class="rows">
              {#each g.lines as line, i (line.id)}
                <LineRow
                  {line}
                  first={i === 0}
                  last={i === g.lines.length - 1}
                  highlight={app.highlightLines.includes(line.id)}
                  autoMenu={app.openLastMenu && gi === groups.length - 1 && i === g.lines.length - 1}
                />
              {/each}
            </ul>
          </Panel>
        {/each}
        <p class="t4 foot-hint">{copy.lines.reorderHint}</p>
      {/if}
    </div>
  </div>
{/if}

<style>
  .body {
    flex: 1;
    min-height: 0;
  }
  .stack {
    display: flex;
    flex-direction: column;
    gap: var(--gap-group);
    padding: var(--space-2) var(--pad-page) var(--pad-page);
  }
  .rows {
    display: flex;
    flex-direction: column;
  }
  .rows > :global(li + li) {
    border-top: var(--hairline) solid var(--divider);
  }
  .meta {
    white-space: nowrap;
  }
  .group-error {
    display: flex;
    align-items: flex-start;
    gap: var(--space-2);
    padding: var(--space-2) var(--space-4);
    border-bottom: var(--hairline) solid var(--divider);
  }
  /* The icon sits on the first line of the message. */
  .gicon {
    display: flex;
    align-items: center;
    flex: none;
    height: var(--lh-4);
  }
  .confirm {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    min-height: var(--row-h);
    padding: var(--space-1) var(--space-2) var(--space-1) var(--space-4);
    border-bottom: var(--hairline) solid var(--divider);
  }
  .confirm-text {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  .confirm-actions {
    display: flex;
    gap: var(--space-2);
    flex: none;
  }
  .foot-hint {
    margin-top: calc(var(--space-3) * -1);
  }
  @container window (width < 860px) {
    .stack {
      padding: var(--space-2) var(--space-4) var(--space-4);
    }
  }
</style>
