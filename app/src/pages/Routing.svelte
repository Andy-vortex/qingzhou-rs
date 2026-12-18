<script lang="ts">
  import { onMount, tick } from 'svelte';
  import type { ProgramLine, Routing, RoutingSuggestion } from '@proto';
  import PageHeader from '../components/PageHeader.svelte';
  import Panel from '../components/Panel.svelte';
  import Button from '../components/Button.svelte';
  import Menu, { type MenuItem } from '../components/Menu.svelte';
  import TextField from '../components/TextField.svelte';
  import InlineConfirm from '../components/InlineConfirm.svelte';
  import Banner from '../components/Banner.svelte';
  import { collapse } from '../lib/ui/motion';
  import { app } from '../lib/state/app.svelte';
  import { copy } from '../lib/copy';
  import { isServiceCode, serviceMessage } from '../lib/present/errors';
  import { MANUAL_ITEM, PICK_ITEM, groupFromMenu, splitListed, withGroups, checkExeName, listedPrograms, pickedProgram, programFromMenu, programMenuItems } from '../lib/present/programs';

  type ListId = 'direct' | 'line';
  type Rules = Pick<Routing, 'direct_programs' | 'program_lines'>;

  const r = copy.routing;
  const rules = $derived(app.routing);
  let running = $state<string[]>([]);
  let runningTruncated = $state(false);
  let manualFor = $state<ListId | null>(null);
  let manualName = $state('');
  let manualError = $state<string | null>(null);
  let manualInput: HTMLInputElement | null = $state(null);
  /** A program waiting for the user to confirm it may use the real IP everywhere. */
  let pendingDirect = $state<string[] | null>(null);
  /** Programs the service suggests for the direct list (remote assistance); never added without asking. */
  let suggested = $state<string[]>([]);
  let suggestionClosed = $state(false);
  /** Known program groups (from the service), offered in the add menu even when not detected. */
  let groups = $state<RoutingSuggestion[]>([]);
  /** Programs of a set that are already listed and will be skipped (said in the confirmation). */
  let pendingSkipped = $state<string[]>([]);

  async function refreshRunning() {
    const list = await app.run(async () => app.backend?.listRunningPrograms());
    if (list) {
      running = list.programs;
      runningTruncated = list.truncated;
    }
  }

  async function loadSuggestions() {
    try {
      const offers = await app.backend?.getRoutingOffers();
      suggested = offers?.suggestions.find((x) => x.kind === 'awesun')?.programs ?? [];
      groups = offers?.groups ?? [];
    } catch {
      // A suggestion is a convenience; without it the page works the same.
      suggested = [];
      groups = [];
    }
  }

  onMount(() => {
    void refreshRunning();
    void loadSuggestions();
  });

  const connected = $derived(app.status?.stage === 'connected' || app.status?.stage === 'switching');
  const lineName = (id: string) => app.lines.lines.find((l) => l.id === id)?.name ?? null;
  const listed = $derived(listedPrograms(rules));
  const directItems: MenuItem[] = $derived(withGroups(programMenuItems(running, listed, runningTruncated), groups));
  const lineAppItems: MenuItem[] = $derived(programMenuItems(running, listed, runningTruncated));

  /** Whole replacement with the revision we based it on; a conflict means someone else changed it. */
  async function save(next: Rules) {
    const b = app.backend;
    const base = app.routing;
    if (!b || !base) return;
    try {
      app.routing = await b.setRouting({
        base_revision: base.revision,
        direct_programs: [...next.direct_programs],
        program_lines: next.program_lines.map((p) => ({ program: p.program, line_id: p.line_id })),
      });
      if (connected) app.notify(r.appliesOnReconnect, 'info', null, { followUp: true });
    } catch (e) {
      if (isServiceCode(e, 'conflict')) {
        const fresh = await app.run(async () => b.getRouting());
        if (fresh) app.routing = fresh;
        app.notify(r.conflict, 'warn');
      } else {
        // The service explains refused names itself (e.g. one running from the Windows folder).
        const said = isServiceCode(e, 'invalid_argument') ? serviceMessage(e) : null;
        if (said) app.notify(said, 'warn');
        else app.reportError(e, () => void save(next));
      }
    }
  }

  /** Ask once for the whole set; names already listed are skipped and said so. */
  function offerBundle(catalog: string[]) {
    const split = splitListed(catalog, listed);
    if (!split.add.length) {
      app.notify(r.awesunAllListed, 'info');
      return;
    }
    pendingSkipped = split.skipped;
    pendingDirect = split.add;
  }

  async function add(list: ListId, program: string) {
    if (!rules) return;
    if (list === 'direct') {
      // Direct programs use the real IP for every site: ask first, with "cancel" focused.
      pendingDirect = [program];
    } else {
      const lineId = app.status?.selected_line ?? app.lines.selected ?? app.lines.lines[0]?.id;
      if (!lineId) return;
      await save({ ...rules, program_lines: [...rules.program_lines, { program, line_id: lineId }] });
    }
  }

  async function onPick(list: ListId, id: string) {
    const group = groupFromMenu(id, groups);
    if (group) {
      offerBundle(group);
      return;
    }
    if (id === PICK_ITEM) {
      // The shell's file dialog; a program from the Windows folder or a network place is refused here.
      const picked = await app.run(async () => app.backend?.pickProgram());
      if (!picked) return;
      const check = pickedProgram(picked, listed);
      if (check.ok) await add(list, check.program);
      else app.notify(check.error, 'warn');
      return;
    }
    if (id === MANUAL_ITEM) {
      manualFor = list;
      manualName = '';
      manualError = null;
      await tick();
      manualInput?.focus();
      return;
    }
    const program = programFromMenu(id, running);
    if (program) await add(list, program);
  }

  async function submitManual() {
    if (!manualFor) return;
    const check = checkExeName(manualName, listed);
    if (!check.ok) {
      manualError = check.error;
      return;
    }
    const list = manualFor;
    manualFor = null;
    await add(list, check.program);
  }

  function onManualKey(e: KeyboardEvent) {
    if (e.key === 'Enter') {
      e.preventDefault();
      void submitManual();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      manualFor = null;
    }
  }

  async function confirmDirect() {
    const programs = (pendingDirect ?? []).filter((p) => rules && !rules.direct_programs.includes(p));
    pendingDirect = null;
    pendingSkipped = [];
    if (rules && programs.length) {
      await save({ ...rules, direct_programs: [...rules.direct_programs, ...programs] });
      if (programs.some((p) => suggested.includes(p))) await loadSuggestions();
    }
  }

  /**
   * Why a program on a line cannot get online now, from the service's per-entry state (same
   * order as program_lines); a line missing from the list reads as deleted for older services.
   */
  function lineBlock(p: ProgramLine, i: number, name: string | null): string | null {
    const st = rules?.program_line_states[i];
    const state = st && st.program === p.program ? st : null;
    if (state?.status === 'unavailable') return r.lineBlocked(state.reason);
    if (state?.status === 'deleted' || !name) return r.lineMissingHint;
    return null;
  }

  const unchecked = (program: string) => rules?.unchecked_programs.includes(program) ?? false;

  function lineItems(current: string): MenuItem[] {
    return app.lines.lines.map((l) => ({ id: l.id, label: l.name, checked: l.id === current }));
  }

  function setLine(p: ProgramLine, line_id: string) {
    if (rules) void save({ ...rules, program_lines: rules.program_lines.map((x) => (x.program === p.program ? { ...x, line_id } : x)) });
  }
</script>

{#snippet manualRow(list: ListId)}
  {#if manualFor === list}
    <div class="expand" out:collapse>
    <div class="manual">
      <div class="grow">
        <TextField
          id="manual-{list}"
          label={r.exeLabel}
          bind:value={manualName}
          bind:input={manualInput}
          placeholder={r.exePlaceholder}
          hint={r.exeHint}
          error={manualError}
          spellcheck={false}
          onkeydown={onManualKey}
        />
      </div>
      <Button variant="quiet" onclick={() => (manualFor = null)}>{copy.actions.cancelPlain}</Button>
      <Button variant="glass" onclick={submitManual}>{r.add}</Button>
    </div>
    </div>
  {/if}
{/snippet}

<PageHeader title={r.title} id="routing-title" />

<div class="scroll body">
  <div class="stack">
    {#if suggested.length && !suggestionClosed}
      <!-- A suggestion only: adding goes through the same confirmation as adding by hand. -->
      <div class="expand" out:collapse>
        <Banner
          tone="info"
          text={r.suggestAwesun}
          actionLabel={r.suggestAdd}
          onaction={() => offerBundle(suggested)}
          ondismiss={() => (suggestionClosed = true)}
        />
      </div>
    {/if}

    <Panel id="direct-apps" title={r.directGroup} hint={r.directHint} flush>
      {#snippet aside()}
        <span class="t4 count" class:tone-warn={(rules?.direct_programs.length ?? 0) > 0}>{r.directCount(rules?.direct_programs.length ?? 0)}</span>
        <Menu
          label={r.addProgram}
          text={r.addProgram}
          items={directItems}
          onopen={refreshRunning}
          onselect={(id) => onPick('direct', id)}
        />
      {/snippet}
      {@render manualRow('direct')}
      {#if pendingDirect}
        <div class="expand" out:collapse>
          <div class="pending">
            <InlineConfirm
              id="direct-confirm"
              text={(pendingSkipped.length ? r.awesunSkipped(pendingSkipped.join(copy.common.listSeparator)) : '') +
                r.confirmDirect(pendingDirect.join(copy.common.listSeparator))}
              confirmLabel={r.confirmDirectAction}
              danger
              onconfirm={confirmDirect}
              oncancel={() => {
                pendingDirect = null;
                pendingSkipped = [];
              }}
            />
          </div>
        </div>
      {/if}
      {#if rules && rules.direct_programs.length}
        <ul class="rows">
          {#each rules.direct_programs as program (program)}
            <li class="row">
              <span class="name">
                <span class="t3 truncate" title={program}>{program}</span>
                {#if unchecked(program)}<span class="t4 tone-warn" title={r.uncheckedHint}>{r.unchecked}：{r.uncheckedHint}</span>{/if}
              </span>
              <Button
                variant="text"
                aria-label={r.removeLabel(program)}
                onclick={() => rules && save({ ...rules, direct_programs: rules.direct_programs.filter((x) => x !== program) })}
              >
                {r.remove}
              </Button>
            </li>
          {/each}
        </ul>
      {:else if rules && manualFor !== 'direct'}
        <p class="t4 empty">{r.directEmpty}</p>
      {/if}
    </Panel>

    <Panel id="line-apps" title={r.lineAppsGroup} hint={r.lineAppsHint} flush>
      {#snippet aside()}
        <Menu
          label={r.addProgram}
          text={r.addProgram}
          disabled={app.lines.lines.length === 0}
          items={lineAppItems}
          onopen={refreshRunning}
          onselect={(id) => onPick('line', id)}
        />
      {/snippet}
      {@render manualRow('line')}
      {#if rules && rules.program_lines.length}
        <ul class="rows">
          {#each rules.program_lines as p, i (p.program)}
            {@const name = lineName(p.line_id)}
            {@const blocked = lineBlock(p, i, name)}
            <li class="row">
              <span class="name">
                <span class="t3 truncate" title={p.program}>{p.program}</span>
                {#if unchecked(p.program)}<span class="t4 tone-warn" title={r.uncheckedHint}>{r.unchecked}：{r.uncheckedHint}</span>{/if}
                {#if blocked}<span class="t4 tone-warn">{blocked}</span>{/if}
              </span>
              <Menu
                label={r.lineFor(p.program)}
                text={name ?? r.lineMissing}
                chevron
                invalid={!name}
                align="end"
                items={lineItems(p.line_id)}
                onselect={(lineId) => setLine(p, lineId)}
              />
              <Button
                variant="text"
                aria-label={r.removeLabel(p.program)}
                onclick={() => rules && save({ ...rules, program_lines: rules.program_lines.filter((x) => x.program !== p.program) })}
              >
                {r.remove}
              </Button>
            </li>
          {/each}
        </ul>
      {:else if rules && manualFor !== 'line'}
        <p class="t4 empty">{r.lineAppsEmpty}</p>
      {/if}
    </Panel>
  </div>
</div>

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
  .count {
    white-space: nowrap;
  }
  .pending {
    display: flex;
    padding: var(--space-2) var(--space-2) var(--space-2) var(--space-4);
    border-bottom: var(--hairline) solid var(--divider);
  }
  .rows {
    display: flex;
    flex-direction: column;
  }
  .rows > li + li {
    border-top: var(--hairline) solid var(--divider);
  }
  .row {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-height: var(--row-h);
    padding: var(--space-1) var(--space-2) var(--space-1) var(--space-4);
  }
  .name {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-width: 0;
  }
  .empty {
    padding: var(--space-3) var(--space-4);
  }
  .manual {
    display: flex;
    align-items: flex-start;
    gap: var(--space-2);
    padding: var(--space-3) var(--space-2) var(--space-3) var(--space-4);
    border-bottom: var(--hairline) solid var(--divider);
  }
  .grow {
    flex: 1;
    min-width: 0;
  }
  @container window (width < 860px) {
    .stack {
      padding: var(--space-2) var(--space-4) var(--space-4);
    }
  }
</style>
