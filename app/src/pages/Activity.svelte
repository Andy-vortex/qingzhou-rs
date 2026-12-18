<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import type { ActivityEntry, CoreLogLine } from '@proto';
  import PageHeader from '../components/PageHeader.svelte';
  import Tag from '../components/Tag.svelte';
  import Segmented from '../components/Segmented.svelte';
  import Button from '../components/Button.svelte';
  import TextField from '../components/TextField.svelte';
  import Icon from '../components/Icon.svelte';
  import DiagnosticsExport from '../components/DiagnosticsExport.svelte';
  import { app } from '../lib/state/app.svelte';
  import { copy } from '../lib/copy';
  import {
    FILTER_KINDS,
    errorCount,
    eventRows,
    logRows,
    matchesFilter,
    mergeEntries,
    mergeLog,
    type EventFilter,
    type LogFilter,
  } from '../lib/present/activity';

  const a = copy.activity;
  const PAGE = 50;
  const LOG_MAX = 120;
  type Tab = 'events' | 'connections';

  let tab = $state<Tab>('events');
  let eventFilter: EventFilter = $state('all');
  let logFilter: LogFilter = $state('all');
  let search = $state('');
  let paused = $state(false);
  let events: ActivityEntry[] = $state([]);
  let nextBefore = $state<number | null>(null);
  let loadingMore = $state(false);
  let log: CoreLogLine[] = $state([]);
  let skipped = $state(false);
  /** Nothing is said about an empty list before the first answer arrives. */
  let eventsLoaded = $state(false);
  let logLoaded = $state(false);

  /** First page for the current filter; the service filters by kind and pages by sequence number. */
  async function loadEvents(more = false) {
    const b = app.backend;
    if (!b) return;
    const filter = eventFilter;
    loadingMore = more;
    const page = await app.run(async () =>
      b.listActivity({ before: more ? nextBefore : null, limit: PAGE, kinds: FILTER_KINDS[filter] }),
    );
    loadingMore = false;
    if (!page || filter !== eventFilter) return;
    events = more ? mergeEntries(events, page.entries) : mergeEntries([], page.entries);
    nextBefore = page.next_before;
    eventsLoaded = true;
  }

  async function loadLog() {
    const tail = await app.run(async () => app.backend?.tailCoreLog(null, LOG_MAX));
    if (tail) {
      log = mergeLog([], tail.lines, LOG_MAX);
      skipped = tail.skipped;
    }
    logLoaded = true;
  }

  // Reload when the filter changes and after the link comes back (epoch).
  $effect(() => {
    void eventFilter;
    void app.epoch;
    untrack(() => void loadEvents());
  });

  onMount(() => {
    void loadLog();
    const offActivity = app.onActivity((e) => {
      if (matchesFilter(e, eventFilter)) events = mergeEntries(events, [e]);
    });
    const offLog = app.onCoreLog((lines) => {
      if (!paused) log = mergeLog(log, lines, LOG_MAX);
    });
    return () => {
      offActivity();
      offLog();
    };
  });

  const rows = $derived(eventRows(events, app.now));
  const logView = $derived(logRows(log, app.lines, logFilter, search));
  const errors = $derived(errorCount(log));

  const tabs = [
    { value: 'events', label: a.tabEvents },
    { value: 'connections', label: a.tabConnections },
  ] as const;
  const eventFilters = [
    { value: 'all', label: a.filterAll },
    { value: 'switch', label: a.filterSwitch },
    { value: 'check', label: a.filterCheck },
    { value: 'alert', label: a.filterAlert },
  ] as const;
  const logFilters = $derived([
    { value: 'all', label: a.filterAll },
    { value: 'line', label: a.filterLine },
    { value: 'direct', label: a.filterDirect },
    { value: 'error', label: a.filterError(errors), reserve: a.filterErrorReserve },
  ] as const);

  async function clear() {
    await app.run(async () => app.backend?.clearCoreLog());
    log = [];
    skipped = false;
  }

  const live = $derived(!(tab === 'connections' && paused));

  async function togglePause() {
    paused = !paused;
    if (!paused) {
      const after = log.at(-1)?.seq ?? null;
      const tail = await app.run(async () => app.backend?.tailCoreLog(after, LOG_MAX));
      if (tail) {
        log = mergeLog(log, tail.lines, LOG_MAX);
        skipped = skipped || tail.skipped;
      }
    }
  }
</script>

<PageHeader title={a.title} id="activity-title">
  {#snippet badge()}
    <!-- What is on screen: events always come in; the connections list follows the pause button. -->
    <span id="activity-live"><Tag text={live ? a.liveTag : a.pausedTag} tone={live ? 'accent' : 'idle'} /></span>
  {/snippet}
  {#snippet actions()}
    <Segmented options={tabs} bind:value={tab} label={a.tabsLabel} />
  {/snippet}
</PageHeader>

<div class="toolbar">
  {#if tab === 'events'}
    <Segmented options={eventFilters} bind:value={eventFilter} label={a.eventFilterLabel} />
  {:else}
    <Segmented options={logFilters} bind:value={logFilter} label={a.connFilterLabel} />
    <div class="search">
      <TextField id="log-search" icon="search" bind:value={search} ariaLabel={a.search} placeholder={a.search} type="search" />
    </div>
  {/if}
</div>

<div class="frame">
  <div class="frosted panel">
    {#if tab === 'events'}
      <div class="scroll list" role="log" aria-labelledby="activity-title">
        {#if !eventsLoaded}
          <p class="t4 empty" role="status">{copy.common.reading}</p>
        {:else if rows.length === 0}
          <p class="t4 empty">{a.eventsEmpty}</p>
        {:else}
          <ul>
            {#each rows as row (row.key)}
              {#if row.type === 'day'}
                <li class="day t4">{row.text}</li>
              {:else}
                <li class="event lv-{row.level}">
                  <span class="t4 num time">{row.time}</span>
                  <span class="lv" aria-hidden="true">
                    {#if row.level === 'info'}<span class="pip"></span>{:else if row.level === 'ok'}<Icon name="check" size={16} />{:else}<Icon name="alert" size={16} />{/if}
                  </span>
                  <span class="t3 text">{row.text}</span>
                </li>
              {/if}
            {/each}
          </ul>
          {#if nextBefore !== null}
            <div class="more">
              <Button variant="text" busy={loadingMore} onclick={() => loadEvents(true)}>{a.loadMore}</Button>
            </div>
          {/if}
        {/if}
      </div>
      <footer class="foot">
        <DiagnosticsExport id="activity-diag">
          {#snippet lead()}<span class="t4">{a.eventsFooter}</span>{/snippet}
        </DiagnosticsExport>
      </footer>
    {:else}
      <div class="thead" role="presentation">
        <span class="t4 c-time">{a.colTime}</span>
        <span class="t4 c-line">{a.colLine}</span>
        <span class="t4 c-target">{a.colTarget}</span>
        <span class="t4 c-reason">{a.colReason}</span>
      </div>
      <div class="scroll list" role="log" aria-labelledby="activity-title">
        {#if !logLoaded}
          <p class="t4 empty" role="status">{copy.common.reading}</p>
        {:else if logView.length === 0}
          <p class="t4 empty">{log.length ? a.connectionsNoMatch : a.connectionsEmpty}</p>
        {:else}
          <ul>
            {#each logView as row (row.key)}
              <li class="conn r-{row.route}">
                <span class="t4 num c-time">{row.time}</span>
                <span class="t3 truncate c-line" title={row.label}>{row.label}</span>
                <span class="t3 num truncate c-target" title={row.target}>
                  {row.target}{#if row.error}<span class="err">{a.withError(row.error)}</span>{/if}
                </span>
                <span class="t4 truncate c-reason">{row.reason}</span>
              </li>
            {/each}
          </ul>
        {/if}
      </div>
      <footer class="foot">
        <span class="t4 grow">{paused ? a.paused : skipped ? a.connectionsFooterSkipped : a.connectionsFooter}</span>
        <Button variant="glass" onclick={togglePause}>{paused ? a.resume : a.pause}</Button>
        <Button variant="glass" onclick={clear}>{a.clear}</Button>
      </footer>
    {/if}
  </div>
</div>

<style>
  .toolbar {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    padding: 0 var(--pad-page) var(--space-3);
    flex: none;
  }
  .search {
    margin-left: auto;
    width: var(--search-w);
  }
  .frame {
    display: flex;
    flex: 1;
    min-height: 0;
    padding: 0 var(--pad-page) var(--pad-page);
  }
  .panel {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-height: 0;
    min-width: 0;
  }
  .list {
    flex: 1;
    min-height: 0;
    padding: var(--space-1) 0;
  }
  .empty {
    padding: var(--space-6) var(--space-4);
    text-align: center;
  }
  .day {
    padding: var(--space-3) var(--space-4) var(--space-1);
    font-weight: var(--fw-strong);
  }
  /* Time and mark stay on the first line when the text wraps. */
  .event {
    display: grid;
    grid-template-columns: auto auto 1fr;
    align-items: baseline;
    gap: var(--space-3);
    padding: var(--space-1) var(--space-4);
  }
  .time {
    color: var(--ink-2);
  }
  .lv {
    display: grid;
    place-items: center;
    align-self: start;
    width: var(--icon-inline);
    height: var(--lh-3);
    transform: translateY(var(--icon-optical-y));
  }
  .pip {
    width: var(--space-1);
    height: var(--space-1);
    border-radius: var(--radius-pill);
    background: var(--ink-3);
  }
  .lv-ok .lv {
    color: var(--ok-text);
  }
  .more {
    display: flex;
    justify-content: center;
    padding: var(--space-2) 0;
  }
  .lv-warn .lv,
  .lv-warn .text {
    color: var(--warn-text);
  }
  .lv-danger .lv,
  .lv-danger .text {
    color: var(--danger-text);
  }
  .thead,
  .conn {
    display: grid;
    grid-template-columns: var(--col-time) minmax(var(--col-line-min), var(--col-line-max)) minmax(0, 1fr) var(--col-reason);
    align-items: baseline;
    gap: var(--space-3);
    padding: 0 var(--space-4);
  }
  .thead {
    min-height: var(--control-h);
    align-items: center;
    border-bottom: var(--hairline) solid var(--divider);
  }
  .conn {
    padding-top: var(--space-1);
    padding-bottom: var(--space-1);
  }
  .conn + .conn {
    border-top: var(--hairline) solid var(--divider);
  }
  .c-time {
    color: var(--ink-2);
  }
  .r-direct .c-line {
    color: var(--ink-2);
  }
  .r-line .c-line {
    color: var(--accent-text);
  }
  .r-error .c-line,
  .err {
    color: var(--danger-text);
  }
  .foot {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    min-height: var(--row-h);
    padding: var(--space-1) var(--space-2) var(--space-1) var(--space-4);
    border-top: var(--hairline) solid var(--divider);
  }
  .grow {
    flex: 1;
    min-width: 0;
  }
  @container window (width < 860px) {
    .toolbar {
      padding: 0 var(--space-4) var(--space-3);
    }
    .frame {
      padding: 0 var(--space-4) var(--space-4);
    }
    .thead,
    .conn {
      grid-template-columns: var(--col-time) minmax(var(--col-line-min-compact), var(--col-line-max-compact)) minmax(0, 1fr);
    }
    .c-reason {
      display: none;
    }
  }
</style>
