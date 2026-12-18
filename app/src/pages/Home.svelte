<script lang="ts">
  import StatusRing from '../components/StatusRing.svelte';
  import Button from '../components/Button.svelte';
  import Panel from '../components/Panel.svelte';
  import TechDetails from '../components/TechDetails.svelte';
  import ImportEntries from '../components/ImportEntries.svelte';
  import Tag from '../components/Tag.svelte';
  import Banner from '../components/Banner.svelte';
  import Icon from '../components/Icon.svelte';
  import CheckIcon from '../components/CheckIcon.svelte';
  import { app } from '../lib/state/app.svelte';
  import { copy } from '../lib/copy';
  import { homeLines, lineProblem, lineSecondary, lineTitle } from '../lib/present/lines';
  import { switchNote } from '../lib/present/status';
  import { collapse, swapIn, swapOut } from '../lib/ui/motion';
  import { closeSuggestion, suggestionClosed } from '../lib/ui/local';
  import { press, pressRow } from '../lib/ui/press';

  const view = $derived(app.view);
  const shownLines = $derived(homeLines(app.lines, app.status));
  const banners = $derived((view?.banners ?? []).filter((b) => !app.dismissed.includes(b.id)));
  // A quiet hint for a routing suggestion, until it is looked at or closed (remembered on this computer).
  let hintClosed = $state(false);
  const showHint = $derived(app.suggestedDirect.length > 0 && !hintClosed && !suggestionClosed(app.suggestedDirect));
  function closeHint() {
    closeSuggestion(app.suggestedDirect);
    hintClosed = true;
  }
  const selectedId = $derived(app.status?.selected_line ?? app.lines.selected);

  let rowEls: HTMLButtonElement[] = $state([]);
  function rowKey(e: KeyboardEvent, i: number) {
    const next = e.key === 'ArrowDown' ? i + 1 : e.key === 'ArrowUp' ? i - 1 : -1;
    if (next >= 0 && rowEls[next]) {
      e.preventDefault();
      rowEls[next]?.focus();
    }
  }
</script>

{#if view}
  <div class="scroll page-scroll">
    <div class="stack">
      {#if app.legacyRunning}
        <!-- Informs only: connecting stays available; the service checks for itself. -->
        <div class="expand" out:collapse><div class="item">
        <Banner
          tone="warn"
          title={copy.home.legacyTitle}
          text={copy.home.legacyText}
          actionLabel={copy.home.legacyRecheck}
          busy={app.legacyChecking}
          onaction={() => app.recheckLegacy()}
        />
        </div></div>
      {/if}
      {#if showHint}
        <div class="expand" out:collapse><div class="item">
          <Banner tone="info" text={copy.home.suggestAssist} actionLabel={copy.home.suggestGo} onaction={() => app.go('routing')} ondismiss={closeHint} />
        </div></div>
      {/if}
      {#each banners as b (b.id)}
        <div class="expand" out:collapse><div class="item">
          <Banner
            tone={b.tone}
            text={b.text}
            actionLabel={b.action?.label}
            onaction={() => app.go('activity')}
            ondismiss={() => app.dismissBanner(b.id)}
          />
        </div></div>
      {/each}

      <!-- Status area: one frosted panel, one ring, one title, one big button. -->
      <section class="hero frosted tone-{view.tone}" aria-labelledby="status-title">
        <StatusRing {...view.ring} />
        <div class="hero-main">
          <div class="swap" aria-live="polite" aria-atomic="true">
            {#key view.title}
              <h1 class="t1 title" id="status-title" in:swapIn out:swapOut>{view.title}</h1>
            {/key}
          </div>
          <div class="swap message-box">
            {#key view.key}
              <div class="message" in:swapIn out:swapOut>
                <p class="t3 muted clamp-2">{view.message}</p>
                {#if view.foreignProgram}
                  <!-- Long folders shrink in the middle; the file name and process id stay. Selectable. -->
                  {#if view.foreignProgram.file}
                    <p class="t4 program" class:whole={view.foreignProgram.shortened} title="{view.foreignProgram.dir}{view.foreignProgram.file}">
                      <span class="flat">{copy.status.foreignProgram}</span><span class="dir">{view.foreignProgram.dir}</span><span class="flat">{view.foreignProgram.file}{copy.status.foreignPid(view.foreignProgram.pid)}</span>
                    </p>
                  {:else}
                    <p class="t4 program">{copy.status.foreignPidOnly(view.foreignProgram.pid)}</p>
                  {/if}
                {/if}
                {#if view.caution}<p class="t3 strong tone-danger">{view.caution}</p>{/if}
              </div>
            {/key}
          </div>
          {#if view.meta}<p class="t4 num">{view.meta}</p>{/if}
          {#if view.detail}
            <TechDetails id="failure-detail" detail={view.detail} />
          {/if}

          {#if view.stats.length}
            <dl class="stats">
              {#each view.stats as s (s.label)}
                <div class="stat">
                  <dt class="t4">{s.label}</dt>
                  <dd class="t2 num" class:tone-danger={s.tone === 'danger'} class:muted={s.tone === 'working'}>{s.value}</dd>
                </div>
              {/each}
            </dl>
          {/if}

          {#if view.actions.length}
            <div class="actions">
              {#each view.actions as a, i (a.id)}
                <Button
                  variant={a.kind}
                  size={i === 0 ? 'hero' : 'md'}
                  disabled={a.disabled}
                  busy={app.busy === a.id}
                  onclick={() => app.act(a.id)}
                >
                  {a.label}
                </Button>
              {/each}
            </div>
          {/if}
        </div>
      </section>

      {#if view.hasLines}
        <div class="cols">
          <Panel title={copy.home.linesGroup} id="home-lines" flush>
            {#snippet aside()}
              <Button variant="text" onclick={() => app.go('lines')}>{copy.actions.manageLines}</Button>
            {/snippet}
            {#if shownLines.length}
              <ul class="rows">
                {#each shownLines as line, i (line.id)}
                  {@const tag = view.lineTags[line.id]}
                  <li>
                    <button
                      bind:this={rowEls[i]}
                      type="button"
                      class="row hoverable"
                      class:selected={line.id === selectedId}
                      aria-current={line.id === selectedId ? 'true' : undefined}
                      aria-label={copy.lines.selectLine(line.name)}
                      onclick={() => app.selectLine(line.id)}
                      onkeydown={(e) => rowKey(e, i)}
                      {@attach pressRow}
                    >
                      <span class="radio" aria-hidden="true"></span>
                      <span class="name" title={lineTitle(line)}>
                        <span class="t3 truncate">{line.name}</span>
                        <span class="t4 truncate" class:tone-warn={!line.usable}>{lineProblem(line) ?? lineSecondary(line)}</span>
                      </span>
                      {#if line.insecure_tls}
                        <span class="warn-mark" title={copy.lines.insecureHint}>
                          <Icon name="alert" size={16} label={copy.lineTags.insecure} />
                        </span>
                      {/if}
                      {#if tag}<span class="t4 row-tag tag-{tag.tone}">{tag.text}</span>{/if}
                    </button>
                  </li>
                {/each}
              </ul>
            {:else}
              <p class="t4 note">{copy.home.noPinned}</p>
            {/if}
            <!-- Whether switching lines can briefly use the real IP, where lines are switched. -->
            <p class="t4 foot switch-note">{switchNote(app.status)}</p>
          </Panel>

          <Panel title={copy.checks.group} id="home-checks" flush>
            {#snippet aside()}
              <Tag text={view.checkSummary.text} tone={view.checkSummary.tone} />
            {/snippet}
            <ul class="rows">
              {#each view.checks as row (row.key)}
                <li class="check">
                  <CheckIcon state={row.state} />
                  <span class="t3 truncate check-title" title={row.title}>{row.title}</span>
                  <span class="t3 num truncate detail" title={row.detail}>{row.detail}</span>
                </li>
              {/each}
            </ul>
            <div class="foot">
              <span class="t4 truncate">{view.checkFooter}</span>
              <Button variant="text" disabled={!view.canRecheck} onclick={() => app.recheck()}>{copy.actions.recheck}</Button>
            </div>
          </Panel>
        </div>
      {:else}
        <!-- The same ways in as the empty lines page (paste, file, backup). -->
        <div class="empty">
        <Panel id="home-empty" flush>
          <ImportEntries />
        </Panel>
        </div>
      {/if}
    </div>
  </div>
{/if}

<style>
  .page-scroll {
    flex: 1;
    min-height: 0;
  }
  /*
   * Same rhythm as the other pages: 24 between groups. Banners carry their gap inside them
   * (padding-bottom), so a banner folding away takes its gap with it.
   */
  .stack {
    display: flex;
    flex-direction: column;
    padding: var(--space-4) var(--pad-page) var(--pad-page);
  }
  .item {
    padding-bottom: var(--gap-group);
  }
  .cols,
  .empty {
    margin-top: var(--gap-group);
  }

  /* ---------- Status area ---------- */
  .hero {
    display: flex;
    align-items: center;
    gap: var(--space-5);
    padding: var(--space-5);
  }
  /* Stable height: idle, starting and connected share the connected layout's height (tokens.css). */
  .hero-main {
    display: flex;
    flex-direction: column;
    justify-content: center;
    gap: var(--space-2);
    min-width: 0;
    min-height: var(--hero-content-h);
    flex: 1;
  }
  .swap {
    display: grid;
  }
  .swap > :global(*) {
    grid-area: 1 / 1;
    min-width: 0;
  }
  .title {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    transition: color var(--dur-mid) var(--ease-out);
  }
  .program {
    display: flex;
    min-width: 0;
    white-space: nowrap;
    color: var(--ink-2);
    user-select: text;
    cursor: text;
  }
  .program .dir {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .program .flat {
    flex: none;
  }
  /* Already shortened by the service (leading "…"): no second ellipsis; it wraps instead. */
  .program.whole {
    display: block;
    white-space: normal;
    overflow-wrap: anywhere;
  }
  .message-box {
    min-height: calc(var(--lh-3) * 2);
  }
  .message {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }
  .stats {
    display: flex;
    gap: var(--space-6);
    margin: var(--space-1) 0 0;
  }
  .stat {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  .stat dd {
    margin: 0;
  }
  .actions {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    margin-top: var(--space-2);
  }

  /* ---------- Two columns of panels ---------- */
  .cols {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
    gap: var(--gap-group);
    align-items: start;
  }

  /* ---------- Rows inside a flush panel ---------- */
  .rows {
    display: flex;
    flex-direction: column;
  }
  .rows > li + li {
    border-top: var(--hairline) solid var(--divider);
  }
  .row,
  .check {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    width: calc(100% - 2 * var(--space-1));
    min-height: var(--row-h);
    margin: 0 var(--space-1);
    padding: var(--space-1) var(--space-3);
    border: 0;
    border-radius: var(--radius-row);
    background: transparent;
    color: var(--ink-1);
    text-align: left;
  }
  .name {
    display: flex;
    flex-direction: column;
    min-width: 0;
    flex: 1;
  }
  .radio {
    flex: none;
    width: var(--icon-inline);
    height: var(--icon-inline);
    border-radius: var(--radius-pill);
    border: var(--hairline) solid var(--control-line);
    background: var(--glass-fill);
    box-shadow: var(--edge-glass);
    transition:
      border-color var(--dur-mid) var(--ease-out),
      box-shadow var(--dur-mid) var(--ease-out);
  }
  .row.selected .radio {
    border-color: var(--accent);
    box-shadow: inset 0 0 0 var(--space-1) var(--accent);
  }
  .row.selected .name .t3 {
    font-weight: var(--fw-strong);
  }
  .row-tag {
    flex: none;
    font-weight: var(--fw-strong);
  }
  .tag-accent,
  .tag-working {
    color: var(--accent-text);
  }
  .tag-warn {
    color: var(--warn-text);
  }
  .tag-danger {
    color: var(--danger-text);
  }
  .warn-mark {
    display: flex;
    color: var(--warn-text);
  }
  .check-title {
    flex: 1;
  }
  .detail {
    flex: none;
    max-width: 50%;
    color: var(--ink-2);
    text-align: right;
  }
  .foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    margin-top: var(--space-1);
    padding: var(--space-1) var(--space-2) 0 var(--space-4);
    border-top: var(--hairline) solid var(--divider);
  }
  .note {
    padding: var(--space-3) var(--space-4);
  }
  .switch-note {
    justify-content: flex-start;
    padding: var(--space-2) var(--space-4) var(--space-1);
  }

  @container window (width < 860px) {
    .stack {
      padding: var(--space-3) var(--space-4) var(--space-4);
    }
    .hero {
      padding: var(--space-4);
      gap: var(--space-4);
    }
    .cols {
      grid-template-columns: minmax(0, 1fr);
    }
  }
</style>
