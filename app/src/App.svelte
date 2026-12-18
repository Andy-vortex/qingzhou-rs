<script lang="ts">
  import { onMount, untrack, type Component } from 'svelte';
  import TitleBar from './components/TitleBar.svelte';
  import Rail from './components/Rail.svelte';
  import Banner from './components/Banner.svelte';
  import Home from './pages/Home.svelte';
  import Lines from './pages/Lines.svelte';
  import Routing from './pages/Routing.svelte';
  import Activity from './pages/Activity.svelte';
  import Settings from './pages/Settings.svelte';
  import Guest from './pages/Guest.svelte';
  import Guide from './pages/Guide.svelte';
  import Backup from './pages/Backup.svelte';
  import ServiceState from './pages/ServiceState.svelte';
  import { backup } from './lib/state/backup.svelte';
  import { app, PAGES } from './lib/state/app.svelte';
  import { copy } from './lib/copy';
  import type { UrlOptions } from './lib/url';
  import { useTheme } from './lib/ui/theme.svelte';
  import { collapse } from './lib/ui/motion';

  let { options }: { options: UrlOptions } = $props();

  let DevPanel: Component<{ options: UrlOptions }> | null = $state(null);

  untrack(() => {
    if (options.theme) app.themeOverride = options.theme;
    app.openLastMenu = options.openLastMenu;
  });
  useTheme();

  onMount(() => {
    void app.init({
      ...(options.scenario ? { scenario: options.scenario } : {}),
      freeze: options.freeze,
      page: options.page,
    });
    if (import.meta.env.DEV) {
      void import('./dev/DevPanel.svelte').then((m) => (DevPanel = m.default));
    }
  });

  function onkeydown(e: KeyboardEvent) {
    if (!app.guest && e.ctrlKey && !e.altKey && !e.shiftKey && /^[1-5]$/.test(e.key)) {
      const page = PAGES[Number(e.key) - 1];
      if (page) {
        e.preventDefault();
        app.go(page);
      }
    }
  }

  const strip = $derived(app.page !== 'home' && !app.guest ? (app.view?.dangerStrip ?? null) : null);
  const stripAction = $derived(app.view?.stripAction ?? null);
</script>

<svelte:window {onkeydown} />

<div class="window">
  <TitleBar />
  <div class="body">
    <!-- A guest has one read-only page, so there is nothing to navigate. -->
    {#if !app.guest}<Rail />{/if}
    <main class="content" aria-live="off">
      <!-- Strips grow in and fold away, so the page below moves instead of jumping. -->
      {#if strip}
        <div class="expand" out:collapse>
          <div class="strip">
            <!-- The status area's own first action (same state, same rules), then the way to it. -->
            <Banner
              tone="danger"
              live="assertive"
              text={strip}
              actionLabel={stripAction?.label}
              onaction={stripAction ? () => void app.act(stripAction.id) : undefined}
              busy={!!stripAction && app.busy === stripAction.id}
              actionDisabled={stripAction?.disabled ?? false}
              secondaryLabel={copy.status.dangerStripGo}
              onsecondary={() => app.go('home')}
            />
          </div>
        </div>
      {/if}
      {#if app.notice && !app.guest}
        {#key app.notice.id}
          <div class="expand" out:collapse>
          <!-- The notice holds still while the pointer or the keyboard focus is in it. -->
          <div
            class="strip"
            role="presentation"
            onmouseenter={() => app.pauseNotice()}
            onmouseleave={() => app.resumeNotice()}
            onfocusin={() => app.pauseNotice()}
            onfocusout={(e) => {
              if (!(e.currentTarget as HTMLElement).contains(e.relatedTarget as Node | null)) app.resumeNotice();
            }}
          >
            <Banner
              tone={app.notice.tone}
              title={app.notice.title ?? undefined}
              text={app.notice.text}
              actionLabel={app.notice.action && !(app.notice.action.page && app.notice.action.page === app.page) ? app.notice.action.label : undefined}
              secondaryLabel={app.notice.secondary && !(app.notice.secondary.page && app.notice.secondary.page === app.page) ? app.notice.secondary.label : undefined}
              onsecondary={app.notice.secondary ? () => { const a = app.notice?.secondary; app.dismissNotice(); a?.run(); } : undefined}
              onaction={app.notice.action ? () => { const a = app.notice?.action; app.dismissNotice(); a?.run(); } : undefined}
              ondismiss={() => app.dismissNotice()}
            />
          </div>
          </div>
        {/key}
      {/if}

      {#if (app.link.state === 'unavailable' || app.link.state === 'incompatible') && app.guideOpen}
        <div class="page enter">
          <Guide />
        </div>
      {:else if app.link.state === 'unavailable' || app.link.state === 'incompatible'}
        <div class="page enter">
          <ServiceState kind={app.link.state} probe={app.serviceProbe} />
        </div>
      {:else if app.link.state === 'connecting' || !app.loaded}
        <div class="state t4" role="status">{app.link.state === 'connecting' ? copy.link.connecting : copy.common.loading}</div>
      {:else}
        {#if backup.view && !app.guest && app.page === 'settings'}
          <div class="page enter">
            <Backup />
          </div>
        {:else if app.guideOpen}
          <div class="page enter">
            <Guide />
          </div>
        {:else if app.guest}
          <div class="page enter">
            <Guest />
          </div>
        {:else}
        {#key app.page}
          <div class="page enter">
            {#if app.page === 'home'}
              <Home />
            {:else if app.page === 'lines'}
              <Lines />
            {:else if app.page === 'routing'}
              <Routing />
            {:else if app.page === 'activity'}
              <Activity />
            {:else}
              <Settings />
            {/if}
          </div>
        {/key}
        {/if}
      {/if}
    </main>
  </div>
</div>

{#if DevPanel}
  <DevPanel {options} />
{/if}

<style>
  .window {
    display: flex;
    flex-direction: column;
    height: 100%;
    container: window / inline-size;
  }
  .body {
    display: flex;
    flex: 1;
    min-height: 0;
  }
  .content {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-width: 0;
    min-height: 0;
  }
  .strip {
    padding: var(--space-2) var(--pad-page) 0;
  }
  .page {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
  }
  .state {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: var(--space-3);
    flex: 1;
    color: var(--ink-2);
  }
  @container window (width < 860px) {
    .strip {
      padding: var(--space-2) var(--space-4) 0;
    }
  }

  /* Fixed window sizes for previews in a plain browser (?frame=…). */
  :global(html[data-frame]) :global(body) {
    display: grid;
    place-items: center;
  }
  :global(html[data-frame]) :global(#app) {
    height: auto;
    outline: var(--hairline) solid var(--glass-line);
    overflow: hidden;
  }
  :global(html[data-frame='default'] #app) {
    width: var(--frame-default-w);
    height: var(--frame-default-h);
  }
  :global(html[data-frame='min'] #app) {
    width: var(--frame-min-w);
    height: var(--frame-min-h);
  }
  :global(html[data-frame='compact'] #app) {
    width: var(--frame-compact-w);
    height: var(--frame-compact-h);
  }
  :global(html[data-frame='wide'] #app) {
    width: var(--frame-wide-w);
    height: var(--frame-wide-h);
  }
</style>
