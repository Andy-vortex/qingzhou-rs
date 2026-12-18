<script lang="ts">
  /*
   * Development-only state panel. Loaded through `import.meta.env.DEV`, so production builds do
   * not contain it. Toggle with Ctrl+Shift+D or open with ?dev=1.
   */
  import { untrack } from 'svelte';
  import { app, PAGES, type PageId } from '../lib/state/app.svelte';
  import { SCENARIO_IDS, SCENARIO_LABELS, type ScenarioId } from '../lib/backend/scenario-ids';
  import { FRAMES, type FrameId, type UrlOptions } from '../lib/url';
  import type { Theme as ThemePreference } from '@proto';

  let { options }: { options: UrlOptions } = $props();
  const initial = untrack(() => options);
  let open = $state(initial.dev);
  let frame: FrameId | 'fill' = $state(initial.frame ?? 'fill');
  let motion = $state(initial.reduceMotion);
  let transparency = $state(initial.reduceTransparency);

  function onkeydown(e: KeyboardEvent) {
    if (e.ctrlKey && e.shiftKey && (e.key === 'D' || e.key === 'd')) {
      e.preventDefault();
      open = !open;
    }
  }

  function syncUrl() {
    const p = new URLSearchParams(window.location.search);
    p.set('page', app.page);
    if (app.scenario) p.set('state', app.scenario);
    else p.delete('state');
    const theme = app.themeOverride;
    if (theme) p.set('theme', theme);
    else p.delete('theme');
    if (frame !== 'fill') p.set('frame', frame);
    else p.delete('frame');
    if (motion) p.set('motion', 'reduce');
    else p.delete('motion');
    if (transparency) p.set('transparency', 'reduce');
    else p.delete('transparency');
    if (app.frozen) p.set('freeze', '1');
    else p.delete('freeze');
    p.set('dev', '1');
    history.replaceState(null, '', `${location.pathname}?${p.toString()}`);
  }

  async function pick(id: ScenarioId) {
    await app.applyScenario(id);
    syncUrl();
  }

  function setTheme(t: ThemePreference | null) {
    app.themeOverride = t;
    syncUrl();
  }

  function setFrame(f: FrameId | 'fill') {
    frame = f;
    const root = document.documentElement;
    if (f === 'fill') delete root.dataset['frame'];
    else root.dataset['frame'] = f;
    syncUrl();
  }

  function setPage(p: PageId) {
    app.go(p);
    syncUrl();
  }

  function toggleMotion() {
    motion = !motion;
    if (motion) document.documentElement.dataset['motion'] = 'reduce';
    else delete document.documentElement.dataset['motion'];
    syncUrl();
  }

  function toggleTransparency() {
    transparency = !transparency;
    if (transparency) document.documentElement.dataset['transparency'] = 'reduce';
    else delete document.documentElement.dataset['transparency'];
    syncUrl();
  }

  function toggleFreeze() {
    app.setFrozen(!app.frozen);
    syncUrl();
  }

  function openView(view: 'toast', kind?: string) {
    const p = new URLSearchParams();
    p.set('view', view);
    if (kind) p.set('kind', kind);
    if (app.scenario) p.set('state', app.scenario);
    if (app.themeOverride) p.set('theme', app.themeOverride);
    window.open(`${location.pathname}?${p.toString()}`, '_blank');
  }
</script>

<svelte:window {onkeydown} />

{#if open}
  <aside class="dev solid-float scroll" aria-label="状态切换面板（开发用）">
    <div class="head">
      <strong class="t3 strong">状态切换</strong>
      <button type="button" class="link t4" onclick={() => (open = false)}>收起 Ctrl+Shift+D</button>
    </div>

    <p class="t4 cap">页面</p>
    <div class="chips">
      {#each PAGES as p (p)}
        <button type="button" class="chip t4" class:on={app.page === p} onclick={() => setPage(p)}>{p}</button>
      {/each}
    </div>

    <p class="t4 cap">状态</p>
    <div class="list">
      {#each SCENARIO_IDS as id (id)}
        <button type="button" class="row t4" class:on={app.scenario === id} onclick={() => pick(id)}>
          <span class="mono">{id}</span>
          <span class="muted">{SCENARIO_LABELS[id]}</span>
        </button>
      {/each}
    </div>

    <p class="t4 cap">主题</p>
    <div class="chips">
      <button type="button" class="chip t4" class:on={app.themeOverride === null} onclick={() => setTheme(null)}>跟随偏好</button>
      <button type="button" class="chip t4" class:on={app.themeOverride === 'light'} onclick={() => setTheme('light')}>light</button>
      <button type="button" class="chip t4" class:on={app.themeOverride === 'dark'} onclick={() => setTheme('dark')}>dark</button>
    </div>

    <p class="t4 cap">窗口尺寸</p>
    <div class="chips">
      <button type="button" class="chip t4" class:on={frame === 'fill'} onclick={() => setFrame('fill')}>铺满</button>
      {#each Object.entries(FRAMES) as [id, f] (id)}
        <button type="button" class="chip t4" class:on={frame === id} onclick={() => setFrame(id as FrameId)}>{id} {f.width}×{f.height}</button>
      {/each}
    </div>

    <p class="t4 cap">其他</p>
    <div class="chips">
      <button type="button" class="chip t4" class:on={motion} onclick={toggleMotion}>减少动态</button>
      <button type="button" class="chip t4" class:on={transparency} onclick={toggleTransparency}>减少透明</button>
      <button type="button" class="chip t4" class:on={app.frozen} onclick={toggleFreeze}>冻结时钟</button>
      <button type="button" class="chip t4" onclick={() => openView('toast', 'danger')}>提醒·危险</button>
      <button type="button" class="chip t4" onclick={() => openView('toast', 'recovered')}>提醒·恢复</button>
      <button type="button" class="chip t4" onclick={() => openView('toast', 'tray')}>提醒·托盘</button>
    </div>
  </aside>
{/if}

<style>
  .dev {
    position: fixed;
    right: var(--space-3);
    bottom: var(--space-3);
    z-index: 100;
    width: var(--dev-panel-w);
    max-height: calc(100vh - 2 * var(--space-3));
    padding: var(--space-3);
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    user-select: none;
  }
  .head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .cap {
    margin-top: var(--space-1);
    font-weight: var(--fw-strong);
  }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-1);
  }
  .chip,
  .row,
  .link {
    border: var(--hairline) solid var(--glass-line);
    border-radius: var(--radius-control);
    background: transparent;
    color: var(--ink-1);
    padding: 0 var(--space-2);
    cursor: pointer;
  }
  .link {
    border-color: transparent;
    color: var(--accent-text);
  }
  .chip.on,
  .row.on {
    background: var(--accent-soft);
    border-color: var(--accent);
  }
  .list {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }
  .row {
    display: flex;
    justify-content: space-between;
    gap: var(--space-2);
    text-align: left;
    padding: var(--space-1) var(--space-2);
  }
  .mono {
    font-variant-numeric: tabular-nums;
  }
</style>
