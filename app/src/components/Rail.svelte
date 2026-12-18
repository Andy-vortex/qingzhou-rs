<script lang="ts">
  import Icon from './Icon.svelte';
  import type { IconName } from './icons';
  import { copy } from '../lib/copy';
  import { app, type PageId } from '../lib/state/app.svelte';
  import { press } from '../lib/ui/press';

  const items: Array<{ id: PageId; icon: IconName; label: string }> = [
    { id: 'home', icon: 'home', label: copy.nav.home },
    { id: 'lines', icon: 'lines', label: copy.nav.lines },
    { id: 'routing', icon: 'routing', label: copy.nav.routing },
    { id: 'activity', icon: 'activity', label: copy.nav.activity },
    { id: 'settings', icon: 'settings', label: copy.nav.settings },
  ];

  const nav = $derived(app.view?.nav ?? { text: copy.status.navIdle, tone: 'idle' as const });
  /** The whole status line, as the home status title says it (hover and keyboard focus). */
  const full = $derived(app.view?.title ?? nav.text);
  let tipHidden = $state(false);
</script>

<nav class="rail" aria-label={copy.nav.label}>
  <ul class="items">
    {#each items as item, i (item.id)}
      <li>
        <button
          type="button"
          class="item hoverable"
          class:current={app.page === item.id}
          aria-current={app.page === item.id ? 'page' : undefined}
          aria-keyshortcuts="Control+{i + 1}"
          onclick={() => app.go(item.id)}
          {@attach press}
        >
          <Icon name={item.icon} size={20} />
          <span class="t4 label">{item.label}</span>
        </button>
      </li>
    {/each}
  </ul>

  <div class="status-wrap" class:tip-hidden={tipHidden} role="presentation" onmouseleave={() => (tipHidden = false)}>
    <button
      type="button"
      class="status hoverable tone-{nav.tone}"
      aria-describedby="rail-status-tip"
      onclick={() => app.go('home')}
      onblur={() => (tipHidden = false)}
      onkeydown={(e) => {
        if (e.key === 'Escape') tipHidden = true;
      }}
      {@attach press}
    >
      <span class="dot" aria-hidden="true"></span>
      <span class="t4 label" aria-live="polite">{nav.text}</span>
    </button>
    <span class="tip t4 solid-float" role="tooltip" id="rail-status-tip">{full}</span>
  </div>
</nav>

<style>
  .status-wrap {
    position: relative;
    display: flex;
    flex-direction: column;
  }
  /* Beside the capsule, over the page; shown on hover and keyboard focus, Esc hides it. */
  .tip {
    position: absolute;
    left: calc(100% + var(--space-2));
    bottom: 0;
    z-index: 30;
    width: max-content;
    max-width: var(--tip-max-w);
    padding: var(--space-1) var(--space-2);
    border-radius: var(--radius-control);
    color: var(--ink-1);
    opacity: 0;
    visibility: hidden;
    pointer-events: none;
    transition: opacity var(--dur-fast) var(--ease-out);
  }
  .status-wrap:hover .tip,
  .status:focus-visible + .tip {
    opacity: 1;
    visibility: visible;
  }
  .status-wrap.tip-hidden .tip {
    opacity: 0;
    visibility: hidden;
  }
  .rail {
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    width: var(--rail-w);
    flex: none;
    padding: var(--space-2) var(--space-2) var(--space-4);
  }
  .items {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }
  .item,
  .status {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: var(--space-1);
    width: 100%;
    padding: var(--space-2) 0;
    border: var(--hairline) solid transparent;
    border-radius: var(--radius-control);
    background: transparent;
    color: var(--ink-2);
    transition: color var(--dur-mid) var(--ease-out);
  }
  .item .label {
    color: inherit;
  }
  .item.current {
    color: var(--accent-text);
    background: var(--glass-fill);
    border-color: var(--glass-line);
    box-shadow: var(--edge-glass);
  }
  .item.current .label {
    font-weight: var(--fw-strong);
  }
  .dot {
    width: var(--space-2);
    height: var(--space-2);
    border-radius: var(--radius-pill);
    background: var(--idle);
    transition: background-color var(--dur-mid) var(--ease-out);
  }
  .tone-ok .dot {
    background: var(--ok);
  }
  .tone-warn .dot {
    background: var(--warn);
  }
  .tone-danger .dot {
    background: var(--danger);
  }
  .tone-working .dot {
    background: var(--accent);
  }
  .tone-ok .label {
    color: var(--ok-text);
  }
  .tone-warn .label {
    color: var(--warn-text);
  }
  .tone-danger .label {
    color: var(--danger-text);
  }
  @media (forced-colors: active) {
    .item.current {
      border-color: Highlight;
    }
  }
</style>
