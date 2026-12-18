<script lang="ts" module>
  export interface MenuItem {
    id: string;
    label: string;
    danger?: boolean;
    disabled?: boolean;
    /** For choice menus: marks the current choice (menuitemradio). */
    checked?: boolean;
    /** Small label shown above this item, e.g. a section name. */
    section?: string;
  }
</script>

<script lang="ts">
  import { onMount, tick } from 'svelte';
  import Icon from './Icon.svelte';
  import type { IconName } from './icons';
  import { press } from '../lib/ui/press';
  import { cssVar, fadeOut, parseUnit } from '../lib/ui/motion';
  import { MENU_MAX, clipBounds, placeMenu } from '../lib/ui/placement';
  import { copy } from '../lib/copy';

  interface Props {
    items: MenuItem[];
    onselect: (id: string) => void;
    /** Accessible name of the trigger. */
    label: string;
    /** Visible trigger text; omit for an icon-only trigger. */
    text?: string;
    icon?: IconName;
    variant?: 'glass' | 'quiet';
    align?: 'start' | 'end';
    /** Show a chevron after the text (select-like trigger). */
    chevron?: boolean;
    disabled?: boolean;
    /** Trigger gets a warning color (e.g. a missing choice). */
    invalid?: boolean;
    /** Id of the trigger, and of a visible label that names it (select-like use next to a label). */
    id?: string;
    labelledby?: string;
    /** Called as the list opens (e.g. to refresh its items); the list shows "reading" until it settles. */
    onopen?: () => void | Promise<void>;
    /** Open as soon as it mounts (used by the ?menu=last preview). */
    autoOpen?: boolean;
  }

  let {
    items,
    onselect,
    label,
    text,
    id,
    labelledby,
    icon,
    variant = 'glass',
    align = 'end',
    chevron = false,
    disabled = false,
    invalid = false,
    onopen,
    autoOpen = false,
  }: Props = $props();

  let open = $state(false);
  let loading = $state(false);
  let up = $state(false);
  let maxHeight = $state(MENU_MAX);
  let trigger: HTMLButtonElement | undefined = $state();
  let list: HTMLElement | undefined = $state();
  const uid = `menu-${Math.random().toString(36).slice(2, 8)}`;
  const isChoice = $derived(items.some((i) => i.checked !== undefined));

  function enabledItems(): HTMLElement[] {
    return list ? Array.from(list.querySelectorAll<HTMLElement>('[role^="menuitem"]:not([aria-disabled="true"])')) : [];
  }

  async function show(focus: 'first' | 'last' | 'checked' = 'checked') {
    if (disabled) return;
    // Open at once; when the items are being fetched, say so instead of waiting with nothing on screen.
    const pending = onopen?.() as Promise<void> | undefined;
    open = true;
    if (pending) {
      loading = true;
      await tick();
      place();
      list?.focus();
      try {
        await pending;
      } finally {
        loading = false;
      }
      if (!open) return;
    }
    await tick();
    place();
    await tick();
    const all = enabledItems();
    const target =
      focus === 'last'
        ? all[all.length - 1]
        : focus === 'checked'
          ? (all.find((el) => el.getAttribute('aria-checked') === 'true') ?? all[0])
          : all[0];
    target?.focus();
  }

  /* Measure the real list and fit it into the visible part of the nearest scroll container. */
  function place() {
    if (!trigger || !list) return;
    const gap = parseUnit(cssVar('--space-1'));
    const max = parseUnit(cssVar('--menu-max-h')) || MENU_MAX;
    const p = placeMenu(trigger.getBoundingClientRect(), clipBounds(trigger), list.scrollHeight, gap, max);
    up = p.up;
    maxHeight = p.maxHeight;
  }

  function hide(returnFocus = true) {
    open = false;
    if (returnFocus) trigger?.focus();
  }

  function choose(item: MenuItem) {
    if (item.disabled) return;
    hide();
    onselect(item.id);
  }

  onMount(() => {
    if (autoOpen) {
      trigger?.scrollIntoView({ block: 'end' });
      void show('first');
    }
  });

  function onTriggerKey(e: KeyboardEvent) {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      void show('first');
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      void show('last');
    }
  }

  function onListKey(e: KeyboardEvent) {
    const all = enabledItems();
    const i = all.indexOf(document.activeElement as HTMLElement);
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      all[(i + 1) % all.length]?.focus();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      all[(i - 1 + all.length) % all.length]?.focus();
    } else if (e.key === 'Home') {
      e.preventDefault();
      all[0]?.focus();
    } else if (e.key === 'End') {
      e.preventDefault();
      all[all.length - 1]?.focus();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      hide();
    } else if (e.key === 'Tab') {
      hide(false);
    }
  }

  function onWindowPointer(e: PointerEvent) {
    if (!open) return;
    const t = e.target as Node;
    if (list?.contains(t) || trigger?.contains(t)) return;
    hide(false);
  }
</script>

<svelte:window onpointerdown={onWindowPointer} />

<div class="menu-wrap">
  <button
    bind:this={trigger}
    type="button"
    class="trigger hoverable {variant}"
    class:glass={variant === 'glass'}
    class:square={!text}
    class:invalid
    {id}
    aria-label={text || labelledby ? undefined : label}
    aria-labelledby={labelledby && id ? `${labelledby} ${id}` : undefined}
    aria-haspopup="menu"
    aria-expanded={open}
    aria-controls={open ? uid : undefined}
    {disabled}
    onclick={() => (open ? hide() : show(isChoice ? 'checked' : 'first'))}
    onkeydown={onTriggerKey}
    {@attach press}
  >
    {#if icon}<Icon name={icon} size={16} inline={!!text} />{/if}
    {#if text}<span class="truncate">{text}</span>{/if}
    {#if chevron}<span class="chev"><Icon name="chevronDown" size={16} /></span>{/if}
  </button>

  {#if open}
    <ul
      bind:this={list}
      id={uid}
      class="list solid-float scroll enter"
      style:--menu-max="{maxHeight}px"
      class:end={align === 'end'}
      class:up
      role="menu"
      aria-label={label}
      tabindex="-1"
      onkeydown={onListKey}
      out:fadeOut
    >
      {#if loading}
        <li class="reading t4" role="presentation" aria-live="polite">{copy.common.reading}</li>
      {:else}
      {#each items as item (item.id)}
        {#if item.section}
          <li class="section t4" role="presentation">{item.section}</li>
        {/if}
        <li role="none">
          <button
            type="button"
            role={item.checked === undefined ? 'menuitem' : 'menuitemradio'}
            aria-checked={item.checked === undefined ? undefined : item.checked}
            aria-disabled={item.disabled || undefined}
            class="item hoverable"
            class:danger={item.danger}
            tabindex="-1"
            onclick={() => choose(item)}
            {@attach press}
          >
            {#if isChoice}
              <span class="mark">{#if item.checked}<Icon name="check" size={16} />{/if}</span>
            {/if}
            <span class="truncate">{item.label}</span>
          </button>
        </li>
      {/each}
      {/if}
    </ul>
  {/if}
</div>

<style>
  .menu-wrap {
    position: relative;
    display: inline-flex;
    min-width: 0;
  }
  .trigger {
    display: inline-flex;
    align-items: center;
    gap: var(--gap-icon);
    min-width: 0;
    height: var(--control-h);
    padding: 0 var(--pad-control-x);
    border-radius: var(--radius-control);
    border: var(--hairline) solid transparent;
    background: transparent;
    color: var(--ink-1);
    font-size: var(--fs-3);
    line-height: var(--lh-3);
  }
  .trigger.glass {
    background: var(--glass-fill);
    border-color: var(--glass-line);
    box-shadow: var(--edge-glass);
  }
  .trigger.quiet {
    color: var(--ink-2);
  }
  .trigger.square {
    width: var(--control-h);
    padding: 0;
    justify-content: center;
  }
  .trigger.invalid {
    color: var(--warn-text);
  }
  .chev {
    display: flex;
    margin-left: auto;
    color: var(--ink-2);
  }
  .list {
    position: absolute;
    top: calc(100% + var(--space-1));
    left: 0;
    z-index: 30;
    min-width: max(100%, var(--menu-min-w));
    width: max-content;
    max-width: var(--menu-max-w);
    max-height: var(--menu-max);
    padding: var(--space-1);
    outline: none;
  }
  .list.end {
    left: auto;
    right: 0;
  }
  .list.up {
    top: auto;
    bottom: calc(100% + var(--space-1));
  }
  .reading {
    display: flex;
    align-items: center;
    min-height: var(--control-h);
    padding: 0 var(--space-2);
  }
  .section {
    padding: var(--space-2) var(--space-2) var(--space-1);
  }
  .item {
    display: flex;
    align-items: center;
    gap: var(--gap-icon);
    width: 100%;
    height: var(--control-h);
    padding: 0 var(--space-2);
    border: 0;
    border-radius: var(--radius-control);
    background: transparent;
    color: var(--ink-1);
    font-size: var(--fs-3);
    line-height: var(--lh-3);
    text-align: left;
  }
  .item:focus-visible {
    outline-offset: calc(var(--focus-width) * -1);
  }
  .item.danger {
    color: var(--danger-text);
  }
  .mark {
    display: flex;
    width: var(--icon-inline);
    color: var(--accent-text);
  }
</style>
