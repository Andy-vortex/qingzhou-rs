<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import Icon from '../components/Icon.svelte';
  import Button from '../components/Button.svelte';
  import { app } from '../lib/state/app.svelte';
  import { isTauri } from '../lib/backend/tauri';
  import type { ShellToast, ToastButton } from '../lib/backend/types';
  import { copy } from '../lib/copy';
  import { presentShellToast, presentToast, toastWindowSize, type ToastAction, type ToastView } from '../lib/present/toast';
  import { createShellToastSource, type ToastSource } from '../lib/shell/toast';
  import type { ActionId } from '../lib/present/status';
  import { useTheme } from '../lib/ui/theme.svelte';
  import type { UrlOptions } from '../lib/url';

  /*
   * Alert bubble as its own small page, for a borderless transparent window near the tray.
   * Inside the shell it shows what the shell hands out (toast_current / qz:toast) and reports
   * presses with toast_action. In a browser preview it is built from the mock status, so title,
   * text and buttons always describe the same event.
   */
  let { options }: { options: UrlOptions } = $props();
  untrack(() => {
    if (options.theme) app.themeOverride = options.theme;
  });
  useTheme();

  const kind = untrack(() => options.toast);
  let source: ToastSource | null = null;
  let shellToast = $state<ShellToast | null>(null);
  let inShell = $state(false);

  onMount(() => {
    let off: (() => void) | null = null;
    if (isTauri()) {
      inShell = true;
      document.documentElement.classList.add('transparent-window');
      void createShellToastSource().then(async (s) => {
        source = s;
        off = s.onToast((t) => (shellToast = t));
        shellToast = await s.current();
      });
    } else {
      const scenario = options.scenario ?? (kind === 'danger' ? 'danger-restarting' : 'connected');
      void app.init({ scenario, freeze: options.freeze, page: null });
    }
    return () => off?.();
  });

  const toast: ToastView | null = $derived(
    inShell
      ? shellToast
        ? presentShellToast(shellToast)
        : null
      : app.view && app.status
        ? presentToast(kind, app.view, app.status, app.lines, options.toastPending)
        : null,
  );

  const size = $derived(toast ? toastWindowSize(toast) : { width: 0, height: 0 });

  function press(a: ToastAction) {
    if (inShell) {
      if (shellToast && (a.id === 'primary' || a.id === 'secondary')) report(shellToast.id, a.id);
    } else {
      // "open" is the shell's: it brings the main window up; nothing to do in a preview.
      if (a.id !== 'open') void app.act(a.id as ActionId);
    }
  }

  function more() {
    if (inShell && shellToast) report(shellToast.id, 'more');
  }

  function close() {
    if (inShell && shellToast) report(shellToast.id, 'dismiss');
  }

  /** A refused press means the shell already replaced or hid this bubble; nothing to do. */
  function report(id: number, button: ToastButton) {
    void source?.act(id, button).catch(() => undefined);
  }

  function onkeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') close();
  }
</script>

<svelte:window {onkeydown} />

{#if toast}
  <!--
    The window is transparent and frameless; the card fills it minus --toast-margin on every side
    (the margin holds the shadow). In a browser preview the same window size is drawn around it.
  -->
  <div class="window" class:framed={!inShell} style:--win-w="{size.width}px" style:--win-h="{size.height}px">
    <div
      class="toast solid-float rise k-{toast.tone}"
      role={toast.sticky ? 'alertdialog' : 'status'}
      aria-labelledby="toast-title"
      aria-describedby="toast-text"
    >
      <div class="head">
        <span class="icon" aria-hidden="true">
          <Icon name={toast.tone === 'danger' || toast.tone === 'warn' ? 'alert' : toast.tone === 'ok' ? 'check' : 'info'} size={20} />
        </span>
        <h1 class="t2 title" id="toast-title">{toast.title}</h1>
      </div>
      <p class="t3 body" id="toast-text">{toast.text}</p>
      {#if toast.meta}<p class="t4 num meta">{toast.meta}</p>{/if}
      {#if toast.pending > 0}
        <!-- Others wait behind this one; "查看" opens the main window, which lists them all. -->
        <div class="pending">
          <span class="t4" id="toast-pending">{copy.toast.pending(toast.pending)}</span>
          <button type="button" class="more t4 hoverable" aria-describedby="toast-pending" onclick={more}>{copy.toast.more}</button>
        </div>
      {/if}
      {#if toast.actions.length}
        <!-- The main action sits on the right. -->
        <div class="actions">
          {#each [...toast.actions].reverse() as a (a.id)}
            <Button variant={a.kind} busy={!inShell && app.busy === a.id} onclick={() => press(a)}>{a.label}</Button>
          {/each}
        </div>
      {/if}
      <span class="close">
        <Button variant="quiet" size="square" icon="close" aria-label={copy.toast.close} onclick={close} />
      </span>
    </div>
  </div>
{/if}

<style>
  .window {
    position: fixed;
    inset: 0;
  }
  /* Browser preview only: the shell's window size, drawn as a frame. */
  .window.framed {
    position: relative;
    width: var(--win-w);
    height: var(--win-h);
    outline: var(--hairline) dashed var(--glass-line);
  }
  /*
   * Vertical budget of the card (window height minus 2 × 16):
   *   16 padding + 24 title row + 4 + 44 body (two lines) + 16 padding     = 104  (window 136)
   *   + 12 + 32 buttons                                                     = 148  (window 180)
   *   + 24 time row (one 24px line)                                          +24
   */
  .toast {
    position: absolute;
    inset: var(--toast-margin);
    display: flex;
    flex-direction: column;
    padding: var(--space-4);
    box-shadow: var(--shadow-toast);
  }
  .head {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    height: var(--lh-2);
    /* Keeps the title clear of the close button. */
    padding-right: var(--control-h);
    min-width: 0;
  }
  .icon {
    display: flex;
    color: var(--accent-text);
  }
  .title {
    min-width: 0;
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
  }
  .k-danger .icon,
  .k-danger .title {
    color: var(--danger-text);
  }
  .k-warn .icon {
    color: var(--warn-text);
  }
  .k-ok .icon {
    color: var(--ok-text);
  }
  /* Text lines up with the title, after the icon. Always two lines tall; longer text is cut. */
  .body,
  .meta,
  .pending,
  .actions {
    margin-left: calc(var(--icon-standalone) + var(--space-2));
  }
  .body {
    flex: none;
    height: var(--toast-body-h);
    margin-top: var(--space-1);
    overflow: hidden;
    overflow-wrap: anywhere;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    line-clamp: 2;
    -webkit-box-orient: vertical;
  }
  .meta {
    line-height: var(--lh-2);
    color: var(--ink-2);
  }
  /* 4 + one 24px line = the shell's 28px row. */
  .pending {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    height: var(--lh-2);
    margin-top: var(--space-1);
    color: var(--ink-2);
  }
  .more {
    height: var(--lh-2);
    padding: 0 var(--space-1);
    border: 0;
    border-radius: var(--radius-control);
    background: transparent;
    color: var(--accent-text);
    font-weight: var(--fw-strong);
  }
  .actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--space-2);
    margin-top: auto;
    padding-top: var(--space-3);
  }
  /* Centered on the title row: 12 + 32 / 2 = 28 = 16 + 24 / 2. */
  .close {
    position: absolute;
    top: var(--space-3);
    right: var(--space-3);
  }
</style>
