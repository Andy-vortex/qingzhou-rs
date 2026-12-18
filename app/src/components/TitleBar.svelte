<script lang="ts">
  import Icon from './Icon.svelte';
  import { copy } from '../lib/copy';
  import { windowControls } from '../lib/shell/window';
  import { press } from '../lib/ui/press';

  let maximized = $state(false);

  async function toggle() {
    await windowControls.toggleMaximize();
    maximized = await windowControls.isMaximized();
  }
</script>

<!-- The whole bar is a drag region except the caption buttons. -->
<header class="titlebar" data-tauri-drag-region>
  <div class="title" data-tauri-drag-region>
    <span class="logo" data-tauri-drag-region><Icon name="logo" size={16} /></span>
    <span class="t4" data-tauri-drag-region>{copy.app.name}</span>
  </div>
  <div class="captions">
    <button class="cap hoverable" type="button" aria-label={copy.app.windowMinimize} onclick={() => windowControls.minimize()} {@attach press}>
      <Icon name="minimize" size={16} />
    </button>
    <button
      class="cap hoverable"
      type="button"
      aria-label={maximized ? copy.app.windowRestore : copy.app.windowMaximize}
      onclick={toggle}
      {@attach press}
    >
      <Icon name={maximized ? 'restore' : 'maximize'} size={16} />
    </button>
    <button class="cap close hoverable" type="button" aria-label={copy.app.windowClose} onclick={() => windowControls.close()} {@attach press}>
      <Icon name="close" size={16} />
    </button>
  </div>
</header>

<style>
  .titlebar {
    display: flex;
    align-items: stretch;
    justify-content: space-between;
    height: var(--titlebar-h);
    flex: none;
  }
  .title {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    padding-left: var(--space-3);
    flex: 1;
  }
  .logo {
    display: flex;
    color: var(--accent-text);
  }
  .captions {
    display: flex;
  }
  .cap {
    display: grid;
    place-items: center;
    width: var(--caption-btn-w);
    height: var(--titlebar-h);
    padding: 0;
    border: 0;
    background: transparent;
    color: var(--ink-1);
    border-radius: 0;
  }
  /* The ring sits inside the button: outside it would stick out past the window's top edge. */
  .cap:focus-visible {
    outline-offset: calc(var(--focus-width) * -1);
  }
  /* Caption buttons do not scale on press; only the overlay changes, like system buttons. */
  .cap:global([data-pressed]) {
    transform: none;
  }
  .close:hover {
    background: var(--caption-close);
    color: var(--on-fill);
  }
  .close:hover::before {
    opacity: 0;
  }
</style>
