<script lang="ts">
  import Icon from './Icon.svelte';
  import Button from './Button.svelte';
  import { copy } from '../lib/copy';

  interface Props {
    tone: 'info' | 'warn' | 'danger';
    /** Optional first line in the strong weight. */
    title?: string;
    text: string;
    actionLabel?: string;
    onaction?: () => void;
    /** A second, quieter action left of the first. */
    secondaryLabel?: string;
    onsecondary?: () => void;
    ondismiss?: () => void;
    /** Danger strips are announced assertively. */
    live?: 'polite' | 'assertive';
    busy?: boolean;
    actionDisabled?: boolean;
  }

  let { tone, title, text, actionLabel, onaction, secondaryLabel, onsecondary, ondismiss, live = 'polite', busy = false, actionDisabled = false }: Props = $props();
</script>

<div class="banner frosted tone-{tone}" role={live === 'assertive' ? 'alert' : 'status'}>
  <!-- The icon sits on the first line, whether the text has one line or two. -->
  <div class="lead">
    <span class="icon"><Icon name={tone === 'info' ? 'info' : 'alert'} size={16} /></span>
    {#if title}
      <div class="text">
        <p class="t3 strong">{title}</p>
        <p class="t3">{text}</p>
      </div>
    {:else}
      <p class="t3 text">{text}</p>
    {/if}
  </div>
  {#if (secondaryLabel && onsecondary) || (actionLabel && onaction) || ondismiss}
    <!-- The buttons stay together; when the window is narrow they move under the text as a group. -->
    <div class="buttons">
      {#if secondaryLabel && onsecondary}
        <Button variant="quiet" onclick={onsecondary}>{secondaryLabel}</Button>
      {/if}
      {#if actionLabel && onaction}
        <Button variant="glass" {busy} disabled={actionDisabled} onclick={onaction}>{actionLabel}</Button>
      {/if}
      {#if ondismiss}
        <Button variant="quiet" size="square" icon="close" aria-label={copy.actions.dismiss} onclick={ondismiss} />
      {/if}
    </div>
  {/if}
</div>

<style>
  .banner {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
    row-gap: 0;
    min-height: var(--control-h-hero);
    padding: var(--space-1) var(--space-2) var(--space-1) var(--space-4);
  }
  .lead {
    display: flex;
    align-items: flex-start;
    gap: var(--space-3);
    flex: 1 1 var(--banner-text-min);
    min-width: 0;
    padding: var(--space-1) 0;
  }
  .icon {
    display: flex;
    align-items: center;
    flex: none;
    height: var(--lh-3);
  }
  .tone-info .icon {
    color: var(--accent-text);
  }
  .tone-warn .icon {
    color: var(--warn-text);
  }
  .tone-danger .icon {
    color: var(--danger-text);
  }
  .text {
    flex: 1;
    min-width: 0;
  }
  .buttons {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    flex: none;
    margin-left: auto;
    white-space: nowrap;
  }
</style>
