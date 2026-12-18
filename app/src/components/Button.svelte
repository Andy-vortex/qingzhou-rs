<script lang="ts">
  import type { Snippet } from 'svelte';
  import type { HTMLButtonAttributes } from 'svelte/elements';
  import Icon from './Icon.svelte';
  import Spinner from './Spinner.svelte';
  import type { IconName } from './icons';
  import { press } from '../lib/ui/press';

  type Variant = 'primary' | 'danger' | 'glass' | 'text' | 'quiet' | 'remove';

  interface Props extends Omit<HTMLButtonAttributes, 'class'> {
    variant?: Variant;
    /** `hero` is the single 40px button in the status area. */
    size?: 'md' | 'hero' | 'square';
    icon?: IconName;
    /** Working: stays opaque, shows a small spinner and ignores clicks (it is not disabled). */
    busy?: boolean;
    children?: Snippet;
    class?: string;
  }

  let {
    variant = 'glass',
    size = 'md',
    icon,
    busy = false,
    disabled = false,
    type = 'button',
    onclick,
    children,
    class: extra = '',
    ...rest
  }: Props = $props();
</script>

<button
  {...rest}
  {type}
  class="btn hoverable {variant} {size} {extra}"
  class:glass={variant === 'glass'}
  {disabled}
  aria-busy={busy || undefined}
  aria-disabled={busy ? 'true' : rest['aria-disabled']}
  onclick={(e) => {
    if (busy) {
      e.preventDefault();
      return;
    }
    onclick?.(e);
  }}
  {@attach press}
>
  {#if busy}<Spinner />{:else if icon}<Icon name={icon} size={16} inline />{/if}
  {#if children}<span class="label">{@render children()}</span>{/if}
</button>

<style>
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: var(--gap-icon);
    height: var(--control-h);
    padding: 0 var(--pad-control-x);
    border-radius: var(--radius-control);
    border: var(--hairline) solid transparent;
    font-size: var(--fs-3);
    line-height: var(--lh-3);
    font-weight: var(--fw-regular);
    white-space: nowrap;
    background: transparent;
    color: var(--ink-1);
  }
  .label {
    display: inline-block;
  }
  .hero {
    height: var(--control-h-hero);
    padding: 0 var(--space-4);
  }
  .square {
    width: var(--control-h);
    padding: 0;
  }

  /* Solid fills: one per screen at most. Thin inner top highlight. */
  .primary,
  .danger {
    color: var(--on-fill);
    font-weight: var(--fw-strong);
    border-color: transparent;
    box-shadow: var(--edge-fill);
  }
  .primary {
    background: var(--primary-fill);
  }
  /* Solid fills get their own hover and pressed layers: the neutral ones barely show on a dark fill. */
  .primary::before,
  .danger::before {
    background: var(--fill-hover);
  }
  .primary:global([data-pressed])::before,
  .danger:global([data-pressed])::before {
    background: var(--fill-press);
  }
  .btn[aria-busy='true'] {
    cursor: progress;
  }
  .danger {
    background: var(--danger-fill);
  }

  /* Glass: translucent, thin bright edge, no blur. */
  .glass {
    background: var(--glass-fill);
    border-color: var(--glass-line);
    box-shadow: var(--edge-glass);
    font-weight: var(--fw-regular);
  }

  .text {
    color: var(--accent-text);
    padding: 0 var(--space-2);
  }
  .quiet {
    color: var(--ink-2);
  }
  /* The confirming action of an inline delete: a glass button in the danger color, never a solid fill. */
  .remove {
    background: var(--glass-fill);
    border-color: var(--glass-line);
    box-shadow: var(--edge-glass);
    color: var(--danger-text);
  }
  .quiet.square {
    color: var(--ink-2);
  }

  @media (forced-colors: active) {
    .btn {
      border-color: ButtonText;
    }
  }
</style>
