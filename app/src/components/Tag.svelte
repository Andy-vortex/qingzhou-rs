<script lang="ts">
  import type { Tone } from '../lib/present/status';

  interface Props {
    text: string;
    tone: Tone | 'accent';
  }

  let { text, tone }: Props = $props();
</script>

<span class="tag tone-{tone}">
  <span class="num">{text}</span>
</span>

<style>
  /* One status capsule per screen: soft fill and status-colored text (two cues, no dot), L4 semibold. */
  .tag {
    display: inline-flex;
    align-items: center;
    height: var(--tag-h);
    padding: 0 var(--space-2);
    border-radius: var(--radius-pill);
    font-size: var(--fs-4);
    line-height: var(--lh-4);
    font-weight: var(--fw-strong);
    white-space: nowrap;
    transition:
      background-color var(--dur-mid) var(--ease-out),
      color var(--dur-mid) var(--ease-out);
  }
  .tone-ok {
    background: var(--ok-soft);
    color: var(--ok-text);
  }
  .tone-warn {
    background: var(--warn-soft);
    color: var(--warn-text);
  }
  .tone-danger {
    background: var(--danger-soft);
    color: var(--danger-text);
  }
  .tone-working,
  .tone-accent {
    background: var(--accent-soft);
    color: var(--accent-text);
  }
  .tone-idle {
    background: var(--hover);
    color: var(--ink-2);
  }
  @media (forced-colors: active) {
    .tag {
      border: var(--hairline) solid CanvasText;
    }
  }
</style>
