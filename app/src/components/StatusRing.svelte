<script lang="ts">
  import Icon from './Icon.svelte';
  import type { RingIcon, RingMode, Tone } from '../lib/present/status';
  import { tokenMs, swapIn, swapOut } from '../lib/ui/motion';
  import { copy } from '../lib/copy';

  interface Props {
    mode: RingMode;
    tone: Tone;
    fraction: number;
    countdown: number | null;
    icon: RingIcon;
  }

  let { mode, tone, fraction, countdown, icon }: Props = $props();

  /* Geometry is in CSS (size and stroke tokens); the arc length is normalised to 100 with pathLength. */
  const C = 100;

  /* Visible part of the arc. Idle shows the track only. */
  const shown = $derived(mode === 'idle' ? 0 : mode === 'full' ? 1 : Math.max(0, Math.min(1, fraction)));
  const offset = $derived(C * (1 - shown));

  let spinner: SVGGElement | undefined = $state();
  let anim: Animation | null = null;
  let angle = 0;

  /*
   * Spinning is driven by the Web Animations API so that leaving the spin (connecting → connected)
   * can freeze the arc where it is and let it grow into a full ring, instead of snapping to the top.
   */
  $effect(() => {
    const el = spinner;
    if (!el) return;
    const spinning = mode === 'spin';
    const spinMs = tokenMs('--dur-spin');
    if (spinning && !anim && spinMs > 0) {
      const from = angle;
      el.style.transition = 'none';
      anim = el.animate([{ transform: `rotate(${from}deg)` }, { transform: `rotate(${from + 360}deg)` }], {
        duration: spinMs,
        iterations: Infinity,
        easing: 'linear',
      });
    } else if (!spinning && anim) {
      const timing = anim.effect?.getComputedTiming();
      const progress = typeof timing?.progress === 'number' ? timing.progress : 0;
      angle = (angle + progress * 360) % 360;
      anim.cancel();
      anim = null;
      el.style.transition = 'none';
      el.style.transform = `rotate(${angle}deg)`;
      if (mode === 'countdown' || mode === 'idle') {
        requestAnimationFrame(() => {
          el.style.transition = '';
          el.style.transform = 'rotate(0deg)';
          angle = 0;
        });
      }
    }
  });

  $effect(() => () => anim?.cancel());

  const centerKey = $derived(countdown !== null ? `n${countdown}` : `i-${icon}`);
</script>

<div class="ring tone-{tone}" class:counting={mode === 'countdown'} aria-hidden="true">
  <svg class:spinning={mode === 'spin'}>
    <circle class="track" fill="none" />
    <g class="start">
      <g bind:this={spinner} class="spin">
        <circle
          class="arc"
          class:empty={shown === 0}
          fill="none"
          pathLength={C}
          stroke-linecap="round"
          stroke-dasharray={C}
          stroke-dashoffset={offset}
        />
      </g>
    </g>
  </svg>
  <div class="center">
    {#key centerKey}
      <span class="glyph" in:swapIn out:swapOut>
        {#if countdown !== null}
          <span class="t1 num count">{countdown}</span>
          <span class="t4 unit">{copy.status.countdownUnit}</span>
        {:else if icon !== 'none'}
          <Icon name={icon} size={32} />
        {/if}
      </span>
    {/key}
  </div>
</div>

<style>
  .ring {
    position: relative;
    flex: none;
    width: var(--ring-size);
    height: var(--ring-size);
    --ring-color: var(--idle);
  }
  .tone-working {
    --ring-color: var(--accent);
  }
  .tone-ok {
    --ring-color: var(--ok);
  }
  .tone-warn {
    --ring-color: var(--warn);
  }
  .tone-danger {
    --ring-color: var(--danger);
  }
  svg {
    display: block;
    width: 100%;
    height: 100%;
    overflow: visible;
  }
  circle {
    cx: 50%;
    cy: 50%;
    r: calc(50% - var(--ring-stroke) / 2);
    stroke-width: var(--ring-stroke);
  }
  /* The arc starts at twelve o'clock. */
  .start {
    transform: rotate(-90deg);
    transform-box: view-box;
    transform-origin: 50% 50%;
  }
  .track {
    stroke: var(--track);
  }
  .spin {
    transform-box: view-box;
    transform-origin: 50% 50%;
    transition: transform var(--dur-slow) var(--ease-out);
  }
  .arc {
    stroke: var(--ring-color);
    transition:
      stroke-dashoffset var(--dur-slow) var(--ease-out),
      stroke var(--dur-mid) var(--ease-out),
      opacity var(--dur-mid) var(--ease-out);
  }
  /* Under reduced motion the spin does not turn (--dur-spin 0ms); the arc pulses instead. */
  .spinning .arc {
    animation: qz-pulse var(--dur-pulse) var(--ease-pulse) infinite alternate;
  }
  .arc.empty {
    opacity: 0;
  }
  /* The countdown arc shrinks continuously between one-second ticks. */
  .counting .arc {
    transition:
      stroke-dashoffset var(--dur-tick) linear,
      stroke var(--dur-mid) var(--ease-out);
  }
  .center {
    position: absolute;
    inset: 0;
    display: grid;
    place-items: center;
  }
  .glyph {
    grid-area: 1 / 1;
    display: flex;
    flex-direction: column;
    align-items: center;
    color: var(--ring-color);
    transition: color var(--dur-mid) var(--ease-out);
  }
  .tone-idle .glyph {
    color: var(--ink-2);
  }
  .count {
    color: var(--danger-text);
  }
  .unit {
    color: var(--danger-text);
  }
  @media (forced-colors: active) {
    .track {
      stroke: GrayText;
    }
    .arc {
      stroke: Highlight;
    }
  }
</style>
