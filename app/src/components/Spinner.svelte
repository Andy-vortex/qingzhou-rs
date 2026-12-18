<script lang="ts">
  /*
   * Small busy mark, 16px, in the current text color. It turns; under reduced motion it stands
   * still and pulses in opacity instead (--dur-spin is 0ms there, --dur-pulse is not).
   */
</script>

<svg class="spinner pulse" viewBox="0 0 16 16" aria-hidden="true" focusable="false">
  <circle class="trk" cx="8" cy="8" r="6" fill="none" />
  <circle class="arc" cx="8" cy="8" r="6" fill="none" pathLength="100" />
</svg>

<style>
  .spinner {
    display: block;
    flex: none;
    width: var(--icon-inline);
    height: var(--icon-inline);
    animation:
      qz-turn var(--dur-spin) linear infinite,
      qz-pulse var(--dur-pulse) var(--ease-pulse) infinite alternate;
  }
  circle {
    stroke-width: var(--icon-stroke);
  }
  .trk {
    stroke: var(--track);
  }
  .arc {
    stroke: currentColor;
    stroke-linecap: round;
    stroke-dasharray: 25 75;
  }
  @keyframes qz-turn {
    to {
      transform: rotate(360deg);
    }
  }
</style>
