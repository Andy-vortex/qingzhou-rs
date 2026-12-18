<script lang="ts">
  import { press } from '../lib/ui/press';

  interface Props {
    checked: boolean;
    /** id of the element that labels this switch */
    labelledby?: string;
    describedby?: string;
    label?: string;
    disabled?: boolean;
    /** Not changeable here but still focusable, so its description (the reason) is read out. */
    locked?: boolean;
    /** Shows neither on nor off (aria-checked "mixed"), when either would mislead. */
    unknown?: boolean;
    onchange?: (checked: boolean) => void;
  }

  let { checked = $bindable(), labelledby, describedby, label, disabled = false, locked = false, unknown = false, onchange }: Props = $props();

  function toggle() {
    if (disabled || locked) return;
    checked = !checked;
    onchange?.(checked);
  }
</script>

<button
  type="button"
  role="switch"
  class="switch"
  class:on={checked && !unknown}
  class:unknown
  class:locked
  aria-checked={unknown ? 'mixed' : checked}
  aria-disabled={locked ? 'true' : undefined}
  aria-labelledby={labelledby}
  aria-describedby={describedby}
  aria-label={label}
  {disabled}
  onclick={toggle}
  {@attach press}
>
  <span class="track glass"></span>
  <span class="dot"></span>
</button>

<style>
  .switch {
    position: relative;
    flex: none;
    width: var(--switch-w);
    height: var(--switch-h);
    padding: 0;
    border: 0;
    border-radius: var(--radius-pill);
    background: transparent;
    cursor: pointer;
  }
  .switch:disabled,
  .switch.locked {
    opacity: var(--disabled-opacity);
    cursor: default;
  }
  /* Neither on nor off: the dot waits in the middle. */
  .unknown .dot {
    transform: translateX(calc((var(--switch-w) - var(--switch-h)) / 2));
  }
  .track {
    position: absolute;
    inset: 0;
    border-radius: var(--radius-pill);
    border-color: var(--control-line);
    transition:
      background-color var(--dur-mid) var(--ease-out),
      border-color var(--dur-mid) var(--ease-out);
  }
  .on .track {
    background: var(--accent);
    border-color: var(--accent);
    box-shadow: var(--edge-fill);
  }
  .dot {
    position: absolute;
    top: calc((var(--switch-h) - var(--switch-dot)) / 2);
    left: calc((var(--switch-h) - var(--switch-dot)) / 2);
    width: var(--switch-dot);
    height: var(--switch-dot);
    border-radius: var(--radius-pill);
    background: var(--ink-2);
    transition:
      transform var(--dur-mid) var(--ease-out),
      background-color var(--dur-mid) var(--ease-out);
  }
  .on .dot {
    background: var(--on-fill);
    transform: translateX(calc(var(--switch-w) - var(--switch-h)));
  }
  .switch:hover:not(:disabled):not(.locked) .track {
    border-color: var(--accent);
  }
  .switch:focus-visible {
    outline-offset: var(--focus-offset);
  }
  @media (forced-colors: active) {
    .dot {
      background: ButtonText;
    }
    .on .dot {
      background: Highlight;
    }
  }
</style>
