<script lang="ts">
  import { icons, type IconDef, type IconName } from './icons';

  interface Props {
    name: IconName;
    /** 16 inline, 20 standalone, 32 for the status area only. */
    size?: 16 | 20 | 32;
    /** Accessible name; omit for decorative icons. */
    label?: string;
    /** Inline with 14px text: nudge 0.5px down so it sits on the Chinese text's visual center. */
    inline?: boolean;
  }

  let { name, size = 16, label, inline = false }: Props = $props();
  const def: IconDef = $derived(icons[name]);
</script>

<svg
  class="icon s{size}"
  class:inline
  class:asym={def.asymmetric}
  viewBox="0 0 20 20"
  role={label ? 'img' : undefined}
  aria-label={label}
  aria-hidden={label ? undefined : 'true'}
  focusable="false"
>
  {#if def.fill}
    <path d={def.d} fill="currentColor" stroke="none" />
  {:else}
    <path
      d={def.d}
      fill="none"
      stroke="currentColor"
      stroke-linecap="round"
      stroke-linejoin="round"
      vector-effect="non-scaling-stroke"
    />
  {/if}
</svg>

<style>
  .icon {
    display: block;
    flex: none;
    overflow: visible;
  }
  /* Sizes and stroke widths come from the tokens: 1.5px at 16 and 20, 2.4px for the 32px status icon. */
  .s16 {
    width: var(--icon-inline);
    height: var(--icon-inline);
  }
  .s20 {
    width: var(--icon-standalone);
    height: var(--icon-standalone);
  }
  .s32 {
    width: var(--icon-status);
    height: var(--icon-status);
  }
  path {
    stroke-width: var(--icon-stroke);
  }
  .s32 path {
    stroke-width: var(--icon-stroke-status);
  }
  .inline {
    transform: translateY(var(--icon-optical-y));
  }
  .asym {
    transform: translateX(var(--icon-optical-x));
  }
  .inline.asym {
    transform: translate(var(--icon-optical-x), var(--icon-optical-y));
  }
</style>
