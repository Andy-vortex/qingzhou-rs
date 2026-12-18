<script lang="ts">
  import Icon from './Icon.svelte';
  import Spinner from './Spinner.svelte';
  import type { CheckState } from '../lib/present/status';

  let { state }: { state: CheckState } = $props();
</script>

<span class="mark s-{state}" aria-hidden="true">
  {#if state === 'pass'}
    <Icon name="check" size={16} />
  {:else if state === 'warn'}
    <Icon name="alert" size={16} />
  {:else if state === 'fail'}
    <Icon name="close" size={16} />
  {:else if state === 'run'}
    <Spinner />
  {:else if state === 'skip'}
    <Icon name="minimize" size={16} />
  {:else if state === 'wait'}
    <span class="pip"></span>
  {:else}
    <span class="pip off"></span>
  {/if}
</span>

<style>
  .mark {
    display: grid;
    place-items: center;
    width: var(--icon-inline);
    height: var(--icon-inline);
    flex: none;
    transform: translateY(var(--icon-optical-y));
  }
  .s-pass {
    color: var(--ok-text);
  }
  .s-warn {
    color: var(--warn-text);
  }
  .s-fail {
    color: var(--danger-text);
  }
  /* Skipped: a dash in the secondary text color (on a panel: light 7.3:1, dark 7.7:1; graphics need 3:1). */
  .s-skip {
    color: var(--ink-2);
  }
  .s-run {
    color: var(--accent);
  }
  .pip {
    width: var(--space-1);
    height: var(--space-1);
    border-radius: var(--radius-pill);
    background: var(--ink-3);
  }
  .pip.off {
    background: var(--track);
  }
</style>
