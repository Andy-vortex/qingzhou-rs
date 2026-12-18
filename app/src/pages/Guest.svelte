<script lang="ts">
  import StatusRing from '../components/StatusRing.svelte';
  import Button from '../components/Button.svelte';
  import Switch from '../components/Switch.svelte';
  import { autostart } from '../lib/state/autostart.svelte';
  import InlineConfirm from '../components/InlineConfirm.svelte';
  import { app } from '../lib/state/app.svelte';
  import { copy } from '../lib/copy';
  import { presentGuest } from '../lib/present/status';

  /*
   * What an account that does not manage Qingzhou sees: whether it is connected, who manages it
   * and what to do. Built only from the reduced status a guest may read. Running as administrator,
   * it can take over management (after an inline confirmation).
   */
  const g = $derived(presentGuest(app.status));
  const t = copy.guest;
  let confirming = $state(false);
  let taking = $state(false);

  async function takeOver() {
    confirming = false;
    taking = true;
    try {
      await app.takeOverManagement();
    } finally {
      taking = false;
    }
  }
</script>

<!-- Centred in the window, a little above the middle, at a reading width. -->
<div class="place">
  <section class="card frosted" aria-labelledby="guest-title">
    <StatusRing {...g.ring} />
    <h1 class="t1" id="guest-title" aria-live="polite">{g.title}</h1>
    <p class="t3">{t.managedElsewhere}</p>
    <p class="t3 muted">{app.elevated ? t.whatToDoElevated : t.whatToDo}</p>
    <Button variant="text" onclick={() => (app.guideOpen = true)}>{copy.guide.open}</Button>
    {#if app.backend}
      <!-- This account's own start entry (kept by the shell): a guest may change it. -->
      <div class="launch">
        <div class="launch-text">
          <span class="t3" id="guest-launch-label">{copy.settings.launchAtLogin}</span>
          <span class="t4 muted" id="guest-launch-hint">{copy.settings.launchAtLoginHint}</span>
          {#if autostart.locked}
            <span class="t4 muted" id="guest-launch-locked">{copy.settings.launchAtLoginOtherAccount}</span>
          {:else if autostart.error}
            <span class="t4 tone-danger" role="alert">{autostart.error}</span>
          {/if}
        </div>
        <Switch
          checked={autostart.on}
          locked={autostart.locked}
          unknown={autostart.locked}
          labelledby="guest-launch-label"
          describedby={autostart.locked ? 'guest-launch-hint guest-launch-locked' : 'guest-launch-hint'}
          onchange={(v) => void autostart.set(v)}
        />
      </div>
    {/if}
    {#if app.elevated}
      <div class="take">
        {#if confirming}
          <InlineConfirm id="take-over" text={t.takeOverConfirm} confirmLabel={t.takeOverAction} onconfirm={takeOver} oncancel={() => (confirming = false)} />
        {:else}
          <Button variant="glass" busy={taking} onclick={() => (confirming = true)}>{t.takeOver}</Button>
        {/if}
      </div>
    {/if}
  </section>
</div>

<style>
  .launch {
    display: flex;
    align-items: center;
    gap: var(--space-4);
    width: 100%;
    max-width: var(--reading-max-w);
    text-align: left;
  }
  .launch-text {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-width: 0;
  }
  /* Two flexible spacers, the lower one twice the upper: the card sits a little above the middle. */
  .place {
    display: grid;
    grid-template-rows: 1fr auto 2fr;
    justify-items: center;
    flex: 1;
    min-height: 0;
    padding: var(--space-5) var(--pad-page);
    overflow-y: auto;
  }
  .card {
    grid-row: 2;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: var(--space-3);
    width: 100%;
    max-width: var(--reading-max-w);
    padding: var(--space-6) var(--space-5) var(--space-5);
    text-align: center;
  }
  h1 {
    margin-top: var(--space-2);
  }
  .take {
    display: flex;
    justify-content: center;
    width: 100%;
    margin-top: var(--space-2);
    text-align: left;
  }
  @container window (width < 860px) {
    .place {
      padding: var(--space-4);
    }
  }
</style>
