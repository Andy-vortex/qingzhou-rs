<script lang="ts">
  import { tick } from 'svelte';
  import type { PreferencesPatch, Theme } from '@proto';
  import PageHeader from '../components/PageHeader.svelte';
  import Switch from '../components/Switch.svelte';
  import Segmented from '../components/Segmented.svelte';
  import Button from '../components/Button.svelte';
  import Icon from '../components/Icon.svelte';
  import SettingRow from '../components/SettingRow.svelte';
  import DiagnosticsExport from '../components/DiagnosticsExport.svelte';
  import SelfTestResult from '../components/SelfTestResult.svelte';
  import Panel from '../components/Panel.svelte';
  import { backup, canRestore } from '../lib/state/backup.svelte';
  import { collapse } from '../lib/ui/motion';
  import { app } from '../lib/state/app.svelte';
  import { autostart } from '../lib/state/autostart.svelte';
  import { copy } from '../lib/copy';
  import { clockShort, dateTimeShort } from '../lib/format';
  import { press } from '../lib/ui/press';
  import { rulesUpdatable, switchModePending } from '../lib/present/status';
  import { isServiceCode, isTimeout, serviceMessage } from '../lib/present/errors';

  const s = copy.settings;
  /** The mainland list is offered for a manual update only when it is a week old or the last try failed. */
  const RULES_STALE_MS = 7 * 24 * 3600_000;
  // Open when a self-test is under way or has a result to show (it lives under "advanced").
  let advancedOpen = $state(app.selfTestRunning || app.selfTest !== null);
  let updatingRules = $state(false);

  const view = $derived(app.prefs);
  const prefs = $derived(app.prefs?.preferences ?? null);
  const info = $derived(app.appInfo);
  const connected = $derived(app.status?.stage === 'connected');
  const uiVersion = $derived(app.shellVersion ?? copy.common.dash);

  const themes = [
    { value: 'system', label: s.themeSystem },
    { value: 'light', label: s.themeLight },
    { value: 'dark', label: s.themeDark },
  ] as const;

  function set(change: Partial<Omit<PreferencesPatch, 'base_revision'>>, reconnect = false) {
    void app.setPrefs(change);
    if (reconnect && connected) app.notify(s.savedReconnect, 'info', null, { followUp: true });
  }

  /** After a run the result scrolls into view and its summary takes focus (read out). */
  async function runSelfTest() {
    await app.runSelfTest();
    await revealSelfTest();
  }
  async function revealSelfTest() {
    if (!app.selfTest) return;
    advancedOpen = true;
    await tick();
    const el = document.getElementById('self-test-summary');
    el?.scrollIntoView({ block: 'start', behavior: 'smooth' });
    el?.focus({ preventScroll: true });
  }
  // Demo states run the self-test on their own: show its result the same way.
  $effect(() => {
    if (app.selfTest && app.revealSelfTest) {
      app.revealSelfTest = false;
      void revealSelfTest();
    }
  });

  function setTheme(value: Theme) {
    app.themeOverride = null;
    set({ theme: value });
  }

  const canUpdateRules = $derived(rulesUpdatable(app.status));
  const rulesAt = $derived(info?.rules_updated_at ?? null);
  const showRulesUpdate = $derived(app.rulesUpdateFailed || updatingRules || rulesAt === null || app.now - rulesAt > RULES_STALE_MS);
  const rulesNote = $derived(!showRulesUpdate ? null : !canUpdateRules ? s.rulesNeedCheck : app.rulesUpdateFailed ? s.rulesFailed : null);

  async function updateRules() {
    if (!canUpdateRules || updatingRules) return;
    updatingRules = true;
    try {
      await app.backend?.updateRules();
      app.rulesUpdateFailed = false;
      app.notify(s.rulesUpdateDone);
    } catch (e) {
      // Still downloading (timed out) or already updating (busy) is not a failure.
      if (isServiceCode(e, 'busy')) app.notify(serviceMessage(e) ?? copy.errors.service.busy);
      else if (isTimeout(e)) app.reportError(e);
      else {
        app.rulesUpdateFailed = true;
        if (isServiceCode(e, 'not_connected')) app.notify(s.rulesNeedCheck, 'warn');
        else app.reportError(e, () => void updateRules());
      }
    } finally {
      updatingRules = false;
    }
  }

  /** Restoring needs the connection off (the service refuses otherwise). */
  const restoreAllowed = $derived.by(() => {
    void app.status;
    return canRestore();
  });

  const troubleshootText = $derived.by(() => {
    const until = view?.troubleshoot_until ?? null;
    if (until === null) return s.troubleshootHint;
    return s.troubleshootOn(Math.max(1, Math.ceil((until - app.now) / 60_000)), clockShort(until));
  });
</script>

<PageHeader title={s.title} id="settings-title" />

{#if prefs}
  <div class="scroll body">
    <div class="stack">
      <div class="frosted card">
        <ul class="rows">
          <SettingRow id="close-to-tray" label={s.closeToTray} hint={s.closeToTrayHint}>
            {#snippet control({ labelId, hintId })}
              <Switch checked={prefs.close_to_tray} labelledby={labelId} describedby={hintId} onchange={(v) => set({ close_to_tray: v })} />
            {/snippet}
          </SettingRow>
          <SettingRow id="launch" label={s.launchAtLogin} hint={s.launchAtLoginHint}
            note={autostart.locked ? s.launchAtLoginOtherAccount : autostart.error}
            noteTone={autostart.locked ? 'plain' : 'error'}
          >
            {#snippet control({ labelId, hintId })}
              <!-- Shows the value read back: after a refusal it moves back, the shell's sentence below. -->
              <Switch
                checked={autostart.on}
                locked={autostart.locked}
                unknown={autostart.locked}
                labelledby={labelId}
                describedby={hintId}
                onchange={(v) => void autostart.set(v)}
              />
            {/snippet}
          </SettingRow>
          <SettingRow id="auto-connect" label={s.connectOnLaunch}>
            {#snippet control({ labelId })}
              <Switch checked={prefs.connect_on_launch} labelledby={labelId} onchange={(v) => set({ connect_on_launch: v })} />
            {/snippet}
          </SettingRow>
          <SettingRow id="theme" label={s.theme}>
            {#snippet control()}
              <Segmented options={themes} value={app.themeOverride ?? prefs.theme} label={s.theme} onchange={setTheme} />
            {/snippet}
          </SettingRow>
        </ul>
      </div>

      <!-- Its own section, not under "advanced": it is how lines move to another computer. -->
      <Panel id="backup" title={copy.backup.group} hint={copy.backup.hint}>
        <div class="backup-actions">
          <Button variant="glass" onclick={() => backup.openExport()}>{copy.backup.exportOpen}</Button>
          <Button
            variant="glass"
            aria-disabled={restoreAllowed ? undefined : 'true'}
            aria-describedby={restoreAllowed ? undefined : 'backup-need-disconnect'}
            onclick={() => restoreAllowed && backup.startRestore()}
          >
            {copy.backup.restoreOpen}
          </Button>
          {#if !restoreAllowed}<span class="t4 note" id="backup-need-disconnect">{copy.backup.needDisconnect}</span>{/if}
        </div>
      </Panel>

      <section class="advanced" aria-labelledby="adv-toggle">
        <button
          id="adv-toggle"
          type="button"
          class="disclosure hoverable"
          aria-expanded={advancedOpen}
          aria-controls="adv-body"
          onclick={() => (advancedOpen = !advancedOpen)}
          {@attach press}
        >
          <span class="chev" class:open={advancedOpen}><Icon name="chevronRight" size={16} /></span>
          <span class="t2">{s.advanced}</span>
        </button>

        <div class="reveal" class:open={advancedOpen} id="adv-body" inert={!advancedOpen}>
          <div class="reveal-inner">
            <div class="frosted card adv-panel">
              <ul class="rows">
                <SettingRow id="seamless" label={s.seamless} hint={s.seamlessHint} note={switchModePending(app.status) ? s.appliesNextConnect : null}>
                  {#snippet control({ labelId, hintId })}
                    <Switch checked={prefs.switch_mode === 'seamless'} labelledby={labelId} describedby={hintId} onchange={(v) => set({ switch_mode: v ? 'seamless' : 'restart' }, true)} />
                  {/snippet}
                </SettingRow>
                <SettingRow id="hide-after" label={s.hideAfterConnect}>
                  {#snippet control({ labelId })}
                    <Switch checked={prefs.hide_after_connect} labelledby={labelId} onchange={(v) => set({ hide_after_connect: v })} />
                  {/snippet}
                </SettingRow>
                <SettingRow id="rules" label={s.rules} hint={rulesAt !== null ? s.rulesUpdated(dateTimeShort(rulesAt)) : s.rulesNever} note={rulesNote}>
                  {#snippet control({ hintId })}
                    {#if showRulesUpdate}
                      <!-- aria-disabled keeps the button focusable so screen readers still reach it and its reason. -->
                      <Button
                        variant="glass"
                        busy={updatingRules}
                        aria-disabled={canUpdateRules ? undefined : 'true'}
                        aria-describedby={hintId}
                        onclick={updateRules}
                      >
                        {updatingRules ? s.rulesUpdating : s.rulesUpdate}
                      </Button>
                    {/if}
                  {/snippet}
                </SettingRow>
                <!-- In "advanced": it matters only on a computer shared by several Windows accounts. -->
                <SettingRow id="shared-control" label={s.sharedControl} hint={s.sharedControlHint}>
                  {#snippet control({ labelId, hintId })}
                    <Switch
                      checked={app.link.access?.shared_control ?? false}
                      labelledby={labelId}
                      describedby={hintId}
                      onchange={(v) => void app.setSharedControl(v)}
                    />
                  {/snippet}
                </SettingRow>
                <SettingRow id="troubleshoot" label={s.troubleshoot} hint={troubleshootText}>
                  {#snippet control({ labelId, hintId })}
                    <Switch checked={!!view?.troubleshoot_until} labelledby={labelId} describedby={hintId} onchange={(v) => set({ troubleshoot: v })} />
                  {/snippet}
                </SettingRow>
                <SettingRow id="self-test" label={s.selfTest} hint={s.selfTestHint} note={app.selfTestRunning ? s.selfTestWait : null}>
                  {#snippet control({ hintId })}
                    <Button variant="glass" busy={app.selfTestRunning} aria-describedby={hintId} onclick={runSelfTest}>
                      {app.selfTestRunning ? s.selfTestRunning : s.selfTestRun}
                    </Button>
                  {/snippet}
                </SettingRow>
                {#if app.selfTest}
                  <li class="expand self-test" out:collapse>
                    <div class="self-test-body">
                      <SelfTestResult report={app.selfTest} />
                    </div>
                  </li>
                {/if}
                <li class="diag-row">
                  <DiagnosticsExport id="settings-diag">
                    {#snippet lead()}<span class="t3">{s.diagnostics}</span>{/snippet}
                  </DiagnosticsExport>
                </li>
              </ul>
            </div>
          </div>
        </div>
      </section>

      <footer class="about">
        <p class="t4 num">{info ? s.version(uiVersion, info.service_version, info.sing_box_version ?? copy.common.dash) : copy.common.dash}</p>
        <p class="t4">{s.licenses}</p>
        <div><Button variant="text" onclick={() => (app.guideOpen = true)}>{copy.guide.open}</Button></div>
      </footer>
    </div>
  </div>
{/if}

<style>
  .body {
    flex: 1;
    min-height: 0;
  }
  .stack {
    display: flex;
    flex-direction: column;
    gap: var(--gap-group);
    padding: var(--space-2) var(--pad-page) var(--pad-page);
  }
  .card {
    padding: var(--space-1) 0;
  }
  .rows {
    display: flex;
    flex-direction: column;
  }
  .rows > :global(li + li) {
    border-top: var(--hairline) solid var(--divider);
  }
  .backup-actions {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
  }
  .backup-actions .note {
    color: var(--warn-text);
  }
  /* The result continues the self-test row: no divider between them. */
  .rows > li.self-test {
    border-top: 0;
  }
  .self-test-body {
    padding: 0 var(--space-4) var(--space-3);
  }
  .diag-row {
    display: flex;
    align-items: center;
    min-height: var(--row-h);
    padding: var(--space-2) var(--space-4);
  }
  /* About sits at the bottom of the page as plain text, no card. */
  .about {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    padding: 0 var(--space-4);
  }
  .advanced {
    display: flex;
    flex-direction: column;
  }
  .disclosure {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    align-self: flex-start;
    min-height: var(--control-h);
    padding: 0 var(--space-2);
    margin-left: calc(var(--space-2) * -1);
    border: 0;
    border-radius: var(--radius-control);
    background: transparent;
    color: var(--ink-1);
  }
  .chev {
    display: flex;
    color: var(--ink-2);
    transition: transform var(--dur-slow) var(--ease-out);
  }
  .chev.open {
    transform: rotate(90deg);
  }
  /* "Advanced" expands with the slow step; grid rows animate from 0 to the content height. */
  .reveal {
    display: grid;
    grid-template-rows: 0fr;
    transition: grid-template-rows var(--dur-slow) var(--ease-out);
  }
  .reveal.open {
    grid-template-rows: 1fr;
  }
  .reveal-inner {
    min-height: 0;
    overflow: hidden;
  }
  /* Opacity sits on the frosted panel itself: an ancestor with opacity would cut off its backdrop blur. */
  .adv-panel {
    margin-top: var(--gap-title);
    opacity: 0;
    transition: opacity var(--dur-slow) var(--ease-out);
  }
  .open .adv-panel {
    opacity: 1;
  }
  @container window (width < 860px) {
    .stack {
      padding: var(--space-2) var(--space-4) var(--space-4);
    }
  }
</style>
