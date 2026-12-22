<script lang="ts">
  import { onMount, tick } from 'svelte';
  import type { LineFingerprints, LineParams, LineSummary, SecretSlotName } from '@proto';
  import Button from '../../components/Button.svelte';
  import TextField from '../../components/TextField.svelte';
  import Icon from '../../components/Icon.svelte';
  import { app } from '../../lib/state/app.svelte';
  import { copy } from '../../lib/copy';
  import { FILE_SECRETS, FINGERPRINTS, localCheck, missingSecrets, fingerprintChoices, fingerprintRequired, paramRows, paramsUpdate, type ParamsDraft } from '../../lib/present/params';
  import Menu from '../../components/Menu.svelte';
  import { errorText, isLinkError, isTimeout, serviceDetail, serviceMessage } from '../../lib/present/errors';
  import TechDetails from '../../components/TechDetails.svelte';
  import { connectionRunning } from '../../lib/present/status';
  import { press } from '../../lib/ui/press';
  import { collapse } from '../../lib/ui/motion';

  /*
   * View and change one line's parameters. Built from get_line_params; secrets are never shown,
   * only whether they are set, and a replacement is typed into a password box and cleared after
   * saving. Only changed fields are sent. Subscription lines are read-only.
   */
  interface Props {
    line: LineSummary;
    onclose: () => void;
  }
  let { line, onclose }: Props = $props();

  const t = copy.params;
  let params = $state<LineParams | null>(null);
  let values = $state<ParamsDraft['values']>({});
  let secrets = $state<ParamsDraft['secrets']>({});
  let replacing = $state<SecretSlotName[]>([]);
  let certOn = $state(false);
  let moreOpen = $state(false);
  let saving = $state(false);
  let error = $state<{ place: string | null; text: string; detail: string | null } | null>(null);
  let prints = $state<LineFingerprints | null>(null);
  let printsLoading = $state(false);
  let copied = $state(false);

  const rows = $derived(params ? paramRows(params) : null);
  /** Edits reach a running connection only after reconnecting. */
  const laterNote = $derived(connectionRunning(app.status));
  const editable = $derived(params?.editable ?? false);
  const required = $derived(params ? fingerprintRequired(params) : false);
  const fingerprintKnown = (v: string) => (FINGERPRINTS as readonly string[]).includes(v);
  const fid = (key: string) => `p-${line.id}-${key}`;

  onMount(() => {
    void load();
  });

  async function load() {
    const p = await app.run(async () => app.backend?.getLineParams(line.id));
    if (!p) return;
    params = p;
    values = Object.fromEntries(p.params.map((x) => [x.key, x.value]));
    replacing = missingSecrets(p, line);
  }

  async function showPrints() {
    if (prints || printsLoading) return;
    printsLoading = true;
    try {
      prints = (await app.run(async () => app.backend?.getLineFingerprints(line.id))) ?? null;
    } finally {
      printsLoading = false;
    }
  }

  function toggleReplace(slot: SecretSlotName) {
    if (replacing.includes(slot)) {
      replacing = replacing.filter((s) => s !== slot);
      delete secrets[slot];
    } else {
      replacing = [...replacing, slot];
    }
  }

  async function copyKey(key: string) {
    try {
      await navigator.clipboard.writeText(key);
      copied = true;
    } catch {
      copied = false;
    }
  }

  async function save() {
    const b = app.backend;
    if (!b || !params || saving) return;
    const update = paramsUpdate(params, { values, secrets, certOn });
    if (update.params.length === 0 && update.secrets.length === 0) {
      onclose();
      return;
    }
    error = null;
    // (a) Our own checks: next to the field they are about.
    const local = localCheck(update);
    if (local) {
      error = { ...local, detail: null };
      return;
    }
    saving = true;
    try {
      await b.setLineParams(update);
      // Typed secrets leave memory with the form; nothing is kept or shown again.
      secrets = {};
      replacing = [];
      app.notify(laterNote ? t.savedReconnect(line.name) : t.saved(line.name), 'info', null, { followUp: laterNote });
      onclose();
    } catch (e) {
      if (isLinkError(e) || isTimeout(e)) app.reportError(e, () => void save());
      else {
        // (b) The service's refusals name no field: one block above the buttons, sentence then
        // details, brought into view (the panel can be long with "more" open).
        error = { place: null, text: serviceMessage(e) ?? errorText(e), detail: serviceDetail(e) };
        await tick();
        refusalEl?.scrollIntoView({ block: 'nearest' });
        refusalEl?.focus({ preventScroll: true });
      }
    } finally {
      saving = false;
    }
  }

  let refusalEl = $state<HTMLElement | null>(null);
  const errorAt = (place: string) => (error && error.place === place ? error.text : null);
  const printOf = (slot: SecretSlotName) => prints?.secrets.find((s) => s.slot === slot)?.fingerprint ?? null;
</script>

{#snippet field(key: import('@proto').LineParamKey)}
  {#if !editable}
    <!-- Read-only: plain text, so nothing looks editable. -->
    <div class="param">
      <span class="t3 name" id={fid(key)}>{t.keys[key].label}</span>
      <span class="t3 num value" aria-labelledby={fid(key)}>{values[key] || copy.common.dash}</span>
    </div>
  {:else if key === 'fingerprint'}
    <!-- Only fixed names are accepted: a choice, not a text box. -->
    <div class="param">
      <span class="t3 name" id="{fid(key)}-label">{t.keys[key].label}</span>
      <div class="pick">
        <Menu
          id={fid(key)}
          labelledby="{fid(key)}-label"
          label={t.keys[key].label}
          text={values[key] ? (fingerprintKnown(values[key]!) ? values[key]! : t.fingerprintUnknown(values[key]!)) : t.fingerprintNone}
          chevron
          align="start"
          items={fingerprintChoices(values[key] ?? '', !required)}
          onselect={(v) => (values[key] = v)}
        />
        <p class="t4 pick-hint" id="{fid(key)}-hint">{t.keys[key].hint}</p>
        {#if errorAt(`param:${key}`)}<p class="t4 tone-danger" role="alert">{errorAt(`param:${key}`)}</p>{/if}
      </div>
    </div>
  {:else}
  <div class="param">
    <label class="t3 name" for={fid(key)}>{t.keys[key].label}</label>
    <TextField
      id={fid(key)}
      ariaLabel={t.keys[key].label}
      bind:value={values[key]!}
      hint={t.keys[key].hint}
      error={errorAt(`param:${key}`)}
      spellcheck={false}
    />
  </div>
  {/if}
{/snippet}

<div class="panel" role="group" aria-label={t.label(line.name)}>
  {#if !params || !rows}
    <p class="t4" role="status">{copy.common.reading}</p>
  {:else}
    {#if !editable}
      <p class="t4 locked" role="note">{params.locked_reason ?? t.lockedFallback}</p>
    {/if}

    {#each rows.common as p (p.key)}
      {@render field(p.key)}
    {/each}

    {#if rows.insecure}
      <div class="cert">
        <span class="t3 tone-warn grow">{certOn ? t.certWillCheck : t.certOff}</span>
        {#if editable && !certOn}
          <Button variant="glass" onclick={() => (certOn = true)}>{t.certTurnOn}</Button>
        {/if}
      </div>
    {/if}

    {#if rows.more.length}
      <button
        type="button"
        class="disclosure hoverable"
        aria-expanded={moreOpen}
        aria-controls="more-{line.id}"
        onclick={() => (moreOpen = !moreOpen)}
        {@attach press}
      >
        <span class="chev" class:open={moreOpen}><Icon name="chevronRight" size={16} /></span>
        <span class="t3">{t.more}</span>
      </button>
      {#if moreOpen}
        <!-- Holds the fingerprint list: fades in rather than growing, so the list is never clipped. -->
        <div class="enter" out:collapse>
          <div class="more" id="more-{line.id}">
            {#each rows.more as p (p.key)}
              {@render field(p.key)}
            {/each}
          </div>
        </div>
      {/if}
    {/if}

    {#if params.secrets.length}
      <p class="t4 strong group">{t.secretsGroup}</p>
      <ul class="secrets">
        {#each params.secrets as s (s.slot)}
          {@const fp = printOf(s.slot)}
          <li class="secret">
            <div class="secret-head">
              <span class="t3 grow">{t.secrets[s.slot]}</span>
              <span class="t4">{replacing.includes(s.slot) && s.set ? t.replacePending : s.set ? t.secretSet : t.secretUnset}</span>
              {#if s.set && !fp}
                <Button variant="text" busy={printsLoading} onclick={showPrints}>{t.showFingerprint}</Button>
              {/if}
              {#if FILE_SECRETS.includes(s.slot)}
                {#if editable}<span class="t4">{t.replaceByImport}</span>{/if}
              {:else}
                {#if editable}
                  <Button variant="text" onclick={() => toggleReplace(s.slot)}>
                    {replacing.includes(s.slot) ? copy.actions.cancelPlain : t.replace}
                  </Button>
                {/if}
              {/if}
            </div>
            {#if fp}
              <p class="t4"><span class="num strong">{t.fingerprint(fp)}</span> {t.fingerprintHint}</p>
            {/if}
            {#if s.slot === 'private_key' && prints?.wireguard_public_key}
              <div class="pubkey">
                <span class="t4">{t.wgPublicKey}</span>
                <span class="t4 num key">{prints.wireguard_public_key}</span>
                <Button variant="text" onclick={() => copyKey(prints!.wireguard_public_key!)}>{copied ? t.copied : t.copy}</Button>
              </div>
            {/if}
            {#if replacing.includes(s.slot)}
              <TextField
                id={fid(`secret-${s.slot}`)}
                ariaLabel={t.replaceLabel(t.secrets[s.slot])}
                type="password"
                autocomplete="new-password"
                bind:value={secrets[s.slot]!}
                error={errorAt(`secret:${s.slot}`)}
                spellcheck={false}
              />
            {/if}
          </li>
        {/each}
      </ul>
    {/if}

    {#if error && error.place === null}
      <div class="refusal" id="params-refusal-{line.id}" role="alert" tabindex="-1" bind:this={refusalEl}>
        <p class="t4 tone-danger">{error.text}</p>
        {#if error.detail}<TechDetails id="params-detail-{line.id}" detail={error.detail} />{/if}
      </div>
    {/if}

    <div class="actions">
      {#if editable}
        {#if laterNote}<span class="t4 later">{t.appliesOnReconnect}</span>{/if}
        <Button variant="quiet" onclick={onclose}>{copy.actions.cancelPlain}</Button>
        <Button variant="glass" busy={saving} onclick={save}>{saving ? t.saving : t.save}</Button>
      {:else}
        <Button variant="glass" onclick={onclose}>{copy.actions.done}</Button>
      {/if}
    </div>
  {/if}
</div>

<style>
  .refusal {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    min-width: 0;
    scroll-margin-bottom: var(--space-6);
  }
  /* Focus is moved here only to bring it into view; no ring on a block of text. */
  .refusal:focus {
    outline: none;
  }
  .panel {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    padding: var(--space-1) 0 var(--space-1) calc(var(--space-3) + var(--icon-inline) + var(--space-3));
  }
  .locked {
    color: var(--warn-text);
  }
  /* Label column wide enough for the longest name ("应用层协议（ALPN）"). */
  .param {
    display: grid;
    grid-template-columns: var(--param-label-w) minmax(0, 1fr);
    align-items: start;
    gap: var(--space-3);
  }
  .name {
    display: flex;
    align-items: center;
    min-height: var(--control-h);
  }
  .pick {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-1);
    min-width: 0;
  }
  .more {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }
  .disclosure {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    align-self: flex-start;
    min-height: var(--control-h);
    margin-left: calc(var(--space-2) * -1);
    padding: 0 var(--space-2);
    border: 0;
    border-radius: var(--radius-control);
    background: transparent;
    color: var(--ink-1);
  }
  .chev {
    display: flex;
    color: var(--ink-2);
    transition: transform var(--dur-mid) var(--ease-out);
  }
  .chev.open {
    transform: rotate(90deg);
  }
  .cert,
  .secret-head,
  .pubkey {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    min-height: var(--control-h);
  }
  .group {
    margin-top: var(--space-1);
  }
  .secrets {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }
  .secret {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }
  .key {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
    user-select: text;
  }
  .grow {
    flex: 1;
    min-width: 0;
  }
  .actions {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: var(--space-2);
  }
  .later {
    flex: 1;
    min-width: 0;
    color: var(--accent-text);
  }
  .value {
    display: flex;
    align-items: center;
    min-height: var(--control-h);
    min-width: 0;
    overflow-wrap: anywhere;
    user-select: text;
  }
</style>
