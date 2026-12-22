<script lang="ts">
  import { SvelteSet } from 'svelte/reactivity';
  import PageHeader from '../../components/PageHeader.svelte';
  import Panel from '../../components/Panel.svelte';
  import Button from '../../components/Button.svelte';
  import Segmented from '../../components/Segmented.svelte';
  import TextField from '../../components/TextField.svelte';
  import Checkbox from '../../components/Checkbox.svelte';
  import Icon from '../../components/Icon.svelte';
  import { app, type ImportMethod } from '../../lib/state/app.svelte';
  import type { ImportSource } from '@proto';
  import { errorText, isLinkError, isServiceCode, isTimeout, serviceDetail, serviceMessage } from '../../lib/present/errors';
  import TechDetails from '../../components/TechDetails.svelte';
  import { copy } from '../../lib/copy';
  import {
    buildConfirmation,
    effectiveIndices,
    presentPreview,
    presentResult,
    singleSubscriptionUrl,
  } from '../../lib/present/import';

  const flow = $derived(app.importFlow!);
  const c = copy.importer;

  let method: ImportMethod = $state(app.importFlow?.method ?? 'paste');
  let pasted = $state('');
  let fileName = $state<string | null>(null);
  let fileContent = $state('');
  let subUrl = $state('');
  let switchedNote = $state(false);
  /** Files are being dragged over the import page (enter/leave pairs, children included). */
  let dragDepth = $state(0);
  const dragging = $derived(dragDepth > 0);
  let groupName = $state(app.importFlow?.preview?.group_name ?? '');
  let error = $state<string | null>(null);
  let errorDetail = $state<string | null>(null);
  let working = $state(false);
  let fileInput: HTMLInputElement | undefined = $state();

  const accept = new SvelteSet<number>();
  const confirmed = new SvelteSet<number>();
  let seededFor = '';

  $effect(() => {
    const p = flow.preview;
    if (p && p.preview_id !== seededFor) {
      seededFor = p.preview_id;
      accept.clear();
      confirmed.clear();
      for (const e of p.entries) if (e.rejection === null) accept.add(e.index);
      groupName = p.group_name ?? '';
    }
  });

  const preview = $derived(flow.preview ? presentPreview(flow.preview) : null);
  const commitKeys = $derived(flow.preview ? effectiveIndices(flow.preview, { accept, confirmed }) : []);
  const result = $derived(flow.result ? presentResult(flow.result, app.lines.lines) : null);

  const methods = [
    { value: 'paste', label: c.methodPaste },
    { value: 'file', label: c.methodFile },
    { value: 'subscription', label: c.methodSubscription },
  ] as const;

  function source(): ImportSource | null {
    if (method === 'paste') return { type: 'text', text: pasted };
    if (method === 'file') return fileName ? { type: 'file', file_name: fileName, content: fileContent } : null;
    // The name is asked once, in the preview, prefilled with what the service recognized.
    return { type: 'subscription', url: subUrl.trim(), name: null };
  }

  async function recognize() {
    const b = app.backend;
    const src = source();
    if (!b) return;
    if (!src) {
      error = copy.errors.service.import_empty;
      return;
    }
    working = true;
    error = null;
    errorDetail = null;
    try {
      const p = await b.previewImport(src);
      app.importFlow = { step: 'preview', method, preview: p, result: null };
    } catch (e) {
      // Link loss and time-outs are window-level; everything else is explained next to the form.
      if (isLinkError(e) || isTimeout(e)) app.reportError(e, () => void recognize());
      else {
        error = serviceMessage(e) ?? errorText(e);
        errorDetail = serviceDetail(e);
      }
    } finally {
      working = false;
    }
  }

  async function commit() {
    const b = app.backend;
    const p = flow.preview;
    if (!b || !p) return;
    working = true;
    try {
      const r = await b.confirmImport(buildConfirmation(p, { accept, confirmed }, groupName));
      app.importFlow = { step: 'result', method, preview: p, result: r };
    } catch (e) {
      if (isServiceCode(e, 'not_found')) {
        // The preview expired in the service: start over from the source.
        app.importFlow = { step: 'source', method, preview: null, result: null };
        error = c.expired;
      } else {
        app.reportError(e, () => void commit());
      }
    } finally {
      working = false;
    }
  }

  async function readFile(file: File) {
    fileName = file.name;
    fileContent = await file.text();
    error = null;
  }

  function onFile(e: Event) {
    const f = (e.currentTarget as HTMLInputElement).files?.[0];
    if (f) void readFile(f);
  }

  /** A single https address pasted as text is a subscription: switch to that method with it filled in. */
  function onPasteInput() {
    const url = singleSubscriptionUrl(pasted);
    if (!url) return;
    subUrl = url;
    pasted = '';
    method = 'subscription';
    error = null;
    switchedNote = true;
  }

  const hasFiles = (e: DragEvent) => !!e.dataTransfer && Array.from(e.dataTransfer.types).includes('Files');

  function onDragEnter(e: DragEvent) {
    if (hasFiles(e)) dragDepth += 1;
  }

  function onDragLeave(e: DragEvent) {
    if (hasFiles(e)) dragDepth = Math.max(0, dragDepth - 1);
  }

  function onDrop(e: DragEvent) {
    e.preventDefault();
    dragDepth = 0;
    const f = e.dataTransfer?.files?.[0];
    if (f) {
      method = 'file';
      void readFile(f);
    }
  }

  function back() {
    if (flow.step === 'preview') app.importFlow = { step: 'source', method, preview: null, result: null };
    else app.closeImport();
  }

  function toggle(set: SvelteSet<number>, key: number, on: boolean) {
    if (on) set.add(key);
    else set.delete(key);
  }
</script>

<PageHeader title={c.title} id="import-title">
  {#snippet lead()}
    <Button variant="quiet" size="square" icon="back" aria-label={copy.actions.back} onclick={back} />
  {/snippet}
</PageHeader>

<div class="scroll body" role="region" aria-labelledby="import-title" ondragover={(e) => e.preventDefault()} ondragenter={onDragEnter} ondragleave={onDragLeave} ondrop={onDrop}>
  <div class="stack">
    {#if flow.step === 'source'}
      <div class="step enter">
        <Segmented options={methods} bind:value={method} label={c.methodLabel} onchange={() => ((error = null), (switchedNote = false))} />

        <div class="drop" class:dragging>
        <Panel id="import-source">
          {#if method === 'paste'}
            <label class="t3 block-label" for="import-text">{c.pasteLabel}</label>
            <textarea
              id="import-text"
              class="area glass"
              bind:value={pasted}
              oninput={onPasteInput}
              placeholder={c.pastePlaceholder}
              spellcheck="false"
              aria-invalid={error ? 'true' : undefined}
              aria-describedby={error ? 'import-error' : undefined}
            ></textarea>
          {:else if method === 'file'}
            <div class="file-row">
              <span class="t3 file-label">{c.fileLabel}</span>
              <input bind:this={fileInput} class="sr-only" type="file" accept=".ovpn,.conf,.json,.txt,.yaml,.yml" onchange={onFile} tabindex="-1" aria-hidden="true" />
              <Button variant="glass" onclick={() => fileInput?.click()}>{c.fileChoose}</Button>
              <span class="t4 truncate" class:tone-accent={dragging}>{dragging ? c.fileDrop : fileName ? c.fileChosen(fileName) : c.fileHint}</span>
            </div>
          {:else}
            <div class="fields">
              <TextField
                id="sub-url"
                label={c.subUrlLabel}
                bind:value={subUrl}
                placeholder={c.subUrlPlaceholder}
                inputmode="url"
                spellcheck={false}
                hint={switchedNote ? c.pastedSubscription : c.subHint}
              />
            </div>
          {/if}
          {#if error}
            <p class="t4 tone-danger err" id="import-error" role="alert">{error}</p>
            {#if errorDetail}<TechDetails id="import-error-detail" detail={errorDetail} />{/if}
          {/if}
        </Panel>
        </div>

        <div class="bar">
          <Button variant="quiet" onclick={() => app.closeImport()}>{copy.actions.cancelPlain}</Button>
          <Button variant="primary" busy={working} onclick={recognize}>{working ? c.recognizing : c.recognize}</Button>
        </div>
      </div>
    {:else if flow.step === 'preview' && preview}
      <div class="step enter">
        <Panel id="import-ready" title={c.previewTitle} hint={preview.hint} flush>
          {#if preview.askGroupName}
            <div class="group-name">
              <TextField id="group-name" label={c.groupNameLabel} bind:value={groupName} maxlength={48} />
            </div>
          {/if}
          {#if preview.truncated}<p class="t4 tone-warn pad">{preview.truncated}</p>{/if}
          <ul class="rows">
            {#each preview.ready as item (item.index)}
              <li class="cand ready">
                <div class="cand-row">
                  <Checkbox
                    id="keep-{item.index}"
                    checked={accept.has(item.index)}
                    describedby={item.badges.length ? `notes-${item.index}` : undefined}
                    onchange={(on) => toggle(accept, item.index, on)}
                  >
                    <span class="cand-main">
                      <span class="t3 truncate" title={item.name}>{item.name}</span>
                      <span class="t4 truncate" title={item.detail}>{item.detail}</span>
                      {#if item.settings}<span class="t4 settings">{item.settings}</span>{/if}
                    </span>
                  </Checkbox>
                </div>
                {#if item.badges.length}
                  <!-- Notes are whole sentences: their own block under the line, one per row, aligned with the name. -->
                  <ul class="notes" id="notes-{item.index}">
                    {#each item.badges as badge, bi (bi)}
                      <li class="note t4"><span class="note-icon"><Icon name="alert" size={16} /></span><span class="note-text">{badge}</span></li>
                    {/each}
                  </ul>
                {/if}
              </li>
              {#if item.needsConfirm && accept.has(item.index)}
                <li class="confirm">
                  <p class="t4 tone-warn" id="warn-{item.index}">{c.insecureWarning}</p>
                  <Checkbox
                    id="confirm-{item.index}"
                    describedby="warn-{item.index}"
                    checked={confirmed.has(item.index)}
                    onchange={(on) => toggle(confirmed, item.index, on)}
                  >
                    <span class="t3">{c.confirmInsecure}</span>
                  </Checkbox>
                </li>
              {/if}
            {/each}
          </ul>
        </Panel>

        {#if preview.rejected.length}
          <Panel id="import-rejected" title={c.rejectedGroup} flush>
            <ul class="rows">
              {#each preview.rejected as item (item.index)}
                <li class="cand ready">
                  <div class="cand-row">
                    <span class="x" aria-hidden="true"><Icon name="close" size={16} /></span>
                    <span class="cand-main">
                      <span class="t3 truncate" title={item.name}>{item.name}</span>
                      {#if item.detail}<span class="t4 truncate" title={item.detail}>{item.detail}</span>{/if}
                    </span>
                  </div>
                  <!-- The reason is a whole sentence (up to 128 characters): its own block under the line. -->
                  {#if item.reason}<p class="t4 reason">{item.reason}</p>{/if}
                </li>
              {/each}
            </ul>
          </Panel>
        {/if}

        <div class="bar">
          <Button variant="quiet" onclick={back}>{copy.actions.back}</Button>
          <Button variant="primary" busy={working} disabled={commitKeys.length === 0} onclick={commit}>
            {working ? c.committing : c.commit(commitKeys.length)}
          </Button>
        </div>
      </div>
    {:else if flow.step === 'result' && result}
      <div class="step enter">
        <section class="frosted result tone-{result.tone}" role="status" aria-live="polite">
          <span class="result-icon">
            <Icon name={result.tone === 'ok' ? 'check' : 'alert'} size={32} />
          </span>
          <div class="result-text">
            <h2 class="t2">{result.title}</h2>
            {#if result.updated}<p class="t3 muted">{result.updated}</p>{/if}
            {#if result.unchanged}<p class="t3 muted">{result.unchanged}</p>{/if}
            {#if result.next}<p class="t3 muted">{result.next}</p>{/if}
          </div>
        </section>

        {#if result.failed.length}
          <Panel id="import-failed" title={c.failedGroup} flush>
            <ul class="rows">
              {#each result.failed as f, i (i)}
                <li class="cand ready">
                  <div class="cand-row">
                    <span class="x" aria-hidden="true"><Icon name="close" size={16} /></span>
                    <span class="cand-main"><span class="t3 truncate" title={f.name}>{f.name}</span></span>
                  </div>
                  <p class="t4 reason">{f.reason}</p>
                </li>
              {/each}
            </ul>
          </Panel>
        {/if}

        <div class="bar">
          {#if result.next}
            <Button variant="quiet" onclick={() => { app.closeImport(); app.go('home'); }}>{copy.nav.home}</Button>
          {/if}
          <Button variant="primary" onclick={() => app.closeImport()}>{copy.actions.done}</Button>
        </div>
      </div>
    {/if}
  </div>
</div>

<style>
  .body {
    flex: 1;
    min-height: 0;
  }
  .stack {
    padding: var(--space-2) var(--pad-page) var(--pad-page);
  }
  .step {
    display: flex;
    flex-direction: column;
    gap: var(--gap-panel);
    max-width: var(--form-max-w);
  }
  .block-label {
    display: block;
    margin-bottom: var(--space-2);
  }
  .area {
    display: block;
    width: 100%;
    min-height: var(--textarea-min-h);
    padding: var(--space-2) var(--pad-control-x);
    border-radius: var(--radius-control);
    font-size: var(--fs-3);
    line-height: var(--lh-3);
    color: var(--ink-1);
    resize: vertical;
    user-select: text;
    font-variant-numeric: tabular-nums;
  }
  .area {
    border-color: var(--control-line);
  }
  .area::placeholder {
    color: var(--placeholder);
  }
  /* While a file is dragged over the page, the box it will land in is outlined. */
  .drop {
    border-radius: var(--radius-panel);
    transition: box-shadow var(--dur-fast) var(--ease-out);
  }
  .drop.dragging {
    box-shadow: 0 0 0 var(--focus-width) var(--accent);
  }
  .drop.dragging :global(.panel) {
    background: var(--accent-soft);
  }
  .file-row {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-width: 0;
  }
  .file-label {
    width: var(--field-label-w);
    flex: none;
  }
  .fields {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }
  .err {
    margin-top: var(--space-2);
  }
  .bar {
    display: flex;
    justify-content: flex-end;
    gap: var(--space-2);
  }
  .rows {
    display: flex;
    flex-direction: column;
  }
  .rows > li + li {
    border-top: var(--hairline) solid var(--divider);
  }
  .cand {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-height: var(--row-h);
    padding: var(--space-1) var(--space-4);
  }
  .cand :global(.check) {
    flex: 1;
  }
  .cand-main {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  .settings {
    color: var(--accent-text);
  }
  .cand.ready {
    flex-direction: column;
    align-items: stretch;
    justify-content: center;
    gap: var(--space-1);
  }
  .cand-row {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-width: 0;
  }
  /* Starts where the name starts (mark 16 + gap 12); wraps, never pushes the name. */
  .reason {
    padding: 0 0 var(--space-1) calc(var(--icon-inline) + var(--space-3));
    color: var(--ink-1);
    overflow-wrap: anywhere;
  }
  .cand-row :global(.check) {
    flex: 1;
  }
  .cand-main {
    flex: 1;
  }
  /* Starts where the line name starts: checkbox 16 + gap 12. */
  .notes {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    padding-left: calc(var(--icon-inline) + var(--space-3));
    padding-bottom: var(--space-1);
  }
  .note {
    display: flex;
    align-items: flex-start;
    gap: var(--space-1);
    min-width: 0;
    color: var(--warn-text);
  }
  /* The icon sits on the first line of the sentence. */
  .note-icon {
    display: flex;
    align-items: center;
    flex: none;
    height: var(--lh-4);
  }
  .note-text {
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .confirm {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    padding: var(--space-2) var(--space-4) var(--space-3) calc(var(--space-4) + var(--icon-inline) + var(--space-3));
    border-top-color: transparent;
  }
  .rows > li.confirm {
    border-top-color: transparent;
  }
  .x {
    display: flex;
    color: var(--ink-2);
  }
  .group-name {
    padding: var(--space-3) var(--space-4);
    border-bottom: var(--hairline) solid var(--divider);
  }
  .pad {
    padding: var(--space-2) var(--space-4);
  }
  .result {
    display: flex;
    align-items: center;
    gap: var(--space-4);
    padding: var(--space-5);
  }
  .result-icon {
    display: flex;
    color: var(--ok-text);
  }
  .tone-warn .result-icon {
    color: var(--warn-text);
  }
  .tone-danger .result-icon {
    color: var(--danger-text);
  }
  .result-text {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    min-width: 0;
  }
  @container window (width < 860px) {
    .stack {
      padding: var(--space-2) var(--space-4) var(--space-4);
    }
  }
</style>
