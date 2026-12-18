<script lang="ts">
  import { tick, untrack } from 'svelte';
  import type { LineSummary } from '@proto';
  import Segmented from '../../components/Segmented.svelte';
  import Checkbox from '../../components/Checkbox.svelte';
  import Button from '../../components/Button.svelte';
  import Icon from '../../components/Icon.svelte';
  import Menu, { type MenuItem } from '../../components/Menu.svelte';
  import TextField from '../../components/TextField.svelte';
  import LineParamsPanel from './LineParamsPanel.svelte';
  import { app } from '../../lib/state/app.svelte';
  import { copy } from '../../lib/copy';
  import { draftFromLine, lastCheckText, lineInUse, lineProblem, programsOnLines, lineSecondary, lineTitle, modeFromDraft, moveLine, type VerifyDraft } from '../../lib/present/lines';
  import { press, pressRow } from '../../lib/ui/press';
  import { collapse } from '../../lib/ui/motion';
  import { isServiceCode, serviceMessage } from '../../lib/present/errors';

  interface Props {
    line: LineSummary;
    first: boolean;
    last: boolean;
    /** Open the menu on mount (preview aid). */
    autoMenu?: boolean;
    /** Drawn attention to (e.g. the service said this line is not set up). */
    highlight?: boolean;
  }
  let { line, first, last, autoMenu = false, highlight = false }: Props = $props();

  let mode: 'view' | 'rename' | 'delete' | 'verify' | 'params' = $state(untrack(() => app.openParams) === untrack(() => line.id) ? 'params' : 'view');
  // A preview scenario may ask for this line's parameter panel to be open.
  $effect(() => {
    if (app.openParams === line.id) {
      app.openParams = null;
      mode = 'params';
    }
  });
  let verify = $state<VerifyDraft>({ type: 'learn', exits: '', domain: '', grace: '', viaRelay: false });
  let verifyError = $state<{ field: 'exits' | 'domain' | 'grace'; error: string } | null>(null);
  let draft = $state('');
  let renameInput: HTMLInputElement | null = $state(null);
  let selectButton: HTMLButtonElement | undefined = $state();

  const selected = $derived((app.status?.selected_line ?? app.lines.selected) === line.id);
  const tag = $derived(app.view?.lineTags[line.id]);
  /** The service refuses to delete a line in use; say so instead of asking. */
  const inUse = $derived(lineInUse(app.status, [line.id]));
  const problem = $derived(lineProblem(line));
  /** Programs told to use this line; deleting the line removes them from the routing too. */
  const boundPrograms = $derived(programsOnLines(app.routing, [line.id]));
  const verifyModes = [
    { value: 'learn', label: copy.lines.verifyModes.learn },
    { value: 'fixed', label: copy.lines.verifyModes.fixed },
    { value: 'follow_domain', label: copy.lines.verifyModes.follow_domain },
  ] as const;

  const menuItems: MenuItem[] = $derived([
    // The latest check heads the menu as a label, so it is one click away without crowding the row.
    { id: 'rename', label: copy.actions.rename, section: lastCheckText(line) },
    { id: 'params', label: copy.params.menu },
    { id: 'verify', label: copy.actions.verify },
    { id: 'up', label: copy.actions.moveUp, disabled: first },
    { id: 'down', label: copy.actions.moveDown, disabled: last },
    { id: 'delete', label: copy.actions.delete, danger: true },
  ]);

  async function move(delta: -1 | 1) {
    const ids = moveLine(app.lines, line.id, delta);
    if (!ids) return;
    const list = await app.run(async () => app.backend?.reorderLines(ids));
    if (list) {
      app.applyLines(list);
      await tick();
      selectButton?.focus();
    }
  }

  async function onMenu(id: string) {
    if (id === 'rename') {
      draft = line.name;
      mode = 'rename';
      await tick();
      renameInput?.focus();
      renameInput?.select();
    } else if (id === 'delete') {
      mode = 'delete';
    } else if (id === 'params') {
      mode = 'params';
    } else if (id === 'verify') {
      verify = draftFromLine(line);
      verifyError = null;
      mode = 'verify';
    } else if (id === 'up') {
      await move(-1);
    } else if (id === 'down') {
      await move(1);
    }
  }

  async function saveName() {
    const name = draft.trim();
    if (!name || name === line.name) {
      mode = 'view';
      return;
    }
    const list = await app.run(async () => app.backend?.renameLine(line.id, name));
    if (list) {
      app.applyLines(list);
      mode = 'view';
    }
  }

  async function remove() {
    try {
      const list = await app.backend?.deleteLines([line.id]);
      if (list) app.applyLines(list);
    } catch (e) {
      // In use after all (the state moved on): the service explains.
      if (isServiceCode(e, 'busy')) app.notify(serviceMessage(e) ?? copy.lines.inUse, 'warn');
      else app.reportError(e, () => void remove());
      mode = 'view';
    }
  }

  async function togglePin() {
    app.applyLines(await app.run(async () => app.backend?.setLinePinned(line.id, !line.pinned)));
  }

  async function saveVerify() {
    const built = modeFromDraft(verify);
    if (!built.ok) {
      verifyError = { field: built.field, error: built.error };
      return;
    }
    const list = await app.run(async () => app.backend?.setLineVerification(line.id, built.mode, verify.viaRelay));
    if (list) {
      app.applyLines(list);
      mode = 'view';
    }
  }

  function onSelectKey(e: KeyboardEvent) {
    if (e.altKey && (e.key === 'ArrowUp' || e.key === 'ArrowDown')) {
      e.preventDefault();
      void move(e.key === 'ArrowUp' ? -1 : 1);
    }
  }

  function onRenameKey(e: KeyboardEvent) {
    if (e.key === 'Enter') {
      e.preventDefault();
      void saveName();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      mode = 'view';
    }
  }
</script>

<li class="line" class:selected class:highlight>
  <div class="main">
    <button
      bind:this={selectButton}
      type="button"
      class="select hoverable"
      aria-current={selected ? 'true' : undefined}
      aria-label={copy.lines.selectLine(line.name)}
      aria-keyshortcuts="Alt+ArrowUp Alt+ArrowDown"
      title={lineTitle(line)}
      onclick={() => app.selectLine(line.id)}
      onkeydown={onSelectKey}
      {@attach pressRow}
    >
      <span class="radio" aria-hidden="true"></span>
      <span class="name">
        <span class="t3 truncate">{line.name}</span>
        <span class="t4 truncate" class:tone-warn={!!problem}>{problem ?? lineSecondary(line)}</span>
      </span>
      {#if line.insecure_tls}
        <span class="badge t4" title={copy.lines.insecureHint}>
          <Icon name="alert" size={16} inline />{copy.lineTags.insecure}
        </span>
      {/if}
      {#if tag}<span class="t4 row-tag tag-{tag.tone}">{tag.text}</span>{/if}
    </button>
    <button
      type="button"
      class="pin hoverable"
      class:on={line.pinned}
      aria-pressed={line.pinned}
      aria-label={line.pinned ? copy.actions.unpin : copy.actions.pin}
      title={line.pinned ? copy.actions.unpin : copy.actions.pin}
      onclick={togglePin}
      {@attach press}
    >
      <Icon name={line.pinned ? 'starFilled' : 'star'} size={16} />
    </button>
    <Menu label={copy.actions.more} icon="more" variant="quiet" items={menuItems} onselect={onMenu} autoOpen={autoMenu} />
  </div>

  <!-- Editors open under the row, which stays in place; they grow in and fold away. -->
  {#if mode !== 'view'}
    {#key mode}
      <!-- The parameter panel holds a drop-down list: it fades in instead of growing, so nothing clips the list. -->
      <div class={mode === 'params' ? 'enter' : 'expand'} out:collapse>
        <div class="editor">
          {#if mode === 'params'}
            <LineParamsPanel {line} onclose={() => (mode = 'view')} />
          {:else if mode === 'rename'}
            <div class="edit">
              <div class="grow">
                <TextField
                  id="rename-{line.id}"
                  bind:value={draft}
                  bind:input={renameInput}
                  ariaLabel={copy.lines.renameLabel}
                  maxlength={48}
                  onkeydown={onRenameKey}
                />
              </div>
              <Button variant="quiet" onclick={() => (mode = 'view')}>{copy.actions.cancelPlain}</Button>
              <Button variant="glass" onclick={saveName}>{copy.actions.save}</Button>
            </div>
          {:else if mode === 'verify'}
            <div class="verify" role="group" aria-label={copy.lines.verifyLabel(line.name)}>
              <div>
                <Segmented options={verifyModes} bind:value={verify.type} label={copy.lines.verifyModesLabel} onchange={() => (verifyError = null)} />
              </div>
              {#if verify.type === 'fixed'}
                <TextField
                  id="exits-{line.id}"
                  label={copy.lines.verifyExits}
                  bind:value={verify.exits}
                  placeholder={copy.lines.verifyExitsPlaceholder}
                  error={verifyError?.field === 'exits' ? verifyError.error : null}
                  spellcheck={false}
                />
              {:else if verify.type === 'follow_domain'}
                <TextField
                  id="domain-{line.id}"
                  label={copy.lines.verifyDomain}
                  bind:value={verify.domain}
                  placeholder={copy.lines.verifyDomainPlaceholder}
                  error={verifyError?.field === 'domain' ? verifyError.error : null}
                  spellcheck={false}
                />
                <TextField
                  id="grace-{line.id}"
                  label={copy.lines.verifyGrace}
                  bind:value={verify.grace}
                  inputmode="numeric"
                  hint={copy.lines.verifyGraceHint}
                  error={verifyError?.field === 'grace' ? verifyError.error : null}
                  spellcheck={false}
                />
              {:else if line.verification.remembered_exit}
                <p class="t4">{copy.lines.verifyRemembered(line.verification.remembered_exit)}</p>
              {/if}
              <Checkbox id="relay-{line.id}" bind:checked={verify.viaRelay}>
                <span class="t3">{copy.lines.verifyRelay}</span>
              </Checkbox>
              <div class="verify-actions">
                <Button variant="quiet" onclick={() => (mode = 'view')}>{copy.actions.cancelPlain}</Button>
                <Button variant="glass" onclick={saveVerify}>{copy.actions.save}</Button>
              </div>
            </div>
          {:else if inUse}
            <div class="edit" role="alert">
              <span class="t3 grow">{copy.lines.inUse}</span>
              <Button variant="glass" onclick={() => (mode = 'view')}>{copy.lines.understood}</Button>
            </div>
          {:else}
            <div class="edit" role="alertdialog" aria-label={copy.lines.deleteConfirm(line.name)}>
              <span class="grow name">
                <span class="t3 truncate">{copy.lines.deleteConfirm(line.name)}</span>
                {#if boundPrograms.length}<span class="t4 tone-warn">{copy.lines.deleteProgramsHint(boundPrograms)}</span>{/if}
              </span>
              <Button variant="quiet" onclick={() => (mode = 'view')}>{copy.actions.cancelPlain}</Button>
              <Button variant="remove" onclick={remove}>{copy.actions.delete}</Button>
            </div>
          {/if}
        </div>
      </div>
    {/key}
  {/if}
</li>

<style>
  .line {
    display: flex;
    flex-direction: column;
    padding: 0 var(--space-2) 0 var(--space-1);
    border-radius: var(--radius-row);
    transition: background-color var(--dur-slow) var(--ease-out);
  }
  .line.highlight {
    background: var(--warn-soft);
  }
  .main {
    display: flex;
    align-items: center;
    gap: var(--space-1);
    min-height: var(--row-h);
  }
  .editor {
    padding-bottom: var(--space-2);
  }
  .select {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    flex: 1;
    min-width: 0;
    min-height: var(--row-h);
    padding: var(--space-1) var(--space-3);
    border: 0;
    border-radius: var(--radius-row);
    background: transparent;
    color: var(--ink-1);
    text-align: left;
  }
  .name {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-width: 0;
  }
  .radio {
    flex: none;
    width: var(--icon-inline);
    height: var(--icon-inline);
    border-radius: var(--radius-pill);
    border: var(--hairline) solid var(--control-line);
    background: var(--glass-fill);
    box-shadow: var(--edge-glass);
    transition:
      border-color var(--dur-mid) var(--ease-out),
      box-shadow var(--dur-mid) var(--ease-out);
  }
  .selected .radio {
    border-color: var(--accent);
    box-shadow: inset 0 0 0 var(--space-1) var(--accent);
  }
  .selected .name .t3 {
    font-weight: var(--fw-strong);
  }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
    flex: none;
    color: var(--warn-text);
  }
  .row-tag {
    flex: none;
    font-weight: var(--fw-strong);
  }
  .tag-accent,
  .tag-working {
    color: var(--accent-text);
  }
  .tag-warn {
    color: var(--warn-text);
  }
  .tag-danger {
    color: var(--danger-text);
  }
  .pin {
    display: grid;
    place-items: center;
    width: var(--control-h);
    height: var(--control-h);
    flex: none;
    padding: 0;
    border: 0;
    border-radius: var(--radius-control);
    background: transparent;
    color: var(--ink-2);
  }
  .pin.on {
    color: var(--accent-text);
  }
  /* Editors line up with the name text: 12 row padding + 16 radio + 12 gap. */
  .edit {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    min-height: var(--control-h);
    padding-left: calc(var(--space-3) + var(--icon-inline) + var(--space-3));
  }
  .verify {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    padding: var(--space-1) 0 var(--space-1) calc(var(--space-3) + var(--icon-inline) + var(--space-3));
  }
  .verify-actions {
    display: flex;
    justify-content: flex-end;
    gap: var(--space-2);
  }
  .grow {
    flex: 1;
    min-width: 0;
  }
</style>
