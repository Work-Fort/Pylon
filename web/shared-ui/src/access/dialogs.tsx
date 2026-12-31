// SPDX-License-Identifier: Apache-2.0
/** Adding access, changing where it applies, and reviewing before saving. */
import { createEffect, createMemo, createSignal, For, Show, untrack, type Component } from 'solid-js';
import type { Bundle, ValidationReport } from '@workfort/proto';
import { voidOn } from '../lib/void-events';
import { AccessError } from './api';
import { useBusy } from './busy';
import {
  addAccess, alwaysEverywhere, bundleCapabilities, byCategory, capabilityText, changeEntry, cleanScope, countChanges, entryLabel,
  findCapability, fits, isUnscoped, matcher, plainMessage, plural, sourceName, type DiffGroup, type Entry, type Scope, type World,
} from './model';
import { Banner, Button, BY_NAME_ONLY, Described, Dialog, HolderPicker, Identity, Lines, Report, ScopeChips, Search, Segments, SourceLines, WhereFields } from './parts';
import { errorText } from './state';

interface EditProps { world: World; onChange: (policy: World['policy']) => void; onClose: () => void }

export const AddDialog: Component<EditProps & { who: string; takesBundles: boolean }> = (props) => {
  const service = () => props.world.service;
  const [who, setWho] = createSignal(untrack(() => props.who));
  const [what, setWhat] = createSignal('capabilities');
  const [query, setQuery] = createSignal('');
  const [picked, setPicked] = createSignal<string[]>([]);
  const [bundleName, setBundleName] = createSignal('');
  const [where, setWhere] = createSignal<Scope>({});
  const scope = createMemo(() => cleanScope(where()));
  const cap = (name: string) => findCapability(service(), name)!;
  const groups = createMemo(() => {
    const hit = matcher(query());
    return byCategory(service().capabilities.filter((c) => hit(capabilityText(c))));
  });
  /** Already held everywhere, so there is nothing to add. */
  const held = createMemo(() => new Map(
    (who() ? props.world.effective(who()) : []).filter((r) => r.scopes.every(isUnscoped)).map((r) => [r.capability.name, r] as const),
  ));
  const offered = createMemo(() => props.world.bundles.filter((b) => bundleCapabilities(service(), b).length));
  const bundle = () => offered().find((b) => b.name === bundleName());
  /** The privileged thing that was picked, which turns "Where" off. */
  const lock = () => (what() === 'bundle'
    ? (bundle()?.privileged ? `The ${bundle()!.label || bundle()!.name} bundle` : undefined)
    : picked().map(cap).find(alwaysEverywhere)?.label);
  const missing = (keys: string[]) => service().scopeKeys
    .filter((k) => scope()[k.key] && !keys.includes(k.key)).map((k) => (k.label || k.key).toLowerCase()).join(' or ');
  const chosen = () => picked().filter((name) => fits(cap(name), scope()));
  const given = (b: Bundle) => bundleCapabilities(service(), b, scope()).length;
  const blocked = (b: Bundle) => !isUnscoped(scope()) && (b.privileged || !given(b));
  const ready = () => !!who() && (what() === 'bundle' ? !!bundle() && !blocked(bundle()!) : chosen().length > 0);
  const add = () => {
    props.onChange(addAccess(props.world, {
      holder: who(), scope: scope(), ...(what() === 'bundle' ? { bundle: bundleName() } : { permissions: chosen() }),
    }));
    props.onClose();
  };
  return (
    <Dialog
      title={`Add access to ${service().label}`} class="picker" onClose={props.onClose}
      actions={<>
        <Button variant="ghost" onPress={props.onClose}>Cancel</Button>
        <Button variant="filled" disabled={!ready()} onPress={add}>
          {what() === 'bundle' ? 'Add bundle' : chosen().length ? `Add ${plural(chosen().length, 'capability', 'capabilities')}` : 'Add'}
        </Button>
      </>}
    >
      <HolderPicker world={props.world} label="Who" value={who()} onChange={(id) => { setWho(id); setPicked([]); }} />
      <WhereFields
        service={service()} value={where()} onChange={setWhere}
        off={lock() ? `${lock()} is privileged. It always applies everywhere in ${service().label}.` : undefined}
      />
      <p class="source">Will apply to: <ScopeChips service={service()} scope={scope()} /></p>
      <Show when={props.takesBundles} fallback={<p class="quiet">{service().label} can’t use bundles from Hive yet, so give capabilities.</p>}>
        <Segments
          label="What to give" size="md" value={what()} onChange={setWhat}
          options={[{ value: 'capabilities', label: 'Capabilities' }, { value: 'bundle', label: 'Bundle from Hive' }]}
        />
      </Show>
      <Show
        when={what() === 'capabilities'}
        fallback={
          <Show when={offered().length} fallback={<p class="quiet">Hive has no bundle that gives anything in {service().label}.</p>}>
            <div class="picker-list">
              <void-radio-group
                aria-label="Bundle" prop:value={bundleName()}
                ref={voidOn('void-radio-group', 'void-change', (e) => setBundleName(e.detail.value))}
              >
                <For each={offered()} keyed={(b) => b.name}>
                  {(b) => {
                    const total = () => bundleCapabilities(service(), b()).length;
                    const note = () => {
                      if (blocked(b())) return b().privileged ? 'Privileged, so it can’t be limited. Clear the fields above to give it.' : `Nothing in it can be limited by ${missing([])}.`;
                      return given(b()) < total()
                        ? `Gives ${given(b())} of its ${total()} capabilities. The others can’t be limited this way, so they aren’t given.`
                        : `Gives ${plural(total(), 'capability', 'capabilities')} in ${service().label}.`;
                    };
                    return (
                      <void-radio value={b().name} prop:disabled={!who() || blocked(b())}>
                        <Described label={b().label || b().name} description={`${b().description} ${note()}`.trim()} privileged={b().privileged} />
                      </void-radio>
                    );
                  }}
                </For>
              </void-radio-group>
            </div>
          </Show>
        }
      >
        <Search label={`Search ${service().capabilities.length} capabilities`} onInput={setQuery} />
        <div class="picker-list">
          <For each={groups()} keyed={(g) => g.group}>
            {(g) => (
              <section>
                <h3>{g().group}</h3>
                <For each={g().items}>
                  {(c) => {
                    const has = () => held().get(c.name);
                    const cannot = () => !fits(c, scope());
                    const note = () => {
                      const r = has();
                      if (r) return `Already given${r.via ? ` through ${r.via.name}` : ''}: ${sourceName(service(), r)}.`;
                      if (cannot()) return alwaysEverywhere(c) ? 'Can’t be limited. Clear the fields above to give it.' : `Can’t be limited by ${missing(c.scopeKeys)}.`;
                      return c.explicitOnly ? `${c.description} ${BY_NAME_ONLY}` : c.description;
                    };
                    return (
                      <void-checkbox
                        prop:checked={!!has() || (picked().includes(c.name) && !cannot())}
                        prop:disabled={!who() || !!has() || cannot()}
                        ref={voidOn('void-checkbox', 'void-change', (e) => {
                          const on = e.detail.checked;
                          setPicked((p) => (on ? [...p.filter((x) => x !== c.name), c.name] : p.filter((x) => x !== c.name)));
                        })}
                      >
                        <Described label={c.label || c.name} description={note()} privileged={c.privileged} />
                      </void-checkbox>
                    );
                  }}
                </For>
              </section>
            )}
          </For>
          <Show when={!groups().length}><p class="quiet">No capability matches “{query()}”.</p></Show>
        </div>
      </Show>
    </Dialog>
  );
};

export const WhereDialog: Component<EditProps & { entry: Entry }> = (props) => {
  const service = () => props.world.service;
  const [where, setWhere] = createSignal<Scope>(untrack(() => cleanScope(props.entry.scope)));
  const keys = () => (props.entry.permission && findCapability(service(), props.entry.permission)?.scopeKeys) || service().scopeKeys.map((k) => k.key);
  return (
    <Dialog
      title={`Where: ${entryLabel(props.world, props.entry)}`} onClose={props.onClose}
      actions={<>
        <Button variant="ghost" onPress={props.onClose}>Cancel</Button>
        <Button variant="filled" onPress={() => { props.onChange(changeEntry(props.world, props.entry, cleanScope(where()))); props.onClose(); }}>
          Change
        </Button>
      </>}
    >
      <div class="chosen"><Identity world={props.world} who={props.world.holder(props.entry.holder)} /></div>
      <WhereFields service={service()} value={where()} keys={keys()} onChange={setWhere} />
      <p class="source">Will apply to: <ScopeChips service={service()} scope={cleanScope(where())} /></p>
    </Dialog>
  );
};

/** What saving answered: nothing when it is saved, else why not. */
export type SaveResult = { report?: ValidationReport } | undefined;

/** Some of the changes were saved before one failed. The message says how many. */
export class PartlySaved extends AccessError {
  constructor(message: string, status = 0) {
    super(status, message);
    this.name = 'PartlySaved';
  }
}

/** Reviews changes before `onSave`, which answers with a report when the service refuses them. */
export const ReviewDialog: Component<{
  title: string; groups: DiffGroup[];
  /** Changed lines of the policy's text, which can have more than `groups` shows. */
  source?: DiffGroup[];
  /** The draft is that text, so the report is about its lines. */
  isSource?: boolean;
  note?: string; hasNote?: boolean; intro?: string; action: string; back: string;
  /** Asks the service about the draft before it is saved. */
  check?: () => Promise<ValidationReport | undefined>;
  /** Who a path in the report is about. */
  place?: (path: string) => string | undefined;
  onSave: (note: string) => Promise<SaveResult>;
  onClose: () => void; onReload: () => void;
  /** `onReload` puts the unsaved changes on top of the new version, instead of dropping them. */
  reloadKeeps?: boolean;
}> = (props) => {
  const [note, setNote] = createSignal(untrack(() => props.note ?? ''));
  const [report, setReport] = createSignal<ValidationReport | undefined>();
  const [error, setError] = createSignal<unknown>();
  const [busy, setBusy] = createSignal(false);
  const { whileRunning } = useBusy();
  /** Saving waits for the answer, so that its warnings are seen first. */
  const [checking, setChecking] = createSignal(untrack(() => !!props.check));
  let open = true;
  createEffect(() => undefined, () => {
    props.check?.().then(
      (r) => { if (open) { setReport(r); setChecking(false); } },
      (e) => { if (open) { setError(e); setChecking(false); } },
    );
    return () => { open = false; };
  });
  const conflict = () => { const e = error(); return e instanceof AccessError && e.conflict; };
  const denied = () => { const e = error(); return e instanceof AccessError && e.status === 403; };
  const refused = () => !!report() && !report()!.valid;
  const save = () => {
    setBusy(true);
    setError(undefined);
    whileRunning(props.onSave(note())).then(
      (r) => { if (!open) return; setBusy(false); if (r) setReport(r.report); else props.onClose(); },
      (e) => { if (!open) return; setBusy(false); setError(e); },
    );
  };
  return (
    <Dialog
      title={props.title} onClose={props.onClose}
      actions={<>
        <Button variant="ghost" onPress={props.onClose}>{props.back}</Button>
        <Button variant="filled" disabled={(!props.groups.length && !props.source?.length) || busy() || checking() || refused() || conflict()} onPress={save}>{props.action}</Button>
      </>}
    >
      <Show when={props.intro}><p class="quiet">{props.intro}</p></Show>
      <Show when={error()}>
        <Banner color="error">
          <Show when={conflict()} fallback={error() instanceof PartlySaved ? errorText(error()) : `${denied() ? 'You don’t have permission to save this, so nothing was saved.' : 'Nothing was saved.'} ${plainMessage(errorText(error()))}`}>
            Someone else changed this in the meantime{error() instanceof PartlySaved ? `. ${errorText(error())}` : ', so nothing was saved.'}
            {props.reloadKeeps ? ' Load the new version, then review your changes again: they are kept.' : ' Load the new version, then make your changes again.'}
          </Show>
        </Banner>
        <Show when={conflict()}>
          <div><Button onPress={() => { props.onClose(); props.onReload(); }}>Load the new version</Button></div>
        </Show>
      </Show>
      <Report report={report()} place={props.place} source={props.isSource} />
      <Show when={props.groups.length || !props.source?.length}><Lines
        title={`${plural(countChanges(props.groups), 'change')} in ${plural(props.groups.length, 'place')}`}
        groups={props.groups} empty="Nothing would change."
      /></Show>
      <Show when={props.source?.length}><SourceLines groups={props.source!} /></Show>
      <Show when={props.hasNote}>
        <void-field label="Note">
          <void-input prop:value={note()} ref={voidOn('void-input', 'void-input', (e) => setNote(e.detail.value))} />
          <void-field-helper>Shown in the history. Optional.</void-field-helper>
        </void-field>
      </Show>
    </Dialog>
  );
};
