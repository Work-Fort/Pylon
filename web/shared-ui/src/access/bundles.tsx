// SPDX-License-Identifier: Apache-2.0
/** Hive's bundles in one place: who has each one, and what it allows in every service. */
import { createEffect, createMemo, createSignal, For, Show, untrack, type Component } from 'solid-js';
import { clone, create } from '@bufbuild/protobuf';
import {
  BundleAssignmentSchema, BundleSchema, GrantSchema, PolicySchema, type Bundle, type BundleAssignment, type Grant, type TeamDirectory,
} from '@workfort/proto';
import type { PolicyService } from '../lib/services';
import { voidOn } from '../lib/void-events';
import { AccessError, getBundle, getBundles, getCapabilities, getDirectory } from './api';
import { applyChanges, changesBetween, grantKey, inSteps, isRole, type Sets } from './bundle-changes';
import { saveChanges } from './bundle-save';
import { useBusy } from './busy';
import {
  buildWorld, bundleCapabilities, byCategory, capabilityText, countChanges, findCapability, isUnscoped, isWildcard, matcher,
  number, permissionLabel, plural, scopeText, toService, type DiffGroup, type DiffLine, type Service, type World,
} from './model';
import { Banner, Button, ChangeBar, CountedItem, CountedTree, Described, Identity, KindTabs, ofKind, paged, PagerFooter, Search } from './parts';
import { PartlySaved, ReviewDialog } from './dialogs';
import { errorText } from './state';

interface Loaded { sets: Sets; services: Service[]; missing: string[]; directory?: TeamDirectory }


export const Bundles: Component<{ hive: string; services: PolicyService[]; initial?: string }> = (props) => {
  const [loaded, setLoaded] = createSignal<Loaded | null>(null);
  const [draft, setDraft] = createSignal<Sets | null>(null);
  const [error, setError] = createSignal<AccessError | null>(null);
  const [picked, setPicked] = createSignal(untrack(() => props.initial ?? ''));
  const [review, setReview] = createSignal(false);
  const [who, setWho] = createSignal('');
  const [kind, setKind] = createSignal('all');
  const [query, setQuery] = createSignal('');
  let alive = true;

  /** `keep`: unsaved changes stay, on top of what Hive has now. Answers with that, unless it failed. */
  const load = async (keep = false): Promise<Sets | undefined> => {
    const list = untrack(() => props.services);
    try {
      const [hive, directory, ...found] = await Promise.all([
        getBundles(untrack(() => props.hive)), getDirectory(untrack(() => props.hive)).catch(() => undefined),
        ...list.map((s) => getCapabilities(s.base).then((c) => toService(s.label, c), () => undefined)),
      ]);
      if (!alive) return undefined;
      const sets = { bundles: hive.bundles, assignments: hive.assignments };
      const [before, edited] = [loaded(), draft()];
      setLoaded({
        sets, directory, services: found.filter((s) => s !== undefined), missing: list.filter((_, i) => !found[i]).map((s) => s.label),
      });
      setDraft(keep && before && edited ? applyChanges(sets, changesBetween(before.sets, edited)) : sets);
      setError(null);
      // A link can be to a bundle that isn't on the first page.
      if (!before) bundlePages.go(Math.floor(Math.max(0, sets.bundles.findIndex((b) => b.name === picked())) / bundlePages.size) + 1);
      return sets;
    } catch (e) {
      if (alive) setError(e instanceof AccessError ? e : new AccessError(0, errorText(e)));
      return undefined;
    }
  };
  createEffect(() => undefined, () => { void load(); return () => { alive = false; }; });

  const world = createMemo((): World | null => {
    const [now, sets] = [loaded(), draft()];
    // Only the names and teams are used here, so no service's own policy.
    return now && sets ? buildWorld({
      service: { id: '', label: 'this service', capabilities: [], scopeKeys: now.services.flatMap((s) => s.scopeKeys) },
      policy: create(PolicySchema), bundles: sets.bundles, central: sets.assignments, directory: now.directory,
    }) : null;
  });
  const bundle = createMemo(() => draft()?.bundles.find((b) => b.name === picked()) ?? draft()?.bundles[0]);
  const shown = createMemo(() => bundle()?.name);
  /** Hive's last answer about one bundle: why it can't be changed, or empty when it can. */
  const [answer, setAnswer] = createSignal<{ name: string; lock: string } | null>(null);
  createEffect(
    // Asks again after each load, since the caller's own access may have changed.
    () => ({ name: shown(), at: loaded() }),
    ({ name }) => {
      if (!name) return undefined;
      const abort = new AbortController();
      const say = (lock: string) => { if (!abort.signal.aborted) setAnswer({ name, lock }); };
      getBundle(untrack(() => props.hive), name, abort.signal).then(
        (b) => say(b.canReplace ? '' : `You can see who has the ${b.label || name} bundle and what it allows, but not change it.`),
        () => say('Hive couldn’t say whether you can change this bundle, so nothing in it can be changed for now.'),
      );
      return () => abort.abort();
    },
  );
  /** Undefined until Hive has answered for the bundle that is shown. */
  const lock = () => (answer()?.name === shown() ? answer()?.lock : undefined);
  const editable = () => lock() === '';
  const mine = createMemo(() => (draft()?.assignments ?? []).filter((a) => a.bundle === bundle()?.name));
  const given = createMemo(() => {
    const map = new Map<string, BundleAssignment[]>();
    for (const a of mine()) for (const p of a.principals) {
      const id = world()!.holder(p).id;
      map.set(id, [...(map.get(id) ?? []), a]);
    }
    return map;
  });
  const reach = createMemo(() => new Set([...given().keys()].flatMap((id) => world()!.holder(id).members ?? [id])).size);
  /** Without a search: who has it. With one: anyone, so they can be added from the same list. */
  const list = createMemo(() => {
    const w = world();
    if (!w) return [];
    // Hive gives bundles to teams, people and agents, not to a service's groups.
    return (who().trim() ? w.find(who()) : w.holders.filter((h) => given().has(h.id))).filter(ofKind(kind()));
  });
  const pages = paged(list, 5);
  /** How many teams, people and agents have each bundle. */
  const holdersOf = createMemo(() => {
    const map = new Map<string, Set<string>>();
    for (const a of draft()?.assignments ?? []) {
      const ids = map.get(a.bundle) ?? new Set<string>();
      for (const p of a.principals) ids.add(world()!.holder(p).id);
      map.set(a.bundle, ids);
    }
    return map;
  });
  const bundlePages = paged(() => draft()?.bundles ?? [], 8);
  // Narrow screens show the list or the bundle, not both. A link to a bundle opens it.
  const [inside, setInside] = createSignal(untrack(() => !!props.initial));
  const changeBundle = (change: (b: Bundle) => void) => setDraft((d) => d && ({
    ...d, bundles: d.bundles.map((b) => { if (b.name !== bundle()!.name) return b; const next = clone(BundleSchema, b); change(next); return next; }),
  }));
  const give = (id: string) => setDraft((d) => d && ({
    ...d, assignments: [...d.assignments, create(BundleAssignmentSchema, { bundle: bundle()!.name, principals: [id] })],
  }));
  const take = (id: string) => {
    const gone = new Set((given().get(id) ?? []).filter((a) => !isRole(a)));
    setDraft((d) => d && ({ ...d, assignments: d.assignments.filter((a) => !gone.has(a)) }));
  };
  const difference = createMemo(() => (loaded() && draft() ? changesBetween(loaded()!.sets, draft()!) : undefined));
  const allScopes = () => world()!.service;
  /** A capability in the words of the service that has it. */
  const grantText = ({ permission, scope }: Bundle['grants'][number]) => {
    const s = loaded()!.services.find((x) => findCapability(x, permission));
    const limit = isUnscoped(scope) ? '' : `, ${scopeText(allScopes(), scope)}`;
    return `${s ? `${s.label}: ${permissionLabel(s, permission)}` : permission}${limit}`;
  };
  const groups = createMemo((): DiffGroup[] => {
    const d = difference();
    if (!d) return [];
    const names = [...new Set([...d.bundles.map((b) => b.name), ...d.taken.map((a) => a.bundle), ...d.given.map((a) => a.bundle)])];
    return names.map((name) => {
      const own = (kindOf: 'add' | 'del', from: BundleAssignment[]) => from.filter((a) => a.bundle === name).map((a): DiffLine => ({
        kind: kindOf, text: 'Given to ', mark: a.principals.map((p) => world()!.holder(p).name).join(', ') + (isUnscoped(a.scope) ? '' : `, ${scopeText(allScopes(), a.scope)}`),
      }));
      const grants = (kindOf: 'add' | 'del', from: Bundle['grants']) => from.map((g): DiffLine => ({ kind: kindOf, text: 'Allows ', mark: grantText(g) }));
      const changed = d.bundles.find((b) => b.name === name);
      const label = draft()!.bundles.find((b) => b.name === name)?.label || name;
      return {
        title: `${label} bundle`,
        lines: [...own('del', d.taken), ...own('add', d.given), ...grants('del', changed?.removed ?? []), ...grants('add', changed?.added ?? [])],
      };
    });
  });
  const count = () => countChanges(groups());
  useBusy().whileDirty(() => count() > 0);

  /** When an update fails, the ones before it stay saved and the rest stay unsaved. */
  const save = async () => {
    const { now, wanted, steps, done: saved, error: e } = await saveChanges(props.hive, difference()!);
    let done = saved;
    if (e !== undefined) {
      // Known without asking again, in case loading fails too.
      setLoaded((l) => l && ({ ...l, sets: now }));
      setDraft(wanted);
      const conflict = e instanceof AccessError && e.conflict;
      // After someone else's save, the user decides when to load it.
      const fresh = conflict ? undefined : await load(true);
      // Without an answer, the update may have gone through all the same: look.
      const answered = e instanceof AccessError && e.status > 0;
      if (!answered && fresh && !inSteps(changesBetween(fresh, applyChanges(fresh, steps[done]!))).length) done += 1;
      if (done === steps.length) return undefined;
      const status = conflict ? e.status : 0;
      if (!done) throw new AccessError(status, errorText(e));
      const count = `${number(done)} of ${number(steps.length)} updates were saved. The rest are still here.`;
      throw new PartlySaved(conflict ? count : `${count} ${errorText(e)}`, status);
    }
    await load();
    return undefined;
  };
  const hit = createMemo(() => matcher(query()));
  /** A capability that only a service's own rule can give. A bundle that names one still doesn't give it. */
  const explicit = (permission: string) =>
    loaded()!.services.flatMap((s) => findCapability(s, permission) ?? []).find((c) => c.explicitOnly);
  /** What the checkboxes below can't show: wildcards, and names that give nothing. */
  const rules = () => bundle()!.grants.filter((g) => isWildcard(g.permission) || explicit(g.permission));

  return (
    <div class="access-editor">
      <Show when={error()}>
        {(e) => (
          <div class="stack">
            <Banner color={e().noAccess ? 'warning' : 'error'}>{e().noAccess ? 'You don’t have permission to see bundles.' : e().message}</Banner>
            <Show when={!e().noAccess}><div><Button onPress={() => void load(true)}>Try again</Button></div></Show>
          </div>
        )}
      </Show>
      <Show when={!error() && !world()}>
        <void-skeleton shape="rectangular" style="width: 100%; height: 20rem;" aria-label="Loading" />
      </Show>
      <Show when={world() && !bundle()}><p class="quiet">Hive has no bundles yet.</p></Show>
      <Show when={world() && bundle()}>
        <div class="stack bundles">
          <Show when={lock()}>{(text) => <Banner>{text()}</Banner>}</Show>
          <Show when={!loaded()!.directory}><Banner color="warning">Teams couldn’t be loaded from Hive, so only those who have a bundle are listed.</Banner></Show>
          <Show when={loaded()!.missing.length}>
            <Banner color="warning">What bundles allow in {loaded()!.missing.join(', ')} couldn’t be loaded.</Banner>
          </Show>
          <div class="people" data-inside={inside() ? '' : undefined}>
            <void-card class="people-list">
              <void-card-header><void-card-title><h2>Bundle</h2></void-card-title></void-card-header>
              <void-card-body class="flush">
                <CountedTree
                  label="Bundle" counts="Teams, people and agents" value={bundle()!.name}
                  onChange={(v) => { setPicked(v); pages.go(1); setInside(true); }}
                >
                  <For each={bundlePages.items()} keyed={(b) => b.name}>
                    {(b) => (
                      <CountedItem
                        id={b().name} title={b().label || b().name} caption={b().description}
                        count={holdersOf().get(b().name)?.size ?? 0} unit={['team, person or agent', 'teams, people and agents']}
                      />
                    )}
                  </For>
                </CountedTree>
              </void-card-body>
              <PagerFooter of={bundlePages} label="Bundle" />
            </void-card>
            <section class="people-detail stack" aria-label={`${bundle()!.label || bundle()!.name} bundle`}>
              <div class="people-back">
                <Button size="sm" onPress={() => setInside(false)}>Back to the list</Button>
              </div>
              <void-card>
                <void-card-body class="stack bundle-head">
                  <span class="source">
                    <h2>{bundle()!.label || bundle()!.name}</h2>
                    <Show when={bundle()!.privileged}><void-badge variant="outline" color="warning">Privileged</void-badge></Show>
                  </span>
                  <p class="quiet">{bundle()!.description} {editable() ? 'A change here' : 'It'} reaches {plural(reach(), 'person or agent', 'people and agents')}.</p>
                </void-card-body>
              </void-card>
              <void-card>
                <void-card-header>
                  <void-card-title><h3>Given to {plural(given().size, 'team, person or agent', 'teams, people and agents')}</h3></void-card-title>
                  <KindTabs value={kind()} onChange={(k) => { setKind(k); pages.go(1); }} />
                </void-card-header>
                <void-card-body class="flush">
                  {/* On its own line: next to the kinds, the line would have five controls. */}
                  <div class="toolbar filters">
                    <Search
                      label={`Search ${number(world()!.holders.length)} teams, people and agents`}
                      onInput={(q) => { setWho(q); pages.go(1); }}
                    />
                  </div>
                  <Show when={list().length} fallback={<p class="quiet nothing">{who().trim() ? 'No name matches.' : 'Nobody of this kind has it.'}</p>}>
                    <void-rows>
                      <For each={pages.items()}>
                        {(h) => {
                          const has = () => given().get(h.id) ?? [];
                          const role = () => has().find(isRole);
                          const facts = () => [
                            who().trim() && has().length ? 'has it' : '', role()?.description ?? '',
                            ...has().filter((a) => !isUnscoped(a.scope)).map((a) => `only ${scopeText(allScopes(), a.scope)}`),
                          ].filter(Boolean);
                          return (
                            <void-row>
                              <Identity world={world()!} who={h} chips={facts()} />
                              <Show
                                when={has().length}
                                fallback={
                                  <Show when={editable()}>
                                    <Button size="sm" label={`Give to ${h.name}`} onPress={() => give(h.id)}>Give</Button>
                                  </Show>
                                }
                              >
                                <Show when={editable() && has().some((a) => !isRole(a))}>
                                  <Button size="sm" label={`Remove from ${h.name}`} onPress={() => take(h.id)}>Remove</Button>
                                </Show>
                              </Show>
                            </void-row>
                          );
                        }}
                      </For>
                    </void-rows>
                  </Show>
                </void-card-body>
                <PagerFooter of={pages} label="Pages of teams, people and agents" />
              </void-card>
              <void-card>
                <void-card-header>
                  <void-card-title><h3>What it allows</h3></void-card-title>
                  <div class="head-search"><Search label="Search capabilities in every service" onInput={setQuery} /></div>
                </void-card-header>
                <void-card-body class="flush">
                  <Show when={rules().length}>
                    <void-rows>
                      <For each={rules()}>
                        {(g) => (
                          <void-row>
                            <void-row-text>
                              <Show
                                when={explicit(g.permission)}
                                fallback={
                                  <Described
                                    label={permissionLabel(allScopes(), g.permission)}
                                    description={`${g.permission}: covers every service that has it, later ones too.`}
                                  />
                                }
                              >
                                {(c) => (
                                  <Described
                                    label={grantText(g)} privileged={c().privileged}
                                    description={`Gives nothing here: only a rule in the service itself can give this.${editable() ? ' You can remove it.' : ''}`}
                                  />
                                )}
                              </Show>
                            </void-row-text>
                            <Show when={editable()}>
                              <Button
                                size="sm" label={`Remove ${g.permission}`}
                                onPress={() => { const key = grantKey(g); changeBundle((b) => { b.grants = b.grants.filter((x) => grantKey(x) !== key); }); }}
                              >
                                Remove
                              </Button>
                            </Show>
                          </void-row>
                        )}
                      </For>
                    </void-rows>
                  </Show>
                  <void-accordion multiple>
                    <For each={loaded()!.services}>
                      {(s) => {
                        const offered = s.capabilities.filter((c) => !c.explicitOnly);
                        const found = createMemo(() => offered.filter((c) => hit()(capabilityText(c))));
                        const allowed = createMemo(() => new Set(bundleCapabilities(s, bundle()!)));
                        const named = (name: string) => bundle()!.grants.filter((g) => g.permission === name);
                        return (
                          <Show when={found().length}>
                            <void-accordion-item prop:open={!!query().trim() || loaded()!.services.length === 1}>
                              <void-accordion-trigger>
                                <span class="between trigger">
                                  <span>{s.label}</span>
                                  <span class="measure">
                                    <void-badge class="count" variant="outline">{allowed().size} of {offered.length} allowed</void-badge>
                                    <void-progress color="info" aria-hidden="true" prop:value={allowed().size} prop:max={Math.max(1, offered.length)} />
                                  </span>
                                </span>
                              </void-accordion-trigger>
                              <void-accordion-content>
                                <div class="bundle-services">
                                  <For each={byCategory(found())} keyed={(g) => g.group}>
                                    {(g) => (
                                      <section>
                                        <h3>{g().group}</h3>
                                        <For each={g().items} keyed={(c) => c.name}>
                                          {(c) => {
                                            const byWildcard = () => allowed().has(c()) && !named(c().name).length;
                                            const limit = () => named(c().name).find((x) => !isUnscoped(x.scope));
                                            const about = () => [
                                              c().description, byWildcard() ? 'Included by a rule above.' : '', limit() ? `Only ${scopeText(s, limit()!.scope)}.` : '',
                                            ].filter(Boolean).join(' ');
                                            return (
                                              <void-checkbox
                                                prop:checked={allowed().has(c())} prop:disabled={!editable() || byWildcard()}
                                                ref={voidOn('void-checkbox', 'void-change', (e) => {
                                                  const [on, permission] = [e.detail.checked, c().name];
                                                  changeBundle((b) => {
                                                    b.grants = b.grants.filter((x) => x.permission !== permission);
                                                    if (on) b.grants.push(create(GrantSchema, { permission }));
                                                  });
                                                })}
                                              >
                                                <Described label={c().label || c().name} description={about()} privileged={c().privileged} />
                                              </void-checkbox>
                                            );
                                          }}
                                        </For>
                                      </section>
                                    )}
                                  </For>
                                </div>
                              </void-accordion-content>
                            </void-accordion-item>
                          </Show>
                        );
                      }}
                    </For>
                  </void-accordion>
                  <Show when={loaded()!.services.some((s) => s.capabilities.some((c) => c.explicitOnly))}>
                    <p class="nothing" data-void-type="caption">Capabilities that only a rule in the service itself can give aren’t listed.</p>
                  </Show>
                </void-card-body>
              </void-card>
            </section>
          </div>
        </div>
        <ChangeBar count={count()} onDiscard={() => setDraft(loaded()!.sets)} onReview={() => setReview(true)} />
      </Show>
      <Show when={review()}>
        <ReviewDialog
          title="Review changes to bundles" action="Save changes" back="Keep editing" groups={groups()}
          intro="Bundles work in every service. Services pick up the change within about 15 minutes."
          onSave={save} onClose={() => setReview(false)} onReload={() => void load(true)} reloadKeeps
        />
      </Show>
    </div>
  );
};
