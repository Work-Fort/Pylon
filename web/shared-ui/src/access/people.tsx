// SPDX-License-Identifier: Apache-2.0
/** Pick a team, person or agent; see all they can do and where it comes from. */
import { createMemo, createSignal, For, Show, type Component } from 'solid-js';
import {
  aboutHolder, alwaysEverywhere, bundleCapabilities, bundleLabel, capabilityText, changeEntry, entryId, entryLabel, findCapability,
  groupBy, isWildcard, matcher, number, plural, scopesText, sourceName, throughText,
  type Entry, type Reason, type World,
} from './model';
import { Button, Chips, Choice, CountedItem, CountedTree, Described, Identity, KindTabs, ofKind, paged, PagerFooter, ScopeChips, Search } from './parts';

export interface PeopleProps {
  world: World;
  /** The entries that are saved, to mark the others. */
  saved: Set<string>;
  editable: boolean;
  onAdd: (who: string) => void;
  onLimit: (entry: Entry) => void;
  onChange: (policy: World['policy']) => void;
  onOpenBundle?: (name: string) => void;
}

const distinct = (rows: Reason[]) => new Set(rows.map((r) => r.capability)).size;

/** The list on the left: search first, then a short list of those with something set here. */
const HolderList: Component<{ world: World; value: string; onChange: (id: string) => void }> = (props) => {
  const [query, setQuery] = createSignal('');
  const [kind, setKind] = createSignal('all');
  const [everyone, setEveryone] = createSignal(false);
  const here = createMemo(() => {
    const ids = new Set(props.world.entries.map((e) => e.holder));
    return props.world.holders.filter((h) => ids.has(h.id));
  });
  // A search always looks through everyone, so nobody is hidden by the short list.
  const list = createMemo(() => {
    const from = query().trim() ? props.world.find(query()) : everyone() ? props.world.holders : here();
    return from.filter(ofKind(kind()));
  });
  const pages = paged(list, 8);
  return (
    <void-card class="people-list">
      <void-card-body class="flush">
        <div class="toolbar stack">
          <Search label={`Search ${number(props.world.holders.length)} teams, people and agents`} onInput={(q) => { setQuery(q); pages.go(1); }} />
          <KindTabs value={kind()} onChange={(k) => { setKind(k); pages.go(1); }} />
          <Show
            when={!query().trim()}
            fallback={<p class="quiet" aria-live="polite">{plural(list().length, 'match', 'matches')} among everyone</p>}
          >
            <Choice
              label="Show" value={everyone() ? 'all' : 'here'} onChange={(v) => { setEveryone(v === 'all'); pages.go(1); }}
              options={[
                { value: 'here', label: `With access set in ${props.world.service.label} (${number(here().length)})` },
                { value: 'all', label: `Everyone (${number(props.world.holders.length)})` },
              ]}
            />
          </Show>
        </div>
        <Show when={list().length} fallback={<p class="quiet nothing">{query().trim() ? 'No name matches. Check the spelling or the filter.' : 'Nobody here.'}</p>}>
          <CountedTree label="Teams, people and agents" counts="Capabilities" value={props.value} onChange={props.onChange}>
            <For each={pages.items()}>
              {(h) => (
                <CountedItem
                  avatar id={h.id} title={h.name} caption={aboutHolder(props.world, h)}
                  count={distinct(props.world.effective(h.id))} unit={['capability', 'capabilities']}
                />
              )}
            </For>
          </CountedTree>
        </Show>
      </void-card-body>
      <PagerFooter of={pages} label="Pages of teams, people and agents" />
    </void-card>
  );
};

/** Something set in this service for this holder: the only rows with controls. */
const EntryRow: Component<PeopleProps & { entry: Entry }> = (props) => {
  const service = () => props.world.service;
  const cap = () => (props.entry.permission ? findCapability(service(), props.entry.permission) : undefined);
  const bundle = () => props.world.bundles.find((b) => b.name === props.entry.bundle);
  const about = () => {
    if (props.entry.permission === '*') {
      return `Every capability, privileged ones included${service().capabilities.some((c) => c.explicitOnly) ? ', except those that have to be added by name' : ''}.`;
    }
    if (props.entry.permission) {
      if (cap()) return cap()!.description;
      return isWildcard(props.entry.permission) ? props.entry.permission : `${service().label} doesn’t have this capability, so it gives nothing.`;
    }
    if (!bundle()) return 'Hive doesn’t list this bundle, so what it gives isn’t known.';
    const [all, given] = [bundleCapabilities(service(), bundle()!), bundleCapabilities(service(), bundle()!, props.entry.scope)];
    return given.length === all.length
      ? `Gives ${plural(given.length, 'capability', 'capabilities')}.`
      : `Gives ${given.length} of its ${all.length} capabilities here.`;
  };
  const label = () => entryLabel(props.world, props.entry);
  const privileged = () => props.entry.permission === '*' || !!cap()?.privileged || !!bundle()?.privileged;
  const locked = () => props.entry.permission === '*' || (cap() ? alwaysEverywhere(cap()!) : privileged()) || !service().scopeKeys.length;
  return (
    <void-row class="reason">
      <Described label={label()} description={[about(), props.entry.note].filter(Boolean).join(' ')} privileged={privileged()}>
        <ScopeChips service={service()} scope={props.entry.scope} />
        <Show when={!props.saved.has(entryId(props.entry))}><void-badge size="sm" color="success">Not saved</void-badge></Show>
      </Described>
      <Show when={props.editable}>
        <div class="reason-end">
          <Show when={!locked()}>
            <Button size="sm" label={`Change where: ${label()}`} onPress={() => props.onLimit(props.entry)}>Change where</Button>
          </Show>
          <Button
            size="sm" label={`Remove ${label()}`}
            onPress={() => props.onChange(changeEntry(props.world, props.entry))}
          >
            Remove
          </Button>
        </div>
      </Show>
    </void-row>
  );
};

interface Section { key: string; title: string; rows: Reason[]; open?: { label: string; go: () => void } }

/** The contract doesn't say who a service's own administrators are; only the service knows. */
export const builtInNote = (service: World['service']) => `Administrators built into ${service.label} itself aren’t included.`;

export const PeopleEditor: Component<PeopleProps> = (props) => {
  const service = () => props.world.service;
  const [picked, setPicked] = createSignal('');
  /** Someone on the first page of the list, so that it shows who is selected. */
  const first = createMemo(() => {
    const ids = new Set(props.world.entries.map((e) => e.holder));
    return props.world.holders.find((h) => ids.has(h.id) && h.kind !== 'everyone' && h.kind !== 'group')?.id;
  });
  const who = createMemo(() => picked() || first() || props.world.entries[0]?.holder || props.world.holders[0]?.id || '');
  // Narrow screens show the list or the person, not both.
  const [inside, setInside] = createSignal(false);
  const [query, setQuery] = createSignal('');
  const person = () => props.world.holder(who());
  const reasons = createMemo(() => props.world.effective(who()));
  const usable = createMemo(() => distinct(reasons()));
  const hit = createMemo(() => {
    const test = matcher(query());
    const found = new Set(service().capabilities.filter((c) => test(capabilityText(c))));
    return (r: Reason) => found.has(r.capability);
  });
  const own = createMemo(() => {
    const mine = props.world.entries.filter((e) => e.holder === who());
    if (!query().trim()) return mine;
    const direct = props.world.direct(who()).filter((r) => r.local && hit()(r));
    return mine.filter((e) => direct.some((r) => (e.bundle ? r.bundle?.name === e.bundle : !r.bundle && r.permission === e.permission)));
  });
  const ownPages = paged(own, 8);
  /** Inherited access, one section per bundle, team or group. Read-only here. */
  const sections = createMemo(() => {
    const inherited = reasons().filter((r) => (r.via || !r.local) && hit()(r));
    return groupBy(inherited, (r) => (r.via ? `via/${r.via.id}` : `bundle/${r.bundle!.name}`)).map(({ group, items }): Section => {
      const { via, bundle } = items[0]!;
      if (!via) {
        const name = bundle!.name;
        return {
          key: group, title: `${bundleLabel(props.world.bundles, name)} bundle, from Hive`, rows: items,
          open: props.onOpenBundle && { label: 'Open bundle', go: () => props.onOpenBundle!(name) },
        };
      }
      return {
        key: group, title: throughText(via), rows: items,
        open: { label: `Open ${via.kind}`, go: () => { setPicked(via.id); } },
      };
    });
  });
  const sectionPages = paged(sections, 8);
  /** Through a team, access is split by what gave it to the team; in a bundle, by the service's own groups. */
  const partsOf = (rows: Reason[]) => groupBy(rows, (r) => {
    const limited = r.scopes.some((s) => Object.keys(s).length);
    const where = limited ? `, ${scopesText(service(), r.scopes)}` : '';
    return r.via ? `${sourceName(service(), r)}${where}` : `${r.capability.category || 'Other'}${where}`;
  }).map((g) => ({ group: g.group, items: [...new Set(g.items.map((r) => r.capability.label || r.capability.name))] }));
  return (
    <div class="people" data-inside={inside() ? '' : undefined}>
      <HolderList world={props.world} value={who()} onChange={(id) => { setPicked(id); ownPages.go(1); sectionPages.go(1); setInside(true); }} />
      <Show when={who()} fallback={<p class="quiet">Nobody has access set yet.</p>}>
        <section class="people-detail stack" aria-label={`Access of ${person().name}`}>
          <div class="people-back">
            <Button size="sm" onPress={() => setInside(false)}>Back to the list</Button>
          </div>
          <void-card>
            <void-card-body class="stack">
              <div class="between">
                <Identity size="lg" badges world={props.world} who={person()} />
                <Show when={props.editable}>
                  <Button variant="filled" onPress={() => props.onAdd(who())}>Add access</Button>
                </Show>
              </div>
              <div class="reach">
                <div class="measure">
                  <p>
                    Can use <void-badge class="count figure" size="lg" variant="outline">{usable()} of {service().capabilities.length}</void-badge> capabilities in {service().label}.
                  </p>
                  <void-progress color="info" aria-hidden="true" prop:value={usable()} prop:max={Math.max(1, service().capabilities.length)} />
                </div>
                <p data-void-type="caption">
                  This comes from the rules, bundles and teams. {builtInNote(service())}
                </p>
              </div>
            </void-card-body>
          </void-card>
          <void-card>
            <void-card-header>
              <void-card-title><h3>Set in {service().label}</h3></void-card-title>
              <Show when={reasons().length > 6}>
                <div class="head-search"><Search label="Search what they can do" onInput={setQuery} /></div>
              </Show>
            </void-card-header>
            <void-card-body class="flush">
              <Show
                when={own().length}
                fallback={<p class="quiet nothing">{query().trim() ? 'Nothing here matches.' : `Nothing is set for ${person().name} in ${service().label}.`}</p>}
              >
                <void-rows>
                  <For each={ownPages.items()}>{(x) => <EntryRow {...props} entry={x} />}</For>
                </void-rows>
              </Show>
            </void-card-body>
            <PagerFooter of={ownPages} label="Pages of what is set here" />
          </void-card>
          <Show when={sections().length}>
            <void-card>
              <void-card-header><void-card-title><h3>Inherited</h3></void-card-title></void-card-header>
              <void-card-body class="flush">
                <void-accordion multiple>
                  <For each={sectionPages.items()} keyed={(s) => s.key}>
                    {(s) => (
                      <void-accordion-item prop:open={!!query().trim()}>
                        <void-accordion-trigger>
                          <span class="between trigger">
                            <span>{s().title}</span>
                            <void-badge class="count" variant="outline">{plural(distinct(s().rows), 'capability', 'capabilities')}</void-badge>
                          </span>
                        </void-accordion-trigger>
                        <void-accordion-content>
                          <div class="inherited">
                            <For each={partsOf(s().rows)} keyed={(g) => g.group}>
                              {(g) => (
                                <div>
                                  <span class="field-label">{g().group}</span>
                                  <Chips list of={g().items} />
                                </div>
                              )}
                            </For>
                          </div>
                          <Show when={s().open}>
                            {(o) => <Button size="sm" label={`${o().label}: ${s().title}`} onPress={() => o().go()}>{o().label}</Button>}
                          </Show>
                        </void-accordion-content>
                      </void-accordion-item>
                    )}
                  </For>
                </void-accordion>
              </void-card-body>
              <PagerFooter of={sectionPages} label="Pages of inherited access" />
            </void-card>
          </Show>
        </section>
      </Show>
    </div>
  );
};
