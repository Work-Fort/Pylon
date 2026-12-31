// SPDX-License-Identifier: Apache-2.0
/** Who can do this? A count, what gives the access, and the people and agents. */
import { createMemo, createSignal, For, Show, type Component } from 'solid-js';
import { voidOn } from '../lib/void-events';
import {
  alwaysEverywhere, byCategory, cleanScope, isUnscoped, number, plural, scopesText, scopeText, sourceName, throughText, whoCan,
  type Scope, type World,
} from './model';
import { Banner, BY_NAME_ONLY, CountedItem, CountedTree, Described, Identity, KindTabs, ofKind, paged, PagerFooter, Search, WhereFields } from './parts';
import { builtInNote } from './people';

const OriginItem: Component<{ id: string; title: string; caption: string; count: number }> = (props) => (
  <CountedItem {...props} unit={['person or agent', 'people and agents']} />
);

export const Checker: Component<{ world: World; unsaved: boolean }> = (props) => {
  const service = () => props.world.service;
  const [picked, setPicked] = createSignal('');
  const [where, setWhere] = createSignal<Scope>({});
  const [query, setQuery] = createSignal('');
  const [kind, setKind] = createSignal('all');
  const [origin, setOrigin] = createSignal('all');
  const cap = createMemo(() => service().capabilities.find((c) => c.name === picked()) ?? service().capabilities[0]!);
  /** Only the limits this capability has; the others can't change the answer. */
  const asked = createMemo(() => Object.fromEntries(Object.entries(cleanScope(where())).filter(([k]) => cap().scopeKeys.includes(k))));
  const answer = createMemo(() => whoCan(props.world, cap(), asked()));
  const origins = () => answer().origins;
  const pagesOfOrigins = paged(origins, 5);
  const current = () => origins().find((o) => o.id === origin());
  const rows = createMemo(() => {
    const from = origin() === 'partly' ? answer().partly : current()?.hits ?? answer().can;
    const byId = new Map(from.map((h) => [h.who.id, h]));
    return props.world.find(query(), from.map((h) => h.who)).filter(ofKind(kind())).map((h) => byId.get(h.id)!);
  });
  const pages = paged(rows, 8);
  const show = (id: string) => { setOrigin(id); pages.go(1); };
  const reset = () => { show('all'); pagesOfOrigins.go(1); };
  const place = () => (isUnscoped(asked()) ? `everywhere in ${service().label}` : `in ${scopeText(service(), asked())}`);
  const title = () => (origin() === 'partly' ? 'Only in some places' : current()?.title ?? 'Everyone who can');
  /** Teams that give this, but whose members Hive doesn't list. */
  const unknown = createMemo(() => props.world.unknownTeams.filter((t) => props.world.direct(t.id).some((r) => r.capability === cap())));
  const about = () => `${cap().description}${cap().explicitOnly ? ` ${BY_NAME_ONLY}` : ''}`;
  return (
    <div class="stack">
      <void-card>
        <void-card-body>
          <div class="question">
            <void-field label="Capability">
              <void-combobox
                prop:value={cap().name}
                ref={voidOn('void-combobox', 'void-change', (e) => { if (e.detail.value) { setPicked(e.detail.value); reset(); } })}
              >
                <void-combobox-content>
                  <For each={byCategory(service().capabilities)}>
                    {(g) => (
                      <void-option-group>
                        <void-option-group-label>{g.group}</void-option-group-label>
                        <For each={g.items}>
                          {(o) => (
                            <void-option value={o.name} label={o.label || o.name}>
                              <Described label={o.label || o.name} description={o.description} privileged={o.privileged} />
                            </void-option>
                          )}
                        </For>
                      </void-option-group>
                    )}
                  </For>
                </void-combobox-content>
              </void-combobox>
              <Show when={about()}><void-field-helper>{about()}</void-field-helper></Show>
            </void-field>
            <WhereFields
              service={service()} value={where()} keys={cap().scopeKeys} onChange={(s) => { setWhere(s); reset(); }}
              off={alwaysEverywhere(cap()) ? `Privileged: it always applies everywhere in ${service().label}.` : undefined}
            />
          </div>
        </void-card-body>
        <void-card-footer>
          <div class="reach">
            <div class="measure">
              <h2 aria-live="polite">
                {number(answer().can.length)} of {number(props.world.actors.length)} people and agents have “{cap().label || cap().name}” {place()}
              </h2>
              <void-progress color="info" aria-hidden="true" prop:value={answer().can.length} prop:max={Math.max(1, props.world.actors.length)} />
            </div>
            <p data-void-type="caption">
              {props.unsaved ? 'This answer includes your unsaved changes. ' : ''}
              It comes from the rules, bundles and teams. {builtInNote(service())}
            </p>
          </div>
        </void-card-footer>
      </void-card>
      <Show when={unknown().length}>
        <Banner color="warning">
          Not counted: members of {unknown().slice(0, 3).map((t) => t.name).join(', ')}
          {unknown().length > 3 ? ` and ${plural(unknown().length - 3, 'more team')}` : ''}. Hive doesn’t say who is in there.
        </Banner>
      </Show>
      <div class="people results">
        <void-card>
          <void-card-body class="flush">
            <CountedTree label="What gives the access" counts="People and agents" value={origin()} onChange={show}>
              <OriginItem id="all" title="Everyone who can" caption="Some have it from several sources" count={answer().can.length} />
              <For each={pagesOfOrigins.items()} keyed={(o) => o.id}>
                {(o) => <OriginItem id={o().id} title={o().title} caption={o().caption} count={o().hits.length} />}
              </For>
              <Show when={answer().partly.length}>
                <OriginItem id="partly" title="Only in some places" caption="Not counted in the total" count={answer().partly.length} />
              </Show>
            </CountedTree>
          </void-card-body>
          <PagerFooter of={pagesOfOrigins} label="Pages of sources" />
        </void-card>
        <section aria-label={title()}>
          <void-card>
            <void-card-header>
              <void-card-title><h3>{title()}</h3></void-card-title>
              <KindTabs actors value={kind()} onChange={(k) => { setKind(k); pages.go(1); }} />
            </void-card-header>
            <void-card-body class="flush">
              <div class="toolbar filters">
                <Search label="Search these results" onInput={(q) => { setQuery(q); pages.go(1); }} />
              </div>
              <Show when={rows().length} fallback={<p class="quiet nothing">Nobody here matches.</p>}>
                <void-rows>
                  <For each={pages.items()}>
                    {(r) => (
                      <void-row class="reason">
                        <Identity world={props.world} who={r.who} />
                        <span class="layers">
                          <For each={r.reasons.slice(0, 2)}>
                            {(x) => (
                              <span class="layer">
                                <void-badge class="chip" variant="outline">{sourceName(service(), x)}</void-badge>
                                <Show when={x.via || !x.scopes.every(isUnscoped)}>
                                  <span data-void-type="caption">
                                    {[x.via && throughText(x.via).toLowerCase().replace(x.via.name.toLowerCase(), x.via.name),
                                      !x.scopes.every(isUnscoped) && `only ${scopesText(service(), x.scopes)}`].filter(Boolean).join(', ')}
                                  </span>
                                </Show>
                              </span>
                            )}
                          </For>
                          <Show when={r.reasons.length > 2}><span data-void-type="caption">and {r.reasons.length - 2} more</span></Show>
                        </span>
                      </void-row>
                    )}
                  </For>
                </void-rows>
              </Show>
            </void-card-body>
            <PagerFooter of={pages} label="Pages of people and agents" />
          </void-card>
        </section>
      </div>
    </div>
  );
};
