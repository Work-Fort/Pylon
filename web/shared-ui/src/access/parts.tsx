// SPDX-License-Identifier: Apache-2.0
/** Shared pieces of the Access screens. Lists show one page at a time, whatever their size. */
import { createMemo, createSignal, createUniqueId, For, Show, type Component } from 'solid-js';
import type { JSX } from '@solidjs/web';
import type { AssertionResult, ValidationIssue, ValidationReport } from '@workfort/proto';
import { voidOn } from '../lib/void-events';
import { aboutHolder, holderParts, matcher, number, plainMessage, plural, scopeParts, type DiffGroup, type DiffLine, type Holder, type Scope, type Service, type World } from './model';
import { countLines } from './source-text';

const initials = (name: string) =>
  name.split(/[\s_:.-]+/).filter(Boolean).map((w) => w[0]!.toUpperCase()).slice(0, 2).join('') || '*';

export const Button: Component<{
  onPress: () => void; variant?: 'outline' | 'filled' | 'ghost'; size?: 'sm' | 'md'; label?: string;
  disabled?: boolean; children: JSX.Element;
}> = (props) => (
  <void-button
    variant={props.variant ?? 'outline'}
    size={props.size ?? 'md'}
    aria-label={props.label}
    prop:disabled={props.disabled ?? false}
    ref={voidOn('void-button', 'void-click', () => { if (!props.disabled) props.onPress(); })}
  >
    {props.children}
  </void-button>
);

/** A native select in Voidable's frame, for a short, fixed list of plain choices. */
export const Choice: Component<{
  label: string; value: string; options: Array<{ value: string; label: string }>; onChange: (value: string) => void;
}> = (props) => (
  <void-select>
    <select aria-label={props.label} onChange={(e) => props.onChange(e.currentTarget.value)}>
      <For each={props.options} keyed={(o) => o.value}>
        {(o) => <option value={o().value} selected={o().value === props.value}>{o().label}</option>}
      </For>
    </select>
  </void-select>
);

export const Search: Component<{ label: string; onInput: (query: string) => void }> = (props) => (
  <void-input
    type="search" placeholder={props.label} aria-label={props.label}
    ref={voidOn('void-input', 'void-input', (e) => props.onInput(e.detail.value))}
  />
);

export const Segments: Component<{
  label: string; value: string; size?: 'sm' | 'md'; options: Array<{ value: string; label: string }>; onChange: (value: string) => void;
}> = (props) => (
  <void-segmented-control
    size={props.size ?? 'sm'} aria-label={props.label} prop:value={props.value}
    ref={voidOn('void-segmented-control', 'void-change', (e) => props.onChange(e.detail.value))}
  >
    <For each={props.options} keyed={(o) => o.value}>
      {(o) => <void-segmented-control-item value={o().value}>{o().label}</void-segmented-control-item>}
    </For>
  </void-segmented-control>
);

export const Dialog: Component<{ title: string; class?: string; onClose: () => void; children: JSX.Element; actions: JSX.Element }> = (props) => (
  <void-dialog prop:open={true} size="lg" class={`access-dialog ${props.class ?? ''}`} ref={voidOn('void-dialog', 'void-close', (e) => {
    if (e.target === e.currentTarget) props.onClose();
  })}>
    <void-dialog-title>{props.title}</void-dialog-title>
    <void-dialog-body><div class="stack">{props.children}</div></void-dialog-body>
    <void-dialog-actions>{props.actions}</void-dialog-actions>
  </void-dialog>
);

export const Banner: Component<{ color?: 'info' | 'success' | 'warning' | 'error'; children: JSX.Element }> = (props) => (
  <void-banner color={props.color ?? 'info'}>
    <void-banner-description>{props.children}</void-banner-description>
  </void-banner>
);

// --- Badges -----------------------------------------------------------------

/** Short facts to scan, each in its own badge. Long ones wrap inside it. `list`: also a list for screen readers. */
export const Chips: Component<{ of: string[]; list?: boolean }> = (props) => (
  <span class="chips" role={props.list ? 'list' : undefined}>
    <For each={props.of}>{(text) => <void-badge class="chip" variant="outline" role={props.list ? 'listitem' : undefined}>{text}</void-badge>}</For>
  </span>
);
/** Where something applies, one badge for each limit. */
export const ScopeChips: Component<{ service: Service; scope: Scope }> = (props) => <Chips of={scopeParts(props.service, props.scope)} />;

// --- Paging -----------------------------------------------------------------

export interface Paged<T> { items: () => T[]; total: () => number; page: () => number; size: number; go: (page: number) => void }
/** One page of a list. Only that page is ever in the document. */
export function paged<T>(list: () => T[], size: number): Paged<T> {
  const [wanted, go] = createSignal(1);
  // A list that got shorter shows its last page.
  const page = () => Math.min(wanted(), Math.max(1, Math.ceil(list().length / size)));
  return { items: () => list().slice((page() - 1) * size, page() * size), total: () => list().length, page, size, go };
}
export const Pager: Component<{ of: Paged<unknown>; label: string }> = (props) => (
  <Show when={props.of.total() > props.of.size}>
    <div role="group" aria-label={props.label}>
      <void-pagination
        size="sm" landmark="none" siblings={0}
        total-items={props.of.total()} page-size={props.of.size} prop:value={props.of.page()}
        ref={voidOn('void-pagination', 'void-change', (e) => props.of.go(e.detail.value))}
      />
    </div>
  </Show>
);

/** The pages of a list in a card, at the card's foot. Without a second page there is no foot. */
export const PagerFooter: Component<{ of: Paged<unknown>; label: string }> = (props) => (
  <Show when={props.of.total() > props.of.size}>
    <void-card-footer><Pager of={props.of} label={props.label} /></void-card-footer>
  </Show>
);

// --- People, agents, teams and groups ---------------------------------------

/** `chips` are facts of this list beside the name. `badges` shows who it is as badges, for the head of a page. */
export const Identity: Component<{ world: World; who: Holder; chips?: string[]; badges?: boolean; size?: 'sm' | 'md' | 'lg' }> = (props) => (
  <void-identity size={props.size ?? 'md'}>
    <void-avatar initials={initials(props.who.name)} alt="" aria-hidden="true" />
    <void-row-text>
      <span>{props.who.name}</span>
      <Show when={props.badges} fallback={<span data-void-type="caption">{aboutHolder(props.world, props.who)}</span>}>
        <Chips of={holderParts(props.world, props.who)} />
      </Show>
      <Show when={props.chips?.length}><Chips of={props.chips!} /></Show>
    </void-row-text>
  </void-identity>
);

/**
 * A tree with a count beside each entry, and what is counted above the counts.
 * Each entry also says its own count in full, so the heading is only for the eye.
 */
export const CountedTree: Component<{ label: string; counts: string; value: string; onChange: (id: string) => void; children: JSX.Element }> = (props) => (
  <div class="counted">
    <div class="count-heading" data-void-type="caption" aria-hidden="true">{props.counts}</div>
    <void-tree
      aria-label={props.label} prop:value={props.value}
      ref={voidOn('void-tree', 'void-select', (e) => { if (e.detail.value) props.onChange(e.detail.value); })}
    >
      {props.children}
    </void-tree>
  </div>
);

/** `avatar` is for people, agents and teams. `unit` is one and several of what is counted. The tree names an entry by its label alone, so the caption and then the count describe it. */
export const CountedItem: Component<{ id: string; title: string; caption: string; avatar?: boolean; count: number; unit: [one: string, many: string] }> = (props) => {
  const [about, count] = [createUniqueId(), createUniqueId()];
  return (
    <void-tree-item value={props.id} aria-describedby={`${about} ${count}`}>
      <Show when={props.avatar}><void-avatar size="sm" initials={initials(props.title)} alt="" aria-hidden="true" /></Show>
      <void-tree-item-label>{props.title}</void-tree-item-label>
      <void-tree-item-description id={about}>{props.caption}</void-tree-item-description>
      <void-tree-item-meta id={count}>
        {number(props.count)}<span class="sr-only"> {props.count === 1 ? props.unit[0] : props.unit[1]}</span>
      </void-tree-item-meta>
    </void-tree-item>
  );
};

const FILTERS = [
  { value: 'all', label: 'All' }, { value: 'team', label: 'Teams' }, { value: 'person', label: 'People' }, { value: 'agent', label: 'Agents' },
];
/** Groups are few and local to a service, so they share a filter with teams. */
export const ofKind = (kind: string) => (h: Holder) =>
  kind === 'all' || h.kind === kind || (kind === 'team' && (h.kind === 'group' || h.kind === 'everyone'));
export const KindTabs: Component<{ value: string; actors?: boolean; onChange: (kind: string) => void }> = (props) => (
  <Segments
    label="Kind" value={props.value} onChange={props.onChange}
    options={props.actors ? FILTERS.filter((f) => f.value !== 'team') : FILTERS}
  />
);

const SHORT = 5;
/** Search as you type, then choose from a few results. Never lists everyone. */
export const HolderPicker: Component<{ world: World; label: string; value: string; onChange: (id: string) => void }> = (props) => {
  const [query, setQuery] = createSignal('');
  const found = createMemo(() => (query().trim() ? props.world.find(query()) : []));
  const helper = () => {
    if (!query().trim()) return `Type a name to search ${number(props.world.holders.length)}.`;
    if (!found().length) return `Nobody matches “${query()}”.`;
    return found().length > SHORT ? `${SHORT} of ${number(found().length)} matches. Keep typing to narrow it down.` : undefined;
  };
  return (
    <Show
      when={props.value}
      fallback={
        <div class="holder-picker">
          <void-field label={props.label}>
            <void-input type="search" ref={voidOn('void-input', 'void-input', (e) => setQuery(e.detail.value))} />
            <Show when={helper()}><void-field-helper>{helper()}</void-field-helper></Show>
          </void-field>
          <Show when={found().length}>
            <void-list aria-label={`Matches for ${query()}`}>
              <For each={found().slice(0, SHORT)}>
                {(h) => (
                  <void-list-item interactive ref={voidOn('void-list-item', 'void-click', () => { setQuery(''); props.onChange(h.id); })}>
                    <Identity size="sm" world={props.world} who={h} />
                  </void-list-item>
                )}
              </For>
            </void-list>
          </Show>
        </div>
      }
    >
      <div class="holder-picker">
        <span class="field-label">{props.label}</span>
        <div class="between chosen">
          <Identity world={props.world} who={props.world.holder(props.value)} />
          <Button
            variant="ghost" size="sm" label={`Choose someone other than ${props.world.holder(props.value).name}`}
            onPress={() => props.onChange('')}
          >
            Change
          </Button>
        </div>
      </div>
    </Show>
  );
};

// --- Capabilities and places ------------------------------------------------

/** Said of an explicit-only capability, wherever someone could expect a wildcard to include it. */
export const BY_NAME_ONLY = 'Not included in “everything” or in bundles, so it has to be added by name.';

/** `children` are badges after the label. */
export const Described: Component<{ label: string; description: string; privileged?: boolean; children?: JSX.Element }> = (props) => (
  <void-row-text>
    <span class="source">
      <span>{props.label}</span>
      <Show when={props.privileged}><void-badge size="sm" variant="outline" color="warning">Privileged</void-badge></Show>
      {props.children}
    </span>
    <span data-void-type="caption">{props.description}</span>
  </void-row-text>
);

/** One field per scope key. Takes a name or a pattern; suggests the service's examples. */
export const WhereFields: Component<{
  service: Service; value: Scope; keys?: string[]; off?: string; onChange: (scope: Scope) => void;
}> = (props) => {
  const usable = (key: string) => !props.off && (!props.keys || props.keys.includes(key));
  const set = (key: string, text: string) => props.onChange({ ...props.value, [key]: text });
  const suggestions = (examples: string[], key: string) => {
    const hit = matcher((props.value[key] ?? '').replace(/\*/g, ' '));
    return examples.filter((x) => x !== '*' && hit(x)).slice(0, 8);
  };
  const example = () => props.service.scopeKeys.flatMap((k) => (k.valueSyntax === 'glob' ? k.examples : [])).find((x) => x !== '*' && x.includes('*'));
  return (
    <Show when={props.service.scopeKeys.length}>
      <div class="scope-fields">
        <div class="pair">
          <For each={props.service.scopeKeys}>
            {(k) => (
              <void-field label={k.label || k.key}>
                <void-combobox
                  allow-custom placeholder={!props.off && !usable(k.key) ? 'Doesn’t apply here' : 'Everything'}
                  prop:value={props.value[k.key] ?? ''} prop:disabled={!usable(k.key)}
                  ref={[
                    voidOn('void-combobox', 'void-input', (e) => set(k.key, e.detail.value)),
                    voidOn('void-combobox', 'void-change', (e) => set(k.key, e.detail.value)),
                  ]}
                >
                  <void-combobox-content>
                    <For each={suggestions(k.examples, k.key)}>{(v) => <void-option value={v}>{v}</void-option>}</For>
                  </void-combobox-content>
                </void-combobox>
                <Show when={k.valueSyntax !== 'glob' && k.description}><void-field-helper>{k.description}</void-field-helper></Show>
              </void-field>
            )}
          </For>
        </div>
        <p data-void-type="caption">
          {props.off ?? `Empty means everything.${example() ? ` Use * for any text, for example ${example()}.` : ''}`}
        </p>
      </div>
    </Show>
  );
};

// --- Changes ----------------------------------------------------------------

/**
 * A difference, a page of lines at a time. Pages count lines, not groups: one
 * group can have 1,000s of them, for example the members of a new group.
 */
export const Lines: Component<{ title: string; groups: DiffGroup[]; empty: string }> = (props) => {
  const lines = createMemo(() => props.groups.flatMap((group) => group.lines.map((line) => ({ group, line }))));
  const pages = paged(lines, 25);
  /** The groups on this page, each with its lines on this page. */
  const shown = createMemo(() => {
    const map = new Map<DiffGroup, DiffLine[]>();
    for (const { group, line } of pages.items()) map.set(group, [...(map.get(group) ?? []), line]);
    return [...map].map(([group, own]) => ({
      title: own.length < group.lines.length ? `${group.title}, ${number(group.lines.length)} changes` : group.title, lines: own,
    }));
  });
  return (
    <Show when={lines().length} fallback={<p class="quiet">{props.empty}</p>}>
      <void-diff wrap>
        <void-diff-title>{props.title}</void-diff-title>
        <For each={shown()}>
          {(g) => (
            <void-diff-hunk>
              <void-diff-header>{g.title}</void-diff-header>
              <For each={g.lines}>
                {(l) => (
                  <void-diff-line kind={l.kind}>
                    {l.text}
                    {l.kind === 'add' ? <ins>{l.mark}</ins> : <del>{l.mark}</del>}
                  </void-diff-line>
                )}
              </For>
            </void-diff-hunk>
          )}
        </For>
      </void-diff>
      <Pager of={pages} label="Pages of changes" />
    </Show>
  );
};

/** The same for the policy's text. */
export const SourceLines: Component<{ groups: DiffGroup[] }> = (props) => (
  <div class="source-lines">
    <Lines title={`Policy source: ${plural(countLines(props.groups), 'changed line')}`} groups={props.groups} empty="" />
  </div>
);

interface Message { text: string; line?: number }
const Messages: Component<{
  color: 'warning' | 'error'; title: string; list: Message[]; label: string; onLine?: (line: number) => void;
}> = (props) => {
  const pages = paged(() => props.list, 5);
  return (
    <Show when={props.list.length}>
      <Banner color={props.color}>
        <span class="strong">{props.title}</span>
        <ul class="problems"><For each={pages.items()}>{(m) => (
          <li>
            {m.text}
            <Show when={props.onLine && m.line}>
              {' '}<Button size="sm" variant="ghost" onPress={() => props.onLine!(m.line!)}>Go to line {m.line}</Button>
            </Show>
          </li>
        )}</For></ul>
      </Banner>
      <Pager of={pages} label={props.label} />
    </Show>
  );
};
/** The caller may save, but not this change. */
const NOT_ALLOWED = ['policy_admin_required', 'super_admin_required', 'forbidden_change'];

/** Where a problem is in the policy's text: its line, or else the path. A path to the draft as a whole says nothing. */
const inSource = (i: ValidationIssue) => {
  if (i.line) return `Line ${i.line}${i.column ? `, column ${i.column}` : ''}`;
  return /^draft\b/.test(i.path) ? undefined : i.path || undefined;
};
const access = (allowed: boolean) => (allowed ? 'allowed' : 'denied');

/** Every test of the policy, with failed ones first. */
const Tests: Component<{ tests: AssertionResult[] }> = (props) => {
  const sorted = createMemo(() => [...props.tests].sort((a, z) => Number(a.passed) - Number(z.passed)));
  const pages = paged(sorted, 5);
  const passed = () => props.tests.filter((t) => t.passed).length;
  return (
    <Show when={props.tests.length}>
      <void-card>
        <void-card-header>
          <void-card-title>
            <h3>{passed() === props.tests.length ? `${plural(passed(), 'test')} passed` : `${number(passed())} of ${plural(props.tests.length, 'test')} passed`}</h3>
          </void-card-title>
        </void-card-header>
        <void-card-body class="flush">
          <void-rows aria-label="Test results">
            <For each={pages.items()}>
              {(t) => (
                <void-row>
                  <void-row-text>
                    <span>{t.testName || `Test ${t.testIndex + 1}`}</span>
                    <span data-void-type="caption">
                      {t.principal}, {t.permission}{Object.entries(t.resource).map(([k, v]) => `, ${k} ${v}`).join('')}:{' '}
                      {t.passed ? access(t.allowed) : `should be ${access(t.wantAllowed)}, but is ${access(t.allowed)}`}
                    </span>
                  </void-row-text>
                  <void-badge color={t.passed ? 'success' : 'error'}>{t.passed ? 'Passed' : 'Failed'}</void-badge>
                </void-row>
              )}
            </For>
          </void-rows>
        </void-card-body>
        <PagerFooter of={pages} label="Pages of tests" />
      </void-card>
    </Show>
  );
};

/** What the service says about a draft: refusals, problems, failed tests, warnings, and comments that saving would drop. */
export const Report: Component<{
  report?: ValidationReport; place?: (path: string) => string | undefined;
  /** The draft is the policy's text: says where in it, and lists every test. */
  source?: boolean;
  /** Goes to a line of the text. */
  onLine?: (line: number) => void;
}> = (props) => {
  const issues = (fits: (i: ValidationIssue) => boolean) => (props.report?.issues ?? []).filter(fits)
    .map((i): Message => ({
      text: plainMessage(i.message || i.code, props.source ? inSource(i) : props.place?.(i.path)), line: props.source ? i.line : undefined,
    }));
  const denied = () => issues((i) => i.severity === 'error' && NOT_ALLOWED.includes(i.code));
  const problems = () => [
    ...issues((i) => i.severity === 'error' && !NOT_ALLOWED.includes(i.code)),
    ...(props.report?.tests ?? []).filter((t) => !t.passed).map((t): Message => (
      { text: `Test ${t.testName ? `“${t.testName}”` : t.testIndex + 1} fails: ${t.principal} ${t.allowed ? 'gets' : 'loses'} ${t.permission}.` })),
  ];
  /** Only what can be saved: next to a refusal they would be noise. */
  const warnings = () => (denied().length || problems().length ? [] : issues((i) => i.severity === 'warning'));
  const dropped = () => props.report?.commentsDropped ?? 0;
  return (
    <>
      <Messages color="error" title="You don’t have permission to save this." list={denied()} label="Pages of refusals" onLine={props.onLine} />
      <Messages color="error" title="This can’t be saved." list={problems()} label="Pages of problems" onLine={props.onLine} />
      <Messages color="warning" title="Good to know before you save:" list={warnings()} label="Pages of warnings" onLine={props.onLine} />
      <Show when={props.source}><Tests tests={props.report?.tests ?? []} /></Show>
      <Show when={dropped()}>
        <Banner color="warning">
          {dropped() === 1 ? 'One comment' : `${number(dropped())} comments`} in the policy file will be lost when you save.
        </Banner>
      </Show>
    </>
  );
};

/** Stays at the bottom of the page while there is something to save. */
export const ChangeBar: Component<{ count: number; unit?: string; blocked?: boolean; onDiscard: () => void; onReview: () => void }> = (props) => (
  <Show when={props.count > 0}>
    <div class="change-bar" role="region" aria-label="Unsaved changes">
      <span class="strong">{plural(props.count, props.unit ?? 'unsaved change')}</span>
      <void-actions>
        <Button variant="ghost" onPress={props.onDiscard}>Discard</Button>
        <Button variant="filled" disabled={props.blocked} onPress={props.onReview}>Review and save</Button>
      </void-actions>
    </div>
  </Show>
);
