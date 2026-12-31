// SPDX-License-Identifier: Apache-2.0
/** Saved versions, what each one changed, and going back to one. */
import { createEffect, createMemo, createSignal, For, Show, type Component } from 'solid-js';
import { timestampDate } from '@bufbuild/protobuf/wkt';
import type { Policy, PolicyRevision, PolicySnapshot } from '@workfort/proto';
import { formatHostDate } from '../lib/time-zone';
import { voidOn } from '../lib/void-events';
import { AccessError, getRevision, listRevisions, rollbackPolicy } from './api';
import { ReviewDialog } from './dialogs';
import { countChanges, diffPolicies, matcher, number, placeOf, plural, type DiffGroup, type World } from './model';
import { Banner, Button, Lines, paged, PagerFooter, Search, SourceLines } from './parts';
import { diffLines } from './source-text';
import { errorText } from './state';

const when = (r: PolicyRevision) =>
  (r.createdAt ? formatHostDate(timestampDate(r.createdAt), { dateStyle: 'medium', timeStyle: 'short' }) : '');
const noteOf = (r: PolicyRevision) => r.note || (r.rolledBackFrom ? `Rolled back to version ${r.rolledBackFrom}` : 'No note');

export const History: Component<{
  base: string; world: World; saved: Policy;
  /** The saved policy as text. */
  savedSource: string;
  /** The structured form leaves things out, so always show what changed in the text too. */
  sourceOnly: boolean;
  revision?: bigint; editable: boolean; unsaved: number; onSaved: () => void; onReload: () => void;
}> = (props) => {
  const [revisions, setRevisions] = createSignal<PolicyRevision[]>([]);
  const [next, setNext] = createSignal<bigint | undefined>();
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal('');
  /** The service serves its policy but no versions of it. Not an error. */
  const [unserved, setUnserved] = createSignal(false);
  const [query, setQuery] = createSignal('');
  const [picked, setPicked] = createSignal<bigint | undefined>();
  const [snapshots, setSnapshots] = createSignal<ReadonlyMap<bigint, PolicySnapshot | null>>(new Map());
  /** Null when the service can't show it, undefined while it isn't loaded. */
  const policyOf = (n: bigint): Policy | null | undefined => { const s = snapshots().get(n); return s === undefined ? undefined : s?.policy ?? null; };
  /** What changed in the text, where the structured form may not say it all. */
  const sourceDiff = (before: string | undefined, after: string | undefined, access: DiffGroup[]) => (
    before && after && (props.sourceOnly || !access.length) ? diffLines(before, after) : []);
  const [restoring, setRestoring] = createSignal<bigint | null>(null);
  let alive = true;

  const load = (before?: bigint) => {
    setLoading(true);
    setError('');
    setUnserved(false);
    listRevisions(props.base, before).then(
      (page) => {
        if (!alive) return;
        setRevisions((r) => (before ? [...r, ...page.revisions] : page.revisions));
        setNext(page.nextBefore);
        setLoading(false);
      },
      (e) => {
        if (!alive) return;
        // Once a page has loaded, the route exists, so a later 404 is a real error.
        if (e instanceof AccessError && e.notServed && !revisions().length) setUnserved(true);
        else setError(errorText(e));
        setLoading(false);
      },
    );
  };
  // A saved change is a new version.
  createEffect(() => props.revision, () => { setPicked(undefined); load(); });
  createEffect(() => undefined, () => () => { alive = false; });

  const empty = () => {
    if (loading()) return 'Loading versions…';
    return unserved() ? `${props.world.service.label} doesn’t keep a history here yet.` : 'No version has been saved yet.';
  };
  const list = createMemo(() => {
    const hit = matcher(query());
    return revisions().filter((r) => hit(`${noteOf(r)} ${r.createdBy} version ${r.revision}`));
  });
  const pages = paged(list, 8);
  const current = createMemo(() => revisions().find((r) => r.revision === picked()) ?? revisions()[0]);
  const previous = createMemo(() => {
    const at = revisions().indexOf(current()!);
    return at < 0 ? undefined : revisions()[at + 1];
  });
  /** The oldest loaded version has one before it that isn't loaded. */
  const cut = () => !previous() && next() !== undefined;
  createEffect(
    () => [current()?.revision, previous()?.revision].filter((n): n is bigint => n !== undefined && !snapshots().has(n)),
    (wanted) => {
      for (const n of wanted) {
        getRevision(props.base, n).then(
          (s) => { if (alive) setSnapshots((m) => new Map(m).set(n, s ?? null)); },
          (e) => { if (alive) setError(errorText(e)); },
        );
      }
    },
  );
  const groups = createMemo(() => {
    const [now, before] = [current(), previous()];
    const after = now && policyOf(now.revision);
    const old = before ? policyOf(before.revision) : undefined;
    if (!after || (before && !old)) return undefined;
    return diffPolicies(props.world, old ?? { ...after, groups: [], rules: [], bundleAssignments: [], tests: [], serviceSettings: undefined }, after);
  });
  const sourceGroups = createMemo(() => {
    const [now, before, access] = [current(), previous(), groups()];
    return now && before && access ? sourceDiff(snapshots().get(before.revision)?.hujson, snapshots().get(now.revision)?.hujson, access) : [];
  });
  const unreadable = () => [current(), previous()].some((r) => r && policyOf(r.revision) === null);
  const target = createMemo(() => { const n = restoring(); return n === null ? undefined : policyOf(n) ?? undefined; });
  const back = createMemo(() => { const t = target(); return t ? diffPolicies(props.world, props.saved, t) : []; });
  const backSource = createMemo(() => { const n = restoring(); return n === null ? [] : sourceDiff(props.savedSource, snapshots().get(n)?.hujson, back()); });

  return (
    <>
      <Show when={error()}>
        <Banner color="error">{error()}</Banner>
        <div><Button onPress={() => load()}>Try again</Button></div>
      </Show>
      <Show
        when={revisions().length}
        fallback={<Show when={!error()}><p class="quiet">{empty()}</p></Show>}
      >
        <div class="history">
          <void-card>
            <void-card-body class="flush">
              <div class="toolbar">
                <Search
                  label={next() === undefined ? `Search ${plural(revisions().length, 'version')}` : `Search the newest ${number(revisions().length)} versions`}
                  onInput={(q) => { setQuery(q); pages.go(1); }}
                />
              </div>
              <Show when={list().length} fallback={<p class="quiet nothing">No version matches.</p>}>
                <void-list class="versions" dividers aria-label="Versions">
                  <For each={pages.items()} keyed={(v) => String(v.revision)}>
                    {(v) => (
                      <void-list-item
                        interactive prop:selected={v().revision === current()?.revision}
                        aria-current={v().revision === current()?.revision ? 'true' : undefined}
                        ref={voidOn('void-list-item', 'void-click', () => setPicked(v().revision))}
                      >
                        <void-row-text>
                          <span>{noteOf(v())}</span>
                          <span data-void-type="caption">
                            {[`Version ${v().revision}`, v().createdBy, when(v())].filter(Boolean).join(', ')}
                          </span>
                        </void-row-text>
                        <Show when={v().revision === props.revision}><void-badge size="sm" color="success">In use</void-badge></Show>
                      </void-list-item>
                    )}
                  </For>
                </void-list>
              </Show>
            </void-card-body>
            <PagerFooter of={pages} label="Pages of versions" />
            <Show when={next() !== undefined}>
              <void-card-footer><Button size="sm" disabled={loading()} onPress={() => load(next())}>Load older versions</Button></void-card-footer>
            </Show>
          </void-card>
          <Show when={current()}>
            {(version) => (
              <section aria-label={`Version ${version().revision}`}>
                <void-card>
                  <void-card-header>
                    <void-card-title><h2>Version {String(version().revision)}</h2></void-card-title>
                    <Show
                      when={version().revision !== props.revision}
                      fallback={<void-badge color="success">In use</void-badge>}
                    >
                      <Show when={props.editable && policyOf(version().revision)}>
                        <Button onPress={() => setRestoring(version().revision)}>Roll back to this version</Button>
                      </Show>
                    </Show>
                    <void-card-description>{[noteOf(version()), version().createdBy, when(version())].filter(Boolean).join(', ')}</void-card-description>
                  </void-card-header>
                  <void-card-body class="stack">
                    <Show when={!cut()} fallback={<p class="quiet">Load older versions to see what this one changed.</p>}>
                      <Show
                        when={groups()}
                        fallback={<p class="quiet">{unreadable() ? 'This version, or the one before it, can’t be shown in a readable form.' : 'Loading…'}</p>}
                      >
                        {(g) => (
                          <>
                            <Lines
                              title={previous() ? `Changed since version ${previous()!.revision}` : 'Set in the first version'}
                              groups={g()} empty="No access changed in this version."
                            />
                            <Show when={sourceGroups().length}><SourceLines groups={sourceGroups()} /></Show>
                          </>
                        )}
                      </Show>
                    </Show>
                  </void-card-body>
                </void-card>
              </section>
            )}
          </Show>
        </div>
      </Show>
      <Show when={target()}>
        {/* Its own step with its own API call: it doesn't go through unsaved changes. */}
        <ReviewDialog
          title={`Roll back ${props.world.service.label} to version ${restoring()}`} action="Roll back" back="Cancel"
          intro={`This takes effect straight away and is saved as a new version, so it can be undone.${
            props.unsaved ? ` Your ${plural(props.unsaved, 'unsaved change')} will be lost.` : ''}${
            countChanges(back()) || backSource().length ? '' : ' It gives the same access as now.'}`}
          groups={back()} source={backSource()} hasNote note={`Roll back to version ${restoring()}`}
          place={(path) => placeOf(props.world, target()!, path)}
          onClose={() => setRestoring(null)} onReload={props.onReload}
          onSave={async (note) => {
            const answer = await rollbackPolicy(props.base, restoring()!, props.revision, note);
            if (!answer.saved) return { report: answer.report };
            props.onSaved();
            return undefined;
          }}
        />
      </Show>
    </>
  );
};
