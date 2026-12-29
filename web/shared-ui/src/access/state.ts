// SPDX-License-Identifier: Apache-2.0
/** One service's policy while its editor is open: what is saved, the draft, and whether it can be saved. */
import { createEffect, createMemo, createSignal, onCleanup, type Accessor } from 'solid-js';
import { create } from '@bufbuild/protobuf';
import { PolicySchema, type Bundle, type Policy, type PolicyRevision } from '@workfort/proto';
import {
  AccessError, askWriting, getBundles, getCapabilities, getDirectory, getPolicy,
} from './api';
import { buildWorld, countChanges, diffPolicies, toService, type DiffGroup, type Source, type World } from './model';
import { countLines, diffLines, fromEditor } from './source-text';

interface Loaded {
  source: Omit<Source, 'policy'>;
  policy: Policy;
  /** The same policy as the service's own text. The structured form can leave things out, so this is never made from it. */
  hujson: string;
  /** Whether that text can be shown. */
  hasSource: boolean;
  revision?: PolicyRevision;
  /** Why nothing can be changed, or undefined when it can. */
  lock?: string;
  /** The service takes changes only as HuJSON text, so the structured form is read-only. */
  sourceOnly: boolean;
  /** False when the service can't use Hive's bundles, so they give nothing in it. */
  takesBundles: boolean;
  /** What couldn't be loaded, so that the answers may be incomplete. */
  gaps: string[];
}

/** Unsaved changes outlive leaving the page, as long as nobody saved in between. */
const drafts = new Map<string, { revision?: bigint; policy: Policy }>();
/** The policy's text while it is edited, with what it was based on. */
export interface SourceDraft { text: string; from: string; revision?: bigint }
/** Unlike the others, these stay when someone else saves: the user chooses what happens to them. */
const sourceDrafts = new Map<string, SourceDraft>();

export const errorText = (e: unknown) => (e instanceof Error ? e.message : 'Something went wrong.');
const orGap = <T,>(p: Promise<T>, signal: AbortSignal): Promise<T | undefined> => p.catch((e) => {
  if (signal.aborted) throw e;
  return undefined;
});

/** `supported` is what the service's capabilities say about bundles. An older one doesn't say, and is counted as taking them unless it refuses them. */
async function writingOf(
  base: string, label: string, policy: Policy, bundles: Bundle[], canReplace: boolean, supported: boolean | undefined,
): Promise<{ lock?: string; sourceOnly: boolean; takesBundles: boolean }> {
  const assumed = supported ?? true;
  if (!canReplace) return { lock: `You can see who has access to ${label}, but not change it.`, sourceOnly: false, takesBundles: assumed };
  try {
    const { saves, structured, takesBundles } = await askWriting(base, policy, supported === undefined ? bundles : []);
    return {
      lock: saves ? undefined : `You can look at everything here. ${label} can’t save changes from this page yet.`,
      sourceOnly: saves && !structured,
      takesBundles: takesBundles ?? assumed,
    };
  } catch {
    return { lock: `Scope couldn’t check whether ${label} can save changes, so nothing can be changed for now.`, sourceOnly: false, takesBundles: assumed };
  }
}

async function load(hiveBase: string, base: string, label: string, signal: AbortSignal): Promise<Loaded> {
  const [capabilities, answer, hive, directory] = await Promise.all([
    getCapabilities(base, signal), getPolicy(base, signal),
    orGap(getBundles(hiveBase, signal), signal), orGap(getDirectory(hiveBase, signal), signal),
  ]);
  const { snapshot } = answer;
  // Before the first save there is no policy to send.
  const policy = snapshot?.policy ?? (snapshot && !snapshot.revision?.revision && !snapshot.hujson ? create(PolicySchema) : undefined);
  if (!snapshot || !policy) throw new AccessError(200, `${label} can’t show its saved access in a readable form.`);
  const writing = await writingOf(base, label, policy, hive?.bundles ?? [], answer.canReplace, capabilities.bundlesSupported);
  const { sourceOnly, takesBundles } = writing;
  // An empty text is only right when nothing was ever saved.
  const hasSource = !!snapshot.hujson || (sourceOnly && !snapshot.revision?.revision);
  return {
    source: { service: toService(label, capabilities), bundles: hive?.bundles ?? [], central: takesBundles ? hive?.assignments ?? [] : [], directory },
    policy,
    hujson: snapshot.hujson,
    hasSource,
    revision: snapshot.revision,
    lock: writing.lock ?? (sourceOnly && !hasSource
      ? `You can look at everything here. ${label} takes changes only as policy text, but didn’t send its current one.` : undefined),
    sourceOnly,
    takesBundles,
    gaps: [
      ...(hive ? [] : ['Bundles from Hive couldn’t be loaded, so access they give is missing here.']),
      ...(directory ? [] : ['Teams couldn’t be loaded from Hive, so access through a team is missing here.']),
    ],
  };
}

export interface PolicyState {
  error: Accessor<AccessError | null>;
  loaded: Accessor<Loaded | null>;
  /** The draft, worked out. Null until loaded. */
  world: Accessor<World | null>;
  changes: Accessor<DiffGroup[]>;
  count: Accessor<number>;
  change: (policy: Policy) => void;
  /** The policy's text as edited, or null. Never there together with changes to the structured form: one would undo the other. */
  source: Accessor<SourceDraft | null>;
  sourceChanges: Accessor<DiffGroup[]>;
  sourceCount: Accessor<number>;
  /** Someone else saved since the text was opened. */
  stale: Accessor<boolean>;
  /** Takes the text as a text box has it. */
  changeSource: (value: string) => void;
  /** Bases the edited text on what is saved now, so that it replaces that. */
  keepSource: () => void;
  /** Drops the changes of either kind. */
  discard: () => void;
  /** Loads again. The draft stays unless someone else saved in the meantime; edited text always stays. */
  reload: () => void;
}

export function createPolicyState(input: () => { hive: string; base: string; label: string }): PolicyState {
  const [loaded, setLoaded] = createSignal<Loaded | null>(null);
  const [draft, setDraft] = createSignal<Policy | null>(null);
  const [source, setSource] = createSignal<SourceDraft | null>(null);
  const [error, setError] = createSignal<AccessError | null>(null);
  const [attempt, setAttempt] = createSignal(0);
  const base = createMemo(() => input().base);

  createEffect(
    () => ({ base: base(), attempt: attempt() }),
    () => {
      const abort = new AbortController();
      const { hive, base: url, label } = input();
      load(hive, url, label, abort.signal).then(
        (next) => {
          if (abort.signal.aborted) return;
          const kept = drafts.get(url);
          const same = !next.lock && kept?.revision === next.revision?.revision;
          if (!same) drafts.delete(url);
          setDraft(same && kept ? kept.policy : next.policy);
          const text = sourceDrafts.get(url);
          if (text?.text === next.hujson) sourceDrafts.delete(url);
          setSource(next.lock ? null : sourceDrafts.get(url) ?? null);
          setLoaded(next);
          setError(null);
        },
        (e) => {
          if (abort.signal.aborted) return;
          setLoaded(null);
          setError(e instanceof AccessError ? e : new AccessError(0, errorText(e)));
        },
      );
      return () => abort.abort();
    },
  );

  const world = createMemo(() => {
    const [now, policy] = [loaded(), draft()];
    return now && policy ? buildWorld({ ...now.source, policy }) : null;
  });
  const changes = createMemo(() => {
    const [now, w] = [loaded(), world()];
    return now && w ? diffPolicies(w, now.policy, w.policy) : [];
  });
  const count = createMemo(() => countChanges(changes()));
  const sourceChanges = createMemo(() => { const s = source(); return s ? diffLines(s.from, s.text) : []; });
  const sourceCount = createMemo(() => countLines(sourceChanges()));
  const stale = createMemo(() => {
    const [now, s] = [loaded(), source()];
    return !!now && !!s && (s.revision !== now.revision?.revision || s.from !== now.hujson);
  });
  const putSource = (next: SourceDraft | null) => {
    if (next) sourceDrafts.set(input().base, next); else sourceDrafts.delete(input().base);
    setSource(next);
  };
  // A closed tab loses the draft, so the browser asks first.
  const warn = (e: BeforeUnloadEvent) => { if (count() || sourceCount()) e.preventDefault(); };
  window.addEventListener('beforeunload', warn);
  onCleanup(() => window.removeEventListener('beforeunload', warn));

  return {
    error, loaded, world, changes, count, source, sourceChanges, sourceCount, stale,
    change: (policy) => {
      const now = loaded();
      if (!now || now.lock || now.sourceOnly || source()) return;
      drafts.set(input().base, { revision: now.revision?.revision, policy });
      setDraft(policy);
    },
    changeSource: (value) => {
      const now = loaded();
      if (!now || now.lock || !now.hasSource || count()) return;
      const { from, revision } = source() ?? { from: now.hujson, revision: now.revision?.revision };
      const text = fromEditor(value, from);
      // Text based on an older version stays a draft, whatever it says.
      putSource(text === from && !stale() ? null : { text, from, revision });
    },
    keepSource: () => {
      const [now, s] = [loaded(), source()];
      if (now && s) putSource(s.text === now.hujson ? null : { text: s.text, from: now.hujson, revision: now.revision?.revision });
    },
    discard: () => {
      putSource(null);
      drafts.delete(input().base);
      setDraft(loaded()?.policy ?? null);
    },
    reload: () => setAttempt((n) => n + 1),
  };
}
