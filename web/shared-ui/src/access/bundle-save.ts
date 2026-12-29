// SPDX-License-Identifier: Apache-2.0
/**
 * Saves changes to Hive's bundles. Hive takes one change at a time, and a
 * bundle only as a whole. So this starts from what Hive has now, to keep what
 * others changed since the page loaded, and each update names the revision it
 * is based on, so that Hive refuses it when someone saved after that.
 */
import { getBundles, getBundlesTag, giveBundle, saveBundle, takeBundle } from './api';
import { applyChanges, changesBetween, inSteps, type Changes, type Sets } from './bundle-changes';

export interface SaveOutcome {
  /** What Hive had, with the updates that were saved. */
  now: Sets;
  /** What Hive would have with all of them. */
  wanted: Sets;
  steps: Changes[];
  /** How many of the steps were saved. */
  done: number;
  /** Why the next step wasn't. The ones after it weren't sent. */
  error?: unknown;
}

function send(hive: string, step: Changes, wanted: Sets, tag: string | undefined): Promise<string | undefined> {
  const [b, given, taken] = [step.bundles[0], step.given[0], step.taken[0]];
  if (b) return saveBundle(hive, wanted.bundles.find((x) => x.name === b.name)!, tag);
  return given ? giveBundle(hive, given, tag) : takeBundle(hive, taken!.id, tag);
}

/** Throws only when Hive can't be read, so before anything is sent. */
export async function saveChanges(hive: string, changes: Changes): Promise<SaveOutcome> {
  // The tag first: a save between these two reads then gives a needless
  // conflict at worst, and never a new tag for old bundles.
  let tag = await getBundlesTag(hive);
  const saved = await getBundles(hive);
  let now: Sets = { bundles: saved.bundles, assignments: saved.assignments };
  const wanted = applyChanges(now, changes);
  const steps = inSteps(changesBetween(now, wanted));
  let done = 0;
  try {
    for (const step of steps) {
      const next = await send(hive, step, wanted, tag);
      // Each update makes a new revision, which its answer names. Without a
      // name the old one stays: a needless conflict rather than no check.
      if (tag) tag = next ?? tag;
      now = applyChanges(now, step);
      done += 1;
    }
  } catch (error) {
    return { now, wanted, steps, done, error };
  }
  return { now, wanted, steps, done };
}
