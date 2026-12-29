// SPDX-License-Identifier: Apache-2.0
/** Whether a reload would lose something: unsaved changes, or a save that is still running. */
import { createContext, createEffect, createMemo, createSignal, onCleanup, useContext, type Accessor } from 'solid-js';

export interface Busy {
  busy: Accessor<boolean>;
  /** Counts as busy while `dirty` says so, until the calling component is gone. */
  whileDirty: (dirty: Accessor<boolean>) => void;
  /** Counts as busy until `work` settles, even when the dialog that started it is closed. */
  whileRunning: <T>(work: Promise<T>) => Promise<T>;
}

export function createBusy(): Busy {
  const [reasons, setReasons] = createSignal<ReadonlySet<object>>(
    new Set(), { ownedWrite: true }, // Components also write it when they go.
  );
  const add = (reason: object) => setReasons((now) => new Set(now).add(reason));
  const drop = (reason: object) => setReasons((now) => { const next = new Set(now); next.delete(reason); return next; });
  return {
    busy: createMemo(() => reasons().size > 0),
    whileDirty: (dirty) => {
      const reason = {};
      createEffect(dirty, (is) => { if (is) add(reason); else drop(reason); });
      onCleanup(() => drop(reason));
    },
    whileRunning: (work) => {
      const reason = {};
      add(reason);
      const done = () => drop(reason);
      work.then(done, done);
      return work;
    },
  };
}

export const BusyContext = createContext<Busy>();
export const useBusy = (): Busy => useContext(BusyContext);
