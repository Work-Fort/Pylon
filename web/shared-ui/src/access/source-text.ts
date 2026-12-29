// SPDX-License-Identifier: Apache-2.0
/** The policy as its HuJSON text: what changed in it, line by line. Pure, and never parsed: the service does that. */
import type { DiffGroup, DiffLine } from './model';

/** A text box has only `\n`. */
export const toEditor = (source: string) => source.replace(/\r\n?/g, '\n');
/** What was typed, with the line endings of the text it started from, which stays as it was when nothing changed. */
export function fromEditor(value: string, original: string): string {
  if (value === toEditor(original)) return original;
  return original.includes('\r\n') ? value.replace(/\n/g, '\r\n') : value;
}

/** Where a 1-based line starts and ends in `text`, without its line break. */
export function lineRange(text: string, line: number): [start: number, end: number] {
  let start = 0;
  for (let n = 1; n < line; n++) {
    const at = text.indexOf('\n', start);
    if (at < 0) break;
    start = at + 1;
  }
  const end = text.indexOf('\n', start);
  return [start, end < 0 ? text.length : end];
}

/** Above this many pairs of lines, a changed part counts as replaced as a whole, so that typing stays quick. */
const MOST_PAIRS = 2_000_000;
const span = (from: number, count: number) => (count === 1 ? `ine ${from + 1}` : `ines ${from + 1} to ${from + count}`);

/** A line that was replaced has two lines in the difference, and counts once. */
export const countLines = (groups: DiffGroup[]) => groups.reduce((n, g) => {
  const added = g.lines.filter((l) => l.kind === 'add').length;
  return n + Math.max(added, g.lines.length - added);
}, 0);

/** One group for each run of changed lines. */
export function diffLines(before: string, after: string): DiffGroup[] {
  if (before === after) return [];
  const [a, b] = [before.split('\n'), after.split('\n')];
  let head = 0;
  while (head < a.length && head < b.length && a[head] === b[head]) head++;
  let [aEnd, bEnd] = [a.length, b.length];
  while (aEnd > head && bEnd > head && a[aEnd - 1] === b[bEnd - 1]) { aEnd--; bEnd--; }

  const groups: DiffGroup[] = [];
  const put = (aFrom: number, aTo: number, bFrom: number, bTo: number) => {
    const line = (kind: DiffLine['kind']) => (text: string): DiffLine => ({ kind, text: '', mark: text || ' ' });
    groups.push({
      title: bTo > bFrom ? `L${span(bFrom, bTo - bFrom)}` : `Removed l${span(aFrom, aTo - aFrom)}`,
      lines: [...a.slice(aFrom, aTo).map(line('del')), ...b.slice(bFrom, bTo).map(line('add'))],
    });
  };
  const [n, m] = [aEnd - head, bEnd - head];
  if (n * m > MOST_PAIRS) { put(head, aEnd, head, bEnd); return groups; }

  // common[i][j]: the longest common part of what follows line i of `a` and line j of `b`.
  const wide = m + 1;
  const common = new Uint32Array((n + 1) * wide);
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      common[i * wide + j] = a[head + i] === b[head + j]
        ? common[(i + 1) * wide + j + 1]! + 1
        : Math.max(common[(i + 1) * wide + j]!, common[i * wide + j + 1]!);
    }
  }
  let [i, j] = [0, 0];
  while (i < n || j < m) {
    const [fromI, fromJ] = [i, j];
    while ((i < n || j < m) && !(i < n && j < m && a[head + i] === b[head + j])) {
      if (j >= m || (i < n && common[(i + 1) * wide + j]! >= common[i * wide + j + 1]!)) i++; else j++;
    }
    if (i > fromI || j > fromJ) put(head + fromI, head + i, head + fromJ, head + j);
    while (i < n && j < m && a[head + i] === b[head + j]) { i++; j++; }
  }
  return groups;
}
