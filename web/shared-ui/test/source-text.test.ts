import { describe, expect, it } from 'vitest';
import { countLines, diffLines, fromEditor, lineRange, toEditor } from '../src/access/source-text';

const show = (a: string, b: string) => diffLines(a, b).map((g) => [g.title, ...g.lines.map((l) => (l.kind === 'add' ? '+' : '-') + l.mark)]);

describe('changed lines', () => {
  it('are none for the same text', () => expect(diffLines('a\nb', 'a\nb')).toEqual([]));
  it('are grouped, and named by where they are', () => {
    expect(show('a\nb\nc\nd\ne', 'a\nB\nc\ne\nf\ng')).toEqual([
      ['Line 2', '-b', '+B'], ['Removed line 4', '-d'], ['Lines 5 to 6', '+f', '+g'],
    ]);
  });
  it('are only the new ones when a line is put between equal ones', () => {
    expect(show('{\n}\n{\n}', '{\n}\n{\nx\n}')).toEqual([['Line 4', '+x']]);
  });
  it('count a replaced line once', () => expect(countLines(diffLines('a\nb\nc', 'a\nB\nc\nd'))).toBe(2));
  it('are shown as replaced when there are very many', () => {
    const many = (x: string) => Array.from({ length: 2000 }, (_, i) => `${x}${i}`).join('\n');
    expect(diffLines(many('a'), many('b'))[0]!.lines).toHaveLength(4000);
  });
});

describe('the text box', () => {
  it('gives the text back as it was, and keeps its line endings', () => {
    const mixed = 'a\r\nb\nc';
    expect(fromEditor(toEditor(mixed), mixed)).toBe(mixed);
    expect(fromEditor('a\nx', 'a\r\nb')).toBe('a\r\nx');
    expect(fromEditor('a\nx', 'a\nb')).toBe('a\nx');
  });
  it('finds a line', () => {
    expect(lineRange('ab\ncd\nef', 2)).toEqual([3, 5]);
    expect(lineRange('ab\ncd\nef', 3)).toEqual([6, 8]);
  });
});
