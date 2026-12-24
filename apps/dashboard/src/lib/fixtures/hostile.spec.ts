import { expect, it } from 'vitest';
import { hostileStrings } from './hostile';
import { readFixture } from './load';

const textOf = (id: string) => hostileStrings.find((row) => row.id === id)?.text;

it('has every row of the catalogue that is a string', () => {
  const rows = readFixture('hostile/strings.json')['strings'] as { id: string }[];
  expect(hostileStrings.map(({ id }) => id)).toEqual(rows.map(({ id }) => id).filter((id) => id !== 'H23'));
});

it('keeps H17 as half a character', () => {
  expect(textOf('H17')).toBe('\ud800');
  expect(textOf('H17')).toHaveLength(1);
  expect(textOf('H17')).not.toBe('\ufffd');
});

it('writes out the long strings', () => {
  expect(textOf('H15')).toHaveLength(129);
  expect([...textOf('H16')!]).toHaveLength(121);
  expect(textOf('G16.title.201')).toBe(`${'\u00e9'.repeat(100)}a`);
});

it('keeps what the host sends instead', () => {
  expect(hostileStrings.find(({ id }) => id === 'H03')?.emitted?.single_line).toBe('\ufffdtxt.exe');
});
