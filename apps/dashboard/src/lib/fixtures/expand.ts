/**
 * A catalogue string that is too long to write out: `{unit, count}` repeats a unit, and an optional
 * `suffix` follows it (G7, H15, H16, H22 and the auth rejects).
 */
export function expandText(spec: { unit: string; count: number; suffix?: string }): string {
  return spec.unit.repeat(spec.count) + (spec.suffix ?? '');
}
