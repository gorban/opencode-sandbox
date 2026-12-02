// A copy of Ajv 8.20.0's `ajv/dist/runtime/ucs2length` (MIT, https://github.com/ajv-validator/ajv), which is the function Ajv's
// standalone output requires for every `maxLength` and `minLength`. It counts code points, not UTF-16 units: a surrogate pair is
// one, a lone surrogate is one, the same as Python's `len(str)` and Rust's `chars().count()` (WALKTHROUGH 2.2). It is vendored
// so that the generated validators import this file and nothing from the Ajv package (2.3). `ucs2length.spec.ts` compares it with
// the package's own function.
//
// Hand-written, not generated: nothing writes this file, and the harness copy-back does not list it. It sits beside generated/, not in
// it, so that generated/ is only generator output and this file is under the coverage gate.
export default function ucs2length(str: string): number {
  // String iteration is by code point: a high surrogate followed by a low one is one step, and any other surrogate (a lone high one, a lone
  // low one, a low one before a high one) is a step of its own. That is the count of Ajv's loop over UTF-16 units, which skips a low
  // surrogate only when it directly follows a high one.
  const points = str[Symbol.iterator]();
  let length = 0;
  while (!points.next().done) length++;
  return length;
}
