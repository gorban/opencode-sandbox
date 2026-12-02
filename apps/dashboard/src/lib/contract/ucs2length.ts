// A copy of Ajv 8.20.0's `ajv/dist/runtime/ucs2length` (MIT, https://github.com/ajv-validator/ajv), which is the function Ajv's
// standalone output requires for every `maxLength` and `minLength`. It counts code points, not UTF-16 units: a surrogate pair is
// one, a lone surrogate is one, the same as Python's `len(str)` and Rust's `chars().count()` (WALKTHROUGH 2.2). It is vendored
// so that the generated validators import this file and nothing from the Ajv package (2.3). `ucs2length.spec.ts` compares it with
// the package's own function.
//
// Hand-written, not generated: nothing writes this file, and the harness copy-back does not list it. It sits beside generated/, not in
// it, so that generated/ is only generator output and this file is under the coverage gate.
export default function ucs2length(str: string): number {
  const len = str.length;
  let length = 0;
  let pos = 0;
  let value: number;
  while (pos < len) {
    length++;
    value = str.charCodeAt(pos++);
    if (value >= 0xd800 && value <= 0xdbff && pos < len) {
      // high surrogate, and there is a next character
      value = str.charCodeAt(pos);
      if ((value & 0xfc00) === 0xdc00) pos++; // low surrogate
    }
  }
  return length;
}
