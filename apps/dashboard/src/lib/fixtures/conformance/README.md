# Conformance corpus of the oc.dashboard@1 contract

Walkthrough 2.5 ("Corpus"), 2.4 and V2, V15, V16. Hand-written: no generator in this repository writes this directory,
`fixtures/generate/` never lists a file here, `manifest.json` never lists one, and `clean.ts` refuses every path under
`conformance/`. Every file carries `_fixture_marker`, so none can ship. The expected outcomes are written from the
walkthrough, never computed from an implementation. The base frames in the `frames` map are verbatim copies of fixture
frames, taken once; the corpus never reads the fixtures at run time.

The TypeScript runner is `fixtures/conformance.spec.ts`. The Python host and the Rust shell run the same files and must
agree on every verdict (CI compares each runner's `verdicts.json`, see below).

## Files

| File | Holds |
|---|---|
| `parse.json` | Raw-byte cases of the strict parsing profile: `def` is null and the frame is only parsed. |
| `schema.json` | Cases that stop at the schema, the schema-valid frames they are cut from, and the `GitOid` pattern rows (V15). |
| `semantic.json` | Cases that stop at a semantic rule, with the schema and size cases that sit beside them. |
| `punycode.json` | Differential vectors of the RFC 3492 decoder that the `HostUrl` rule uses (below). Not cases: the three case files are the corpus that `verdicts.json` covers. |

A file is `{_fixture_marker, contract, file, description, frames, cases}`. `frames` maps a name to a frame (an object) that
`input_base` cases cut from. `cases` is an array of the objects below.

## A case

```json
{"id": "semantic.addr.reject.upper_case", "input_base": {"base": "sandbox-status-request", "ops": [{"op": "set", "path": "/params/sandbox_addr", "value": "Crew"}]},
 "def": "queries.schema.json#/$defs/req_sandbox_status", "limit": "request_bytes",
 "verdict": "reject", "stage": "semantic", "reason": "semantic.addr", "code": "FRAME_INVALID", "cite": "4.1 Addr"}
```

| Key | Meaning |
|---|---|
| `id` | Unique across the corpus, `^[a-z][a-z0-9_.-]*$`. Never reused for another input. |
| one input | Exactly one of the five forms below. |
| `def` | The dispatch value of `schema/index.json` that the frame is validated against (`queries.schema.json#/$defs/req_sandbox_status`), or null to stop after the parse. |
| `limit` | The key of `index.json` `limits` that caps the frame: `request_bytes`, `response_bytes` (the default) or `event_bytes`. A request `def` takes `request_bytes`. |
| `verdict` | `accept` or `reject`. |
| `stage` | Where a rejection happens: `parse`, `schema` or `semantic`. An accepted case carries the deepest stage that ran: `parse` when `def` is null, else `semantic`. |
| `reason` | The corpus class (2.5): a `parse.*` reason, `schema`, or `semantic.<rule>`. Null for an accepted case. |
| `code` | The wire code of 1.6: `FRAME_TOO_LARGE` for `parse.size`, `START_INPUTS_INVALID` for `semantic.start_input.<field>`, else `FRAME_INVALID`. Null for an accepted case. |
| `error` | `{field, reason}`, only on a `START_INPUTS_INVALID` case: the `error.field` and `error.reason` of the reply (1.3). |
| `cite` | The walkthrough place the expectation comes from. |
| `provisional` | Optional. The open owner question that the expectation rests on. A runner runs the case like any other; a change of the answer changes the case. |
| `budget_ms` | Optional. The case must finish within this time (worst-case input of a linear grammar, 2.2). |
| `op` | Required when `def` is the error response, and only then: the op of the request that the reply answers. A reply carries no op, so the runner must be told it, and a runner that is not told it refuses to check an error reply (a failure of the runner, never a pass). `START_INPUTS_INVALID` answers `command.workflow.start` only (`semantic.error_op`). |
| `note` | Optional free text. |

A runner compares `verdict`, `stage`, `reason`, `code` and `error` exactly, except for `stage: "schema"`, where only the verdict
and stage are compared (engines report different first errors). **A case has one defect**: a frame that breaks two rules after
the stage order of 2.5 has no specified reason, so the corpus holds none (the order inside the parse scan, and between
semantic rules, is a convention of the TypeScript layer: schema property order, then array order).

The pipeline is: size and parse (`parse.size`, `parse.encoding`, `parse.depth`, then the scan: `parse.syntax`,
`parse.duplicate_key`, `parse.number`, `parse.string`), the schema named by `def`, then the semantic rules of 2.4.
Envelope checks (`contract`, `minor`, digest: `CONTRACT_MISMATCH`) belong to the generated validators and have no case here yet.

## Input forms

| Form | Bytes of the frame |
|---|---|
| `input_text` | The UTF-8 encoding of the string. Write a lone surrogate or a U+0000 as a JSON escape inside the frame text (a doubled backslash), never as a character of the corpus file. |
| `input_hex` | The bytes of the lower-case hex string. Empty is the empty frame. |
| `input_parts` | The concatenation of `{text, count}` or `{hex, count}` parts, each repeated `count` times (default 1). |
| `input_base` | `{base, ops, pad_to?}`: the frame named `base` of the same file, with `ops` applied in order, serialised, then padded. |

`input_base` serialisation (so that every language writes the same bytes): compact, no whitespace; keys in the order of the
base, a member added by `set` last; strings with the minimal JSON escapes (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, any other
C0 character as lower-case `\u00xx`) and every other code point as raw UTF-8; integers only. `pad_to`, if present, appends
U+0020 until the frame has exactly that many bytes (it is an error if the frame is longer). The runner refuses a base with an
integer-like key.

`ops`, each on a JSON Pointer (RFC 6901, no `*`):

| Op | Effect |
|---|---|
| `{"op": "set", "path", "value"}` | Replace the member or the array element at `path`, or add the member if the parent object lacks it. |
| `{"op": "set", "path", "repeat": {"text", "count"}}` | The same, with the string `text` repeated `count` times. |
| `{"op": "append", "path", "value"}` | Push `value` onto the array at `path`. |
| `{"op": "delete", "path"}` | Remove the member at `path`. |

## What a runner writes

For each case, a record `{id, verdict, stage, reason, code, error?}` (the fields as in the case) into `verdicts.json`, sorted by
`id`. The CI step compares the files of the three runners.

## Not in the corpus

- The tokens `-01`, `1.5e`, `1.5e+`, `1.5.2` and `1e5.2`, and a lone surrogate followed by a syntax error in a later string:
  `serde_json` and the other two parsers report different classes (IMPLEMENTATION_NOTES, "For the Tauri lane").
- The other `pattern.<def>.<case>` rows of V15. `GitOid` carries all fourteen here, by hand; the rest follow from the generated
  validators, with the mutant tests of 2.5.
- Digest vectors and the rest of the host-side V16 rows (they need a database or the controller).

## The `HostUrl` rule, exactly (4.1, host question 8)

The walkthrough says: ASCII only, at most 2,048 characters, lower-case scheme and host, the host in IDNA A-label (punycode)
form, percent-encoded path, no userinfo, and that the host canonicalised it. Everything else below is a choice of the
TypeScript layer and is `provisional` in the cases that depend on it. The Python and Rust layers implement this algorithm,
step for step. A URL is accepted when every step holds, in this order; a failing step is `semantic.host_url`.

1. The text has 1 to 2,048 characters, each U+0021 to U+007E (so no space, control or non-ASCII character).
2. The scheme is the text before the first `:`, and is `https` or `http` (lower case only); `//` follows the colon.
3. The authority is the text after `//` up to the first `/`, `?` or `#`, or the end. The port is the text after the last `:`
   of the authority if it has one, and the host is the text before that `:` (all of the authority if there is no `:`). A `@`
   (userinfo) or `[` (IPv6 literal) is no host character, so step 5 fails on it.
4. A port is 1 to 5 decimal digits, with no leading zero, at most 65535, and not the default port of the scheme (`443` for
   `https`, `80` for `http`; the canonical form leaves it out).
5. The host is not empty, has at most 253 characters, and every label (the text between dots) is 1 to 63 characters of
   `a-z 0-9 -` whose first and last character is not `-`. A label has `--` at its third and fourth characters only if it
   starts with `xn--`.
6. If the final label is all digits, or is `0x` followed by any number of `0-9 a-f`, the whole host must be a canonical dotted
   quad: exactly four labels, each `0` or one to three digits without a leading zero, each at most 255. So `127.0.0.1` passes
   and `2130706433`, `0x7f.0.0.1`, `a.123`, `1.2.3` and `01.1.1.1` fail.
7. A label that starts with `xn--` is an A-label. Let `rest` be the text after the prefix. It is admitted only if all of these
   hold. **Every code point it admits is PVALID under RFC 5892 on Unicode 17.0**, so the rule is a subset of what IDNA2008
   allows, never a superset, and it is no implementation of IDNA2008: the code points that the RFC admits only in context (ZWJ and
   ZWNJ, the middle dot, the Greek lower numeral sign, the Hebrew geresh and gershayim, the Katakana middle dot) are all refused
   outright, a mix of digit scripts is refused (a stronger rule than the RFC's, which only keeps the Arabic-Indic digits from the
   extended ones), and the bidi rule of RFC 5893 and the script rules are not applied. That is the remaining gap: a label of mixed
   directionality that IDNA2008 would refuse can pass.
   - `rest` decodes by RFC 3492 (below) to code points, with at least one code point of U+0080 or more;
   - each decoded code point is in the table `idna_label`: the code points that RFC 5892 makes **PVALID** on Unicode 17.0, plus the
     CONTEXTO digits U+0660 to U+0669 and U+06F0 to U+06F9 (the table's derivation is below). PVALID is the RFC's own set, so it
     holds the Exceptions (F) sharp s U+00DF, final sigma U+03C2, U+06FD, U+06FE, the Tibetan tsheg U+0F0B and U+3007, and the
     Cherokee capitals U+13A0 to U+13F5 (Unicode folds the small Cherokee letters to them), and it leaves out a control (Cc), a
     format character (Cf, which holds the bidi controls and the joiners), a surrogate (Cs), an unassigned code point (Cn), a
     space, a symbol, punctuation, an upper-case letter that folds (every other one), an other-number character, every
     compatibility character that NFKC or case folding changes, the ignorable code points, the old Hangul jamo, the ignorable
     blocks, the disallowed exceptions and the code points that the RFC admits only in context. The tables are those of
     **Unicode 17.0**, and **the client reads them from the committed table** `contract/unicode17-label-tables.json`
     (`idna_label`, `mark`, `nfc_not_yes`, `ccc`, `format` and `digit_zero`), never from the runtime, so a release
     WebView on another Unicode version gives the host's answer. The Python and Rust layers either read that file or generate the
     same six tables from Unicode 17.0 data (the devbox Python 3.15, `unicodedata` 17.0, generated them; `ccc` is its
     `unicodedata.combining`; the algorithms are below); a runner whose own data is another version must not generate them.
     `semantic.spec.ts` checks the file against Node's engine over U+0000 to U+10FFFF and fails if the engine's version is not
     17.0. The file is pinned by its bytes, sha256 `8a2f6a935fbed366a90737a25eed674e87a2ed5716a9444072b01b04161692d3`: the spec
     fails if the file changes without this line, so a port can compare the digest it was written against. (It is not in
     `DIGEST`: that file digests the schema, which this data is no part of, and the hash here is the simplest pin that fails
     loudly.) **A port checks the shape of every table when it loads the file, and refuses to start on a bad one**: an even
     length for `idna_label`, `mark`, `nfc_not_yes` and `format` (pairs) and a multiple of three for `ccc`
     (triples), every range inside U+0000 to U+10FFFF with `from <= to`, ranges ascending with no overlap, no two ranges that
     touch (for `ccc`, two that touch need different classes), and every class 1 to 254; and for `digit_zero`, ascending zeros
     each at least ten above the one before and leaving room for ten digits below U+10FFFF. The TypeScript layer checks the same
     when its module loads;
   - the decimal digits (general category Nd) of the label all belong to one block of ten: `digit_zero` lists the zero of
     every block, and a digit's block is the greatest zero at or below it. A label that holds digits of two scripts, such as
     U+0661 beside ASCII `1`, is refused;
   - (the `sanitise` set of `schema/unicode-policy.json`, the default-ignorable code points and U+0640 need no test of their own:
     none of them is PVALID, so none is in `idna_label`; the default-ignorable table below is used for escapes);
   - the decoded label neither starts nor ends with `-`, and has no `-` at both its third and fourth code points (RFC 5891
     section 4.2.3.1: `xn--ab---epa` decodes to `ab--` and e-acute, `xn--xn---epa` to `xn--` and e-acute; the check is on the
     decoded label, because the A-label's own spelling never shows it);
   - the first decoded code point is not a mark (M);
   - the label is in Unicode normalisation form NFC by the quick check of UAX 15: no decoded code point is in `nfc_not_yes`, and
     no decoded code point has a nonzero combining class (`ccc`) lower than the nonzero class of the code point just before it
     (a code point of class 0 resets the class, so the order test is `previous > current > 0`). `nfc_not_yes` holds the
     code points whose NFC_Quick_Check is No (the code point changes under NFC) or Maybe (it can combine with the code point
     before it); a label that passes both tests is NFC, and one that holds marks in canonical order but none of the table's
     code points is never refused. The rule is stricter than NFC only for a label that holds a combining mark that could
     compose, even where it does not. (Two marks in decreasing class, such as U+0315 then U+0316, are not NFC and are refused.);
   - encoding the decoded code points by RFC 3492 gives `rest` again (the canonical encoding).
8. The rest of the URL is a path, then optionally `?` and a query; any `#` fails here. The path may be empty. Each character is
   one of `A-Z a-z 0-9 - . _ ~ ! $ & ' ( ) * + , ; = : @ /`, or `?` in the query only, or `%` followed by two upper-case hex
   digits. An escape of a byte below 0x80 is refused if the byte is an ASCII control (`%00` to `%1F` and `%7F`, so `%0D%0A` and
   `%00` fail, which is the fail-closed answer for an escaped line break or NUL) or is unreserved (`A-Z a-z 0-9 - . _ ~`: `%41`
   fails, because the canonical form does not escape it); `%2F`, `%3F` and the like pass. **A run of consecutive escapes of
   bytes at or above 0x80** (the percent-encoded UTF-8 of a non-ASCII path) is admitted only if it is well-formed UTF-8 (strict:
   no overlong form, surrogate, truncated sequence or byte that starts nowhere) and no code point it decodes to is in the
   `sanitise` set of `schema/unicode-policy.json`, is default-ignorable (the Unicode 17.0 `Default_Ignorable_Code_Point` property:
   U+00AD, U+034F, U+061C, U+115F-1160, U+17B4-17B5, U+180B-180F, U+200B-200F, U+202A-202E, U+2060-206F, U+3164, U+FE00-FE0F, U+FEFF,
   U+FFA0, U+FFF0-FFF8, U+1BCA0-1BCA3, U+1D173-1D17A, U+E0000-E0FFF; a table, because Python has no such property), is in the
   `format` table (general category Cf, Zl or Zp), is in the 2.2 blank list (U+00A0, U+1680, U+2000 to U+200A, U+202F, U+205F,
   U+3000: the `blank` ranges of `schema/unicode-policy.json`, apart from the ASCII ones, which a run of escapes of bytes at or
   above 0x80 cannot hold), or is the Braille blank U+2800 (which looks like a space and is in neither list). So `%C3%A9` and `%E2%82%AC` pass, and `%E2%80%AE` (U+202E), `%E2%80%8B` (U+200B), `%C2%85`
   (U+0085), `%E2%80%A8` (U+2028), `%EF%BB%BF` (U+FEFF), `%D8%80` (U+0600, Cf), `%C2%A0` (U+00A0), `%E3%80%80` (U+3000), `%E2%A0%80` (U+2800), `%80` and `%C3%28` fail. The check is on the
   decoded code points because a client that later percent-decodes the URL (a link, a copy) would show them; the URL is shown
   as ASCII and never decoded for display, so this is a second line, and it fails closed.
9. No path segment (the path split on `/`) is `.` or `..`. Dots inside a longer segment (`.a`, `a.b`, `...`) pass.

**Both `https://host` and `https://host/` are accepted.** The walkthrough does not say which form the host emits (an empty path
or `/`), and refusing one could refuse real host output, so both pass, as does `https://host?x`. The bound bytes are what the
operator sees and what the host compares, so two spellings of one endpoint cannot be mixed up by this layer. A later PRD L
decision on the canonical form tightens this rule and the corpus together.

**Loopback, private and link-local hosts are accepted** (`127.0.0.1`, `localhost`, `10.0.0.1`, `169.254.169.254`). Which
endpoints a sandbox may be granted is host policy (admission of the grant, PRD L), not a property of the URL's shape: the URL
is shown whole in monospace, never fetched or followed by the client, and the host that connects owns the guard against
connecting to a local or metadata address. The contract refuses a malformed or deceptive URL, not a sensitive one.

**The six tables**, from Unicode 17.0 data, as ranges `[from, to]` of consecutive code points over U+0000 to U+10FFFF
(a lone surrogate is a code point with category Cs): `idna_label` is the set that RFC 5892 makes PVALID, plus the CONTEXTO digits
(below); `mark` is those with category Mn, Mc or Me; `nfc_not_yes` is built in three steps. (1) {c: NFC(c) != c}. (2) The Maybe set: every code point that is a later element of the
NFD form of some code point c with NFC(c) = c (so U+0301, U+093C, the Hangul vowel and trailing jamo, and the like). (3) The
closure: add every c with NFC(c) = c whose NFD form has more than one code point and starts with a code point already in the set,
and repeat until nothing changes. Step 3 matters because such a composite can itself combine with the code point before it
(`U+1138B U+113C5` is not NFC, and U+113C5 begins with U+113C2, which is a later element, so it is in the set). On Unicode 17.0 it adds
exactly U+113C5, U+113C7, U+113C8, U+16121 to U+16128 and U+16D68 (Tulu-Tigalari, Gurung Khema and Kirat Rai), 12 code points.
**The result is our own derivation, not a copy of Unicode's published `NFC_Quick_Check=Maybe` list**: it is meant as a
superset, so that a difference could only make the check stricter (fail closed), and the committed table governs wherever the
two differ. `semantic.spec.ts` checks the closure property directly (every NFC-stable code point whose decomposition starts
with a member is a member) and brute-forces the pairs that can combine against `normalize('NFC')`. `ccc` is the list of triples `[from, to, class]` for the code points
whose canonical combining class is not 0 (Python `unicodedata.combining`), consecutive code points of one class merged.
`idna_label` is derived by the algorithm of RFC 5892 section 3 on Unicode 17.0, in this order: the Exceptions (F) U+00DF, U+03C2,
U+06FD, U+06FE, U+0F0B and U+3007 are PVALID; the Exceptions (M, CONTEXTO) U+00B7, U+0375, U+05F3, U+05F4, U+30FB and the digits
U+0660 to U+0669 and U+06F0 to U+06F9, and the Exceptions (D) U+0640, U+07FA, U+302E, U+302F, U+3031 to U+3035 and U+303B, are not
PVALID; an unassigned code point (Cn) is not; a-z, 0-9 and the hyphen (LDH) are; the join controls U+200C and U+200D (CONTEXTJ)
are not; otherwise a code point is not PVALID if it is Unstable (`NFKC(casefold(NFKC(c))) != c`, with Unicode's full case folding,
Python `str.casefold`), default-ignorable, White_Space, a noncharacter, in the blocks U+20D0 to U+20FF, U+1D100 to U+1D1FF or
U+1D200 to U+1D24F, or an old Hangul jamo (U+1100 to U+115F and U+A960 to U+A97C for L, U+1160 to U+11A7 and U+D7B0 to U+D7C6 for V,
U+11A8 to U+11FF and U+D7CB to U+D7FB for T); and it is PVALID only if its category is Ll, Lu, Lo, Nd, Lm, Mn or Mc. The table is
that PVALID set plus the CONTEXTO digits U+0660 to U+0669 and U+06F0 to U+06F9 (the rule on digit blocks, above, keeps their scripts
apart). The Node spec cannot compute `casefold`, so it checks `idna_label` from one side: every member is assigned, of a letter or
digit category (or an Exception (F) or the hyphen), stable under NFKC and under lower-casing (the Cherokee capitals excepted: Unicode
folds the small Cherokee letters to them), not ignorable, not in the ignorable blocks or the old Hangul jamo, and not a disallowed or
contextual exception; it also pins the size of the table and names members and non-members. A port generates it from the same data
(the reviewer regenerated it independently). `format` is the set with general category Cf, Zl or Zp. `digit_zero` is the ascending list of the code points with category Nd and decimal digit value 0; each starts a block of
ten consecutive Nd code points of values 0 to 9, and the blocks cover exactly Nd (the spec checks both against the engine).

**RFC 3492 decoding** of `rest` (lower-case ASCII `a-z 0-9 -` already): the last `-` splits it into a basic part (copied as
code points) and the deltas after it; if the last `-` is the first character (or there is none) the basic part is empty and
the deltas start at index 0, so a leading hyphen reads `-` as a digit and fails. Digit values are `a`-`z` 0-25 and `0`-`9`
26-35 (nothing else is a digit). The parameters are base 36, tmin 1, tmax 26, skew 38, damp 700, initial bias 72, initial n 128.
The adapt step halves a delta by integer division (floor), never by a 32-bit shift: a delta can pass 2^31 (a label of 2,000 ASCII
characters followed by U+0080, U+10FFFE and U+10FFFF has one), and the shift reads it as negative.
Decoding fails if the text holds a code point above U+007F, if a number runs out of digits, if the running value `i` exceeds 2^32 (checked the moment a digit is added, the last digit of a number included; Python's codec has no bound and would go on), or if `n` passes U+10FFFF or lands on a
surrogate (U+D800 to U+DFFF; Python's codec accepts a surrogate, this contract refuses it). The codec is a bijection on what it
accepts, so step 7's re-encoding only guards two implementations against disagreeing on a string that one of them decodes.

`punycode.json` holds 1,200 vectors (`encoded`, `decoded` code points) and 400 `invalid` texts, generated once from Python 3's
`punycode` codec and committed; it is never regenerated. It includes six vectors that separate damp 700 from 699 (`yynwq`,
`pezox`, `vnss0-3opz1x`, `6yj00ylp1vh7py`, `vc38fllj36kbeibd`, `syjvja3ypgubk00u7a`: the encoder and the decoder share one
adapt function, so a wrong constant passes any round trip) and a random set of 1,000 that reaches the other constants. It leaves out the texts on which Python and this contract differ on
purpose: a leading hyphen, and a surrogate. Each runner decodes every vector to its code points, encodes them back to the
same text, and refuses every `invalid` text.

## Pending for the foundation lane

`semantic.error_op` cases carry the client behaviour in their `note`. A `START_INPUTS_INVALID` reply to anything but a start
request is a host fault, not a refused form: the client treats it like any `FRAME_INVALID` (F3), so the view blanks and no
control stays enabled. It must not take it for the refusal of F21, which keeps the view and its controls. No client code
exists yet; the corpus pins only the frame that the decoder must refuse.
