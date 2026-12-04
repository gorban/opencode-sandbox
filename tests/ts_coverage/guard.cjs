'use strict';

const fs = require('node:fs');
const { createHash } = require('node:crypto');
const path = require('node:path').posix;

const root = '/work/repo/';
const generator = root + 'apps/dashboard/src/lib/fixtures/generate';
const modulePart = /^[A-Za-z0-9_+-][A-Za-z0-9_.+-]*$/;
const plainPart = (part) => modulePart.exec(part)?.[0] === part;

function forbidden(file) {
  return /\.spec(?:\.|$)/i.test(path.basename(file)) || file === generator || file.startsWith(generator + '/');
}

function supportedSpecifier(name, relative) {
  const parts = name.split('/');
  if (relative) {
    return plainPart(parts.at(-1)) && parts.every((part) => part === '.' || part === '..' || plainPart(part));
  }
  if (name.startsWith('node:')) parts[0] = parts[0].slice(5);
  else if (name.startsWith('@')) {
    if (parts.length < 2) return false;
    parts[0] = parts[0].slice(1);
  }
  return parts.every(plainPart);
}

function checkSpecifier(file, name, resolve) {
  const relative = name.startsWith('./') || name.startsWith('../');
  // Keep one spelling for each path segment before any loader can reinterpret the name.
  if (!supportedSpecifier(name, relative)) throw Error('Unsupported or ambiguous TypeScript module reference');
  if (name.startsWith('node:')) return;
  const normalized = relative ? path.resolve(path.dirname(file), name) : name;
  if (forbidden(normalized)) throw Error('Measured TypeScript imports a test or excluded generator');
  const resolved = resolve(name, file);
  if (resolved && forbidden(path.normalize(resolved))) {
    throw Error('Measured TypeScript imports a test or excluded generator');
  }
}

function checkImports(ts, file, source, resolve) {
  const unit = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  if (unit.parseDiagnostics.length) throw Error('Measured TypeScript has syntax errors');

  function check(value) {
    if (!value || !ts.isStringLiteralLike(value)) throw Error('Dynamic module reference in measured TypeScript');
    checkSpecifier(file, value.text, resolve);
  }

  function visit(node) {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) {
      check(node.moduleSpecifier);
    } else if (ts.isExternalModuleReference(node)) {
      check(node.expression);
    } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument)) {
      check(node.argument.literal);
    } else if (ts.isMetaProperty(node) && node.keywordToken === ts.SyntaxKind.ImportKeyword) {
      // The harness uses the source URL. Other import.meta forms may be loader macros.
      const access = node.parent;
      if (!ts.isPropertyAccessExpression(access) || access.name.text !== 'url') {
        throw Error('Only import.meta.url is supported in measured TypeScript');
      }
    } else if (ts.isCallExpression(node)) {
      const callee = ts.skipOuterExpressions(node.expression);
      if (callee.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(callee) && callee.text === 'require')) {
        check(node.arguments[0]);
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(unit);
}

function main() {
  const ts = require('/work/node_modules/typescript');
  const inventory = JSON.parse(fs.readFileSync('/inputs/measured.json', 'utf8'));
  const config = JSON.parse(fs.readFileSync('/work/tsconfig.json', 'utf8'));
  const compiler = ts.convertCompilerOptionsFromJson(config.compilerOptions, '/work');
  if (compiler.errors.length) throw Error('Unusable reviewed TypeScript compiler settings');
  const resolve = (name, file) => ts.resolveModuleName(name, file, compiler.options, ts.sys)
    .resolvedModule?.resolvedFileName;

  for (const [name, digest] of Object.entries(inventory)) {
    const file = root + name;
    const data = fs.readFileSync(file);
    if (createHash('sha256').update(data).digest('hex') !== digest) throw Error('Measured TypeScript identity changed');
    checkImports(ts, file, new TextDecoder('utf-8', { fatal: true }).decode(data), resolve);
  }
}

module.exports = { checkSpecifier, checkImports };
if (require.main === module) main();
