'use strict';

const fs = require('node:fs');
const { createHash } = require('node:crypto');
const path = require('node:path').posix;

const root = '/work/repo/';
const generator = root + 'apps/dashboard/src/lib/fixtures/generate';
const scheme = /^[A-Za-z][A-Za-z0-9+.-]*:/;

function forbidden(file) {
  return /\.spec(?:\.[cm]?[jt]s)?$/.test(file) || file === generator || file.startsWith(generator + '/');
}

function checkSpecifier(file, name, resolve) {
  if (/[?#]/.test(name) || (scheme.test(name) && !name.startsWith('node:'))) {
    throw Error('Query, fragment or URL in measured TypeScript module reference');
  }
  if (name.startsWith('node:')) return;
  const normalized = name.startsWith('.') || path.isAbsolute(name)
    ? path.resolve(path.dirname(file), name) : path.normalize(name);
  if (forbidden(normalized)) throw Error('Measured TypeScript imports a test or excluded generator');
  const resolved = resolve(name, file);
  if (resolved && forbidden(path.normalize(resolved))) {
    throw Error('Measured TypeScript imports a test or excluded generator');
  }
}

function checkImports(ts, file, source, resolve) {
  const unit = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS);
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
    } else if (ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword
      || (ts.isIdentifier(node.expression) && node.expression.text === 'require'))) {
      check(node.arguments[0]);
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
