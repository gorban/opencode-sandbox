'use strict';

const fs = require('node:fs');
const { createHash } = require('node:crypto');
const path = require('node:path').posix;
const ts = require('/work/node_modules/typescript');

const root = '/work/repo/';
const generator = root + 'apps/dashboard/src/lib/fixtures/generate';
const inventory = JSON.parse(fs.readFileSync('/inputs/measured.json', 'utf8'));
const config = JSON.parse(fs.readFileSync('/work/tsconfig.json', 'utf8'));
const compiler = ts.convertCompilerOptionsFromJson(config.compilerOptions, '/work');
if (compiler.errors.length) throw Error('Unusable reviewed TypeScript compiler settings');

function forbidden(file) {
  return /\.spec(?:\.ts)?$/.test(file) || file === generator || file.startsWith(generator + '/');
}

function checkSpecifier(file, value) {
  if (!value || !ts.isStringLiteralLike(value)) throw Error('Dynamic module reference in measured TypeScript');
  const name = value.text;
  const normalized = name.startsWith('.') ? path.resolve(path.dirname(file), name) : path.normalize(name);
  const result = ts.resolveModuleName(name, file, compiler.options, ts.sys).resolvedModule;
  if (forbidden(normalized) || (result && forbidden(result.resolvedFileName))) {
    throw Error('Measured TypeScript imports a test or excluded generator');
  }
}

for (const [name, digest] of Object.entries(inventory)) {
  const file = root + name;
  const data = fs.readFileSync(file);
  if (createHash('sha256').update(data).digest('hex') !== digest) throw Error('Measured TypeScript identity changed');
  const unit = ts.createSourceFile(file, new TextDecoder('utf-8', { fatal: true }).decode(data),
    ts.ScriptTarget.Latest, false, ts.ScriptKind.TS);
  if (unit.parseDiagnostics.length) throw Error('Measured TypeScript has syntax errors');

  function visit(node) {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) {
      checkSpecifier(file, node.moduleSpecifier);
    } else if (ts.isExternalModuleReference(node)) {
      checkSpecifier(file, node.expression);
    } else if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument)) {
      checkSpecifier(file, node.argument.literal);
    } else if (ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword
      || (ts.isIdentifier(node.expression) && node.expression.text === 'require'))) {
      checkSpecifier(file, node.arguments[0]);
    }
    ts.forEachChild(node, visit);
  }
  visit(unit);
}
