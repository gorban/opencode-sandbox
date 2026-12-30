"""Check static imports in the provider contract and its package initializer."""

import ast
import os
import stat
import sys


INITIALIZER = '__init__.py'
GUIDE = 'See “Host and remote execution” in docs/architecture.md.'
SOURCE_LIMIT = 2_000_000


def read_source(name):
    folder = os.open('oc_providers', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        descriptor = os.open(name, flags, dir_fd=folder)
        with os.fdopen(descriptor, 'rb') as stream:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise ValueError
            data = stream.read(SOURCE_LIMIT + 1)
            if len(data) > SOURCE_LIMIT:
                raise ValueError
            return data
    finally:
        os.close(folder)


def standard_module(name):
    return name.partition('.')[0] in sys.stdlib_module_names


def allowed(node, name):
    if isinstance(node, ast.Import):
        return all(standard_module(alias.name) for alias in node.names)
    if any(alias.name == '*' for alias in node.names):
        return False
    if node.level:
        return name == INITIALIZER and node.level == 1 and node.module == 'contracts'
    return standard_module(node.module)


def check(name):
    path = f'oc_providers/{name}'
    try:
        tree = ast.parse(read_source(name), filename=path)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)) and not allowed(node, name):
                hint = ' or named imports from .contracts' if name == INITIALIZER else ''
                print(f'{path}:{node.lineno}: contract-import: Use explicit standard library imports{hint}. '
                      f'Move implementation dependencies to the adapter or caller. {GUIDE}', file=sys.stderr)
                return False
    except (OSError, SyntaxError, ValueError, RecursionError, MemoryError) as error:
        line = getattr(error, 'lineno', None) or 1
        print(f'{path}:{line}: contract-source: Restore a readable Python file within '
              f'{SOURCE_LIMIT} bytes and simplify deeply nested expressions. {GUIDE}', file=sys.stderr)
        return False
    return True


if __name__ == '__main__':
    raise SystemExit(0 if check('contracts.py') and check(INITIALIZER) else 1)
