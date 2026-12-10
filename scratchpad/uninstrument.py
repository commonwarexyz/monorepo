#!/usr/bin/env python3
"""Undo R8's instrument.py on a copied source tree: usage uninstrument.py <instrument.py> <arm> <root>
where <root>/<arm>/src is the instrumented tree (modified in place)."""
import sys, re, shutil
from pathlib import Path
instr, arm, root = sys.argv[1], sys.argv[2], Path(sys.argv[3])
src = Path(instr).read_text()
src = src.replace('HERE = Path(__file__).resolve().parent', 'HERE = ROOT')
src = src.replace('ARM = sys.argv[1]', 'ARM = ARM_NAME')
src = src.replace('def edit(path, *pairs):', 'def _unused_edit(path, *pairs):')
log = []
def edit(path, *pairs):
    log.append((path, pairs))
class FakeShutil:
    @staticmethod
    def copyfile(a, b):
        log.append((Path(b), 'COPY'))
g = {'ROOT': root, 'ARM_NAME': arm, '__name__': 'x', 'edit': edit}
code = src.replace('import shutil\n', '')
g['shutil'] = FakeShutil
# make our edit win over the renamed definition
exec(compile(code, instr, 'exec'), g)
for path, pairs in reversed(log):
    if pairs == 'COPY':
        Path(path).unlink()
        print('removed', path)
        continue
    text = Path(path).read_text()
    for original, replacement in reversed(pairs):
        assert text.count(replacement) == 1, (path, replacement[:60], text.count(replacement))
        text = text.replace(replacement, original, 1)
    Path(path).write_text(text)
    print('reverted', path, len(pairs))
