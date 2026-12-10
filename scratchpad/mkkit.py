#!/usr/bin/env python3
"""Assemble the x86 rerun kit with the exclusion rules from the owner's request.
usage: mkkit.py <kit_dir> [--dry]"""
import os, sys, shutil
from pathlib import Path

KIT = Path(sys.argv[1]); DRY = '--dry' in sys.argv
LIMIT = 50 * 1024 * 1024
MANIFEST_OK = lambda n: (n.startswith('archive-') and n.endswith('.txt')) or n.endswith('-sha256.txt') or n in ('environment.txt', 'build.log', 'micro.list')
included, excluded = [], []

def is_elf(p):
    try:
        with open(p, 'rb') as f:
            return f.read(4) == b'\x7fELF'
    except OSError:
        return False

def is_repo_copy(d):
    return (d / 'Cargo.lock').is_file() and (d / 'runtime').is_dir() and (d / 'codec').is_dir()

def dsize(d):
    t = 0
    for r, _, fs in os.walk(d):
        for f in fs:
            try: t += os.lstat(os.path.join(r, f)).st_size
            except OSError: pass
    return t

def copy_tree(src, dst, build_manifest=False):
    src, dst = Path(src), Path(dst)
    if src.is_file():
        copy_file(src, dst); return
    for root, dirs, files in os.walk(src):
        root = Path(root)
        keep = []
        for d in dirs:
            p = root / d
            if p.is_symlink() and p.is_dir():
                copy_tree(p.resolve(), dst / p.relative_to(src))
                continue
            if d in ('target', 'bin', '__pycache__') or d.startswith('target-'):
                excluded.append((p, dsize(p), f'{d}/ directory'))
            elif is_repo_copy(p):
                excluded.append((p, dsize(p), 'full monorepo source copy (R8 trace trees: arm commit + R8/trace/instrument.py; Mythos v/*: base 4b4a74e807 + its patches)'))
            elif root.name == 'build' and (p / 'archive-sha.txt').is_file():
                # per-arm build dir: text manifests only
                for f in sorted(os.listdir(p)):
                    q = p / f
                    if q.is_file() and MANIFEST_OK(f):
                        copy_file(q, dst / q.relative_to(src))
                    else:
                        excluded.append((q, dsize(q) if q.is_dir() else q.stat().st_size, 'build dir: not a text manifest'))
            else:
                keep.append(d)
        dirs[:] = keep
        for f in files:
            p = root / f
            copy_file(p, dst / p.relative_to(src))

def copy_file(p, q):
    if p.is_symlink():
        p = p.resolve()
    st = p.stat()
    if st.st_size > LIMIT:
        excluded.append((p, st.st_size, 'file over 50 MB')); return
    if is_elf(p):
        excluded.append((p, st.st_size, 'executable (ELF)')); return
    if p.name.endswith(('.pyc', '.lock')) and p.name == 'pair.lock':
        excluded.append((p, st.st_size, 'lock file')); return
    included.append((p, q, st.st_size))
    if not DRY:
        q.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, q)

P = Path('/workspace/perf'); SP = Path('/home/dale/.dale/scratchpad/6da2e0c3-260a-4740-a6d0-a0d360486acb')
for item in ('micro', 'pressure'):
    copy_tree(P / item, KIT / 'perf' / item)
for f in ('measure.py', 'analyze.py', 'build-arm.sh', 'run-pair.sh', 'install-harness.py', 'perf_counts.py', 'REPRODUCE.md', 'REPORT.md', 'profile-regressions.py'):
    copy_tree(P / f, KIT / 'perf' / f)
copy_tree(P / 'diagnostics', KIT / 'perf' / 'diagnostics')
copy_tree(P / 'opt2' / 'CONVENTIONS.md', KIT / 'perf' / 'opt2' / 'CONVENTIONS.md')
# port2: scripts and top-level files, rounds, build manifests
port2 = P / 'port2'
for e in sorted(port2.iterdir()):
    if e.name in ('retired-pre-loom-fix',):
        continue
    copy_tree(e, KIT / 'perf' / 'port2' / e.name)
copy_tree(port2 / 'retired-pre-loom-fix', KIT / 'perf' / 'port2' / 'retired-pre-loom-fix')
copy_tree(Path('/workspace/review/port2'), KIT / 'review' / 'port2')
for f in ('camp.py', 'JOURNAL.md', 'parkfix.py', 'uninstrument.py', 'mkkit.py', 'widthstats.py', 'fillstats.py'):
    if (SP / f).exists():
        copy_tree(SP / f, KIT / 'scratchpad' / f)

tot = sum(s for _, _, s in included)
print(f'included {len(included)} files, {tot/1e6:.1f} MB')
ex = sum(s for _, s, _ in excluded)
print(f'excluded {len(excluded)} items, {ex/1e9:.2f} GB')
if not DRY:
    with open(KIT / 'EXCLUDED.md', 'w') as f:
        f.write('# Left out of the kit\n\nRules: executables (ELF), bin/ and target/ directories, files over 50 MB, full monorepo source copies (reproducible from the arm commits), and non-manifest files in per-arm build directories.\n\n| Path | Size | Reason |\n| --- | ---: | --- |\n')
        for p, s, why in sorted(excluded, key=lambda x: str(x[0])):
            f.write(f'| {p} | {s/1e6:.1f} MB | {why} |\n')
big = sorted(included, key=lambda x: -x[2])[:12]
for p, q, s in big:
    print(f'{s/1e6:8.1f} MB {p}')
