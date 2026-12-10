import csv, sys, collections
rd = sys.argv[1]; base = sys.argv[2] if len(sys.argv) > 2 else 'K'
R = list(csv.DictReader(open(f'/workspace/perf/port2/{rd}/ratios.csv')))
S = list(csv.DictReader(open(f'/workspace/perf/port2/{rd}/secondary.csv')))
sec = {(r['case'], r['workers'], r['arm']): r for r in S}
arms = []
for r in R:
    if r['arm'] not in arms: arms.append(r['arm'])
cells = collections.OrderedDict()
for r in R:
    if r['base'] != base: continue
    cells.setdefault((r['case'], r['workers']), {})[r['arm']] = r
def f(x):
    try: return float(x)
    except: return None
def rel(a, b):
    a, b = f(a), f(b)
    if a is None or b is None or b == 0: return '  -  '
    return f'{a/b:5.2f}'
print(f'{rd}: primary ratio vs {base} (* = clears floor; f=faster s=slower) | p99 ratio | cpu/op ratio | vol switches/op ratio')
print('case w floor | ' + ' | '.join(a for a in arms if a not in (base,'K2')))
for (c, w), d in cells.items():
    b = sec.get((c, w, base), {})
    fl = next(iter(d.values()))['floor_pct']
    parts = []
    for a in arms:
        if a in (base, 'K2') or a not in d: continue
        r = d[a]; s = sec.get((c, w, a), {})
        v = r['verdict']; mark = 'f' if v == 'faster' else ('s' if v == 'slower' else ' ')
        parts.append(f"{a}:{float(r['ratio']):.3f}{mark} p99 {rel(s.get('p99_ns'), b.get('p99_ns'))} cpu {rel(s.get('cpu_ns_per_op'), b.get('cpu_ns_per_op'))} vsw {rel(s.get('voluntary_switches_per_op'), b.get('voluntary_switches_per_op'))}")
    print(f"{c} {w} {float(fl):.1f}% | " + ' | '.join(parts))
