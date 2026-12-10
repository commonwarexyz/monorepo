import sys, os, re
sys.argv = [sys.argv[0]] + sys.argv[1:]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reflow
root = sys.argv[1]
mainroot = sys.argv[2] if len(sys.argv) > 2 else None
seen = reflow.main_paragraphs(mainroot) if mainroot else None
tot = filled = 0
slacks = []
for d, _, fs in os.walk(os.path.join(root, 'runtime/src')):
    for f in fs:
        p = os.path.join(d, f)
        rel = os.path.relpath(p, root)
        if not f.endswith('.rs') or not rel.startswith(reflow.SCOPE) or rel.endswith(reflow.WIDE):
            continue
        lines = open(p).read().split('\n')
        for u in reflow.parse(lines):
            _, s, e, indent, marker, item, cont, texts, blk = u
            key = tuple(t.strip() for t in texts)
            if seen is not None and key in seen:
                continue
            for k in range(s, e):
                nxt = reflow.TOKEN.findall(lines[k + 1].strip().split(' ', 1)[1] if ' ' in lines[k+1].strip() else '')
                w = nxt[0] if nxt else ''
                if not w:
                    continue
                tot += 1
                slack = 80 - len(lines[k]) - 1 - len(w)
                if slack < 0:
                    filled += 1
                else:
                    slacks.append(slack)
print(f'lines={tot} filled={filled} ({100*filled/max(tot,1):.1f}%) underfilled={len(slacks)} median slack={sorted(slacks)[len(slacks)//2] if slacks else 0}')
