import os, re, sys, collections
root = sys.argv[1]
CM = re.compile(r'^(\s*)(//[/!]?) ?(.*)$')
for d, _, fs in os.walk(root):
    for f in sorted(fs):
        p = os.path.join(d, f)
        if not p.endswith('.rs'):
            continue
        over = []
        for i, l in enumerate(open(p), 1):
            l = l.rstrip('\n')
            m = CM.match(l)
            if m and len(l) > 80:
                over.append((len(l), len(m.group(1)), i))
        if over:
            ind = collections.Counter(x[1] for x in over)
            print(f"{p}: {len(over)} lines >80; indent counts {dict(sorted(ind.items()))}; sample lines {[x[2] for x in over[:6]]}")
