
import re
p='/workspace/rebuild/arms/runtime/src/iouring/sched/pool.rs'
s=open(p).read()
blocks=list(re.finditer(r'<<<<<<< HEAD\n(.*?)=======\n(.*?)>>>>>>> [^\n]*\n', s, re.S))
assert len(blocks)==1
h=blocks[0].group(1)
old="//! mirror is nonzero, and an empty global take falls back to the local queue. A\n//! global take appends"
assert h.count(old)==1
h=h.replace(old,"//! mirror is nonzero, and an empty global take falls back to the local queue. A\n//! busy worker can aim for a larger share, since while it stays busy, what it\n//! leaves waits for its next check unless another worker takes it. A\n//! global take appends")
s=s[:blocks[0].start()]+h+s[blocks[0].end():]
open(p,'w').write(s)
