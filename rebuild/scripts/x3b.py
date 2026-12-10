
import sys
p='/workspace/rebuild/arms/runtime/src/iouring/sched/idle.rs'
s=open(p).read()
def sub(old,new,count=1):
    global s
    n=s.count(old)
    if n!=count: sys.exit(f"expected {count} got {n} for {old[:90]!r}")
    s=s.replace(old,new)
sub('pool::{BUSY_SHARE, Pool, tests::pool},','pool::{Pool, tests::pool},')
sub('pool.take(&mut ready, BUSY_SHARE)','pool.take(&mut ready)')
sub('pool.take(&mut owner, 1)','pool.take(&mut owner)',2)
open(p,'w').write(s)
