
p='/workspace/rebuild/arms/runtime/src/iouring/runtime.rs'
s=open(p).read()
old='''                // Only a batch that its paced size ended says how long that size
                // takes to poll. One capped at a deadline polls fewer.'''
assert s.count(old)==1
s=s.replace(old,'''                // Only a batch that its paced size ended says how long that
                // size takes to poll. One capped at a deadline polls fewer.''')
open(p,'w').write(s)
