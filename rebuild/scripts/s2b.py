
p='/workspace/rebuild/arms/runtime/src/iouring/runtime/tests.rs'
s=open(p).read()
old='''/// bound stays early, and the long polls get full batches again.'''
assert s.count(old)==1
s=s.replace(old,'''/// bound stays early, and the long polls get batches paced to a turn again.''')
open(p,'w').write(s)
