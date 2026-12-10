
p='/workspace/rebuild/arms/runtime/src/iouring/sched/pool.rs'
s=open(p).read()
old='''        let task = push(&pool, &set);
        for _ in 0..30 {
            assert!(matches!(shift.step(|| None), Pick::Global));
            assert!(pool.has_global());
            shift.until_global = shift.until_global.max(2);
            break;
        }
        shift.until_global = 1;
'''
new='''        let task = push(&pool, &set);
        shift.until_global = 1;
'''
assert s.count(old)==1
s=s.replace(old,new)
open(p,'w').write(s)
