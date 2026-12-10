
p='/workspace/rebuild/arms/runtime/src/iouring/sched/pool.rs'
s=open(p).read()
old='''        assert_eq!(task_of(&ready.pop().unwrap()).as_ptr(), woken.as_ptr());'''
assert s.count(old)==1
s=s.replace(old,'''        let kept = ready.pop().expect("the woken runnable stays");
        assert_eq!(task_of(&kept).as_ptr(), woken.as_ptr());''')
old='''        for runnable in order.into_iter().chain([global]) {'''
assert s.count(old)==1
s=s.replace(old,'''        for runnable in order.into_iter().chain([kept, global]) {''')
open(p,'w').write(s)
