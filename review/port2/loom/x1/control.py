from pathlib import Path
idle=Path('runtime/src/iouring/sched/idle.rs')
queue=Path('runtime/src/iouring/sched/queues.rs')
s=idle.read_text()
a='''        fence(Ordering::SeqCst);
        self.kick_fenced(&self.unparkers, has_work);'''
b='''        if std::env::var_os("PORT2_STALE").is_some() {
            let before = has_work();
            fence(Ordering::SeqCst);
            self.kick_fenced(&self.unparkers, || before);
            return;
        }
'''+a
assert s.count(a)==1
s=s.replace(a,b)
a='                idle.kick_if(|| queues.has_work(1));'
b='''                if std::env::var_os("PORT2_ALWAYS_KICK").is_some() {
                    idle.kick();
                } else if std::env::var_os("PORT2_NO_PARK_HANDOFF").is_some() {
                    idle.kick_if(|| false);
                } else if std::env::var_os("PORT2_NO_LOCAL").is_some() {
                    idle.kick_if(|| queues.global().len() > 1);
                } else if std::env::var_os("PORT2_COUNT_ALL").is_some() {
                    idle.kick_if(|| queues.has_work(0));
                } else {
    '''+a+'''
                }'''
assert s.count(a)==1
idle.write_text(s.replace(a,b))
s=queue.read_text()
a='        self.global.len() > mine || self.locals.iter().any(LocalQueue::is_stealable)'
b='''        if std::env::var_os("PORT2_LOCAL_FIRST").is_some() {
            return self.locals.iter().any(LocalQueue::is_stealable) || self.global.len() > mine;
        }
'''+a
assert s.count(a)==1
queue.write_text(s.replace(a,b))
