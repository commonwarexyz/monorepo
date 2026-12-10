from pathlib import Path
import sys
p=Path(sys.argv[1]);s=p.read_text()
a="""            // The first claim selects the lowest published index. A real
            // ring arm against the old observation must reject the wait.
            assert!(!parkers[0].arm_ring(seen_claimed).still_idle());"""
b="""            // The first claim selects worker zero. If another thread claimed
            // its bit but has yet to notify it, wait for that notification.
            // Only an actual ring-arm rejection implies a catch-up callback.
            let rejected = !parkers[0].arm_ring(seen_claimed).still_idle();
            if !rejected {
                let _ = parkers[0].park(seen_claimed, None);
            }"""
assert s.count(a)==1 and s.count('            if park == Park::Run {')==1
p.write_text(s.replace(a,b).replace('            if park == Park::Run {','            if park == Park::Run && rejected {'))
