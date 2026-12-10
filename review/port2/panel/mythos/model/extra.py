#!/usr/bin/env python3
"""Extra model scenarios: deep local backlogs of short tasks (where a larger share waits behind the taker's
own queue) and the growth-limited time-scaled countdown."""
import sys
sys.path.insert(0, "/workspace/review/port2/panel/mythos/model")
from globalq_sim import case

turn = 600.0
for W, per, spin in ((8, 64, 5.0), (8, 16, 20.0), (4, 64, 5.0), (8, 2, 100.0), (8, 1, 100.0)):
    print(f"== burst 17, {W} workers, {per} local tasks per worker of {spin:.0f} us each, turnaround {turn:.0f} us")
    base = dict(workers=W, spinners=W * per, spin_us=spin, burst=17, turnaround_us=turn, bursts=300)
    case("main (interval 31, even share)", **base)
    case("PR (busy share 4)", busy_share=4, **base)
    case("busy share 8", busy_share=8, **base)
    case("T: time-scaled, target 200us, growth<=2x", policy="time", target_us=200.0, **base)
    case("T + busy share 4", policy="time", target_us=200.0, busy_share=4, **base)
