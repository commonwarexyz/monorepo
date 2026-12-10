#!/usr/bin/env python3
"""Discrete-event model of a saturated io_uring pool taking a foreign burst from the global queue.

Model, not a measurement. Policy code mirrors sched/pool.rs (Shift::step, take_global) and
sched/queues.rs (Global::take) at fd7d2b62b2, plus the PR's busy share, and two alternatives.

Workers never go idle in these cases (each keeps self-requeueing spinner tasks), so stealing and
parking are not modelled. Times are microseconds.
"""
import heapq, random, statistics, sys
from collections import deque

HALF = 128

class Sim:
    def __init__(self, workers, spinners, spin_us, burst, interval=31, busy_share=1,
                 policy="picks", target_us=200.0, recipient_us=1.0, turnaround_us=30.0,
                 push_gap_us=0.5, bursts=400, seed=1, sync=False, growth=True):
        self.policy_growth = growth
        self.W = workers; self.spin = spin_us; self.burst = burst; self.interval = interval
        self.busy_share = busy_share; self.policy = policy; self.target = target_us
        self.rec = recipient_us; self.turn = turnaround_us; self.gap = push_gap_us
        self.nbursts = bursts; self.rng = random.Random(seed)
        self.ring = [deque() for _ in range(workers)]
        for i in range(spinners):
            self.ring[i % workers].append(("S", None))
        self.until = [interval if sync else self.rng.randint(1, interval) for _ in range(workers)]
        self.cur_interval = [interval] * workers       # adaptive policy state
        self.last_forced = [0.0] * workers
        self.glob = deque()
        self.ev = []           # (time, seq, kind, arg)
        self.seq = 0
        self.lat = []          # recipient spawn -> first poll
        self.done_in_burst = 0; self.bursts_done = 0; self.t_end = 0.0
        self.visits = 0; self.takes = 0
        for w in range(workers):
            self.push_ev(0.0 if sync else self.rng.uniform(0, spin_us), "free", w)
        self.push_ev(1000.0, "burst", None)

    def push_ev(self, t, kind, arg):
        self.seq += 1
        heapq.heappush(self.ev, (t, self.seq, kind, arg))

    def take_global(self, w, t):
        self.visits += 1
        n = len(self.glob)
        if n == 0:
            return None
        share = n // self.W + 1
        if self.busy_share > 1 and self.interval > 1 and len(self.ring[w]) >= 2:
            share = max(share, self.busy_share)
        share = min(share, n)
        admitted = max(0, HALF - len(self.ring[w]))
        count = min(share, admitted + 1)
        first = self.glob.popleft()
        for _ in range(count - 1):
            self.ring[w].append(self.glob.popleft())
        self.takes += 1
        return first

    def pick(self, w, t):
        forced = False
        if self.policy == "mirror":
            # Alternative M: read the mirror on every pick; while it is nonzero, every 2nd pick
            # takes from the global queue. No blind countdown.
            if self.glob:
                self.until[w] -= 1
                if self.until[w] <= 0:
                    self.until[w] = 2
                    forced = True
        else:
            self.until[w] -= 1
            if self.until[w] <= 0:
                forced = True
                if self.policy == "time":
                    # Alternative T: at each forced check, rescale the countdown so the next
                    # forced check follows about target_us later (clamped to 1..interval).
                    elapsed = max(t - self.last_forced[w], 1e-3)
                    nxt = int(self.cur_interval[w] * self.target / elapsed)
                    if self.policy_growth:
                        nxt = min(nxt, 2 * self.cur_interval[w])
                    self.cur_interval[w] = max(1, min(self.interval, nxt))
                    self.last_forced[w] = t
                    self.until[w] = self.cur_interval[w]
                else:
                    self.until[w] = self.interval
        if forced:
            r = self.take_global(w, t)
            if r is not None:
                return r
            return self.ring[w].popleft() if self.ring[w] else None
        if self.ring[w]:
            return self.ring[w].popleft()
        if self.glob:
            return self.take_global(w, t)
        return None

    def run(self):
        while self.ev and self.bursts_done < self.nbursts:
            t, _, kind, arg = heapq.heappop(self.ev)
            if kind == "burst":
                for i in range(self.burst):
                    self.push_ev(t + i * self.gap, "push", None)
            elif kind == "push":
                self.glob.append(("R", t))
            elif kind == "free":
                w = arg
                task = self.pick(w, t)
                if task is None:
                    self.push_ev(t + 1.0, "free", w)   # not reached while spinners exist
                elif task[0] == "S":
                    self.push_ev(t + self.spin, "spin_done", w)
                else:
                    self.lat.append(t - task[1])
                    self.push_ev(t + self.rec, "rec_done", w)
            elif kind == "spin_done":
                self.ring[arg].append(("S", None))
                self.push_ev(t, "free", arg)
            elif kind == "rec_done":
                self.done_in_burst += 1
                if self.done_in_burst == self.burst:
                    self.done_in_burst = 0
                    self.bursts_done += 1
                    self.t_end = t
                    self.push_ev(t + self.turn, "burst", None)
                self.push_ev(t, "free", arg)
        lat = sorted(self.lat)
        n = len(lat)
        return dict(p50=lat[n // 2], p99=lat[min(n - 1, int(n * 0.99))], mean=statistics.fmean(lat),
                    thr=self.bursts_done * self.burst / ((self.t_end - 1000.0) / 1e6),
                    takes_per_burst=self.takes / self.bursts_done)

def med(rows, k):
    return statistics.median(r[k] for r in rows)

def case(label, **kw):
    rows = [Sim(seed=s, **kw).run() for s in range(1, 8)]
    print(f"{label:42s} thr {med(rows,'thr')/1e3:8.2f} k/s  p50 {med(rows,'p50'):8.0f} us  p99 {med(rows,'p99'):8.0f} us  takes/burst {med(rows,'takes_per_burst'):5.1f}")
    return rows

if __name__ == "__main__":
    turn = float(sys.argv[1]) if len(sys.argv) > 1 else 30.0
    for spin, name in ((100.0, "foreign17"), (30.0, "foreign17-p30"), (10.0, "foreign17-p10")):
        for W in (4, 8):
            print(f"== {name}, {W} workers, 16 spinners of {spin:.0f} us, burst 17, turnaround {turn:.0f} us")
            base = dict(workers=W, spinners=16, spin_us=spin, burst=17, turnaround_us=turn)
            case("main (interval 31, even share)", **base)
            case("PR (busy share 4)", busy_share=4, **base)
            case("interval 8, even share", interval=8, **base)
            case("T: time-scaled countdown, target 200us", policy="time", target_us=200.0, **base)
            case("T + busy share 4", policy="time", target_us=200.0, busy_share=4, **base)
            case("M: mirror-gated, every 2nd pick", policy="mirror", **base)
    for W in (4, 8):
        print(f"== foreign1, {W} workers, 16 spinners of 100 us, burst 1, turnaround {turn:.0f} us")
        base = dict(workers=W, spinners=16, spin_us=100.0, burst=1, turnaround_us=turn, bursts=2000)
        case("main (interval 31, even share)", **base)
        case("PR (busy share 4)", busy_share=4, **base)
        case("interval 8, even share", interval=8, **base)
        case("T: time-scaled countdown, target 200us", policy="time", target_us=200.0, **base)
        case("M: mirror-gated, every 2nd pick", policy="mirror", **base)
