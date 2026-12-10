# Panel synthesis, phase 1 (#5634 / #5910 on the stack)

Seven independent reports: panel/{astra,sol,mythos,opus,carbon,neon,sonnet}/REPORT.md. Mythos also built prototypes and a replica bench (indicative timings on a shared host, base 4b4a74e807): panel/mythos/{patches,results}.

| Mechanism | Sol | Sonnet | Neon | Astra | Opus | Carbon | Mythos |
| --- | --- | --- | --- | --- | --- | --- | --- |
| (a) lone-spawn mark | keep | unsure | keep | keep | keep | replace | keep (+A+) |
| (b) hand-over | keep | drop | simplify | keep | drop | keep | drop (no effect in replica) |
| (c) busy share | keep | keep | keep | keep | replace (time cadence) | simplify | replace (time cadence T) |
| (d) gated kick | simplify | keep | simplify | simplify | simplify | simplify | simplify (D, measured equal) |
| (e) #5910 | simplify | simplify | drop | simplify | keep, simplified | hold | unsure, hold |

Converged or independently reached:
- (d): gate every last return; delete took_last, is_drained, the steal's bool (Neon A6, Mythos D, Opus/Astra/Carbon variants). Mythos: D on #5634 equals (d); D alone on the stack removes 16-20% CPU per task on spawn17.
- (c): the bound is the 31-pick global interval, not the share. Time-based cadence proposed independently by Opus (Tokio-style) and Mythos (T, replica 6x the PR on foreign17 at 100 us, 10x on single arrivals, equal at 10 us); Neon A8 related. Busy share is inert for single arrivals and one long-poll task per worker (Sonnet, Neon, Carbon, Mythos).
- (b): no detectable effect in the replica (Mythos); most protocol cost (Opus, Sonnet).
- (a): sound (Astra, Mythos proofs); Mythos's replica rejects "lone spawn to global queue" (+13-28% with concurrent spawn-await); A+ (second spawn sends the first along) fixes ordering under load. Carbon's idle-aware variant (wake when idle.set != 0) untested.
- (e): nobody would land it as is. Common fixes: count only domains in the affinity mask; refresh at park, not every search; skip lookup with one idle candidate. Benefit unmeasurable on this one-L3 host.
- Outside both PRs: S, a time-scaled turn between service passes (Mythos: 1 ms sleep lateness 5.3 ms -> 0.5 ms under 100 us polls). Neon A5 (wake the task's last worker) testable here.
- Verified bugs/doc issues: stale Loom-constructor paragraph in queue.rs:138-140 (Astra, Opus); marked lone pop takes a CAS (Carbon); refresh() on every search, host-wide domain count (Neon).

Plan: build candidate arms on the port, prove protocol changes in Loom, then serialized timing rounds with A/A controls.
