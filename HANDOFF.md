# HANDOFF: rerun the #5634 / #5910 scheduler benchmark campaign on x86 (Zen 5)

This kit holds everything from the aarch64 campaign that compared the owner's io_uring scheduler PRs #5634 (lone-spawn steals, hand-over of a stolen runnable, busy global share, gated last-return kick) and #5910 (cache-domain wakes) with alternatives designed by a seven-model review. The refactoring stack those PRs were ported onto has since merged into main.

Start with:
- `review/port2/RESULTS.md`: every round's findings (R1-R8).
- `review/port2/PACKAGE.md`: the recommended package and the open items.
- `review/port2/VOTES.md`, `SYNTHESIS.md`, `LOOM.md`, `PORT.md`, `cand/ARMS.md`: panel votes, phase-1 synthesis, Loom results, the port of the owner's commits, and the candidate arms' design notes.

## Kit layout

| Path | Contents |
| --- | --- |
| `perf/` | The harness: `micro/` (owner microbenchmarks on the public API), `pressure/` (pressure and scheduler workloads; `src/sched2.rs` holds the 48 scheduler cases incl. the 7 jittered ones), `measure.py`, `analyze.py`, `build-arm.sh`, `run-pair.sh`, `install-harness.py`, `perf_counts.py`, `REPRODUCE.md`, `REPORT.md`, `diagnostics/` (runner capability probes), `opt2/CONVENTIONS.md`. |
| `perf/port2/` | The campaign: `build.sh` (arm builds), `campaign.py` (round runner), `report.py` (ratios and summaries), `run.sh` (R1-R4), `run-follow-up.sh` (R5-R8), `r7-counts.py` (R7 Q1 counters), `verify-*.py` (build provenance), `arms.tsv` and `R7/arms.tsv` (the ORIGINAL arm commits; see `arms-tmp-bench.tsv` for the pushed ones), `harness/` (harness snapshot for R1-R6) and `R7/harness/` (with the jittered cases), the rounds `R1`-`R8` (samples, summary.md, ratios.csv, secondary.csv, findings, progress logs, raw child output), `build/<arm>/` and `R7/build/<arm>/` (text manifests only), `loom/`, `gates/`, `retired-pre-loom-fix/` (results and manifests from builds superseded by the Loom fix; not used in any round). |
| `review/port2/` | Reviews, panel reports with all prototype patches, Loom logs, gate logs. |
| `scratchpad/` | Analysis and recovery scripts: `camp.py` (compact per-round tables), `parkfix.py`, `uninstrument.py` (recovered t1-noc from the R8 trace build), `mkkit.py` (built this kit), `fillhandoff.py` (filled this file's arm table), and `JOURNAL.md` (the session's decision log). |
| `rebuild/` | `ARMS-REBUILD.md` (how the 18 lost candidate arms were rebuilt as commits, per-arm commit chains), `scripts/` (the replayed edit scripts, `parkfix.sh`, and `textcheck2.sh`/`textall2.sh` for the `.text` check), `text-check.txt` (every `.text` result). |
| `EXCLUDED.md` | Everything left out, with sizes and reasons. |

## (a) Arms

Every branch is `andre/tmp-bench/arm-<name>` on origin, signed, authored and committed by André Silva. The exact arms are the recorded commits. The 18 candidate arms were rebuilt as new commits, because their original commits were lost with the old machine's scratch clone (see (f)). Each was replayed from the original session's edit scripts (`rebuild/scripts/`, method in `rebuild/ARMS-REBUILD.md`) and checked two ways:

- tree check: the new commit's tree equals the `archive-tree.txt` recorded when the measured binary was built (`perf/port2/build/<arm>/` for R1-R6, `perf/port2/R7/build/<arm>/` for R7-R8);
- .text check: `perf-micro` and `perf-pressure` rebuilt from the new commit with that round's harness (`perf/port2/harness` or `R7/harness`) and toolchain 1.100.1, then their `.text` sections compared byte for byte with the measured binaries' (`rebuild/scripts/textcheck2.sh`, results in `rebuild/text-check.txt`).

`perf/port2/arms-tmp-bench.tsv` lists these commits in `build.sh`'s format. `arms.tsv` and `R7/arms.tsv` keep the original, now unreachable, commits that the round metadata cites.

Letters: (a)-(d) are #5634's four commits. D is the simpler gate: a last return of a search count wakes a worker only when work remains, and the park's global branch keeps an unconditional kick (the Loom liveness fix, applied to X1, X2, X3, X3c, X4, X6, X8 and X9 before they were timed). T is time-paced global checks (first form; t1 and t2 are its R7 revisions). S is time-sized polling batches. I is idle-aware spawn routing.

| Arm | Branch | Commit | Base | What it is | Package item | Built from | Rounds | Tree check | .text check |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| K | `andre/tmp-bench/arm-k` | `fd7d2b62b290a99fd6b26dcdfa9fc47425f17595` | refactoring stack tip (merged) | control: the scheduler before #5634 | baseline | recorded commit | R1, R2, R3, R3 control-rechecks ping4-w4, R4, R5, R5 ping4-v2, R6, R6 supplement, R7 Q1, R7 Q2, R7 Q3, R7 Q4, R8 | exact, 2577dc8a5b (recorded commit) | R1-R6: equal; R7-R8: equal |
| K2 | none (use arm-k) | `fd7d2b62b290a99fd6b26dcdfa9fc47425f17595` | same commit as K | A/A control: sizes each cell's noise floor | control | recorded commit, built separately | R1, R2, R3, R3 control-rechecks ping4-w4, R4, R5, R5 ping4-v2, R6, R6 supplement, R7 Q1, R7 Q2, R7 Q3, R7 Q4, R8 | exact, 2577dc8a5b (recorded commit) | same commit as K |
| Pa | `andre/tmp-bench/arm-pa` | `50b38f7061334748c287ba6a7a42fff6d2c8fe39` | fd7d2b62b2 | (a) lone spawns move to a searching worker | **lone-spawn mark** | #5634 commit 1 ported (review/port2/PORT.md) | R1 | exact, 48fb9e5420 (recorded commit) | not rebuilt (recorded commit) |
| Pab | `andre/tmp-bench/arm-pab` | `451547c2fbeebbd35c5cbc90c1746fcff3e9b795` | Pa | + (b) hand the oldest stolen runnable to the thief | dropped (hand-over) | #5634 commit 2 ported | R1 | exact, 2afcb74def (recorded commit) | not rebuilt (recorded commit) |
| Pabc | `andre/tmp-bench/arm-pabc` | `da85d2c388c78b4ba9a5c1acf61a8ec6813a417b` | Pab | + (c) busy workers take a larger global share | dropped (busy share) | #5634 commit 3 ported | R1, R5 | exact, 4652d45103 (recorded commit) | not rebuilt (recorded commit) |
| P | `andre/tmp-bench/arm-p` | `c7e376bb21c89402d4c130f03792925d94f84f63` | Pabc | + (d) skip empty wakes after an emptying steal: all of #5634 | reference | #5634 commit 4 ported | R1, R2, R3, R3 control-rechecks ping4-w4, R4, R5, R5 ping4-v2, R7 Q2, R7 Q4, R8 | exact, 02b87e6b2d (recorded commit) | not rebuilt (recorded commit) |
| P5910 | `andre/tmp-bench/arm-p5910` | `607578a3e2390ccb00e6ad58f30f8cf2ec18805c` | c7e376bb21 | + #5910 wake an idle worker in the caller's cache domain | #5910 (hold) | #5910 ported (review/port2/PORT.md) | not timed | no recorded build (tree 0eef94e761) | never built for timing |
| X1 | `andre/tmp-bench/arm-x1` | `c73bc406e93b7ed92ddb1b47e762094e20c28de1` | c7e376bb21 | (d) replaced by D, the gate on every last return of a search count | **simpler gate** | rebuild/scripts/x1a-e.py, parkfix.py | R1, R5 | exact, da2c141e70 (new commit, recorded tree) | R1-R6: equal |
| X2 | `andre/tmp-bench/arm-x2` | `3e8984f78067ac8e9b88de308488ff2584954321` | c7e376bb21 | X1 without (b) | **simpler gate**, no hand-over (the mark + gate base) | x2a-d.py, parkfix.py | R1, R2, R5, R7 Q1 | exact, aa14f8ad22 (new commit, recorded tree) | R1-R6: equal; R7-R8: equal |
| X3 | `andre/tmp-bench/arm-x3` | `9a71d720bf1de6f3a56ab48414511cd6726e4e54` | c7e376bb21 | X2 without (c), plus T (first form, time-paced global checks) | t1 precursor | x3a-c.py, apply-t.sh, parkfix.py | R2, R3, R3 control-rechecks ping4-w4, R4, R5, R7 Q1 | exact, 6564ab42e4 (new commit, recorded tree) | R1-R6: equal; R7-R8: equal |
| X3c | `andre/tmp-bench/arm-x3c` | `19ef86effbfb9a7e11cee62629479d41aca7e786` | c7e376bb21 | X2 plus T beside the busy share | t1 precursor | x3cA.py, x3cB.py, parkfix.py | R2, R5, R5 ping4-v2, R6, R6 supplement, R7 Q1, R7 Q2, R7 Q4 | exact, 5b53063999 (new commit, recorded tree) | R1-R6: equal; R7-R8: equal |
| X4 | `andre/tmp-bench/arm-x4` | `f2a857a76608221051f31495f3437b788961fe9b` | c7e376bb21 | X3 plus A+ (send a lone spawn along when a second follows) | dropped (A+) | a1-a3.py, parkfix.py | R3, R3 control-rechecks ping4-w4 | exact, 23ff7f6d43 (new commit, recorded tree) | R1-R6: equal |
| X5 | `andre/tmp-bench/arm-x5` | `f42789d01d74e2e32fda00a6fb798c73f532adbe` | fd7d2b62b2 | T alone on K | t1 precursor | x5a.py (T cherry-picked) | R2, R5, R7 Q1, R8 | exact, f12bab663a (new commit, recorded tree) | R1-R6: equal; R7-R8: equal |
| X6 | `andre/tmp-bench/arm-x6` | `5e87d28904572e2739fec578e9a860dda3cde201` | fd7d2b62b2 | D alone on K | simpler gate (alone) | x6a.py, x6b.py, parkfix.py | not timed | exact, 98f28012c0 (new commit, recorded tree) | R1-R6: equal |
| X7 | `andre/tmp-bench/arm-x7` | `94912184f61d8aab244e96a801d76c07b37eca72` | fd7d2b62b2 | S: time-sized polling batches | x7c precursor | apply-s.sh (s1-s4.py) | R4, R6, R6 supplement | exact, 33a5baa39d (new commit, recorded tree) | R1-R6: equal |
| X7b | `andre/tmp-bench/arm-x7b` | `c553d7194f0844c48f116150d4681e753fc11298` | fd7d2b62b2 | S plus the deadline cap | x7c precursor | s7b.py, s7b2.py, s7t.py | R6, R6 supplement, R7 Q3 | exact, fdb521f9e5 (new commit, recorded tree) | R1-R6: equal; R7-R8: equal |
| x7c | `andre/tmp-bench/arm-x7c` | `60900e094bf561c2794222dedcb74e4f3fdee454` | fd7d2b62b2 | S plus the cap plus re-timing of capped batches | **x7c** | c1.py, c2.py | R7 Q3, R8 | exact, 79eab6d45f (new commit, recorded tree) | R7-R8: equal |
| X8 | `andre/tmp-bench/arm-x8` | `ea578a47434d7edf096235156ad5473b117ae605` | c7e376bb21 | X3 plus S | combination | cherry-pick of X7 onto X3, parkfix.py | R4 | exact, 5c7da77e17 (new commit, recorded tree) | R1-R6: equal |
| X8b | `andre/tmp-bench/arm-x8b` | `f92236be1019248152324c4bc4f99cc5a9010ff2` | c7e376bb21 | X3c plus S plus the cap | combination | cherry-picks of X7, X7b onto X3c | R6, R6 supplement | exact, 7ceee07af0 (new commit, recorded tree) | R1-R6: equal |
| X9 | `andre/tmp-bench/arm-x9` | `c4b8a13fa1c4a03c9f91498113c0c10d84074d5e` | fd7d2b62b2 | D plus T plus idle-aware spawn routing (I) | **X9** (research) | apply-i.sh (i1-i8.py), parkfix.py | R3, R3 control-rechecks ping4-w4, R5, R5 ping4-v2 | exact, e80bfe1aaa (new commit, recorded tree) | R1-R6: equal |
| S2 | `andre/tmp-bench/arm-s2` | `a8a8118a506667926438b0d3420bbd307b2cd398` | c7e376bb21 | X2 without (c), plus S, the cap and re-timing | **x7c** on the mark + gate base | cherry-picks of the x7c chain onto x2r | R7 Q1, R7 Q2, R8 | exact, f9772f8638 (new commit, recorded tree) | R7-R8: equal |
| t1-noc | `andre/tmp-bench/arm-t1-noc` | `c04df3120fc2b4c16eb4cd6de5771c468cbb97da` | c7e376bb21 | X2 without (c), plus T revision t1 | **t1** (recommended form) | apply-t1.sh (t1a-d.py) | R7 Q1, R7 Q2, R8 | exact, 442f9f6b86 (new commit, recorded tree) | R7-R8: equal |
| t1 | `andre/tmp-bench/arm-t1` | `9769ab37078284a16ad7d9c896bccc2be553f628` | c7e376bb21 | t1-noc plus the busy share | t1 with the busy share | t1e.py, t1f.py | R7 Q1, R7 Q2, R7 Q4, R8 | exact, 1b78dc5e44 (new commit, recorded tree) | R7-R8: equal |
| t2-noc | `andre/tmp-bench/arm-t2-noc` | `c718b7d8b5af4204fe330703e0355fcce963a425` | c7e376bb21 | S2 plus T paced per service pass from S | t2 (alternative) | takehead.py, t2b.py, t2c.py | R7 Q1, R7 Q2 | exact, bd53731429 (new commit, recorded tree) | R7-R8: equal |
| t2 | `andre/tmp-bench/arm-t2` | `d0bb258c23a9bfa1b8e35d091f022c81a7085160` | c7e376bb21 | t2-noc plus the busy share | t2 with the busy share | t2d.py | R7 Q1, R7 Q2, R7 Q4 | exact, a4afd648ba (new commit, recorded tree) | R7-R8: equal |

Package items to arms:

- lone-spawn mark: Pa (alone on K), and in every P-based arm.
- simpler gate: X1 (in place of (d) on P), X2 (also without the hand-over), X6 (alone on K, Loom-checked, never timed).
- t1: t1-noc (the recommended form, no busy share). t1 adds the busy share. X3, X3c and X5 are T's first form.
- x7c: x7c (on K). S2 is the same three commits on the mark + gate base (X2 without the busy share).
- X9: X9 (research only).
- The intermediate commits (each arm before the park fix, and `x2r` = X2 without the busy share) are parents of the arm tips; `rebuild/ARMS-REBUILD.md` lists them.

## (b) Rounds

All timing ran serialized on CPUs 16-31 of a 32-core Graviton4, one fresh process per measurement, randomized blocks, one discarded warmup per arm per cell, no hardware counters while timing. The A/A control K/K2 sizes each cell's floor: the larger of 1% and the 90th percentile of |log K2/K|. A cell is faster or slower only when its whole 95% paired-bootstrap interval lies beyond the floor. Floors below are the primary-metric floors seen across the round's cells.

| Round | Question | Arms | Cases (worker counts) | Blocks per cell | CPUs | A/A floors |
| --- | --- | --- | --- | --- | --- | --- |
| R1 | Attribution of #5634's four commits; the simpler gate (D) and dropping the hand-over | K K2 Pa Pab Pabc P X1 X2 | spawn, skewed, skewed-22, spawnmany, foreign17, foreign1, foreign17-1pw, sparse-lone-50, sparse-lone-1000, sparse-lone-50-busy, broadcast-n-16, ping4 (2,4,8); fan-out (4); spawn_join_1, spawn_join_64, self_wake_1, yield (1) | 10, +2 when the floor > 10% | 16-31 | 1.00-44.43% (ping4 30-44%) |
| R2 | Time-paced global checks (T) against the busy share | K K2 P X2 X3 X3c X5 | foreign17, foreign17-p10, foreign17-p30, foreign17-1pw, offload-burst, ping4, timerlat (4,8); foreign1, codec-stream-20k-10, codec-stream-2k-1 (2,4,8); global-transfer, fan-out (4); yield (1) | 10/12 | 16-31 | 1.00-38.44% |
| R3 | Spawn placement: A+ and idle-aware routing (X9) | K K2 P X3 X4 X9 | spawn, skewed, spawnmany, sparse-lone-5/50/200/1000, sparse-lone-50-busy, broadcast-n-16, ping4 (2,4,8); spawn_join_1, spawn_join_64 (1) | 10/12; ping4 w4 rechecked with 24 blocks | 16-31 | 1.00-40.55% |
| R4 | Time-sized service turns (S) | K K2 P X7 X3 X8 | timerlat-p10, timerlat-p30, timerlat, echo-under-saturation, foreign17 (2,4,8); idle-conns-2000, io-storm-4096 (4); timer_latency, ping_pong_contiguous, timer-heavy, spawn_join_64 (1) | 10/12 | 16-31 | 1.00-34.14% |
| R5 | Q1 codec-stream attribution (gate vs hand-over); Q2 the 2-worker pool; Q3 T's one-worker cost | Q1: K K2 P X1 X2 X3c; Q2: K K2 P Pabc X3 X3c X5 X9; Q3: K K2 X2 X3 X3c X5 | Q1 codec-stream-20k-10 (2,4,8), codec-stream-2k-1 (2,4,8, 16 blocks), codec-stream-20k-1, codec-stream-2k-10 (4); Q2 skewed, skewed-22, spawn, sparse-lone-50, broadcast-n-16, foreign17-p10 (2); Q3 yield, self_wake_1 (1, 16 blocks) | 10-16 | 16-31 | 1.00-24.30% (2-worker skewed p99 floor 92%) |
| R5/ping4-v2 | ping4 with controlled placement | K K2 P X3c X9 | ping4-v2 (4,8) | 16 | 16-31 | 1.00-2.37% (later runs 10.6-12.3%) |
| R6 | S with the deadline cap | K K2 X7 X7b X3c X8b | timerlat-p10, timerlat-p30, timerlat, echo-under-saturation, foreign17 (2,4,8) | 10/12 | 16-31 | 1.00-33.65% |
| R6/supplement | Sleep-period sweep; ping4-v2 again | K K2 X7 X7b X3c X8b | timerlat-p10-s750, timerlat-p10, timerlat-p10-s1250 (4); ping4-v2 (4,8, 16 blocks) | 10-16 | 16-31 | 1.00-12.25% |
| R7 Q1 | Instructions and cycles per op (counters, not timing) | K K2 X2 X3 X3c X5 t1-noc t1 t2-noc t2 S2 | yield, self_wake_1 (1); perf stat -e instructions,cycles, 10 runs per arm | 10 runs | 16-31 | n/a |
| R7 Q2 | T revisions t1 and t2, with and without the busy share | K K2 P X3c t1-noc t1 S2 t2-noc t2 | foreign17, foreign17-j, foreign17-p10-j, skewed (2,4,8); foreign17-p30, foreign17-1pw (4,8); foreign1, spawn, codec-stream-20k-10 (2,8); fan-out, global-transfer (4); yield, self_wake_1 (1) | 12, +6 when the floor > 10% | 16-31 | 1.00-12.06% |
| R7 Q3 | S re-timing (x7c) and R4's regression cells | K K2 X7b x7c | timerlat-j-p10/-p30/-p100, echo-j (2,4,8); foreign17 (2,4); idle-conns-2000, io-storm-4096 (4); timer_latency, ping_pong_contiguous, timer-heavy, spawn_join_64 (1) | 12/18 | 16-31 | 1.00-31.48% |
| R7 Q4 | Jittered offload | K K2 P X3c t1 t2 | offload-burst-j (4,8) | 18 | 16-31 | 9.33% (8w), 91.31% (4w) |
| R8 | Attribution of the offload regression, plus an instrumented trace of K and t1-noc | K K2 P X5 t1-noc t1 S2 x7c | offload-burst-j (2,4,8) | 18 | 16-31 (trace on 0-15) | 69.87% (2w), 75.06% (4w), 9.45% (8w) |

Arm and case definitions per round are in `perf/port2/campaign.py` (`ROUNDS`, `R5_GROUPS`, `FOLLOW_UPS`) and the contrasts in `report.py` (`CONTRASTS`). Each round directory's `metadata.json` records the exact archives, binaries and host.

## (c) Commands

The scripts assume they run from a copy of `perf/` placed at `/workspace/perf` (some paths are absolute, see (d)). Adjust paths rather than layout.

1. Toolchain: Rust 1.100.1 (`build.sh` asserts `release: 1.100.1`; set `PERF_TOOLCHAIN` to the rustup name). Clippy 1.100.0 and rustfmt nightly-2026-11-12 were used for gates.
   ```sh
   rustup toolchain install 1.100.1 --profile minimal
   ```
2. Get the arms: clone the monorepo and fetch the branches.
   ```sh
   git clone https://github.com/commonwarexyz/monorepo.git /workspace/monorepo
   git -C /workspace/monorepo fetch origin 'refs/heads/andre/tmp-bench/*:refs/remotes/origin/tmp-bench/*'
   sed "s#@REPO@#/workspace/monorepo#" /workspace/perf/port2/arms-tmp-bench.tsv > /workspace/perf/port2/arms.local.tsv
   ```
3. Build arms. `build.sh` archives each revision, installs the harness, and builds release `perf-micro` and `perf-pressure` with no compiler cache. It exports `PATH=/usr/local/cargo/bin:...`, `CARGO_HOME=/usr/local/cargo`, `RUSTUP_HOME=/usr/local/rustup`, unsets `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTC`, `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTC_WRAPPER`, `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER` and sets `CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=line-tables-only LC_ALL=C`; edit lines 17-18 for other install paths. Builds use `--offline`, so populate the cargo registry first (`cargo fetch` in the monorepo).
   ```sh
   cd /workspace/perf/port2
   export PERF_ARMS_FILE=$PWD/arms.local.tsv PERF_HARNESS_DIR=$PWD/R7/harness PERF_BUILD_ROOT=$PWD/build-x86 PERF_BUILD_JOBS=15
   taskset -c 0-15 ./build.sh K P X3 X5 x7c t1 t2 &
   taskset -c 16-31 ./build.sh K2 X2 X3c X7b t1-noc t2-noc S2 &
   wait
   python3 verify-follow-up.py --arms $PERF_ARMS_FILE --harness $PERF_HARNESS_DIR --build $PERF_BUILD_ROOT --output $PERF_BUILD_ROOT/build-provenance.json --new-case timerlat-j-p10
   ```
   Use `R7/harness` for every arm (it is a superset of `harness/`: same micro, pressure plus the jittered cases). `verify-follow-up.py` checks each build's archive commit and tree against the repository, the environment, the harness hashes and that K and K2 have identical `.text`.
4. Run a round. `campaign.py <round>` plans the cells, runs them serialized on `--cpus` and writes `samples.jsonl`, `metadata.json` and `progress.log` into the round directory; `report.py <round>` writes `summary.md`, `ratios.csv`, `secondary.csv`. Preview with `--plan`.
   ```sh
   cd /workspace/perf/port2
   python3 campaign.py R7-Q2 --build-dir build-x86 --provenance build-x86/build-provenance.json --cpus 16-31 --blocks 12 --extra-blocks 6 --plan
   taskset -c 16-31 python3 campaign.py R7-Q2 --build-dir build-x86 --provenance build-x86/build-provenance.json --cpus 16-31 --blocks 12 --extra-blocks 6
   taskset -c 0-7 python3 report.py R7-Q2
   ```
   `run.sh R1` and `run-follow-up.sh R7-Q2` wrap the same two steps with the aarch64 defaults. Round names: R1-R4, R5, R5-ping4-v2, R6, R6-supplement, R7-Q2, R7-Q3, R7-Q4, R8. R7 Q1 is `taskset -c 16-31 python3 -u r7-counts.py` (needs `perf` with per-process counters). The runner writes into `R<n>/`: move the aarch64 results aside first or copy `perf/port2` to a new directory.
5. Analyse. `report.py` prints the per-round summary. For a compact table of every arm against K with p99, CPU and context-switch ratios: `python3 scratchpad/camp.py R7Q2 K` (it reads `/workspace/perf/port2/<round>/ratios.csv` and `secondary.csv`; use a symlink for nested rounds, e.g. `ln -s R7/Q2 R7Q2`). For an ad hoc A/B pair outside the rounds: `perf/REPRODUCE.md` (`run-pair.sh`, `measure.py --suite scheduler --workers 8 --cases ...`, `analyze.py`).

## (d) Specific to aarch64 and that machine

- Host: AWS Graviton4 (Neoverse-V2), 32 cores, no SMT, one NUMA node, one 36 MiB L3, Linux 7.2.13 (aarch64), `perf_event_paranoid` = 1. #5910's cache-domain preference was never active there (one domain), so every arm including P ran without it; only `arm-p5910` contains #5910 and it was never timed.
- CPU sets are hard-coded: `campaign.py --cpus` default 16-31, `run.sh`/`run-follow-up.sh` taskset 16-31 for timing and 0-7 for reports, `r7-counts.py CPUS = "16-31"`, `measure.py --cpus` default 20-31, build lanes 0-15 and 16-31. On a Zen 5 host map these to L3 domains deliberately: the owner's #5634 tables pinned 4 and 8 workers to one L3 domain of a Ryzen 9 9950X3D (2 CCDs). Dale's x86 machines have been EPYC 9R45 KVM guests (Zen 5, 32 cores, no SMT, four 8-core L3 domains), where 16-31 spans two domains; that is not a Ryzen, so say which placement each table uses. #5910 needs runs pinned within one domain, split across domains, and unpinned.
- Absolute paths: `build.sh` (PATH, CARGO_HOME, RUSTUP_HOME), `arms.tsv`/`R7/arms.tsv` (/workspace and the lost /tmp/cand/repo), `scratchpad/camp.py` (/workspace/perf/port2), `R8/trace/build-trace.sh` (/tmp/cand/repo), `scratchpad/mkkit.py`, `uninstrument.py` (/workspace, /home/dale).
- Perf events: R7 Q1 used only `instructions` and `cycles`, which exist on Zen 5. `opt2/CONVENTIONS.md` lists Neoverse events (stall_frontend, stall_backend, l2d_cache_refill) that have different names on AMD. Hardware counters made context switches about 10x slower on that host: never time with counters on.
- futex2 and io_uring: the runtime needs native futex2 (`futex_waitv` 449, `futex_wake`/`futex_wait`/`futex_requeue` 454-456, same numbers on x86_64) and io_uring with `IORING_OP_FUTEX_WAIT`; runner images have blocked these before, which makes park tests fail or hang. Run `perf/diagnostics/run.sh` on the new host first.
- Atomics: default aarch64 builds call outline-atomics helpers (`__aarch64_cas8_acq_rel`) for compare-exchange; x86 inlines `lock cmpxchg`. CAS-heavy paths (the mark's marked lone pop, steals) can cost differently.
- Instruction counts in R7 Q1 are aarch64 (e.g. self_wake_1 275.2 instructions/op on K): only the relative differences transfer.

## (e) Caveats

- Phase-locked cases and their jittered replacements:
  - `timerlat-*`: one periodic 1 ms sleeper measures phase against the service-pass period (p50 within 1% of p99). Use `timerlat-j-p10/-p30/-p100`.
  - `echo-under-saturation`: the K results sit on discrete levels (12.44, 19.04, 25.4 ms); a 0.65 ratio is a level flip. Use `echo-j`.
  - `offload-burst`: pinned to the leader's 3 ms poll in every arm. Use `offload-burst-j`.
  - `foreign17-p10` at 2 workers: bimodal. Use `foreign17-p10-j` and `foreign17-j`.
- Noisy or unresolved: `ping4` (floors 20-44%) and `ping4-v2` (X3c/K 1.017 in one run, 1.118 in the next); skewed p99 at 2 workers (p99 floor 92%: use throughput and switches); offload-burst-j at 2 and 4 workers (floors 70-91%); `yield`'s primary output rounds to whole nanoseconds (R7 Q2 divides elapsed by operations instead); K and K2 have identical `.text`, so the floors miss code-alignment shifts of 1-2% on one-worker loops.
- Open re-measure items:
  1. S with the cap and re-timing (x7c) on top of the mark, the simpler gate and t1: on the mark+gate base S slowed offload-burst-j p99 at 8 workers (S2/x7c 1.41), microseconds, not explained (R8 trace: p99 flips between "worker beat its park" and "woken by futex" takes).
  2. The busy share was dropped on this host's data (it regresses 2-worker skewed alone and 8-worker offload beside T); confirm on x86.
  3. t1 at 2 workers with 10 us polls was 1.06-1.08 in places; check.
  4. #5910: needs a multi-L3 host, pinned-within-domain, split and unpinned runs, and the owner's p2p-lookup case (not in this harness), which regressed CPU per frame in the owner's own data.
  5. Rerun the owner's own cases (spawn, skewed, foreign17, yield) on x86 before any PR quotes ratios; the owner's +17% spawn throughput did not reproduce on aarch64.
  6. Idle-aware routing (X9) is research: it wins lone spawns in a parked pool (p99 0.01-0.16) but loses 2-worker bursts and spawnmany; a hybrid with the mark is untested.

## (f) Not recoverable

- The original commits of the 18 candidate arms. They lived in a scratch clone (`/tmp/cand/repo`) that was lost with the old machine. `archive-sha.txt`, `arms.tsv`, `R7/arms.tsv` and every round's `metadata.json` cite those SHAs. The pushed commits have the recorded trees and the same `.text`, but different SHAs, because dates, signatures and parents differ. Commit messages were replayed from the original bodies and cannot be checked byte for byte against the lost commits.
- The Loom model branches `loom-x1`, `loom-x4` (`fd60dacf67`) and `loom-x6` (`838214bb3c`), and their scratch directory. Their logs, results and model sources survive in `review/port2/loom/` and `review/port2/LOOM.md`. Rerunning them means re-applying those model sources to the arm commits.
- The subagent and panel transcripts. Only their written reports, patches and logs are in `review/port2/`.
- Gate runs (tests, clippy, Loom) were not repeated on the rebuilt commits. The gate logs in `review/port2/cand/gates/` belong to the original commits, which had identical trees.
- Not lost, but left out of the kit by its rules (`EXCLUDED.md`): every measured binary (`bin/`, aarch64; about 6.8 GB with build outputs), and the full monorepo source copies behind the R8 trace builds and the Mythos prototypes. The trace trees are the arm commit plus `perf/port2/R8/trace/instrument.py`. The Mythos trees are base `4b4a74e807` plus the patches in `review/port2/panel/mythos/`.
