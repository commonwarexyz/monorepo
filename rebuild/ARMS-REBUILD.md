# Rebuilt benchmark arms

Clone: `/workspace/rebuild/arms` (`git clone --shared /workspace`, persistent). One branch per arm. Commits are authored and committed by André Silva <123550+andresilva@users.noreply.github.com>, and dale-sign signed them by default. Neither /workspace's working copy nor jj was touched, and nothing was pushed from the clone; the arm tips were later pushed as andre/tmp-bench/arm-<name> (see HANDOFF.md).

## Method

Each arm was rebuilt by replaying the exact edits from the original build session:
- the same Python replacement scripts, the same conflict resolutions, the same rewraps (`rewrap.py`), and the same rustfmt (nightly-2026-11-12) and sed steps, in the original order;
- on the original bases, with the original commit structure, subjects and bodies.

All scripts are in `/workspace/rebuild/scripts/`. The park fix is the original `parkfix.py` (`scripts/parkfix.sh`).

**Tree check:** every arm's tip tree equals its recorded `archive-tree.txt` exactly. That covers 18 rebuilt arms. Counting K, K2 and P, whose recorded commits are in /workspace, it is 21 trees. Source, docs and tests are therefore byte-identical to what was measured. This includes t1-noc, tree 442f9f6b86.

**.text check:** done afterwards with rebuild/scripts/textall2.sh (extraction with tar -xm, so every arm really rebuilds): perf-micro and perf-pressure .text are equal to the measured binaries for every arm, in every harness it was measured with (25 checks, rebuild/text-check.txt). The notes below are about the first, discarded attempt.
- My first run reused a shared target directory, and `git archive | tar -x` keeps commit-time mtimes, so cargo reused the previous arm's outputs. Those results are invalid and were discarded.
- Two first builds in fresh target directories are valid and validate the method:
  - K with the R1-R6 harness: perf-micro equal (050f4e76…), perf-pressure equal (87214e5c…).
  - t1-noc with the R7 harness: equal (b053e33c… / 573f7913…).
- The new registry lacked some crates, such as snmalloc-rs. One `cargo fetch` filled it, and the resulting Cargo.lock matched the recorded build-lock-sha256.

**Gates:** not rerun. The trees are identical to the tips gated in the original session (logs in `review/port2/cand/gates/`).

## Roles of the -pre branches

The R1-R6 arms X1, X2, X3, X3c, X4, X6, X8 and X9 were measured after the park fix ("keep the unconditional kick on a park's global return"), applied as a top commit. Each `*-pre` branch is the arm's tip before that fix, and is the base the later arms were built on:
- **x1-pre:** D.
- **x2-pre:** D plus drop b. X3, X3c and X4 were built on it.
- **x3-pre:** the T commit. X4 and X8 were built on it, and X5 and X9 cherry-pick it.
- **x3c-pre**, **x4-pre**, **x6-pre** (D on K, the base of X9), **x8-pre**, **x9-pre**: each arm's own tip before the fix.
- **x2r:** X2 (fixed) plus the busy-share revert. It is the base of t1-noc and S2.

## Arms

| Arm | Branch | Tip | Base | Commits (oldest first) | Rebuilt from | Tree = recorded | .text |
| --- | --- | --- | --- | --- | --- | --- | --- |
| X1 | x1 | c73bc406e93b7ed92ddb1b47e762094e20c28de1 | c7e376bb21 (P) | d410faedd4 D (x1-pre); c73bc406e9 park fix | scripts/x1a-e.py, rewrap of the kick_if doc | exact da2c141e709e | equal |
| X2 | x2 | 3e8984f78067ac8e9b88de308488ff2584954321 | c7e376bb21 | d410faedd4 D; 4f8771c865 drop b (x2-pre; revert of 451547c2fb); 3e8984f780 park fix | scripts/x2a.py (conflicts), x2b-d.py, rewrap | exact aa14f8ad22e1 | equal |
| X3 | x3 | 9a71d720bf1de6f3a56ab48414511cd6726e4e54 | c7e376bb21 | D; drop b; 04a75c75e7 drop busy share (revert of da85d2c388); 0bc348e15c T (x3-pre); 9a71d720bf park fix | scripts/x3a-c.py, apply-t.sh (t1-t6.py, tfinal.py, rewraps, rustfmt) | exact 6564ab42e40c | equal |
| X3c | x3c | 19ef86effbfb9a7e11cee62629479d41aca7e786 | c7e376bb21 | D; drop b; d666fd8699 T beside busy share (x3c-pre; cherry-pick of 0bc348e15c); 19ef86effb park fix | scripts/x3cA.py, x3cB.py, rustfmt | exact 5b5306399967 | equal |
| X4 | x4 | f2a857a76608221051f31495f3437b788961fe9b | c7e376bb21 | X3 chain to 0bc348e15c; 4d40479953 A+ (x4-pre); f2a857a766 park fix | scripts/a1-a3.py, rewrap, rustfmt | exact 23ff7f6d43cc | equal |
| X5 | x5 | f42789d01d74e2e32fda00a6fb798c73f532adbe | fd7d2b62b2 (K) | f42789d01d T (cherry-pick of 0bc348e15c) | scripts/x5a.py | exact f12bab663aea | equal |
| X6 | x6 | 5e87d28904572e2739fec578e9a860dda3cde201 | fd7d2b62b2 | ae14e592ad D on K (x6-pre); 5e87d28904 park fix | scripts/x6a.py, x6b.py, rewrap, rustfmt, sed | exact 98f28012c0e0 | equal |
| X7 | x7 | 94912184f61d8aab244e96a801d76c07b37eca72 | fd7d2b62b2 | 94912184f6 S | scripts/apply-s.sh (s1, s2, s2b, s3, s4.py, rustfmt, rewrap) | exact 33a5baa39dbe | equal |
| X7b | x7b | c553d7194f0844c48f116150d4681e753fc11298 | fd7d2b62b2 | S; c553d7194f deadline cap | scripts/s7b.py, s7b2.py, s7t.py, rustfmt | exact fdb521f9e5b0 | equal |
| x7c | x7c | 60900e094bf561c2794222dedcb74e4f3fdee454 | fd7d2b62b2 | S; cap; 60900e094b re-time capped batches | scripts/c1.py, rewraps, c2.py, rustfmt | exact 79eab6d45f86 | equal |
| X8 | x8 | ea578a47434d7edf096235156ad5473b117ae605 | c7e376bb21 | X3 chain to 0bc348e15c; 13764379da S (x8-pre; cherry-pick); ea578a4743 park fix | scripts/cherry-pick of x7 | exact 5c7da77e171c | equal |
| X8b | x8b | f92236be1019248152324c4bc4f99cc5a9010ff2 | c7e376bb21 | X3c (fixed, 19ef86effb); 89fe8c5696 S; f92236be10 cap (cherry-picks) | scripts/cherry-picks of x7, x7b | exact 7ceee07af07b | equal |
| X9 | x9 | c4b8a13fa1c4a03c9f91498113c0c10d84074d5e | fd7d2b62b2 | ae14e592ad D; 94ce7c4867 T (cherry-pick); a7ee6c70da I (x9-pre); c4b8a13fa1 park fix | scripts/apply-i.sh (i1, i2, i4, i7, i8.py, sed, rewrap, rustfmt) | exact e80bfe1aaa87 | equal |
| S2 | s2 | a8a8118a506667926438b0d3420bbd307b2cd398 | c7e376bb21 | X2 (fixed); 6de7869092 drop busy share (x2r); e7c547e12f S; 478efa58db cap; a8a8118a50 re-time (cherry-picks) | scripts/cherry-picks | exact f9772f86389d | equal |
| t1-noc | t1-noc | c04df3120fc2b4c16eb4cd6de5771c468cbb97da | c7e376bb21 | X2 (fixed); 6de7869092 drop busy share; c04df3120f T (t1 form) | scripts/cherry-pick of 0bc348e15c + apply-t1.sh (t1a-d.py, rustfmt, sed const, rewrap) | exact 442f9f6b8646 | equal (R7-R8) |
| t1 | t1 | 9769ab37078284a16ad7d9c896bccc2be553f628 | c7e376bb21 | t1-noc; 9769ab3707 busy share (da85d2c388 rebased; owner's message + paragraph) | scripts/t1e.py, t1f.py, rewrap, rustfmt, idle.rs from X3c | exact 1b78dc5e44dc | equal |
| t2-noc | t2-noc | c718b7d8b5af4204fe330703e0355fcce963a425 | c7e376bb21 | S2; c718b7d8b5 T paced per pass from S | scripts/takehead.py, t2b.py, t2c.py, rustfmt, rewrap | exact bd53731429b7 | equal |
| t2 | t2 | d0bb258c23a9bfa1b8e35d091f022c81a7085160 | c7e376bb21 | t2-noc; d0bb258c23 busy share | scripts/t2d.py, rewrap | exact a4afd648ba1e | equal |

The recorded original commit IDs are in each arm's `archive-sha.txt` and are not reproduced, since dates, signatures and parents differ. Only the trees are.

## Notes
- The X3c, X8b and t1 busy-share commits reuse the owner's message. t1's and t2's busy-share commit is da85d2c388 rebased beside T, with an added paragraph, as originally.
- The t1-noc and S2 revert commit 6de7869092 is a cherry-pick of 04a75c75e7 onto X2 (fixed).
- K, K2, P, Pa, Pab, Pabc and #5910 need nothing: fd7d2b62b2, c7e376bb21, 50b38f7061, 451547c2fb, da85d2c388 and 607578a3e2 are in /workspace.
- Target directories under `/workspace/rebuild/tb` were deleted. Each arm keeps only its result and log files.
