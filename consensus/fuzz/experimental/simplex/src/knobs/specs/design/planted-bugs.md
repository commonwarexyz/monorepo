# The planted-bug procedure

No test can run this procedure (R15). After the build is accepted, two or more setting-dependent bugs are planted in the engine, one at a time. Each target runs one hour on each bug, from no saved inputs. The feature has shown its value when the new target catches a bug that the old target misses.

## The steps

1. **Choose the bugs.** Two or more. Each is a safety defect in the engine code (`consensus/src/simplex/`) that needs the alternative of one knob or more, and that a safety check of the old target can see. Each bug is a patch that stays outside the repository and is applied in a throwaway worktree. No patch is committed.
2. **Confirm each bug.** One input of the new target, built by hand from a plan and a scenario, fails with the patch, passes without it, and passes with the patch in its triage re-run ([../features/triage-rerun.md](../features/triage-rerun.md)). A bug that cannot be confirmed is replaced.
3. **Run.** For each bug and each of the two targets: one campaign on the patched build, one hour of host time, from a new empty corpus folder, with the triage switch unset. Both targets use one worker, the default flags, and the same host and toolchain.
4. **Judge.** A target catches a bug when its campaign leaves a failing input that fails again with the patch and passes without it.
5. **Record.** For each bug: what it changes, and the confirming input. For each target: the corpus folder, the log line that shows 0 files at the start, the verdict, the failing input, the time to the first failure, and the runs per second. For the new target also the result of the triage re-run of the failing input.
6. **Result.** The procedure passes when the new target catches one bug or more that the old target does not catch. The record holds every verdict, also "caught by both" and "caught by neither".

## The commands of step 3

Run in the patched worktree, from the repository root, in one `bash` shell:

```bash
set -o pipefail
NIGHTLY=$(sed -n 's/^nightly = "\(.*\)"/\1/p' .github/toolchains.toml)
FUZZ_DIR=consensus/fuzz/experimental/simplex
export RUSTFLAGS="--cfg commonware_stability_WIP"
unset CONSENSUS_FUZZ_KNOBS_DEFAULTS
for T in exp_simplex_cert_mock_knobs exp_simplex_cert_mock; do
  CORPUS=$(mktemp -d "${TMPDIR:-/tmp}/planted-$T.XXXXXX")
  mkdir -p "$FUZZ_DIR/artifacts/$T"
  ls -A "$FUZZ_DIR/artifacts/$T" | wc -l
  cargo +"$NIGHTLY" fuzz run --no-default-features --features base --fuzz-dir "$FUZZ_DIR" \
    "$T" "$CORPUS" -- -max_total_time=3600 -print_final_stats=1 2>&1 | tee "$CORPUS.log"
  echo "$T $CORPUS exit=${PIPESTATUS[0]}"
  ls -A "$FUZZ_DIR/artifacts/$T"
done
```

Result to see, for each target: the count of files before the campaign is 0, and the log has the line `INFO: 0 files found in` with its corpus folder. A campaign that finds a failure prints `exit=` with a status other than 0 and lists its failing input. That is a result of the procedure, not an error, and the loop goes on. The line `stat::average_exec_per_sec` of the log gives the runs per second.

## What the procedure does not show

- That the new target finds a bug that nobody planted.
- Anything about progress.
- Anything about other targets and modes.
- More than a small sample: it is one campaign for each pair of bug and target.

Until the procedure passes, the old target stays unchanged and running.
