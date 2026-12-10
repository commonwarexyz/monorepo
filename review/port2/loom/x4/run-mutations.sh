#!/usr/bin/env bash
set -euo pipefail
cd /tmp/port2-astra-loom/x4
log_dir=/tmp/port2-astra-loom/log-x4
queue=runtime/src/iouring/sched/queue.rs
base_filter=loom_tests::test_pop_lone_marked_against_a_thief

[[ -z $(git status --porcelain) ]]
git show "HEAD:$queue" > "$log_dir/queue.committed.rs"
restore() {
    cp "$log_dir/queue.committed.rs" "$queue"
}
trap restore EXIT

if (( $# == 0 )); then
    set -- unchecked-marked-pop reject-push-during-claim nonwrapping-lone-check
fi
for mutation in "$@"; do
    case "$mutation" in
      unchecked-marked-pop)
        filter=$base_filter
        diagnostic='Causality violation'
        expected=4
        ;;
      reject-push-during-claim)
        filter=${base_filter}_with_a_second_push
        diagnostic='assertion failed: matches!\(owner.push\(2\), Push::Pushed\(1\)\)'
        expected=2
        ;;
      nonwrapping-lone-check)
        filter=$base_filter
        diagnostic='owner never won|assertion failed: matches!\(owner.push\(2\), Push::Pushed\(1\)\)'
        expected=4
        ;;
    esac

    python3 "$log_dir/mutate.py" "$mutation"
    git diff --check
    git diff -- "$queue" > "$log_dir/$mutation.diff"

    status=0
    bash "$log_dir/run.sh" "$mutation" "$filter" || status=$?
    restore

    failed=$(rg -c '^test .* \.\.\. FAILED$' "$log_dir/$mutation.log")
    hits=$(rg -c "$diagnostic" "$log_dir/$mutation.log")
    printf '%s status=%s failed=%s diagnostic_hits=%s\n' "$mutation" "$status" "$failed" "$hits"
    [[ "$status" == 101 && "$failed" == "$expected" && "$hits" == "$expected" ]]
done

trap - EXIT
[[ -z $(git status --porcelain) ]]
bash "$log_dir/run.sh" restored "$base_filter"
LOOM_LOG='loom::model=info' bash "$log_dir/run.sh" schedule-counts "$base_filter" -- --nocapture --test-threads=1
