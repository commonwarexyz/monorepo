#!/usr/bin/env bash
# Reproduces the independent RC11 check of Commonware/Core/WeakRC11.lean against herd7 (rc11.cat).
# Uses only relative paths internally so this directory can be moved into the repository tree.
#
# Usage:
#   ./run.sh [--full] [LEAN_PROJECT_DIR]
#
# Environment overrides:
#   LEAN_DIR   Path to verification/lean (default: arg, else ../../verification/lean)
#   HERD7      Path to herd7 binary (default: herd7 on PATH, else $HOME/rc11ref-tools/opam/rc11/bin/herd7)
#   LAKE_SH    Optional wrapper around lake (default: ../tools/lake.sh if present, else lake)
#   WORKERS    Parallel herd7 batch workers (default: 6)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODE="fast"
LEAN_ARG=""

for arg in "$@"; do
  case "$arg" in
    --full) MODE="full" ;;
    --fast) MODE="fast" ;;
    -h|--help)
      sed -n '2,14p' "$0"
      exit 0
      ;;
    *) LEAN_ARG="$arg" ;;
  esac
done

if [ -n "$LEAN_ARG" ]; then
  LEAN_DIR="$LEAN_ARG"
elif [ -n "${LEAN_DIR:-}" ]; then
  LEAN_DIR="$LEAN_DIR"
elif [ -d "$SCRIPT_DIR/../../verification/lean" ]; then
  LEAN_DIR="$SCRIPT_DIR/../../verification/lean"
else
  echo "error: pass path to verification/lean as argument or set LEAN_DIR" >&2
  exit 2
fi
LEAN_DIR="$(cd "$LEAN_DIR" && pwd)"

if [ -z "${HERD7:-}" ]; then
  if command -v herd7 >/dev/null 2>&1; then
    HERD7="$(command -v herd7)"
  elif [ -x "$HOME/rc11ref-tools/opam/rc11/bin/herd7" ]; then
    HERD7="$HOME/rc11ref-tools/opam/rc11/bin/herd7"
  else
    echo "error: herd7 not found; install it or set HERD7=/path/to/herd7" >&2
    exit 2
  fi
fi

if [ -n "${LAKE_SH:-}" ]; then
  LAKE_CMD=(bash "$LAKE_SH")
elif [ -f "$SCRIPT_DIR/../tools/lake.sh" ]; then
  LAKE_CMD=(bash "$SCRIPT_DIR/../tools/lake.sh")
else
  export PATH="$HOME/.elan/bin:$PATH"
  LAKE_CMD=(lake)
fi

WORKERS="${WORKERS:-6}"
DATA_DIR="$SCRIPT_DIR/data"
LOG_DIR="$SCRIPT_DIR/logs"
mkdir -p "$DATA_DIR" "$LOG_DIR"

echo "=== Configuration ==="
echo "SCRIPT_DIR : $SCRIPT_DIR"
echo "LEAN_DIR   : $LEAN_DIR"
echo "HERD7      : $HERD7 ($("$HERD7" -version))"
echo "MODE       : $MODE"
echo "WORKERS    : $WORKERS"

run_lean() {
  local file="$1"
  local log="$2"
  (cd "$LEAN_DIR" && RC11REF_OUT="$DATA_DIR" "${LAKE_CMD[@]}" env lean "$file") | tee "$log"
}

echo "=== 1. Classic published RC11 litmus tests (37 cases) ==="
run_lean "$SCRIPT_DIR/classic_litmus.lean" "$LOG_DIR/classic_litmus.log"
run_lean "$SCRIPT_DIR/export_classic.lean" "$LOG_DIR/export_classic.log"
python3 "$SCRIPT_DIR/compare.py" --herd7 "$HERD7" --model rc11.cat --workers "$WORKERS" \
  --inputs "$DATA_DIR/classic.jsonl" \
  --out-json "$LOG_DIR/cmp_classic.json" | tee "$LOG_DIR/cmp_classic.log"

echo "=== 2. Named litmus, owner, F1, SC, audit, and generated K/W/C/D ==="
run_lean "$SCRIPT_DIR/export_named.lean" "$LOG_DIR/export_named.log"
python3 "$SCRIPT_DIR/compare.py" --herd7 "$HERD7" --model rc11.cat --workers "$WORKERS" \
  --inputs "$DATA_DIR/named_and_audit.jsonl" "$DATA_DIR/gen_kwcd.jsonl" \
  --out-json "$LOG_DIR/cmp_named_kwcd.json" | tee "$LOG_DIR/cmp_named_kwcd.log"

echo "=== 3. Diagnostic: C++20 P0982R1 release-sequence patch on named+audit+classic ==="
RC11CAT="$(dirname "$HERD7")/../share/herdtools7/herd/rc11.cat"
if [ -f "$RC11CAT" ]; then
  sed 's/let rs = \[W\]; (sb & loc)?; /let rs = [W]; /' "$RC11CAT" > "$SCRIPT_DIR/rc11_cpp20rs.cat"
  python3 "$SCRIPT_DIR/compare.py" --herd7 "$HERD7" --model "$SCRIPT_DIR/rc11_cpp20rs.cat" --workers "$WORKERS" \
    --inputs "$DATA_DIR/named_and_audit.jsonl" "$DATA_DIR/classic.jsonl" \
    --out-json "$LOG_DIR/cmp_cpp20rs_diag.json" | tee "$LOG_DIR/cmp_cpp20rs_diag.log"
fi

echo "=== 4. Generated family P (full 4524) and S/T/R ==="
if [ "$MODE" = "full" ]; then
  run_lean "$SCRIPT_DIR/export_gen.lean" "$LOG_DIR/export_gen.log"
  run_lean "$SCRIPT_DIR/export_T_full.lean" "$LOG_DIR/export_T_full.log"
  run_lean "$SCRIPT_DIR/export_S_full.lean" "$LOG_DIR/export_S_full.log"
  run_lean "$SCRIPT_DIR/export_R_full.lean" "$LOG_DIR/export_R_full.log"
  python3 "$SCRIPT_DIR/compare.py" --herd7 "$HERD7" --model rc11.cat --workers "$WORKERS" --batch-size 200 \
    --inputs "$DATA_DIR/gen_P_full.jsonl" "$DATA_DIR/gen_T_full.jsonl" \
             "$DATA_DIR/gen_S_full.jsonl" "$DATA_DIR/gen_R_full.jsonl" \
    --out-json "$LOG_DIR/cmp_gen_all_full.json" | tee "$LOG_DIR/cmp_gen_all_full.log"
else
  run_lean "$SCRIPT_DIR/export_gen.lean" "$LOG_DIR/export_gen.log"
  python3 "$SCRIPT_DIR/compare.py" --herd7 "$HERD7" --model rc11.cat --workers "$WORKERS" --batch-size 100 \
    --inputs "$DATA_DIR/gen_P_full.jsonl" "$DATA_DIR/gen_STR_sample.jsonl" \
    --out-json "$LOG_DIR/cmp_gen_pstr.json" | tee "$LOG_DIR/cmp_gen_pstr.log"
fi

echo "=== 5. afterFree check and hostile stress tests ==="
run_lean "$SCRIPT_DIR/hostile_tests.lean" "$LOG_DIR/hostile_lean.log"
python3 "$SCRIPT_DIR/compare.py" --herd7 "$HERD7" --model rc11.cat --workers "$WORKERS" \
  --inputs "$DATA_DIR/hostile.jsonl" \
  --out-json "$LOG_DIR/cmp_hostile.json" | tee "$LOG_DIR/cmp_hostile.log"

echo "=== 6. Aggregate summary ==="
python3 "$SCRIPT_DIR/summarize.py" "$LOG_DIR" | tee "$LOG_DIR/summary.log"

echo "=== DONE ==="
