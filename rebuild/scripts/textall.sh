#!/bin/bash
# textall.sh: .text check of every rebuilt arm against its recorded builds.
S=/workspace/rebuild/scripts
H16=/workspace/perf/port2/harness; B16=/workspace/perf/port2/build
H7=/workspace/perf/port2/R7/harness; B7=/workspace/perf/port2/R7/build
run(){ $S/textcheck.sh "$@" > /dev/null 2>&1 || { (cd /workspace/rebuild/tb/$1/src 2>/dev/null && source $S/env.sh && rustup run stable cargo fetch > /dev/null 2>&1); $S/textcheck.sh "$@" > /dev/null 2>&1; }; echo "== $1"; cat /workspace/rebuild/tb/$1/result.txt; }
run t1-noc@R7 t1-noc $H7 $B7/t1-noc
for a in x1:X1 x2:X2 x3:X3 x3c:X3c x4:X4 x5:X5 x6:X6 x7:X7 x7b:X7b x8:X8 x8b:X8b x9:X9; do
  b=${a%%:*}; A=${a##*:}; run $A@R16 $b $H16 $B16/$A
done
for a in s2:S2 t1:t1 t2-noc:t2-noc t2:t2 x7c:x7c x2:X2 x3:X3 x3c:X3c x5:X5 x7b:X7b; do
  b=${a%%:*}; A=${a##*:}; run $A@R7 $b $H7 $B7/$A
done
run K@R7 fd7d2b62b2 $H7 $B7/K
echo ALLDONE
