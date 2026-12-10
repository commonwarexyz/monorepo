#!/bin/bash
# textall2.sh: .text check of every rebuilt arm against its recorded builds, with extraction mtimes set to now
# (tar -xm) so the shared target dirs rebuild each arm. Runs the R16 and R7 groups in parallel on disjoint CPUs.
S=/workspace/rebuild/scripts
H16=/workspace/perf/port2/harness; B16=/workspace/perf/port2/build
H7=/workspace/perf/port2/R7/harness; B7=/workspace/perf/port2/R7/build
run(){ $S/textcheck2.sh "$@" > /dev/null 2>&1 || { (cd /workspace/rebuild/tb/$1/src 2>/dev/null && source $S/env.sh && rustup run stable cargo fetch > /dev/null 2>&1); $S/textcheck2.sh "$@" > /dev/null 2>&1; }; echo "== $1 $(date +%T)"; cat /workspace/rebuild/tb/$1/result.txt; }
g16(){ export CPUS=0-15
  for a in x1:X1 x2:X2 x3:X3 x3c:X3c x4:X4 x5:X5 x6:X6 x7:X7 x7b:X7b x8:X8 x8b:X8b x9:X9 fd7d2b62b2:K; do
    b=${a%%:*}; A=${a##*:}; run $A@R16 $b $H16 $B16/$A
  done; }
g7(){ export CPUS=16-31
  for a in s2:S2 t1:t1 t2-noc:t2-noc t2:t2 x7c:x7c x2:X2 x3:X3 x3c:X3c x5:X5 x7b:X7b t1-noc:t1-noc fd7d2b62b2:K; do
    b=${a%%:*}; A=${a##*:}; run $A@R7 $b $H7 $B7/$A
  done; }
g16 > /workspace/rebuild/tb/g16.log 2>&1 &
g7 > /workspace/rebuild/tb/g7.log 2>&1 &
wait
cat /workspace/rebuild/tb/g16.log /workspace/rebuild/tb/g7.log
echo ALLDONE
