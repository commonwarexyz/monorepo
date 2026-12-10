#!/bin/bash
# textcheck2.sh ARM COMMIT HARNESS RECORDED: build perf-micro and perf-pressure from COMMIT as build.sh does,
# with HARNESS (the harness dir), and compare .text with RECORDED/bin. Writes /workspace/rebuild/tb/ARM/result.txt.
set -u
ARM=$1; C=$2; H=$3; REC=$4
export PATH=/usr/local/cargo/bin:/home/dale/.local/bin:/usr/local/bin:/usr/bin:/bin CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER RUSTC RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=line-tables-only LC_ALL=C
T=/workspace/rebuild/tb; O=$T/$ARM; SRC=$O/src
export CARGO_TARGET_DIR=$T/target-$(basename $(dirname $H))-$(basename $H)
rm -rf $O; mkdir -p $SRC
git -C /workspace/rebuild/arms archive $C | tar -xm -C $SRC
echo "arm=$ARM commit=$C tree=$(git -C /workspace/rebuild/arms rev-parse $C^{tree}) recorded_tree=$(cat $REC/archive-tree.txt)" > $O/result.txt
cd $SRC
python3 -I $H/install-harness.py $H $SRC micro pressure > $O/install.log 2>&1
python3 -I $H/install-harness.py $H $SRC micro pressure --verify >> $O/install.log 2>&1
if cmp -s $SRC/../harness-sha256.txt $REC/harness-sha256.txt 2>/dev/null; then echo "harness=same" >> $O/result.txt; else
  if [ -f $O/harness-sha256.txt ]; then cmp -s $O/harness-sha256.txt $REC/harness-sha256.txt && echo harness=same >> $O/result.txt || echo harness=DIFFERENT >> $O/result.txt; else echo "harness=unknown(no sha file)" >> $O/result.txt; fi; fi
pk=(); for p in micro pressure; do pk+=(-p perf-$p); done
if ! nice -n 10 taskset -c ${CPUS:-0-23} rustup run stable cargo build --release --offline -j 16 --bins "${pk[@]}" > $O/build.log 2>&1; then echo "build=FAIL" >> $O/result.txt; exit 1; fi
for b in perf-micro perf-pressure; do
  objcopy -O binary --only-section=.text $CARGO_TARGET_DIR/release/$b $O/$b.text
  objcopy -O binary --only-section=.text $REC/bin/$b $O/$b.rec.text
  a=$(sha256sum < $O/$b.text | cut -c1-16); r=$(sha256sum < $O/$b.rec.text | cut -c1-16)
  [ "$a" = "$r" ] && echo "$b.text=equal $a" >> $O/result.txt || echo "$b.text=DIFFERENT new=$a rec=$r" >> $O/result.txt
  rm -f $O/$b.text $O/$b.rec.text
done
rm -rf $SRC
cat $O/result.txt
