# RC11 reference check

`lean/Commonware/Core/WeakRC11.lean` is an executable version of the RC11 axioms. The
weak-memory model `Core/Weak.lean` is compared with it on a generated corpus. Both were
written for this project. This directory compares the checker with an independent one:
herd7 from the herdtools7 suite, with the `rc11.cat` model that ships with it.

```text
 Core/Weak.lean  ==?==  Core/WeakRC11.lean  ==?==  herd7 rc11.cat
 (views, used by        (axioms, executable)       (axioms, independent,
  the proofs)                                       from the literature)
        checked in the build        checked by run.sh
```

## Run it

```bash
opam install herdtools7              # provides herd7 and rc11.cat
(cd ../lean && lake build)           # the export files import the library
./run.sh                             # named programs, audit programs, classic litmus tests,
                                     # one generated family in full, a sample of the others
./run.sh --full                      # every program of the corpus
```

`run.sh` prints the corpus programs from Lean as data (`export_*.lean`), translates each to
a C litmus test (`compare.py`), runs herd7 on it and compares two things: the set of final
states and the verdict "undefined behaviour". `HERD7` names the binary when it is not on
the path.

## What the translation leaves out

A C litmus test cannot allocate a location or access one that does not exist. Programs that
do either are skipped and counted.

## What to expect

- The checker without the SeqCst assumption agrees with herd7 on every program but one.
  That one, `L4_relSeqStore`, shows a rule that C++20 changed: a release sequence no longer
  continues through a later store of the same thread. Rust follows C++20, and so does the
  checker. `rc11.cat` follows the 2017 paper. `run.sh` repeats the comparison with that one
  rule changed in a copy of `rc11.cat`, and the difference goes away.
- The model of `Core/Weak.lean` forbids one outcome that RC11 allows in programs that mix
  SeqCst accesses with weaker ones on other locations. This is the SeqCst assumption that
  TRUST.md states. Here the model is stricter than the language. No generated code has a
  SeqCst access.
- `classic_litmus.lean` holds the classic tests (SB, LB, MP, IRIW, 2+2W, RWC, WRC, CoRR and
  the SeqCst tests of the RC11 paper) with their published verdicts.
