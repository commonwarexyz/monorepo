import Commonware.Core.WeakRC11

/-!
# The programs of the audits, checked against RC11

Sixteen programs outside the generated families: three-task chains through plain memory,
fences of every kind, RMW release sequences over three tasks, creation published with Relaxed
and with Release and Acquire, every failure ordering of a compare and swap, an SeqCst load
after a Relaxed load, and a read of a location that is never created. Five more access a
location that is never created, or before its creation: a Relaxed store, a non-atomic write, a
store then a load, an RMW, and a store before the creation in the same task (p17 to p21). Six
more create a location twice or one that exists, or access a location the program has no slot
for (p22 to p27). Each agrees with the axiomatic check of Core/WeakRC11.lean, by decide with
the kernel.

Two facts are witnesses for statements elsewhere:

```text
 p13_sc_load_reorder   T0: if R_sc(z) = 1 then W_rlx(y, 1)    T1: R_rlx(y); R_sc(x)
                       T2: W_sc(x, 1); W_sc(z, 1)
                       RC11 allows T0 reads 1, T1 reads (1, 0). The view rules forbid it: they
                       assume sb + rf + psc acyclic, and T1's SeqCst load would have to read
                       before its earlier Relaxed load. TRUST.md, SeqCst sentence.
 p14_uncreated         T0: never creates location 0           T1: R_rlx(0)
                       a read of a location that does not exist: ub on both sides
 p17 to p21            a write of a location that does not exist, by a store, a non-atomic
                       write or an RMW: ub on both sides. RC11 finds it with no creation of the
                       location before the write in hb, not by a read of the init write
 p22 to p24            a second creation of a location, in one task or ordered after the first
                       by Release and Acquire, and a creation of a location that exists: ub
                       on both sides. Creation is allocation, which a real run never repeats
 p25 to p27            an access of a location with no slot (allocation 0 of none, atomic
                       location 1 of one): ub on both sides
```
-/

namespace Commonware.Weak.RC11.Audit

open Commonware.Weak Commonware.Weak.Litmus Commonware.Weak.RC11
open Commonware.Weak.Litmus.Instr Commonware.Weak.Ord

def p1 : List (List Instr) :=
  [[store 0 1 rel],
   [faa 0 1 rlx 0],
   [load 0 acq 0, whenEq 0 2 (naRead 0 1)]]

def p2 : List (List Instr) :=
  [[store 0 1 rel],
   [faa 0 1 rlx 0],
   [load 0 acq 0, whenEq 0 2 (naWrite 0 5)]]

def p3 : List (List Instr) :=
  [[store 1 1 rlx, store 0 1 rel],
   [faa 0 1 rlx 0],
   [load 0 acq 0, whenEq 0 2 (naWrite 1 2)]]

def p4 : List (List Instr) :=
  [[store 0 1 rlx, fence rel, store 1 1 rlx],
   [load 1 rlx 0, whenEq 0 1 (fence acq), whenEq 0 1 (store 2 1 rlx)],
   [load 2 rlx 0, whenEq 0 1 (fence acq), whenEq 0 1 (load 0 rlx 1)]]

def p5 : List (List Instr) :=
  [[store 0 1 rlx, fence rel, store 1 1 rlx],
   [load 1 rlx 0, whenEq 0 1 (fence acqRel), whenEq 0 1 (store 2 1 rlx)],
   [load 2 rlx 0, whenEq 0 1 (fence acq), whenEq 0 1 (naRead 0 1)]]

def p6 : List (List Instr) :=
  [[store 1 1 rlx, store 0 1 rel],
   [faa 0 1 rlx 0],
   [faa 0 1 acq 0, whenEq 0 2 (naRead 1 1)]]

def p7_rlx : List (List Instr) :=
  [[create 0 1, store 1 1 rlx],
   [load 1 rlx 0, whenEq 0 1 (load 0 rlx 1)]]

def p8_ra : List (List Instr) :=
  [[create 0 1, store 1 1 rel],
   [load 1 acq 0, whenEq 0 1 (load 0 rlx 1)]]

def p9_cas_fail_rlx : List (List Instr) :=
  [[store 1 1 rlx, store 0 1 rel],
   [cas 0 0 2 acqRel rlx 0, whenEq 0 1 (naRead 1 1)]]

def p10_cas_fail_acq : List (List Instr) :=
  [[store 1 1 rlx, store 0 1 rel],
   [cas 0 0 2 acqRel acq 0, whenEq 0 1 (naRead 1 1)]]

def p11_cas_fail_fence : List (List Instr) :=
  [[store 1 1 rlx, store 0 1 rel],
   [cas 0 0 2 acqRel rlx 0, whenEq 0 1 (fence acq), whenEq 0 1 (naRead 1 1)]]

def p12a_data_ok : List (List Instr) :=
  [[store 0 1 rlx, fence rel, store 1 1 rlx],
   [faa 1 1 rlx 0],
   [load 1 rlx 0, whenEq 0 2 (fence acq), whenEq 0 2 (naWrite 0 2)]]

def p12b_flag_race : List (List Instr) :=
  [[store 0 1 rlx, fence rel, store 1 1 rlx],
   [faa 1 1 rlx 0],
   [load 1 rlx 0, whenEq 0 2 (fence acq), whenEq 0 2 (naWrite 1 3)]]

def p13_sc_load_reorder : List (List Instr) :=
  [[load 2 sc 0, whenEq 0 1 (store 1 1 rlx)],
   [load 1 rlx 0, load 0 sc 1],
   [store 0 1 sc, store 2 1 sc]]

def p14_uncreated : List (List Instr) :=
  [[whenEq 0 1 (create 0 1)],
   [load 0 rlx 0]]

def p15_plain_3task : List (List Instr) :=
  [[write 0, store 0 1 rel],
   [faa 0 1 rlx 0],
   [load 0 acq 0, whenEq 0 2 (free 0)]]

def p16_3task_trans_na : List (List Instr) :=
  [[store 0 1 rlx, fence rel, store 1 1 rlx],
   [load 1 rlx 0, whenEq 0 1 (store 2 1 rel)],
   [load 2 acq 0, whenEq 0 1 (naRead 1 1)]]

theorem agree_p1 : agree (sm [0]) p1 = true ∧ racy (sm [0]) p1 = true := by decide +kernel
theorem agree_p2 : agree (sm [0]) p2 = true ∧ racy (sm [0]) p2 = true := by decide +kernel
theorem agree_p3 : agree (sm [0, 0]) p3 = true ∧ racy (sm [0, 0]) p3 = false := by
  decide +kernel
set_option maxRecDepth 400000 in
theorem agree_p4 : agree (sm [0, 0, 0]) p4 = true ∧
    can [0, 0, 0] p4 [[0, 0, 0], [1, 0, 0], [1, 0, 0]] = true := by decide +kernel
set_option maxRecDepth 400000 in
theorem agree_p5 : agree (sm [0, 0, 0]) p5 = true ∧ racy (sm [0, 0, 0]) p5 = false := by
  decide +kernel
theorem agree_p6 : agree (sm [0, 0]) p6 = true ∧ racy (sm [0, 0]) p6 = false := by
  decide +kernel
theorem agree_p7 : agree [none, some 0] p7_rlx = true ∧ racy [none, some 0] p7_rlx = true := by
  decide +kernel
theorem agree_p8 : agree [none, some 0] p8_ra = true ∧ racy [none, some 0] p8_ra = false := by
  decide +kernel
theorem agree_p9 : agree (sm [0, 0]) p9_cas_fail_rlx = true ∧
    racy (sm [0, 0]) p9_cas_fail_rlx = true := by decide +kernel
theorem agree_p10 : agree (sm [0, 0]) p10_cas_fail_acq = true ∧
    racy (sm [0, 0]) p10_cas_fail_acq = false := by decide +kernel
theorem agree_p11 : agree (sm [0, 0]) p11_cas_fail_fence = true ∧
    racy (sm [0, 0]) p11_cas_fail_fence = false := by decide +kernel
theorem agree_p12a : agree (sm [0, 0]) p12a_data_ok = true ∧
    racy (sm [0, 0]) p12a_data_ok = false := by decide +kernel
theorem agree_p12b : agree (sm [0, 0]) p12b_flag_race = true ∧
    racy (sm [0, 0]) p12b_flag_race = true := by decide +kernel
theorem agree_p15 : agree (sm [0]) p15_plain_3task 1 = true ∧
    racy (sm [0]) p15_plain_3task 1 = false := by decide +kernel
theorem agree_p16 : agree (sm [0, 0, 0]) p16_3task_trans_na = true ∧
    racy (sm [0, 0, 0]) p16_3task_trans_na = true := by decide +kernel

/-- p13 agrees under the SeqCst assumption of the view rules. -/
theorem agree_p13 : agree (sm [0, 0, 0]) p13_sc_load_reorder = true := by decide +kernel

/-- Plain RC11 allows the outcome where T1's SeqCst load reads before its earlier load. -/
theorem rc11_p13 :
    (RC11.outcomes (sm [0, 0, 0]) p13_sc_load_reorder).any
      (·.1 == [[1, 0, 0], [1, 0, 0], [0, 0, 0]]) = true := by decide +kernel

/-- The view rules forbid it. -/
theorem weak_p13 :
    (Litmus.outcomes (sm [0, 0, 0]) p13_sc_load_reorder).any
      (·.1 == [[1, 0, 0], [1, 0, 0], [0, 0, 0]]) = false := by decide +kernel

/-- So plain RC11 and the view rules disagree on p13. -/
theorem disagree_p13 : agree (sm [0, 0, 0]) p13_sc_load_reorder (joint := false) = false := by
  decide +kernel

/-- A read of a location that is never created is ub on both sides. -/
theorem agree_p14 : agree [none] p14_uncreated = true ∧ racy [none] p14_uncreated = true ∧
    (RC11.outcomes [none] p14_uncreated).any (·.2.2) = true := by decide +kernel

def p17_store_uncreated : List (List Instr) := [[store 0 1 rlx]]
def p18_naWrite_uncreated : List (List Instr) := [[naWrite 0 1]]
def p19_storeLoad_uncreated : List (List Instr) := [[store 0 1 rlx, load 0 rlx 0]]
def p20_rmw_uncreated : List (List Instr) := [[faa 0 1 rlx 0]]
def p21_store_before_create : List (List Instr) := [[store 0 1 rlx, create 0 0]]

/-- A Relaxed store to a location that is never created is ub on both sides. -/
theorem agree_p17 : agree [none] p17_store_uncreated = true ∧
    racy [none] p17_store_uncreated = true ∧
    (RC11.outcomes [none] p17_store_uncreated).any (·.2.2) = true := by decide +kernel

/-- A non-atomic write to a location that is never created is ub on both sides. -/
theorem agree_p18 : agree [none] p18_naWrite_uncreated = true ∧
    racy [none] p18_naWrite_uncreated = true ∧
    (RC11.outcomes [none] p18_naWrite_uncreated).any (·.2.2) = true := by decide +kernel

/-- A store and then a load that reads it, of a location never created: ub on both sides. -/
theorem agree_p19 : agree [none] p19_storeLoad_uncreated = true ∧
    racy [none] p19_storeLoad_uncreated = true ∧
    (RC11.outcomes [none] p19_storeLoad_uncreated).any (·.2.2) = true := by decide +kernel

/-- An RMW of a location that is never created is ub on both sides. -/
theorem agree_p20 : agree [none] p20_rmw_uncreated = true ∧
    racy [none] p20_rmw_uncreated = true ∧
    (RC11.outcomes [none] p20_rmw_uncreated).any (·.2.2) = true := by decide +kernel

/-- A store before the creation, in the same task, is ub on both sides. -/
theorem agree_p21 : agree [none] p21_store_before_create = true ∧
    racy [none] p21_store_before_create = true ∧
    (RC11.outcomes [none] p21_store_before_create).any (·.2.2) = true := by decide +kernel

def p22_double_create : List (List Instr) := [[create 0 1, create 0 2]]
def p23_create_existing : List (List Instr) := [[create 0 1]]
def p24_create_synced_twice : List (List Instr) :=
  [[create 0 1, store 1 1 rel], [load 1 acq 0, whenEq 0 1 (create 0 2)]]
def p25_read_no_alloc : List (List Instr) := [[read 0]]
def p26_write_no_alloc : List (List Instr) := [[write 0]]
def p27_store_no_slot : List (List Instr) := [[store 1 1 rlx]]

/-- Two creations of one location in one task are ub on both sides. -/
theorem agree_p22 : agree [none] p22_double_create = true ∧
    racy [none] p22_double_create = true ∧
    (RC11.outcomes [none] p22_double_create).any (·.2.2) = true := by decide +kernel

/-- A creation of a location that exists from the start is ub on both sides. -/
theorem agree_p23 : agree [some 0] p23_create_existing = true ∧
    racy [some 0] p23_create_existing = true ∧
    (RC11.outcomes [some 0] p23_create_existing).any (·.2.2) = true := by decide +kernel

/-- A second creation ordered after the first by Release and Acquire is ub on both sides. -/
theorem agree_p24 : agree [none, some 0] p24_create_synced_twice = true ∧
    racy [none, some 0] p24_create_synced_twice = true ∧
    (RC11.outcomes [none, some 0] p24_create_synced_twice).any (·.2.2) = true := by
  decide +kernel

/-- A plain read of an allocation the program does not have is ub on both sides. -/
theorem agree_p25 : agree [] p25_read_no_alloc 0 = true ∧ racy [] p25_read_no_alloc 0 = true ∧
    (RC11.outcomes [] p25_read_no_alloc 0).any (·.2.2) = true := by decide +kernel

/-- A plain write of an allocation the program does not have is ub on both sides. -/
theorem agree_p26 : agree [] p26_write_no_alloc 0 = true ∧ racy [] p26_write_no_alloc 0 = true ∧
    (RC11.outcomes [] p26_write_no_alloc 0).any (·.2.2) = true := by decide +kernel

/-- A store to an atomic location past the list of locations is ub on both sides. -/
theorem agree_p27 : agree [some 0] p27_store_no_slot = true ∧
    racy [some 0] p27_store_no_slot = true ∧
    (RC11.outcomes [some 0] p27_store_no_slot).any (·.2.2) = true := by decide +kernel

end Commonware.Weak.RC11.Audit
