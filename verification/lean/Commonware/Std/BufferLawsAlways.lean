import Commonware.Std.BufferLawsIO
import Commonware.Std.BufferLawsBytes
import Commonware.Runtime.VisitedWithin
import Commonware.Runtime.VisitedWp
import Commonware.Core.Until

/-!
# Buffer calls in proofs about every visited world

A `wp` law of `Std/BufferLaws.lean` or `Std/BufferLawsOps.lean` speaks about the outcome of a
call. A proof in the prefix closed form (`M.Always`, `wpv`, `Runtime/Visited.lean`) also needs
the worlds the call passes through. The generated `iobuf` reads and writes cells, allocates
and draws base addresses, so a buffer call passes through many worlds. The companions of this
file say what holds in all of them.

```text
 companion        statement                                     gives
 X_within         every effect of the call is a cell operation   no issue (X_noIssue), and every
                  or a draw (BufEff)                             predicate blind to cells and the
                                                                 oracle position in every world,
                                                                 also when other tasks run
 X_noIssue        the call issues no storage request             SafeAt I in every visited world
                                                                 from a safe start
 X_always         every visited world w' has Stays fp w w'       every predicate kept by Stays fp
                  for fp the footprint of the handles taken      in every visited world

 rule             from                                          to
 wpv_buf          the wp law, X_always, V kept by Stays fp       wpv V (call >>= k) from wpv V of
                                                                 k in every world the law returns
 wpv_bind_noIssue the wp law, X_noIssue, a safe start            the same for V = SafeAt I
```

The two forms differ in what they compose with. `X_within` is about the effects of the code,
in every world, so it composes with every interleaving: `M.Within.both`, `join` and `select`
carry it, and a predicate that every effect of each side keeps holds in every world of the
whole run. That covers crash safety (`SafeAt` looks at the disk and the pending requests
only). `X_always` is about the worlds of one run of the call. It says which cells may change,
so it also carries a fact about other handles' cells, but only between steps of the same
task. Across steps of other tasks a proof carries such a fact with `rely`, as the `wp` laws do.

Each companion is a theorem of `LawProof/` about the generated body of the call:

```text
 companion   proved from
 X_within    the walk of LawProof/WithinCalc.lean over the generated body: every row of
             Core/RawMem.lean is a cell operation or the draw of a base address (fresh), and
             handle_alloc_error is M.abort, a leaf (LawProof/WithinLaws.lean)
 X_noIssue   X_within, by noIssue_of_within
 X_always    the same walk with BufIn fp, the effects that write cells of fp only
             (LawProof/AlwaysCalc.lean): every world the run passes through is Stays fp of
             its start (LawProof/AlwaysLaws.lean and the file of each call)
```

A companion alone does not exclude undefined behaviour. `M.ub` has every form: it is within
every footprint (`M.within_ub`), issues nothing (`M.noIssue_ub`) and passes through its start
only (`M.always_ub`). Only the `wp` law of the call rules UB out, so `wpv_buf` and
`wpv_bind_noIssue` take it next to the companion. A companion says nothing about a panic or
divergence either: the `wp` law states those outcomes.

A companion whose call may drop a `Bytes` (the drop of an `IoBuf`, `IoBufMut` or `IoBufs`,
`freeze`, `copy_from_slice`, `From<IoBuf> for Bytes`, the drop of a `Bytes`) takes the premise
`OwnerDropsRun callerOwners` (`LawProof/WithinCalc.lean`): the `Drop` of a caller's owner type,
which `From<Bytes> for IoBuf` lets reach the last drop of a buffer, performs only cell
operations that are no lock and no rlock. Rust runs whatever code the caller wrote there.
-/

namespace Commonware.Buf

open Commonware Commonware.Runtime
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.bufs

variable {α β : Type}

/-! ## The effects of buffer code -/

theorem bufEff_noIssue {e : Eff} (h : BufEff e) : ∀ r, e ≠ .issue r := by
  intro r he; subst he; exact h

/-- Code with buffer effects only issues nothing. -/
theorem noIssue_of_within {m : M α} (h : m.Within BufEff) : m.NoIssue := by
  first
  | exact Commonware.LawProof.noIssue_of_within
  | (apply Commonware.LawProof.noIssue_of_within <;> assumption)
  | (apply Commonware.LawProof.noIssue_of_within; done)

/-- `S` looks only at the disk, the requests, the replies, the ticket counter, the oracle tape
and the trace: not at cells and not at the oracle position. -/
def CellBlind (S : World → Prop) : Prop :=
  ∀ w w', w'.disk = w.disk → w'.pending = w.pending → w'.done = w.done → w'.next = w.next →
    w'.tape = w.tape → w'.trace = w.trace → S w → S w'

/-- Every buffer effect keeps a predicate blind to cells. It never crashes. -/
theorem stable_bufEff {S : World → Prop} (hS : CellBlind S) : World.Stable BufEff S := by
  constructor
  · intro e he w r w' hw hx
    cases e with
    | cell op =>
      simp only [World.exec] at hx
      split at hx
      · simp only [Exec.next.injEq] at hx
        obtain ⟨-, rfl⟩ := hx
        exact hS w _ rfl rfl rfl rfl rfl rfl hw
      · exact nomatch hx
    | draw =>
      simp only [World.exec, Exec.next.injEq] at hx
      obtain ⟨-, rfl⟩ := hx
      exact hS w _ rfl rfl rfl rfl rfl rfl hw
    | _ => exact he.elim
  · intro e he w w' _ hx
    cases e with
    | cell op =>
      simp only [World.exec] at hx
      split at hx <;> exact nomatch hx
    | draw => exact nomatch hx
    | _ => exact he.elim

/-- Crash safety is blind to cells. -/
theorem safeAt_cellBlind (I : Disk → Prop) : CellBlind (SafeAt I) :=
  fun _ _ hd hp _ _ _ _ h => h.congr hd hp

/-- Code with buffer effects only keeps a predicate blind to cells in every world it passes
through, whatever the world. -/
theorem always_of_within {m : M α} {S : World → Prop} {w : World} (hm : m.Within BufEff)
    (hS : CellBlind S) (hw : S w) : m.Always S w :=
  hm.always (stable_bufEff hS) hw

/-- Code with buffer effects only passes only through worlds with the weak memory and the thread
views of its start: a cell operation and a draw write neither. -/
theorem always_keepsWeak {m : M α} {w : World} (hm : m.Within BufEff) :
    m.Always (fun w' => w'.weak = w.weak ∧ w'.views = w.views) w := by
  refine hm.always ⟨?_, ?_⟩ ⟨rfl, rfl⟩
  · intro e he w₁ r w₂ hw hx
    cases e with
    | cell op =>
      simp only [World.exec] at hx
      split at hx
      · simp only [Exec.next.injEq] at hx
        obtain ⟨-, rfl⟩ := hx
        exact hw
      · exact nomatch hx
    | draw =>
      simp only [World.exec, Exec.next.injEq] at hx
      obtain ⟨-, rfl⟩ := hx
      exact hw
    | _ => exact he.elim
  · intro e he w₁ w₂ _ hx
    cases e with
    | cell op =>
      simp only [World.exec] at hx
      split at hx <;> exact nomatch hx
    | draw => exact nomatch hx
    | _ => exact he.elim

/-! ## The worlds of one buffer call -/

/-- `V` is kept by every change that `Stays fp` allows. -/
def StaysStable (fp : List Nat) (V : World → Prop) : Prop :=
  ∀ w w', Stays fp w w' → V w → V w'

theorem staysStable_of_cellBlind {fp : List Nat} {S : World → Prop} (hS : CellBlind S) :
    StaysStable fp S := fun w w' h hw => hS w w' h.1 h.2.1 h.2.2.1 h.2.2.2.1 h.2.2.2.2.1
      h.2.2.2.2.2.1 hw

theorem safeAt_staysStable (fp : List Nat) (I : Disk → Prop) : StaysStable fp (SafeAt I) :=
  staysStable_of_cellBlind (safeAt_cellBlind I)

/-- A cell outside the footprint keeps its slot. -/
theorem staysStable_cell {fp : List Nat} (c : Nat) (hc : c ∉ fp) (x : CellSlot) :
    StaysStable fp (fun w => w.cells[c]? = some x) := by
  rintro w w' ⟨-, -, -, -, -, -, -, -, -, -, hk⟩ hx
  have hlt : c < w.cells.length := by
    rcases Nat.lt_or_ge c w.cells.length with h | h
    · exact h
    · rw [List.getElem?_eq_none h] at hx; exact nomatch hx
  exact (hk c hlt hc).trans hx

/-- Every world of the run differs from the start only as `Stays fp` allows: a predicate kept
by such changes holds in all of them. -/
theorem always_of_stays {m : M α} {fp : List Nat} {w : World} {V : World → Prop}
    (hm : m.Always (Stays fp w) w) (hV : StaysStable fp V) (hv : V w) : m.Always V w :=
  hm.mono fun w' hs => hV w w' hs hv

/-! ## Building the companions -/

/-- The companions of one call: its effects are buffer effects, and every world it passes
through differs from the start only as `Stays fp` allows. -/
structure BufRun (m : M α) (fp : List Nat) (w : World) : Prop where
  within : m.Within BufEff
  stays : m.Always (Stays fp w) w

theorem BufRun.noIssue {m : M α} {fp : List Nat} {w : World} (h : BufRun m fp w) :
    m.NoIssue := noIssue_of_within h.within

theorem BufRun.always {m : M α} {fp : List Nat} {w : World} {V : World → Prop}
    (h : BufRun m fp w) (hV : StaysStable fp V) (hv : V w) : m.Always V w :=
  always_of_stays h.stays hV hv

theorem bufRun_pure (a : α) (fp : List Nat) (w : World) : BufRun (pure a : M α) fp w :=
  ⟨M.within_pure a, M.always_pure.mpr (stays_refl fp w)⟩

theorem bufRun_panic (fp : List Nat) (w : World) : BufRun (M.panic : M α) fp w :=
  ⟨M.within_panic, M.always_panic.mpr (stays_refl fp w)⟩

/-- An assertion, then the rest. -/
theorem bufRun_massert {b : Bool} {f : Unit → M α} {fp : List Nat} {w : World}
    (h : b = true → BufRun (f ()) fp w) : BufRun (massert b >>= f) fp w := by
  cases b with
  | false =>
    simp only [massert, Bool.false_eq_true, ite_false, M.panic_bind]
    exact bufRun_panic _ _
  | true => simp only [massert, ite_true, pure_bind]; exact h rfl

/-- A test, then a value or a panic. -/
theorem bufRun_ite (c : Prop) [Decidable c] (a : α) (fp : List Nat) (w : World) :
    BufRun (if c then pure a else M.panic) fp w := by
  split
  · exact bufRun_pure _ _ _
  · exact bufRun_panic _ _

/-! ## The companions of each law

For each `wp` law `X` of `Std/BufferLaws.lean` and `Std/BufferLawsOps.lean`: `X_within`,
`X_noIssue` and `X_always`. The footprint of `X_always` is that of the handles the call
takes, as in the `X_stays` companions of `Std/BufferLawsGuar.lean`. Its premise is that of the
`wp` law, which `rely` keeps. The equations (`capacity_eq`, `set_len_eq`, `truncate_eq`,
`buf_len'_eq`, `buf_is_empty_eq`, `mut_len'_eq`, `clear_eq`) need no companion: a pure call or
a panic passes through its start only (`M.always_pure`, `M.always_panic`).
-/

/-- `IoBufMut::with_capacity` performs cell operations and draws only. -/
theorem with_capacity_within (n : Usize) :
    (IoBufMut.with_capacity n).Within BufEff := by
  first
  | exact Commonware.LawProof.with_capacity_within
  | (apply Commonware.LawProof.with_capacity_within <;> assumption)
  | (apply Commonware.LawProof.with_capacity_within; done)

theorem with_capacity_noIssue (n : Usize) :
    (IoBufMut.with_capacity n).NoIssue := by
  first
  | exact Commonware.LawProof.with_capacity_noIssue
  | (apply Commonware.LawProof.with_capacity_noIssue <;> assumption)
  | (apply Commonware.LawProof.with_capacity_noIssue; done)

/-- `IoBufMut::with_capacity`: every world it passes through differs from the start only in the
cells of the handles it takes, new cells and the oracle position. -/
theorem with_capacity_always {w : World} {hs : List Handle} (n : Usize)
    (_hb : Bufs w hs) :
    (IoBufMut.with_capacity n).Always
      (Stays (foot w []) w) w := by
  first
  | exact Commonware.LawProof.with_capacity_always
  | (apply Commonware.LawProof.with_capacity_always <;> assumption)
  | (apply Commonware.LawProof.with_capacity_always; done)

/-- `AsRef<[u8]> of IoBufMut` performs cell operations and draws only. -/
theorem as_ref_within (b : IoBufMut) :
    (core.convert.AsRef.as_ref (T := Array U8) b).Within BufEff := by
  first
  | exact Commonware.LawProof.as_ref_within
  | (apply Commonware.LawProof.as_ref_within <;> assumption)
  | (apply Commonware.LawProof.as_ref_within; done)

theorem as_ref_noIssue (b : IoBufMut) :
    (core.convert.AsRef.as_ref (T := Array U8) b).NoIssue := by
  first
  | exact Commonware.LawProof.as_ref_noIssue
  | (apply Commonware.LawProof.as_ref_noIssue <;> assumption)
  | (apply Commonware.LawProof.as_ref_noIssue; done)

/-- `AsRef<[u8]> of IoBufMut`: every world it passes through differs from the start only in the
cells of the handles it takes, new cells and the oracle position. -/
theorem as_ref_always {w : World} {hs : List Handle} (b : IoBufMut)
    (_hb : Bufs w (.mut b :: hs)) :
    (core.convert.AsRef.as_ref (T := Array U8) b).Always
      (Stays (foot w [.mut b]) w) w := by
  first
  | exact Commonware.LawProof.as_ref_always
  | (apply Commonware.LawProof.as_ref_always <;> assumption)
  | (apply Commonware.LawProof.as_ref_always; done)

/-- `IoBufMut::freeze` performs cell operations and draws only. -/
theorem freeze_within [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBufMut) :
    (IoBufMut.freeze b).Within BufEff := by
  first
  | exact Commonware.LawProof.freeze_within
  | (apply Commonware.LawProof.freeze_within <;> assumption)
  | (apply Commonware.LawProof.freeze_within; done)

theorem freeze_noIssue [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBufMut) :
    (IoBufMut.freeze b).NoIssue := by
  first
  | exact Commonware.LawProof.freeze_noIssue
  | (apply Commonware.LawProof.freeze_noIssue <;> assumption)
  | (apply Commonware.LawProof.freeze_noIssue; done)

/-- `IoBufMut::freeze`: every world it passes through differs from the start only in the cells of
the handles it takes, new cells and the oracle position. -/
theorem freeze_always {w : World} {hs : List Handle} (b : IoBufMut)
    (_hb : Bufs w (.mut b :: hs)) :
    (IoBufMut.freeze b).Always
      (Stays (foot w [.mut b]) w) w := by
  first
  | exact Commonware.LawProof.freeze_always
  | (apply Commonware.LawProof.freeze_always <;> assumption)
  | (apply Commonware.LawProof.freeze_always; done)

/-- `From<IoBufMut> for IoBufs` performs cell operations and draws only. -/
theorem into_bufs_within [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBufMut) :
    (core.convert.From.«from» (Self := IoBufs) b).Within BufEff := by
  first
  | exact Commonware.LawProof.into_bufs_within
  | (apply Commonware.LawProof.into_bufs_within <;> assumption)
  | (apply Commonware.LawProof.into_bufs_within; done)

theorem into_bufs_noIssue [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBufMut) :
    (core.convert.From.«from» (Self := IoBufs) b).NoIssue := by
  first
  | exact Commonware.LawProof.into_bufs_noIssue
  | (apply Commonware.LawProof.into_bufs_noIssue <;> assumption)
  | (apply Commonware.LawProof.into_bufs_noIssue; done)

/-- `From<IoBufMut> for IoBufs`: every world it passes through differs from the start only in the
cells of the handles it takes, new cells and the oracle position (no target yet, bufs.rs). -/
theorem into_bufs_always {w : World} {hs : List Handle} (b : IoBufMut)
    (_hb : Bufs w (.mut b :: hs)) :
    (core.convert.From.«from» (Self := IoBufs) b).Always
      (Stays (foot w [.mut b]) w) w := by
  first
  | exact Commonware.LawProof.into_bufs_always
  | (apply Commonware.LawProof.into_bufs_always <;> assumption)
  | (apply Commonware.LawProof.into_bufs_always; done)

/-- `Default for IoBufMut` performs cell operations and draws only. -/
theorem default_mut_within :
    (core.default.Default.default (Self := IoBufMut)).Within BufEff := by
  first
  | exact Commonware.LawProof.default_mut_within
  | (apply Commonware.LawProof.default_mut_within <;> assumption)
  | (apply Commonware.LawProof.default_mut_within; done)

theorem default_mut_noIssue :
    (core.default.Default.default (Self := IoBufMut)).NoIssue := by
  first
  | exact Commonware.LawProof.default_mut_noIssue
  | (apply Commonware.LawProof.default_mut_noIssue <;> assumption)
  | (apply Commonware.LawProof.default_mut_noIssue; done)

/-- `Default for IoBufMut`: every world it passes through differs from the start only in the
cells of the handles it takes, new cells and the oracle position. -/
theorem default_mut_always {w : World} {hs : List Handle}
    (_hb : Bufs w hs) :
    (core.default.Default.default (Self := IoBufMut)).Always
      (Stays (foot w []) w) w := by
  first
  | exact Commonware.LawProof.default_mut_always
  | (apply Commonware.LawProof.default_mut_always <;> assumption)
  | (apply Commonware.LawProof.default_mut_always; done)

/-- `IoBufMut::zeroed` performs cell operations and draws only. -/
theorem zeroed_within (n : Usize) :
    (IoBufMut.zeroed n).Within BufEff := by
  first
  | exact Commonware.LawProof.zeroed_within
  | (apply Commonware.LawProof.zeroed_within <;> assumption)
  | (apply Commonware.LawProof.zeroed_within; done)

theorem zeroed_noIssue (n : Usize) :
    (IoBufMut.zeroed n).NoIssue := by
  first
  | exact Commonware.LawProof.zeroed_noIssue
  | (apply Commonware.LawProof.zeroed_noIssue <;> assumption)
  | (apply Commonware.LawProof.zeroed_noIssue; done)

/-- `IoBufMut::zeroed`: every world it passes through differs from the start only in the cells of
the handles it takes, new cells and the oracle position. -/
theorem zeroed_always {w : World} {hs : List Handle} (n : Usize)
    (_hb : Bufs w hs) :
    (IoBufMut.zeroed n).Always
      (Stays (foot w []) w) w := by
  first
  | exact Commonware.LawProof.zeroed_always
  | (apply Commonware.LawProof.zeroed_always <;> assumption)
  | (apply Commonware.LawProof.zeroed_always; done)

/-- `Default for IoBuf` performs cell operations and draws only. -/
theorem default_buf_within :
    (core.default.Default.default (Self := IoBuf)).Within BufEff := by
  first
  | exact Commonware.LawProof.default_buf_within
  | (apply Commonware.LawProof.default_buf_within <;> assumption)
  | (apply Commonware.LawProof.default_buf_within; done)

theorem default_buf_noIssue :
    (core.default.Default.default (Self := IoBuf)).NoIssue := by
  first
  | exact Commonware.LawProof.default_buf_noIssue
  | (apply Commonware.LawProof.default_buf_noIssue <;> assumption)
  | (apply Commonware.LawProof.default_buf_noIssue; done)

/-- `Default for IoBuf`: every world it passes through differs from the start only in the cells
of the handles it takes, new cells and the oracle position. -/
theorem default_buf_always {w : World} {hs : List Handle}
    (_hb : Bufs w hs) :
    (core.default.Default.default (Self := IoBuf)).Always
      (Stays (foot w []) w) w := by
  first
  | exact Commonware.LawProof.default_buf_always
  | (apply Commonware.LawProof.default_buf_always <;> assumption)
  | (apply Commonware.LawProof.default_buf_always; done)

/-- `IoBuf::copy_from_slice` performs cell operations and draws only. -/
theorem copy_from_slice_within [LawProof.OwnerDropsRun RawBytes.callerOwners] (data : Array U8) :
    (IoBuf.copy_from_slice data).Within BufEff := by
  first
  | exact Commonware.LawProof.copy_from_slice_within
  | (apply Commonware.LawProof.copy_from_slice_within <;> assumption)
  | (apply Commonware.LawProof.copy_from_slice_within; done)

theorem copy_from_slice_noIssue [LawProof.OwnerDropsRun RawBytes.callerOwners] (data : Array U8) :
    (IoBuf.copy_from_slice data).NoIssue := by
  first
  | exact Commonware.LawProof.copy_from_slice_noIssue
  | (apply Commonware.LawProof.copy_from_slice_noIssue <;> assumption)
  | (apply Commonware.LawProof.copy_from_slice_noIssue; done)

set_option linter.unusedVariables false in
/-- `IoBuf::copy_from_slice`: every world it passes through differs from the start only in the
cells of the handles it takes, new cells and the oracle position. Premises:
the handles `hs` are valid, and `data` has fewer than `2 ^ 63` bytes, as every Rust slice. -/
theorem copy_from_slice_always {w : World} {hs : List Handle} (data : Array U8)
    (hb : Bufs w hs) (hdata : data.size < 2 ^ 63) :
    (IoBuf.copy_from_slice data).Always
      (Stays (foot w []) w) w := by
  first
  | exact Commonware.LawProof.copy_from_slice_always
  | (apply Commonware.LawProof.copy_from_slice_always <;> assumption)
  | (apply Commonware.LawProof.copy_from_slice_always; done)

/-- `BufMut::put_slice of IoBufMut` performs cell operations and draws only. -/
theorem put_within (b : IoBufMut) (src : Array U8) :
    (bytes.buf.buf_mut.BufMut.put_slice b src).Within BufEff := by
  first
  | exact Commonware.LawProof.put_within
  | (apply Commonware.LawProof.put_within <;> assumption)
  | (apply Commonware.LawProof.put_within; done)

theorem put_noIssue (b : IoBufMut) (src : Array U8) :
    (bytes.buf.buf_mut.BufMut.put_slice b src).NoIssue := by
  first
  | exact Commonware.LawProof.put_noIssue
  | (apply Commonware.LawProof.put_noIssue <;> assumption)
  | (apply Commonware.LawProof.put_noIssue; done)

/-- `BufMut::put_slice of IoBufMut`: every world it passes through differs from the start only in
the cells of the handles it takes, new cells and the oracle position. -/
theorem put_always {w : World} {hs : List Handle} (b : IoBufMut) (src : Array U8)
    (_hb : Bufs w (.mut b :: hs)) :
    (bytes.buf.buf_mut.BufMut.put_slice b src).Always
      (Stays (foot w [.mut b]) w) w := by
  first
  | exact Commonware.LawProof.put_always
  | (apply Commonware.LawProof.put_always <;> assumption)
  | (apply Commonware.LawProof.put_always; done)

/-- `BufMut::put_bytes of IoBufMut` performs cell operations and draws only. -/
theorem put_bytes_within (b : IoBufMut) (val : U8) (cnt : Usize) :
    (bytes.buf.buf_mut.BufMut.put_bytes b val cnt).Within BufEff := by
  first
  | exact Commonware.LawProof.put_bytes_within
  | (apply Commonware.LawProof.put_bytes_within <;> assumption)
  | (apply Commonware.LawProof.put_bytes_within; done)

/-- `AsRef<[u8]> of IoBuf` performs cell operations and draws only. -/
theorem buf_as_ref_within (b : IoBuf) :
    (core.convert.AsRef.as_ref (T := Array U8) b).Within BufEff := by
  first
  | exact Commonware.LawProof.buf_as_ref_within
  | (apply Commonware.LawProof.buf_as_ref_within <;> assumption)
  | (apply Commonware.LawProof.buf_as_ref_within; done)

theorem buf_as_ref_noIssue (b : IoBuf) :
    (core.convert.AsRef.as_ref (T := Array U8) b).NoIssue := by
  first
  | exact Commonware.LawProof.buf_as_ref_noIssue
  | (apply Commonware.LawProof.buf_as_ref_noIssue <;> assumption)
  | (apply Commonware.LawProof.buf_as_ref_noIssue; done)

/-- `AsRef<[u8]> of IoBuf`: every world it passes through differs from the start only in the
cells of the handles it takes, new cells and the oracle position. -/
theorem buf_as_ref_always {w : World} {hs : List Handle} (b : IoBuf)
    (_hb : Bufs w (.buf b :: hs)) :
    (core.convert.AsRef.as_ref (T := Array U8) b).Always
      (Stays (foot w [.buf b]) w) w := by
  first
  | exact Commonware.LawProof.buf_as_ref_always
  | (apply Commonware.LawProof.buf_as_ref_always <;> assumption)
  | (apply Commonware.LawProof.buf_as_ref_always; done)

/-- `IoBuf::slice` over a range of any type `R` performs cell operations and draws only, when
the bounds and the drop of `R` do. -/
theorem slice_within_of {R : Type} [core.marker.Destruct R]
    [core.ops.range.RangeBounds R Usize]
    (hs : ∀ r : R, (core.ops.range.RangeBounds.start_bound (T := Usize) r).Within BufEff)
    (he : ∀ r : R, (core.ops.range.RangeBounds.end_bound (T := Usize) r).Within BufEff)
    (hd : ∀ r : R, (core.marker.Destruct.drop_glue r).Within BufEff)
    (b : IoBuf) (r : R) : (IoBuf.slice b r).Within BufEff := by
  first
  | exact Commonware.LawProof.slice_within_of
  | (apply Commonware.LawProof.slice_within_of <;> assumption)
  | (apply Commonware.LawProof.slice_within_of; done)

theorem slice_noIssue_of {R : Type} [core.marker.Destruct R]
    [core.ops.range.RangeBounds R Usize]
    (hs : ∀ r : R, (core.ops.range.RangeBounds.start_bound (T := Usize) r).Within BufEff)
    (he : ∀ r : R, (core.ops.range.RangeBounds.end_bound (T := Usize) r).Within BufEff)
    (hd : ∀ r : R, (core.marker.Destruct.drop_glue r).Within BufEff)
    (b : IoBuf) (r : R) : (IoBuf.slice b r).NoIssue := by
  first
  | exact Commonware.LawProof.slice_noIssue_of
  | (apply Commonware.LawProof.slice_noIssue_of <;> assumption)
  | (apply Commonware.LawProof.slice_noIssue_of; done)

/-- `IoBuf::slice`, over a range whose bounds and drop are plain values: every world it passes
through differs from the start only in the cells of the handles it takes, new cells and the
oracle position. -/
theorem slice_always {w : World} {hs : List Handle} {R : Type} [core.marker.Destruct R]
    [core.ops.range.RangeBounds R Usize] {s e : core.ops.range.Bound Usize} (b : IoBuf) (r : R)
    (hs1 : core.ops.range.RangeBounds.start_bound r = pure s)
    (he1 : core.ops.range.RangeBounds.end_bound r = pure e)
    (hd : core.marker.Destruct.drop_glue r = pure ()) (_hb : Bufs w (.buf b :: hs)) :
    (IoBuf.slice b r).Always (Stays (foot w [.buf b]) w) w := by
  first
  | exact Commonware.LawProof.slice_always
  | (apply Commonware.LawProof.slice_always <;> assumption)
  | (apply Commonware.LawProof.slice_always; done)

/-- `Clone for IoBuf` performs cell operations and draws only. -/
theorem clone_within (b : IoBuf) :
    (core.clone.Clone.clone b).Within BufEff := by
  first
  | exact Commonware.LawProof.clone_within
  | (apply Commonware.LawProof.clone_within <;> assumption)
  | (apply Commonware.LawProof.clone_within; done)

theorem clone_noIssue (b : IoBuf) :
    (core.clone.Clone.clone b).NoIssue := by
  first
  | exact Commonware.LawProof.clone_noIssue
  | (apply Commonware.LawProof.clone_noIssue <;> assumption)
  | (apply Commonware.LawProof.clone_noIssue; done)

/-- `Clone for IoBuf`: every world it passes through differs from the start only in the cells of
the handles it takes, new cells and the oracle position. -/
theorem clone_always {w : World} {hs : List Handle} (b : IoBuf)
    (_hb : Bufs w (.buf b :: hs)) :
    (core.clone.Clone.clone b).Always
      (Stays (foot w [.buf b]) w) w := by
  first
  | exact Commonware.LawProof.clone_always
  | (apply Commonware.LawProof.clone_always <;> assumption)
  | (apply Commonware.LawProof.clone_always; done)

/-- `Drop for IoBuf` performs cell operations and draws only. -/
theorem drop_buf_within [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBuf) :
    (core.marker.Destruct.drop_glue b).Within BufEff := by
  first
  | exact Commonware.LawProof.drop_buf_within
  | (apply Commonware.LawProof.drop_buf_within <;> assumption)
  | (apply Commonware.LawProof.drop_buf_within; done)

theorem drop_buf_noIssue [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBuf) :
    (core.marker.Destruct.drop_glue b).NoIssue := by
  first
  | exact Commonware.LawProof.drop_buf_noIssue
  | (apply Commonware.LawProof.drop_buf_noIssue <;> assumption)
  | (apply Commonware.LawProof.drop_buf_noIssue; done)

/-- `Drop for IoBuf`: every world it passes through differs from the start only in the cells of
the handles it takes, new cells and the oracle position. -/
theorem drop_buf_always {w : World} {hs : List Handle} (b : IoBuf)
    (_hb : Bufs w (.buf b :: hs)) :
    (core.marker.Destruct.drop_glue b).Always
      (Stays (foot w [.buf b]) w) w := by
  first
  | exact Commonware.LawProof.drop_buf_always
  | (apply Commonware.LawProof.drop_buf_always <;> assumption)
  | (apply Commonware.LawProof.drop_buf_always; done)

/-- `Drop for IoBufMut` performs cell operations and draws only. -/
theorem drop_mut_within [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBufMut) :
    (core.marker.Destruct.drop_glue b).Within BufEff := by
  first
  | exact Commonware.LawProof.drop_mut_within
  | (apply Commonware.LawProof.drop_mut_within <;> assumption)
  | (apply Commonware.LawProof.drop_mut_within; done)

theorem drop_mut_noIssue [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBufMut) :
    (core.marker.Destruct.drop_glue b).NoIssue := by
  first
  | exact Commonware.LawProof.drop_mut_noIssue
  | (apply Commonware.LawProof.drop_mut_noIssue <;> assumption)
  | (apply Commonware.LawProof.drop_mut_noIssue; done)

/-- `Drop for IoBufMut`: every world it passes through differs from the start only in the cells
of the handles it takes, new cells and the oracle position. -/
theorem drop_mut_always {w : World} {hs : List Handle} (b : IoBufMut)
    (_hb : Bufs w (.mut b :: hs)) :
    (core.marker.Destruct.drop_glue b).Always
      (Stays (foot w [.mut b]) w) w := by
  first
  | exact Commonware.LawProof.drop_mut_always
  | (apply Commonware.LawProof.drop_mut_always <;> assumption)
  | (apply Commonware.LawProof.drop_mut_always; done)

/-- `Drop for IoBufs` performs cell operations and draws only. -/
theorem drop_bufs_within [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBufs) :
    (core.marker.Destruct.drop_glue b).Within BufEff := by
  first
  | exact Commonware.LawProof.drop_bufs_within
  | (apply Commonware.LawProof.drop_bufs_within <;> assumption)
  | (apply Commonware.LawProof.drop_bufs_within; done)

theorem drop_bufs_noIssue [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBufs) :
    (core.marker.Destruct.drop_glue b).NoIssue := by
  first
  | exact Commonware.LawProof.drop_bufs_noIssue
  | (apply Commonware.LawProof.drop_bufs_noIssue <;> assumption)
  | (apply Commonware.LawProof.drop_bufs_noIssue; done)

/-- `Drop for IoBufMut` never stops a poll. -/
theorem drop_mut_within_run [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBufMut) :
    (core.marker.Destruct.drop_glue b).Within BufRunEff := by
  first
  | exact Commonware.LawProof.drop_mut_within_run
  | (apply Commonware.LawProof.drop_mut_within_run <;> assumption)
  | (apply Commonware.LawProof.drop_mut_within_run; done)

/-- `Drop for IoBufs` never stops a poll. -/
theorem drop_bufs_within_run [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBufs) :
    (core.marker.Destruct.drop_glue b).Within BufRunEff := by
  first
  | exact Commonware.LawProof.drop_bufs_within_run
  | (apply Commonware.LawProof.drop_bufs_within_run <;> assumption)
  | (apply Commonware.LawProof.drop_bufs_within_run; done)

/-- `Drop for IoBufs`: every world it passes through differs from the start only in the cells of
the handles it takes, new cells and the oracle position (no target yet, bufs.rs). -/
theorem drop_bufs_always {w : World} {hs : List Handle} (b : IoBufs)
    (_hb : Bufs w (.bufs b :: hs)) :
    (core.marker.Destruct.drop_glue b).Always
      (Stays (foot w [.bufs b]) w) w := by
  first
  | exact Commonware.LawProof.drop_bufs_always
  | (apply Commonware.LawProof.drop_bufs_always <;> assumption)
  | (apply Commonware.LawProof.drop_bufs_always; done)

/-- `From<IoBuf> for IoBufMut` performs cell operations and draws only. -/
theorem into_mut_within [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBuf) :
    (core.convert.From.«from» (Self := IoBufMut) b).Within BufEff := by
  first
  | exact Commonware.LawProof.into_mut_within
  | (apply Commonware.LawProof.into_mut_within <;> assumption)
  | (apply Commonware.LawProof.into_mut_within; done)

theorem into_mut_noIssue [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBuf) :
    (core.convert.From.«from» (Self := IoBufMut) b).NoIssue := by
  first
  | exact Commonware.LawProof.into_mut_noIssue
  | (apply Commonware.LawProof.into_mut_noIssue <;> assumption)
  | (apply Commonware.LawProof.into_mut_noIssue; done)

/-- `From<IoBuf> for IoBufMut`: every world it passes through differs from the start only in the
cells of the handles it takes, new cells and the oracle position. -/
theorem into_mut_always {w : World} {hs : List Handle} (b : IoBuf)
    (_hb : Bufs w (.buf b :: hs)) :
    (core.convert.From.«from» (Self := IoBufMut) b).Always
      (Stays (foot w [.buf b]) w) w := by
  first
  | exact Commonware.LawProof.into_mut_always
  | (apply Commonware.LawProof.into_mut_always <;> assumption)
  | (apply Commonware.LawProof.into_mut_always; done)

/-- `From<IoBuf> for Bytes` performs cell operations and draws only. -/
theorem into_bytes_within [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBuf) :
    (core.convert.From.«from» (Self := RawBytes.Bytes) b).Within BufEff := by
  first
  | exact Commonware.LawProof.into_bytes_within
  | (apply Commonware.LawProof.into_bytes_within <;> assumption)
  | (apply Commonware.LawProof.into_bytes_within; done)

theorem into_bytes_noIssue [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBuf) :
    (core.convert.From.«from» (Self := RawBytes.Bytes) b).NoIssue := by
  first
  | exact Commonware.LawProof.into_bytes_noIssue
  | (apply Commonware.LawProof.into_bytes_noIssue <;> assumption)
  | (apply Commonware.LawProof.into_bytes_noIssue; done)

/-- `From<IoBuf> for Bytes`: every world it passes through differs from the start only in the
cells of the handles it takes, new cells and the oracle position. -/
theorem into_bytes_always {w : World} {hs : List Handle} (b : IoBuf)
    (_hb : Bufs w (.buf b :: hs)) :
    (core.convert.From.«from» (Self := RawBytes.Bytes) b).Always
      (Stays (foot w [.buf b]) w) w := by
  first
  | exact Commonware.LawProof.into_bytes_always
  | (apply Commonware.LawProof.into_bytes_always <;> assumption)
  | (apply Commonware.LawProof.into_bytes_always; done)

/-- `From<IoBuf> for IoBufs` performs cell operations and draws only. -/
theorem buf_into_bufs_within (b : IoBuf) :
    (core.convert.From.«from» (Self := IoBufs) b).Within BufEff := by
  first
  | exact Commonware.LawProof.buf_into_bufs_within
  | (apply Commonware.LawProof.buf_into_bufs_within <;> assumption)
  | (apply Commonware.LawProof.buf_into_bufs_within; done)

theorem buf_into_bufs_noIssue (b : IoBuf) :
    (core.convert.From.«from» (Self := IoBufs) b).NoIssue := by
  first
  | exact Commonware.LawProof.buf_into_bufs_noIssue
  | (apply Commonware.LawProof.buf_into_bufs_noIssue <;> assumption)
  | (apply Commonware.LawProof.buf_into_bufs_noIssue; done)

/-- `From<IoBuf> for IoBufs`: every world it passes through differs from the start only in the
cells of the handles it takes, new cells and the oracle position (no target yet, bufs.rs). -/
theorem buf_into_bufs_always {w : World} {hs : List Handle} (b : IoBuf)
    (_hb : Bufs w (.buf b :: hs)) :
    (core.convert.From.«from» (Self := IoBufs) b).Always
      (Stays (foot w [.buf b]) w) w := by
  first
  | exact Commonware.LawProof.buf_into_bufs_always
  | (apply Commonware.LawProof.buf_into_bufs_always <;> assumption)
  | (apply Commonware.LawProof.buf_into_bufs_always; done)

/-- `From<Vec<u8>> for IoBufs` performs cell operations and draws only. -/
theorem bufs_from_vec_within
    [LawProof.OwnerDropsRun RawBytes.callerOwners] (v : alloc.vec.Vec U8 alloc.alloc.Global) :
    (core.convert.From.«from» (Self := IoBufs) v).Within BufEff := by
  first
  | exact Commonware.LawProof.bufs_from_vec_within
  | (apply Commonware.LawProof.bufs_from_vec_within <;> assumption)
  | (apply Commonware.LawProof.bufs_from_vec_within; done)

theorem bufs_from_vec_noIssue
    [LawProof.OwnerDropsRun RawBytes.callerOwners] (v : alloc.vec.Vec U8 alloc.alloc.Global) :
    (core.convert.From.«from» (Self := IoBufs) v).NoIssue := by
  first
  | exact Commonware.LawProof.bufs_from_vec_noIssue
  | (apply Commonware.LawProof.bufs_from_vec_noIssue <;> assumption)
  | (apply Commonware.LawProof.bufs_from_vec_noIssue; done)

/-- `Default for IoBufs` performs cell operations and draws only. -/
theorem bufs_default_within :
    (core.default.Default.default (Self := IoBufs)).Within BufEff := by
  first
  | exact Commonware.LawProof.bufs_default_within
  | (apply Commonware.LawProof.bufs_default_within <;> assumption)
  | (apply Commonware.LawProof.bufs_default_within; done)

theorem bufs_default_noIssue :
    (core.default.Default.default (Self := IoBufs)).NoIssue := by
  first
  | exact Commonware.LawProof.bufs_default_noIssue
  | (apply Commonware.LawProof.bufs_default_noIssue <;> assumption)
  | (apply Commonware.LawProof.bufs_default_noIssue; done)

/-- `Default for IoBufs`: every world it passes through differs from the start only in the cells
of the handles it takes, new cells and the oracle position (no target yet, bufs.rs). -/
theorem bufs_default_always {w : World} {hs : List Handle}
    (_hb : Bufs w hs) :
    (core.default.Default.default (Self := IoBufs)).Always
      (Stays (foot w []) w) w := by
  first
  | exact Commonware.LawProof.bufs_default_always
  | (apply Commonware.LawProof.bufs_default_always <;> assumption)
  | (apply Commonware.LawProof.bufs_default_always; done)

/--
`Default for IoBufs` returns a chunk list whose length reads as zero with no effect:
`IoBufs::len` of it is the equation `pure 0`. The effects on the way are cell operations
and draws.
Premise: the footprint `A` holds every cell operation and draw. Outcomes: the fact speaks
about returns only. `bufs_default` says the call returns, with no panic, UB, crash or
divergence.
-/
theorem bufs_default_len {A B : Eff → Prop} (_hA : ∀ e, BufEff e → A e) :
    (core.default.Default.default (Self := IoBufs)).Until A B
      (fun d => IoBufs.len d = pure (0 : Usize)) := by
  first
  | exact Commonware.LawProof.bufs_default_len
  | (apply Commonware.LawProof.bufs_default_len <;> assumption)
  | (apply Commonware.LawProof.bufs_default_len; done)

/-- `IoBufs::len` performs cell operations and draws only. -/
theorem bufs_len_within (b : IoBufs) :
    (IoBufs.len b).Within BufEff := by
  first
  | exact Commonware.LawProof.bufs_len_within
  | (apply Commonware.LawProof.bufs_len_within <;> assumption)
  | (apply Commonware.LawProof.bufs_len_within; done)

theorem bufs_len_noIssue (b : IoBufs) :
    (IoBufs.len b).NoIssue := by
  first
  | exact Commonware.LawProof.bufs_len_noIssue
  | (apply Commonware.LawProof.bufs_len_noIssue <;> assumption)
  | (apply Commonware.LawProof.bufs_len_noIssue; done)

/-- `IoBufs::is_empty` performs cell operations and draws only. -/
theorem bufs_is_empty_within (b : IoBufs) :
    (IoBufs.is_empty b).Within BufEff := by
  first
  | exact Commonware.LawProof.bufs_is_empty_within
  | (apply Commonware.LawProof.bufs_is_empty_within <;> assumption)
  | (apply Commonware.LawProof.bufs_is_empty_within; done)

theorem bufs_is_empty_noIssue (b : IoBufs) :
    (IoBufs.is_empty b).NoIssue := by
  first
  | exact Commonware.LawProof.bufs_is_empty_noIssue
  | (apply Commonware.LawProof.bufs_is_empty_noIssue <;> assumption)
  | (apply Commonware.LawProof.bufs_is_empty_noIssue; done)

/-- `IoBufs::is_empty`: every world it passes through differs from the start only in the cells of
the handles it takes, new cells and the oracle position (no target yet, bufs.rs). -/
theorem bufs_is_empty_always {w : World} {hs : List Handle} (b : IoBufs)
    (_hb : Bufs w (.bufs b :: hs)) :
    (IoBufs.is_empty b).Always
      (Stays (foot w [.bufs b]) w) w := by
  first
  | exact Commonware.LawProof.bufs_is_empty_always
  | (apply Commonware.LawProof.bufs_is_empty_always <;> assumption)
  | (apply Commonware.LawProof.bufs_is_empty_always; done)

/-- `IoBufs::append` performs cell operations and draws only. -/
theorem append_within [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBufs) (c : IoBuf) :
    (IoBufs.append b c).Within BufEff := by
  first
  | exact Commonware.LawProof.append_within
  | (apply Commonware.LawProof.append_within <;> assumption)
  | (apply Commonware.LawProof.append_within; done)

/-- `IoBufs::append` under the cleanups `lent` of a caller performs cell operations and draws
only, when each cleanup does at every chunk list. -/
theorem append_within_lent [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (b : IoBufs) (c : IoBuf) (lent : List (IoBufs → M Unit))
    (hl : ∀ x, M.AllWithin BufEff (lent.map fun e => e x)) :
    (IoBufs.append b c lent).Within BufEff := by
  first
  | exact Commonware.LawProof.append_within_lent b c lent hl
  | (apply Commonware.LawProof.append_within_lent <;> assumption)

/-- `IoBufsMut::coalesce` performs cell operations and draws only. -/
theorem coalesce_within [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : IoBufsMut) :
    (IoBufsMut.coalesce b).Within BufEff := by
  first
  | exact Commonware.LawProof.coalesce_within
  | (apply Commonware.LawProof.coalesce_within <;> assumption)
  | (apply Commonware.LawProof.coalesce_within; done)

/-- `IoBufsMut::coalesce`: every world it passes through differs from the start only in the cells
of the handles it takes, new cells and the oracle position (no target yet, bufs.rs). -/
theorem coalesce_always {w : World} {hs : List Handle} (b : IoBufsMut)
    (_hb : Bufs w (.muts b :: hs)) :
    (IoBufsMut.coalesce b).Always
      (Stays (foot w [.muts b]) w) w := by
  first
  | exact Commonware.LawProof.coalesce_always
  | (apply Commonware.LawProof.coalesce_always <;> assumption)
  | (apply Commonware.LawProof.coalesce_always; done)

/-- The buffer a storage read hands back is made with cell operations and draws only. -/
theorem readOut_within (bytes : Array U8) (capacity : Nat) :
    (readOut bytes capacity).Within BufEff := by
  first
  | exact Commonware.LawProof.readOut_within
  | (apply Commonware.LawProof.readOut_within <;> assumption)
  | (apply Commonware.LawProof.readOut_within; done)

/-- The buffer a storage read hands back: every world on the way differs from the start only
in new cells and the oracle position. -/
theorem readOut_always (bytes : Array U8) (capacity : Nat) {w : World} {hs : List Handle}
    (_hb : Bufs w hs) :
    (readOut bytes capacity).Always (Stays (foot w []) w) w := by
  first
  | exact Commonware.LawProof.readOut_always
  | (apply Commonware.LawProof.readOut_always <;> assumption)
  | (apply Commonware.LawProof.readOut_always; done)

/-- The read of the bytes a storage write sends performs cell operations and draws only. -/
theorem ioBytes_within (io : IoBufs) : (ioBytes io).Within BufEff := by
  first
  | exact Commonware.LawProof.ioBytes_within
  | (apply Commonware.LawProof.ioBytes_within <;> assumption)
  | (apply Commonware.LawProof.ioBytes_within; done)

/-- The read of the bytes a storage write sends: every world on the way differs from the start
only in the cells of `io` and the oracle position. -/
theorem ioBytes_always {w : World} {io : IoBufs} {hs : List Handle}
    (_hb : Bufs w (.bufs io :: hs)) :
    (ioBytes io).Always (Stays (foot w [.bufs io]) w) w := by
  first
  | exact Commonware.LawProof.ioBytes_always
  | (apply Commonware.LawProof.ioBytes_always <;> assumption)
  | (apply Commonware.LawProof.ioBytes_always; done)

open Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes in
/-- `AsRef<[u8]> for Bytes` performs cell operations and draws only. -/
theorem bytes_as_ref_within (b : RawBytes.Bytes) :
    (RawBytes.Bytes.asRef b).Within BufEff := by
  first
  | exact Commonware.LawProof.bytes_as_ref_within
  | (apply Commonware.LawProof.bytes_as_ref_within <;> assumption)
  | (apply Commonware.LawProof.bytes_as_ref_within; done)

open Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes in
theorem bytes_as_ref_noIssue (b : RawBytes.Bytes) : (RawBytes.Bytes.asRef b).NoIssue := by
  first
  | exact Commonware.LawProof.bytes_as_ref_noIssue
  | (apply Commonware.LawProof.bytes_as_ref_noIssue <;> assumption)
  | (apply Commonware.LawProof.bytes_as_ref_noIssue; done)

open Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes in
/-- `AsRef<[u8]> for Bytes`: every world on the way differs from the start only in the cells of
the handle and the oracle position. -/
theorem bytes_as_ref_always {w : World} (b : RawBytes.Bytes) :
    (RawBytes.Bytes.asRef b).Always (Stays (foot w [.bytes b]) w) w := by
  first
  | exact Commonware.LawProof.bytes_as_ref_always
  | (apply Commonware.LawProof.bytes_as_ref_always <;> assumption)
  | (apply Commonware.LawProof.bytes_as_ref_always; done)

open Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes in
/-- `Clone for Bytes` performs cell operations and draws only. -/
theorem bytes_clone_within (b : RawBytes.Bytes) :
    (RawBytes.Bytes.clone b).Within BufEff := by
  first
  | exact Commonware.LawProof.bytes_clone_within
  | (apply Commonware.LawProof.bytes_clone_within <;> assumption)
  | (apply Commonware.LawProof.bytes_clone_within; done)

open Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes in
theorem bytes_clone_noIssue (b : RawBytes.Bytes) : (RawBytes.Bytes.clone b).NoIssue := by
  first
  | exact Commonware.LawProof.bytes_clone_noIssue
  | (apply Commonware.LawProof.bytes_clone_noIssue <;> assumption)
  | (apply Commonware.LawProof.bytes_clone_noIssue; done)

open Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes in
/-- `Clone for Bytes`: every world on the way differs from the start only in the cells of the
handle, new cells and the oracle position (no target yet: `fetch_add` on the shared count). -/
theorem bytes_clone_always {w : World} {hs : List Handle} (b : RawBytes.Bytes)
    (_hb : Bufs w (.bytes b :: hs)) :
    (RawBytes.Bytes.clone b).Always (Stays (foot w [.bytes b]) w) w := by
  first
  | exact Commonware.LawProof.bytes_clone_always
  | (apply Commonware.LawProof.bytes_clone_always <;> assumption)
  | (apply Commonware.LawProof.bytes_clone_always; done)

/-- The drop of a `Bytes` performs cell operations and draws only. -/
theorem bytes_drop_within [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : RawBytes.Bytes) :
    (core.mem.drop_glue (T := RawBytes.Bytes) b).Within BufEff := by
  first
  | exact Commonware.LawProof.bytes_drop_within
  | (apply Commonware.LawProof.bytes_drop_within <;> assumption)
  | (apply Commonware.LawProof.bytes_drop_within; done)

theorem bytes_drop_noIssue [LawProof.OwnerDropsRun RawBytes.callerOwners] (b : RawBytes.Bytes) :
    (core.mem.drop_glue (T := RawBytes.Bytes) b).NoIssue := by
  first
  | exact Commonware.LawProof.bytes_drop_noIssue
  | (apply Commonware.LawProof.bytes_drop_noIssue <;> assumption)
  | (apply Commonware.LawProof.bytes_drop_noIssue; done)

/-- The drop of a `Bytes`: every world on the way differs from the start only in the cells of
the handle and the oracle position (no target yet: `fetch_sub`, the owner drops last). -/
theorem bytes_drop_always {w : World} {hs : List Handle} (b : RawBytes.Bytes)
    (_hb : Bufs w (.bytes b :: hs)) :
    (core.mem.drop_glue (T := RawBytes.Bytes) b).Always (Stays (foot w [.bytes b]) w) w := by
  first
  | exact Commonware.LawProof.bytes_drop_always
  | (apply Commonware.LawProof.bytes_drop_always <;> assumption)
  | (apply Commonware.LawProof.bytes_drop_always; done)

/-- `AsMut<[u8]>` of `IoBufMut` performs cell operations and draws only. -/
theorem as_mut_within (b : IoBufMut) :
    (core.convert.AsMut.as_mut (T := Array U8) b).Within BufEff := by
  first
  | exact Commonware.LawProof.as_mut_within
  | (apply Commonware.LawProof.as_mut_within <;> assumption)
  | (apply Commonware.LawProof.as_mut_within; done)

theorem as_mut_noIssue (b : IoBufMut) :
    (core.convert.AsMut.as_mut (T := Array U8) b).NoIssue := by
  first
  | exact Commonware.LawProof.as_mut_noIssue
  | (apply Commonware.LawProof.as_mut_noIssue <;> assumption)
  | (apply Commonware.LawProof.as_mut_noIssue; done)

/-- `AsMut<[u8]>` of `IoBufMut`: every world it passes through differs from the start only
in the cells of the handle, new cells and the oracle position. -/
theorem as_mut_always {w : World} {hs : List Handle} (b : IoBufMut)
    (_hb : Bufs w (.mut b :: hs)) :
    (core.convert.AsMut.as_mut (T := Array U8) b).Always (Stays (foot w [.mut b]) w) w := by
  first
  | exact Commonware.LawProof.as_mut_always
  | (apply Commonware.LawProof.as_mut_always <;> assumption)
  | (apply Commonware.LawProof.as_mut_always; done)

set_option linter.unusedVariables false in
/-- The end of the borrow of `AsMut<[u8]>`: it performs cell operations and draws only, and in
any later world where the handle is valid it changes only the cells of the handle.
Premise: `b` is valid. An `IoBufMut` with a null pointer makes the generated `as_mut`
undefined behaviour (`slice::from_raw_parts_mut` needs a non-null pointer). -/
theorem as_mut_end {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    wp (core.convert.AsMut.as_mut (T := Array U8) b)
      { ok := fun r _ => ∀ v, (r.2 v).Within BufEff ∧
          ∀ (w₁ : World) (hs' : List Handle), Bufs w₁ (.mut b :: hs') →
            (r.2 v).Always (Stays (foot w₁ [.mut b]) w₁) w₁
        panic := True
        crash := fun _ => True
        div := True } w := by
  first
  | exact Commonware.LawProof.as_mut_end'
  | (apply Commonware.LawProof.as_mut_end' <;> assumption)
  | (apply Commonware.LawProof.as_mut_end'; done)

/-! ## The rule a client applies

A proof of `wpv V (call >>= k) Q w` with a buffer call: the `wp` law of the call and one of its
companions give the visited worlds of the call and the worlds it returns in. What is left is
`wpv V (k a) Q w'` for every world `w'` the law returns in, with `V w'` given.

```text
 wpv V (call >>= k) Q w
   = wp law ............... the outcomes of the call
   + X_always, StaysStable  V in every world of the call (wpv_buf)
     or X_within, CellBlind (wpv_buf_within)
     or X_noIssue, V = SafeAt I (wpv_bind_noIssue)
   + wpv V (k a) Q w'       for every ok a w' of the law, with V w' (and Stays fp w w')
```
-/

/-- A call whose outcomes a `wp` fact gives and whose worlds all satisfy `V'`, then the rest. -/
theorem wpv_bind_always {m : M α} {f : α → M β} {V V' : World → Prop} {w : World}
    {Q' : Post α} {Q : Post β} (hw : wp m Q' w) (ha : m.Always V' w) (hV : ∀ w', V' w' → V w')
    (hok : ∀ a w', Q'.ok a w' → V' w' → wpv V (f a) Q w') (hpanic : Q'.panic → Q.panic)
    (hcrash : ∀ w', Q'.crash w' → Q.crash w') (hdiv : Q'.div → Q.div) :
    wpv V (m >>= f) Q w := by
  rw [wpv_bind]
  refine ⟨?_, ha.mono hV⟩
  unfold Commonware.wp at hw ⊢
  cases hr : m.result w with
  | ok a w' => rw [hr] at hw; exact hok a w' hw (ha.result_ok hr)
  | panic => rw [hr] at hw; exact hpanic hw
  | ub => rw [hr] at hw; exact hw
  | crash w' => rw [hr] at hw; exact hcrash w' hw
  | div => rw [hr] at hw; exact hdiv hw

/--
A buffer call in a proof about every visited world. From its `wp` law `hw` and its companion
`X_always`, for a predicate `V` that the changes of the call keep: `V` holds in every world of
the call, and what follows is owed from every world the law returns in, where `V` holds and
the world differs from the start only as `Stays fp` allows.
-/
theorem wpv_buf {m : M α} {f : α → M β} {V : World → Prop} {fp : List Nat} {w : World}
    {Q' : Post α} {Q : Post β} (hw : wp m Q' w) (ha : m.Always (Stays fp w) w)
    (hV : StaysStable fp V) (hv : V w)
    (hok : ∀ a w', Q'.ok a w' → Stays fp w w' → V w' → wpv V (f a) Q w')
    (hpanic : Q'.panic → Q.panic) (hcrash : ∀ w', Q'.crash w' → Q.crash w')
    (hdiv : Q'.div → Q.div) : wpv V (m >>= f) Q w :=
  wpv_bind_always hw (ha.and (always_of_stays ha hV hv)) (fun _ h => h.2)
    (fun a w' h hs => hok a w' h hs.1 hs.2) hpanic hcrash hdiv

/-- `wpv_buf` from the companion `X_within`, for a predicate blind to cells. -/
theorem wpv_buf_within {m : M α} {f : α → M β} {V : World → Prop} {w : World} {Q' : Post α}
    {Q : Post β} (hw : wp m Q' w) (hm : m.Within BufEff) (hV : CellBlind V) (hv : V w)
    (hok : ∀ a w', Q'.ok a w' → V w' → wpv V (f a) Q w') (hpanic : Q'.panic → Q.panic)
    (hcrash : ∀ w', Q'.crash w' → Q.crash w') (hdiv : Q'.div → Q.div) :
    wpv V (m >>= f) Q w :=
  wpv_bind_always hw (always_of_within hm hV hv) (fun _ h => h) hok hpanic hcrash hdiv

/-- `wpv_buf` for crash safety, from the companion `X_noIssue`. -/
theorem wpv_bind_noIssue {I : Disk → Prop} {m : M α} {f : α → M β} {w : World} {Q' : Post α}
    {Q : Post β} (hw : wp m Q' w) (hn : m.NoIssue) (hs : SafeAt I w)
    (hok : ∀ a w', Q'.ok a w' → SafeAt I w' → wpv (SafeAt I) (f a) Q w')
    (hpanic : Q'.panic → Q.panic) (hcrash : ∀ w', Q'.crash w' → Q.crash w')
    (hdiv : Q'.div → Q.div) : wpv (SafeAt I) (m >>= f) Q w :=
  wpv_bind_always hw (hn.always hs) (fun _ h => h) hok hpanic hcrash hdiv

/-! ## Every buffer type has a value

A proof that needs some value of a buffer type, as a default for an index out of range, takes
it from these instances. Each is derived from the generated structure, so it says nothing about
the cells of a world: a law about such a value still asks `Bufs` of it.
-/

deriving instance Nonempty for commonware_runtime.iobuf.owner.OwnerCell,
  commonware_runtime.iobuf.owner.Owner, IoBuf, IoBufMut, IoBufsInner, IoBufsMutInner, IoBufs,
  IoBufsMut
instance nonempty_mut : Nonempty IoBufMut := inferInstance

instance nonempty_buf : Nonempty IoBuf := inferInstance

instance nonempty_bufs : Nonempty IoBufs := inferInstance

instance nonempty_muts : Nonempty IoBufsMut := inferInstance

end Commonware.Buf
