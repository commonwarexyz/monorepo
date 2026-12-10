import Commonware.Proofs.AwaitMarks
import Commonware.Proofs.MetadataRealWriteLoop
import Commonware.Proofs.MetadataRealWriteAside

/-!
# `write_next_version` does what its plan says

```text
 prefix   cursor, versions, target = 1 - cursor                storage.rs:371-386
 skip     key stable and nothing modified in the target         392-394   MetadataRealWrite
 bb13     cursor and next_version move on                       397-398
   key stable      patch loop, overwrite path                   405-500   ...Loop, ...Over
   else            first loop, second loop, requests, seal      502-585   ...First, ...Re,
                                                                          ...Aside
```

`writeRuleV` is the rule in every visited world. Both paths cross their buffer calls by the
laws (`MetadataRealWriteLoop.lean`, `MetadataRealWriteOver.lean`, `MetadataRealWriteAside.lean`),
so the requests of the plan are owed in every world the buffer calls may leave. `writeRule` is
the `WriteRule` of `MetadataRealInv.lean`: `writeRuleV` with the predicate that always holds. Of
the destructors both use only the drop of the lengths map (`drop_glue_lengths`).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue Commonware.Buf
open commonware_storage.metadata.storage (Inner)

/-- `write_next_version` up to the commit (storage.rs:371-399): a skip returns the handle as it
is with a ready handle, every other plan runs `bb13` with the cursor and the next version moved
on. -/
theorem write_reduce {lent : List (InnerS → M Unit)} (V : World → Prop) (s : InnerS)
    (pipelined : Bool) (w : World)
    (Q : Post (RRes SyncHandle × InnerS)) (hv : Valid w s)
    (hroom : s.state.next_version.toNat + 1 < 2 ^ 64)
    (hskip : planOf s = .skip → Q.ok (.Ok readyHandle, s) w ∧ V w)
    (h13 : ∀ (tc : Usize) (nnv : U64), tc.val.toNat = tgt s →
      nnv.toNat = s.state.next_version.toNat + 1 → planOf s ≠ .skip →
      wpv V (Piece.bb13 lent pipelined s.state.next_version s.state.key_order_changed
        (copy s (cur s)).version nnv tc s) Q w) :
    wpv V (Inner.write_next_version.closure_0 s pipelined lent) Q w := by
  have hc := hv.cursor
  have hcur2 : Usize.lt s.state.cursor 2 = true := usize_lt_two hc
  have hci : s.state.cursor.val.toNat < s.state.blobs.size := by rw [hv.two]; exact hc
  have hadd : core.num.U64.checked_add s.state.next_version 1 =
      pure (some (s.state.next_version + 1)) := by
    have h1 : (1 : U64).toNat = 1 := rfl
    simp only [core.num.U64.checked_add, h1, hroom, ite_true]
  have hn : (s.state.next_version + 1).toNat = s.state.next_version.toNat + 1 := by
    rw [UInt64.toNat_add]
    show (s.state.next_version.toNat + 1) % 2 ^ 64 = _
    exact Nat.mod_eq_of_lt hroom
  obtain ⟨tc, hsub, htc⟩ : ∃ tc : Usize, Usize.sub 1 s.state.cursor = pure tc ∧
      tc.val.toNat = tgt s := by
    have h1 : (1 : Usize).val.toNat = 1 := rfl
    have h2 : s.state.cursor.val.toNat < 2 := hc
    refine ⟨_, usize_sub _ _ (by rw [h1]; omega), ?_⟩
    show ((1 - s.state.cursor.val.toNat).toUInt64).toNat = 1 - s.state.cursor.val.toNat
    exact toNat_toUInt64 (by omega)
  have ht2 : tc.val.toNat < s.state.blobs.size := by rw [htc, hv.two]; exact tgt_lt hc
  have hlt2 : Usize.lt tc 2 = true := usize_lt_two (htc ▸ tgt_lt hc)
  rw [closure_eq]
  unfold Piece.body
  simp only [M.onDrops_pure_bind, wpv_onDrops, hcur2, massert, ite_true, pure_bind,
    index_wrap hci, hadd, core.option.Option.expect, hsub]
  by_cases hks : keyStable s
  · have hlt : U64.lt s.state.key_order_changed
        (wat s.state.blobs s.state.cursor.val.toNat).version = true := u64_lt_true hks
    simp only [hlt, ite_true, hlt2, pure_bind, index_wrap ht2,
      alloc.collections.btree.set.BTreeSet.is_empty]
    rw [htc]
    cases hemp : (wat s.state.blobs (tgt s)).modified.items.isEmpty with
    | true =>
      have hp : planOf s = .skip := by
        simp only [planOf, hks, ite_true, copy_eq_wat, hemp]
      simp only [ite_true, commonware_runtime.utils.handle.Handle.ready, pure_bind, bb460_eq,
        wpv_pure]
      exact hskip hp
    | false =>
      have hp : planOf s = .whole (newBytes s) := by
        simp only [planOf, hks, ite_true, copy_eq_wat, hemp, Bool.false_eq_true, ite_false]
      simp only [Bool.false_eq_true, ite_false]
      exact h13 tc _ htc hn (by rw [hp]; exact fun h => nomatch h)
  · have hlt : U64.lt s.state.key_order_changed
        (wat s.state.blobs s.state.cursor.val.toNat).version = false := u64_lt_false hks
    simp only [hlt, Bool.false_eq_true, ite_false]
    refine h13 tc _ htc hn fun hp => ?_
    unfold planOf at hp
    simp only [hks, ite_false] at hp
    split at hp <;> exact nomatch hp

/--
The rule of `write_next_version` in every visited world: for a valid handle without a pending
completion whose store fits one blob page and whose version can still grow, the generated
function sends exactly the requests of the plan, from a world its buffer calls leave, and leaves
a committed handle, or returns an error with the blob handles it had. A predicate `V` that the
buffer calls keep and the requests of the plan keep in every world they pass through holds in
every world the generated function passes through.

Premises: the buffers of the copies are valid in `w` with the handles `fr` the
caller holds besides, and show the bytes of `w`. `V` is kept by `Stays fp` for every `fp` and
holds at the start. For a skip the plan holds at `w`. Else `Q` accepts a crash in every world
that differs from `w` only in the cells of the copies' buffers, and the plan holds in every world
aside from `w` where `V` holds, with the kept copy and `fr` aside.

* Ok, Err, panic, divergence: as the plan says (`commitPost fr w s Q`). The code around the
  requests adds none.
* Crash: as the plan says, and in a world that differs from `w` only in the cells of the
  copies' buffers when the clone of the written buffer aborts the process
  (`Buf.clone_spared`).

It holds for every `lent`, the drops of the caller that lent the handle: a run never runs them.
-/
theorem writeRuleV {lent : List (InnerS → M Unit)} (V : World → Prop) (s : InnerS)
    (pipelined : Bool) (w : World)
    (Q : Post (RRes SyncHandle × InnerS)) {fr : List Buf.Handle} (hv : Valid w s)
    (hsh : BufShows w s fr (copiesOf w s)) (hsm : Small s)
    (hq : s.state.pending = none) (hroom : s.state.next_version.toNat + 1 < 2 ^ 64)
    (hVs : BufStable V) (hV : V w)
    (hplan : match planOf s with
      | .skip => Q.ok (.Ok readyHandle, s) w
      | .whole bytes => (∀ w1, Stays (foot w (bufsOf s)) w w1 → Q.crash w1) ∧
        ∀ w1, Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w w1 → V w1 →
          wpv V (wholeOps (copy s (tgt s)).blob bytes pipelined) (commitPost fr w s Q) w1
      | .shrink bytes => (∀ w1, Stays (foot w (bufsOf s)) w w1 → Q.crash w1) ∧
        ∀ w1, Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w w1 → V w1 →
          wpv V (shrinkOps (copy s (tgt s)).blob bytes pipelined) (commitPost fr w s Q) w1) :
    wpv V (Inner.write_next_version.closure_0 s pipelined lent) Q w := by
  have hc := hv.cursor
  have hb := hsh.tgt_bufs hc
  have hk : view w (.mut (copy s (cur s)).data) = some (copiesOf w s (cur s)) := hsh.shows _ hc
  have hlen : len (copy s (tgt s)).data < 2 ^ 64 := by
    rw [← hsh.size (tgt_lt hc)]; exact Nat.lt_trans (hv.size _ (tgt_lt hc)) (by decide)
  refine write_reduce V s pipelined w Q hv hroom (fun hp => ⟨by rw [hp] at hplan; exact hplan,
    hV⟩) fun tc nnv htc hn _ => ?_
  by_cases hks : keyStable s
  · have hp : planOf s = .whole (newBytes s) ∨ planOf s = .skip := by
      unfold planOf
      simp only [hks, ite_true]
      split
      · exact .inr rfl
      · exact .inl rfl
    rcases hp with hp | hp
    · rw [hp] at hplan
      exact bb13_over_laws hv hsh hsm hq hks pipelined htc hn hVs hV hplan.1 hplan.2
    · contradiction
  · have hcr : ∀ w1, Stays (foot w (bufsOf s)) w w1 → Q.crash w1 := by
      cases hp : planOf s with
      | skip => simp only [planOf, hks, ite_false] at hp; split at hp <;> cases hp
      | whole bytes => rw [hp] at hplan; exact hplan.1
      | shrink bytes => rw [hp] at hplan; exact hplan.1
    refine bb13_re_laws hv hsm hq hks pipelined htc hn hb hk hlen hVs hV hcr
      fun w1 ha hV1 => ?_
    by_cases hsh' : (newBytes s).size < len (copy s (tgt s)).data
    · have hp : planOf s = .shrink (newBytes s) := by
        simp only [planOf, hks, ite_false, hsh', ite_true]
      rw [hp] at hplan
      rw [ite_eq_left hsh']; exact hplan.2 w1 ha hV1
    · have hp : planOf s = .whole (newBytes s) := by
        simp only [planOf, hks, ite_false, hsh']
      rw [hp] at hplan
      rw [ite_eq_right hsh']; exact hplan.2 w1 ha hV1

/--
The rule of `write_next_version` (`WriteRule`): `writeRuleV` with the predicate that always
holds.
-/
theorem writeRule : WriteRule := by
  intro s pipelined w Q hl hsm hroom hplan
  refine (writeRuleV (fun _ => True) s pipelined w Q hl.valid hl.shows hsm hl.quiet
    hroom (fun _ _ _ _ _ _ => trivial) trivial ?_).wp
  cases hp : planOf s with
  | skip => rw [hp] at hplan; exact hplan
  | whole bytes =>
    rw [hp] at hplan
    exact ⟨hplan.1, fun w1 ha _ => wpv_true (hplan.2 w1 ha)⟩
  | shrink bytes =>
    rw [hp] at hplan
    exact ⟨hplan.1, fun w1 ha _ => wpv_true (hplan.2 w1 ha)⟩

end Commonware.Proofs.Metadata.Real
