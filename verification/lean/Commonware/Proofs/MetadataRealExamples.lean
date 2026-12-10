import Commonware.Proofs.MetadataRealContract

/-!
# The hypotheses of the real contract can hold

A theorem under a hypothesis that nothing satisfies says nothing. This file shows that each
hypothesis bundle of `contractOf` (`MetadataRealContract.lean`) has an instance.

```text
 hypothesis              instance                                   theorem
 Live, headroom, Small   two empty held blobs left and right, the   liveStore_live
                         copies as Wrapper::empty makes them
 Openable, ResetSafe     a world with an empty disk                 openable_empty,
                                                                    resetSafe_empty
 CrcOk (TornFree)        a commit that rewrites the same bytes      tornFree_same
```

`CrcOk` is false for a commit that changes 34 or more body bytes: the checksum is affine
(`MetadataRealCollisionAffine.lean`). The headlines of `MetadataRealSafe.lean` do not take it.
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Wrapper)

/-! ## The example disk -/

/-- The partition of the example store. -/
def part0 : String := "metadata"

/-- The blob of copy `i`: open in this run, linked under its name, empty, nothing logged. -/
def file0 (i : Nat) : File :=
  { name := some ⟨part0, nameOf i⟩, version := some 0, durable := #[], log := [], base := 0,
    link := .settled, tentative := false, lease := .held }

/-- A world whose disk holds the two blobs, handles 0 and 1. Nothing is in flight and the
oracle answers 0: no failure, no crash. -/
def world0 : World := { World.init with disk := ⟨[file0 0, file0 1], [part0]⟩ }

/-! ## A live handle over buffers of the world

`init` loads an empty blob as `Wrapper::empty(blob)` (storage.rs:52-61): version 0, no
lengths, nothing modified, and the buffer `IoBufMut::default()`. The handle below holds the two
copies that the generated `Wrapper.empty` returns for blob handles 0 and 1, run one after the
other from `world0`. Proofs know the buffers through the buffer laws only.

```text
 world0 --Wrapper::empty(0)--> empty0.2 --Wrapper::empty(1)--> liveWorld = empty1.2
 liveStore    copies  wrapOf 0 empty0.1, wrapOf 1 empty1.1    (the two returned copies)
              no entry, cursor 0, next version 1, key order changed at 1
 liveWorld    the disk, requests and oracle tape of world0, both buffers valid, none shows a
              byte
```
-/

/-- The copy that `Wrapper::empty` makes of blob handle `i` around the buffer `b`. -/
def wrapOf (i : Nat) (b : commonware_runtime.iobuf.buf.IoBufMut) : Wrap :=
  ⟨⟨i⟩, 0, ⟨[]⟩, ⟨[]⟩, b⟩

/--
`Wrapper::empty` of blob handle `i` returns, in every world `w`, the copy `wrapOf i b` of a
buffer `b` that is valid with the handles `hs` and shows no byte. The handles `hs` show the
same bytes as before, and nothing but cells and the oracle position changed.
Premise: `hs` are valid in `w`. Outcomes: ok as above, never a panic, a crash or divergence.
-/
theorem wrapper_empty_runs (w : World) {hs : List Buf.Handle} (hb : Buf.Bufs w hs) (i : Nat) :
    ∃ p : commonware_runtime.iobuf.buf.IoBufMut × World,
      (Wrapper.empty (B := Blob) (K := U64) (⟨i⟩ : Blob)).result w = .ok (wrapOf i p.1) p.2 ∧
      Buf.Bufs p.2 (.mut p.1 :: hs) ∧ Buf.view p.2 (.mut p.1) = some #[] ∧
      Buf.Unmoved hs w p.2 ∧ Buf.Stays [] w p.2 := by
  have h : wp (Wrapper.empty (B := Blob) (K := U64) (⟨i⟩ : Blob))
      { ok := fun x w' => ∃ b, x = wrapOf i b ∧ Buf.Bufs w' (.mut b :: hs) ∧
          Buf.view w' (.mut b) = some #[] ∧ Buf.Unmoved hs w w' ∧ Buf.Stays [] w w' } w := by
    unfold Wrapper.empty
    simp only [std.collections.hash.map.HashMap_RandomState_Global.new,
      alloc.collections.btree.set.BTreeSet_Global.new, M.unwinding_pure, pure_bind, wp_bind]
    refine wp_mono (M.wp_unwinding _ _ _ _ (by exact fun h => h.1.elim)
      (Buf.wp_and (Buf.default_mut hb) (Buf.default_mut_stays w))) ?_
      (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
    rintro b w' ⟨⟨hb', hl0, -, -, hu⟩, hst⟩
    simp only [Buf.staysPost] at hst
    rw [Buf.foot_nil] at hst
    obtain ⟨a, ha⟩ := Option.isSome_iff_exists.mp (Buf.mut_view hb').2.2
    have hsz := Buf.view_size hb' ha
    rw [hl0] at hsz
    obtain rfl : a = #[] := Array.eq_empty_of_size_eq_zero hsz
    rw [Post.bind_ok, wp_pure]
    exact ⟨b, rfl, hb', ha, hu, hst⟩
  obtain ⟨x, w', hr, b, rfl, h1, h2, h3, h4⟩ := exists_result_of_wp h
  exact ⟨(b, w'), hr, h1, h2, h3, h4⟩

/-- The buffer `Wrapper::empty` makes for blob handle 0 in `world0`, and the world after. -/
noncomputable def empty0 : commonware_runtime.iobuf.buf.IoBufMut × World :=
  Classical.choose (wrapper_empty_runs world0 (Buf.bufs_nil world0) 0)

theorem empty0_spec :
    (Wrapper.empty (B := Blob) (K := U64) (⟨0⟩ : Blob)).result world0 =
        .ok (wrapOf 0 empty0.1) empty0.2 ∧
      Buf.Bufs empty0.2 [.mut empty0.1] ∧ Buf.view empty0.2 (.mut empty0.1) = some #[] ∧
      Buf.Unmoved [] world0 empty0.2 ∧ Buf.Stays [] world0 empty0.2 :=
  Classical.choose_spec (wrapper_empty_runs world0 (Buf.bufs_nil world0) 0)

/-- The buffer `Wrapper::empty` makes for blob handle 1 after the first, and the world after. -/
noncomputable def empty1 : commonware_runtime.iobuf.buf.IoBufMut × World :=
  Classical.choose (wrapper_empty_runs empty0.2 empty0_spec.2.1 1)

theorem empty1_spec :
    (Wrapper.empty (B := Blob) (K := U64) (⟨1⟩ : Blob)).result empty0.2 =
        .ok (wrapOf 1 empty1.1) empty1.2 ∧
      Buf.Bufs empty1.2 [.mut empty1.1, .mut empty0.1] ∧
      Buf.view empty1.2 (.mut empty1.1) = some #[] ∧
      Buf.Unmoved [.mut empty0.1] empty0.2 empty1.2 ∧ Buf.Stays [] empty0.2 empty1.2 :=
  Classical.choose_spec (wrapper_empty_runs empty0.2 empty0_spec.2.1 1)

/-- The world after both copies were made. -/
noncomputable def liveWorld : World := empty1.2

/-- A store with no entries over the two copies that `Wrapper::empty` made: cursor 0, next
version 1, and the key order changed at version 1, so no copy is fresh. -/
noncomputable def liveStore : Store :=
  ⟨commonware_storage.metadata.storage.Inner.make (context := ⟨⟩) (map := ⟨[]⟩)
    (partition := part0)
     (state := { cursor := 0, next_version := 1, key_order_changed := 1,
                 blobs := #[wrapOf 0 empty0.1, wrapOf 1 empty1.1], pending := none })
     (sync_overwrites := ⟨⟩) (sync_rewrites := ⟨⟩) (keys := ⟨⟩)⟩

/-- The copy of `liveStore` with index `i < 2` is the copy of blob handle `i`. -/
theorem liveStore_copy (i : Nat) (hi : i < 2) :
    ∃ b, copy liveStore._0 i = wrapOf i b := by
  match i, hi with
  | 0, _ => exact ⟨_, rfl⟩
  | 1, _ => exact ⟨_, rfl⟩

/-- Only cells and the oracle position differ between `world0` and `liveWorld`. -/
theorem liveWorld_stays : Buf.Stays [] world0 liveWorld :=
  empty0_spec.2.2.2.2.trans empty1_spec.2.2.2.2

/-- The buffers of the copies are valid together in `liveWorld`. -/
theorem liveStore_bufs : Buf.Bufs liveWorld (bufsOf liveStore._0 ++ []) :=
  Buf.perm empty1_spec.2.1 (List.Perm.swap _ _ [])

/-- The buffers of the copies show no byte in `liveWorld`. -/
theorem liveStore_view (i : Nat) (hi : i < 2) :
    Buf.view liveWorld (.mut (copy liveStore._0 i).data) = some #[] := by
  match i, hi with
  | 0, _ => exact (empty1_spec.2.2.2.1 _ (List.mem_singleton_self _)).trans empty0_spec.2.2.1
  | 1, _ => exact empty1_spec.2.2.1

theorem liveStore_copies (i : Nat) (hi : i < 2) : copiesOf liveWorld liveStore._0 i = #[] := by
  simp only [copiesOf, liveStore_view i hi, Option.getD_some]

/-- `liveStore` is well formed in `liveWorld`. -/
theorem liveStore_valid : Valid liveWorld liveStore._0 := by
  refine ValidAt.congr (cb := fun _ => #[]) ?_ liveStore_copies
  exact {
    two := rfl
    cursor := by decide
    sorted := List.Pairwise.nil
    next := rfl
    wins := by decide
    step := .inr (by decide)
    koc := by decide
    sub := fun _ h => absurd h List.not_mem_nil
    size := fun _ _ => by show 0 < 2 ^ 63; decide
    ver := fun i hi => by
      match i, hi with
      | 0, _ => exact congrArg Prod.fst copyOf_empty
      | 1, _ => exact congrArg Prod.fst copyOf_empty
    fresh := fun i hi => by
      match i, hi with
      | 0, _ => exact fun h => absurd h (by decide)
      | 1, _ => exact fun h => absurd h (by decide)
    loads := fun _ _ => ⟨0, [], image_empty⟩ }

/-- Blob `i` of `world0` holds a copy of blob handle `i` with no bytes. -/
theorem holdsCopy_file0 (i : Nat) (hi : i < 2) (wr : Wrap) (hid : wr.blob.id = i) :
    HoldsCopy world0.disk part0 i wr #[] (file0 i) := by
  match i, hi with
  | 0, _ =>
    refine ⟨by rw [hid]; rfl, rfl, rfl, rfl, rfl, ?_, rfl, fun _ h => absurd h List.not_mem_nil,
      .inl rfl⟩
    intro j g hj hg
    rcases j with _ | _ | j
    · exact absurd hid.symm hj
    · simp only [world0, List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at hg
      subst hg
      exact ⟨by simp [file0, nameOf], by simp [file0]⟩
    · simp [world0] at hg
  | 1, _ =>
    refine ⟨by rw [hid]; rfl, rfl, rfl, rfl, rfl, ?_, rfl, fun _ h => absurd h List.not_mem_nil,
      .inl rfl⟩
    intro j g hj hg
    rcases j with _ | _ | j
    · simp only [world0, List.getElem?_cons_zero, Option.some.injEq] at hg
      subst hg
      exact ⟨by simp [file0, nameOf], by simp [file0]⟩
    · exact absurd hid.symm hj
    · simp [world0] at hg

/-- Blob `i` of `liveWorld` is copy `i` of `liveStore`. -/
theorem liveStore_holds (i : Nat) (hi : i < 2) :
    HoldsCopy liveWorld.disk part0 i (copy liveStore._0 i) (copiesOf liveWorld liveStore._0 i)
      (file0 i) := by
  rw [liveWorld_stays.1, liveStore_copies i hi]
  obtain ⟨b, hb⟩ := liveStore_copy i hi
  rw [hb]
  exact holdsCopy_file0 i hi _ rfl

/--
`liveStore` is live without a started sync in `liveWorld`. It shows that `LiveIdle` is not
empty for the copies the generated code makes: no started sync, no tentative or unsettled
blob and nothing in flight.
-/
theorem liveStore_idle : LiveIdle liveStore liveWorld where
  valid := liveStore_valid
  idle := liveWorld_stays.2.1
  fresh := by
    obtain ⟨-, hp, hd, hn, -⟩ := liveWorld_stays
    exact ⟨by rw [hd, hn]; exact (World.fresh_init []).done,
      by rw [hp, hn]; exact (World.fresh_init []).pending⟩
  quiet := rfl
  copies := fun i hi => ⟨file0 i, liveStore_holds i hi⟩
  shows := bufShows_of_bufs liveStore_bufs

/-- `liveStore` is live, has room for a commit and fits one blob page. So the premises
`Live`, `0 < headroom` and `Small` of `sync` hold together. -/
theorem liveStore_live :
    Live liveStore liveWorld ∧ 0 < (absOf liveStore).headroom ∧ Small liveStore._0 :=
  ⟨.inl liveStore_idle, by decide, Nat.zero_le _⟩

/-- The same in the words of the contract instance. -/
theorem contract_live
    (hw : WriteRule) (hinit : InitRule) :
    ∃ s w, (contractOf hw hinit).Live s w ∧ 0 < ((contractOf hw hinit).abs s).headroom ∧
      (contractOf hw hinit).Fits s :=
  ⟨liveStore, liveWorld, liveStore_live⟩


/-! ## A first open -/

/-- A crash of a world with an empty disk and nothing in flight leaves no blob. -/
theorem crashStates_empty {w : World} (hd : w.disk = .empty) (hi : w.pending = []) {d : Disk}
    (h : crashStates w d) : d.files = [] := by
  unfold crashStates Disk.crashStates at h
  obtain ⟨order, choices, cuts, pick, bare, parts, hp, rfl⟩ := h
  simp only [inflight, hi, List.map_nil, List.perm_nil] at hp
  subst hp
  simp [Disk.interruptAll, Disk.crash, hd, Disk.empty]

/-- A disk without blobs shows the empty copy under every name. -/
theorem copyBytes_nil {d : Disk} (h : d.files = []) (part : String) (i : Nat) :
    copyBytes d part i = #[] := by
  simp [copyBytes, Disk.find, Disk.lookup, h]

/--
A world with an empty disk, nothing in flight and fresh tickets admits an open of every
partition. `World.init` with any oracle is such a world, and so is a reboot of the empty
disk. So `init_spec` applies to the first open of a store.
-/
theorem openable_empty (part : String) {w : World} (hd : w.disk = .empty) (hi : w.pending = [])
    (hf : w.Fresh) : Openable part w where
  idle := hi
  fresh := hf
  wf := hd ▸ Disk.WellFormed.empty
  fits d h i _ := by rw [copyBytes_nil (crashStates_empty hd hi h)]; decide
  room d h i _ := by rw [copyBytes_nil (crashStates_empty hd hi h), copyOf_empty]; decide

/-- The reset proviso holds in the same worlds: no crash state has a copy to reset. -/
theorem resetSafe_empty (part : String) {w : World} (hd : w.disk = .empty)
    (hi : w.pending = []) : ResetSafe part w := by
  intro d h i _ _ m _ hm
  rw [copyBytes_nil (crashStates_empty hd hi h)] at hm
  exact absurd hm (Nat.not_lt_zero _)

theorem openable_init (part : String) (choices : List Nat) :
    Openable part (World.init choices) :=
  openable_empty part rfl rfl (World.fresh_init choices)

theorem resetSafe_init (part : String) (choices : List Nat) :
    ResetSafe part (World.init choices) :=
  resetSafe_empty part rfl rfl

/-- The premises of `init_spec` and of its error and crash clauses hold together for a first
open, in the words of the contract instance. -/
theorem contract_openable
    (hw : WriteRule) (hinit : InitRule)
    (cfg : Config Unit) (choices : List Nat) :
    (contractOf hw hinit).Openable cfg (World.init choices) ∧
      (contractOf hw hinit).ResetSafe cfg (World.init choices) :=
  ⟨openable_init cfg.partition choices, (resetSafe_init cfg.partition choices).harmless⟩

/-! ## The CRC proviso -/

/-- A commit that rewrites the bytes a copy has logs one write and no resize. -/
theorem commitLog_same (b : Bytes) : commitLog b b = [.write 0 b false] := by
  simp [commitLog]

/-- A torn write of the bytes a blob already has leaves those bytes. -/
theorem crashContents_same {b t : Bytes} (h : crashContents b [.write 0 b false] t) : t = b := by
  obtain ⟨keep, tail, rfl⟩ := (crashContents_unsynced_write b 0 b t).mp h
  have h1 := size_le_writeMasked b 0 b keep tail
  have h2 := writeMasked_size_le b 0 b keep tail
  apply Bytes.ext_getD (by simp only [Nat.zero_add, Nat.max_self] at h2; omega)
  intro i
  rw [getD_writeMasked]
  split <;> simp

/--
The degenerate instance of the CRC proviso: a commit that writes the bytes the target copy
already has tears nothing, so every crash content is those bytes. It shows that `TornFree`
is not empty. It says nothing about a commit that changes the bytes.
-/
theorem tornFree_same (b : Bytes) : TornFree b b :=
  fun t ht _ => .inl (crashContents_same (by rwa [commitLog_same] at ht))

