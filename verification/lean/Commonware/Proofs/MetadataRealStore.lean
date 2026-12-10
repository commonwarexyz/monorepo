import Commonware.Proofs.MetadataRealMain
import Commonware.Proofs.MetadataFrame
import Commonware.Glue.Reach

/-!
# One contract instance for the journal proofs

The journal proofs need two facts that `realContract` leaves out. A commit keeps the blobs of
other partitions only when the disk has `linksAgree` (`Contract.sync_frame`). A store that
`init` returns has room for a commit only when no copy on disk is too close to `u64::MAX`.
`storeContract n` carries both, so one instance serves every journal theorem.

```text
 field        realContract              storeContract n
 Live s w     Live s w                  Live s w and w.disk.linksAgree
 Openable     Openable cfg w            Openable cfg w and RoomFor n cfg.partition w
 the rest     its own                   the field of realContract
```

`linksAgree` holds in every world that admits an open, and every run keeps it. So every clause
of `realContract` that returns a live handle returns one for `storeContract n`. `RoomFor n`
only adds a premise to `init`, so `init_spec` is the clause of `realContract`.

`OpenRoom (storeContract n) n` is a theorem. An openable world exists for every `n` with
`n + 1 < 2^64`, the room the version counter can give.
-/

namespace Commonware.Proofs.Metadata

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata (Config)

variable {S H E K V C : Type} [DecidableEq K] {ops : Ops S H E K V C}

/--
The contract `ct` with `Live s w` strengthened by a predicate `Inv w` of the world that every
run keeps (`Stable`) and that every world admitting an open has. Every other field is the field
of `ct`.
-/
def Contract.withInv (ct : Contract ops) {Inv : World → Prop} (hs : Stable Inv)
    (hopen : ∀ cfg w, ct.Openable cfg w → Inv w) : Contract ops :=
  { ct with
    Live := fun s w => ct.Live s w ∧ Inv w
    valid_of_live := fun s w h => ct.valid_of_live s w h.1
    live_putS := fun s k v w h => ⟨ct.live_putS s k v w h.1, h.2⟩
    live_removeS := fun s k w h => ⟨ct.live_removeS s k w h.1, h.2⟩
    sync_safe := fun s w hl hr hf => by
      refine wp_mono (wp_with_stable hs hl.2 (ct.sync_safe s w hl.1 hr hf)) ?_ id
        (fun _ h => h.1) id
      intro r w' h
      cases r with
      | Ok s' => exact ⟨⟨h.1.1, h.2⟩, h.1.2⟩
      | Err e => exact h.1
    sync_frame := fun s w q I hl hr hf hla hq hI hc =>
      ct.sync_frame s w q I hl.1 hr hf hla hq hI hc
    sync_bufs := fun s w hs hl hr hf hb => ct.sync_bufs s w hs hl.1 hr hf hb
    sync_pin := fun s w hl hr hf ht => ct.sync_pin s w hl.1 hr hf ht
    start_sync_pin := fun s w hl hr hf ht => ct.start_sync_pin s w hl.1 hr hf ht
    start_bufs := fun s w hs hl hr hf hb => ct.start_bufs s w hs hl.1 hr hf hb
    wait_bufs := fun s w hs hl hb => ct.wait_bufs s w hs hl.1 hb
    start_sync_safe := fun s w hl hr hf => by
      refine wp_mono (wp_with_stable hs hl.2 (ct.start_sync_safe s w hl.1 hr hf)) ?_ id
        (fun _ h => h.1) id
      intro r w' h
      cases r with
      | Ok x => exact ⟨⟨h.1.1, h.2⟩, h.1.2⟩
      | Err e => exact h.1
    wait_spec := fun s w hl => by
      refine wp_mono (wp_with_stable hs hl.2 (ct.wait_spec s w hl.1)) ?_ id
        (fun _ h => h.1) id
      intro r w' h
      exact ⟨⟨h.1.1, h.2⟩, h.1.2⟩
    destroy_spec := fun s w hl => ct.destroy_spec s w hl.1
    destroy_bufs := fun s w hs hl hb => ct.destroy_bufs s w hs hl.1 hb
    init_spec := fun ctx cfg w ho => by
      refine wp_mono (wp_with_stable hs (hopen cfg w ho) (ct.init_spec ctx cfg w ho)) ?_ id
        (fun _ h => h.1) id
      intro r w' h
      cases r with
      | Ok s => exact ⟨⟨h.1.1, h.2⟩, h.1.2⟩
      | Err e => exact h.1 }

/-- The contract `ct` with one more premise `P cfg w` of `init`. Every other field is the
field of `ct`. -/
def Contract.withOpen (ct : Contract ops) (P : Config C → World → Prop) : Contract ops :=
  { ct with
    Openable := fun cfg w => ct.Openable cfg w ∧ P cfg w
    init_spec := fun ctx cfg w ho => ct.init_spec ctx cfg w ho.1
    init_bufs := fun ctx cfg w hs ho hb => ct.init_bufs ctx cfg w hs ho.1 hb }

theorem Contract.withInv_live (ct : Contract ops) {Inv : World → Prop} (hs : Stable Inv)
    (hopen : ∀ cfg w, ct.Openable cfg w → Inv w) (s : S) (w : World) :
    (ct.withInv hs hopen).Live s w ↔ ct.Live s w ∧ Inv w := Iff.rfl

theorem Contract.withOpen_openable (ct : Contract ops) (P : Config C → World → Prop)
    (cfg : Config C) (w : World) :
    (ct.withOpen P).Openable cfg w ↔ ct.Openable cfg w ∧ P cfg w := Iff.rfl

end Commonware.Proofs.Metadata

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_storage.metadata (Config)

/--
Room for `n` commits after an open of the store in partition `part`: in every crash state of
the world, each of the two copies has a version at least `n + 2` below `2^64`. A copy that is
missing or fails validation counts as version 0. With `n = 0` this is the clause `room` of
`Openable`.
-/
def RoomFor (n : Nat) (part : String) (w : World) : Prop :=
  ∀ d, crashStates w d → ∀ i, i < 2 → (copyOf (copyBytes d part i)).1.toNat + 1 + n < 2 ^ 64

theorem RoomFor.mono {n m : Nat} {part : String} {w : World} (h : RoomFor n part w)
    (hm : m ≤ n) : RoomFor m part w :=
  fun d hd i hi => Nat.lt_of_le_of_lt (Nat.add_le_add_left hm _) (h d hd i hi)

/-- Every world has a crash state: the one where every write in flight is lost. -/
theorem crashStates_nonempty (w : World) : ∃ d, crashStates w d :=
  ⟨_, (inflight w).map (·.1), fun _ _ => 0, fun _ _ => Cut.all, fun _ => 0, fun _ => false, [],
    List.Perm.refl _, rfl⟩

/-- Room for `n` commits is possible only for `n` the version counter can count. -/
theorem RoomFor.lt {n : Nat} {part : String} {w : World} (h : RoomFor n part w) :
    n + 1 < 2 ^ 64 := by
  obtain ⟨d, hd⟩ := crashStates_nonempty w
  have := h d hd 0 (by decide)
  omega

/-- A world with an empty disk and nothing in flight has room for every number of commits
the version counter can count. -/
theorem roomFor_empty {n : Nat} (hn : n + 1 < 2 ^ 64) (part : String) {w : World}
    (hd : w.disk = .empty) (hi : w.pending = []) : RoomFor n part w := by
  intro d h i _
  rw [copyBytes_nil (crashStates_empty hd hi h), copyOf_empty]
  show (0 : U64).toNat + 1 + n < 2 ^ 64
  have h0 : (0 : U64).toNat = 0 := rfl
  omega

/--
Room at open for the extracted store. When `init` returns a handle in a world that admits an
open and has room for `n` commits (`RoomFor n`), the handle has room for `n` commits.
-/
theorem openRoom_store
    (n : Nat) (ctx : Storage) (cfg : Config Unit) (w : World)
    (ho : realContract.Openable cfg w) (hr : RoomFor n cfg.partition w) :
    wp (realContract.initF ctx cfg)
      { ok := fun r _ => ∀ s, r = .Ok s → n ≤ (realContract.abs s).headroom, panic := True,
        crash := fun _ => True, div := True } w := by
  refine wp_mono (init_harmless ctx cfg w ho) ?_ False.elim
    (fun _ _ => trivial) False.elim
  intro r w' h s hs
  subst hs
  obtain ⟨_, _, _, d, hd, _, i, hi, he⟩ := h
  have hb := hr d hd i hi
  show n ≤ 2 ^ 64 - 1 - s._0.state.next_version.toNat
  omega

/-- The disk of the example world has no unsettled directory entry. -/
theorem linksAgree_world0 : world0.disk.linksAgree := by
  intro id f k hf hl
  have hmem : f = file0 0 ∨ f = file0 1 := by
    have := List.mem_of_getElem? hf
    simpa [world0] using this
  rcases hmem with rfl | rfl <;> simp [file0] at hl

/-- The disk of `liveWorld` is the disk of `world0`. -/
theorem linksAgree_liveWorld : liveWorld.disk.linksAgree := by
  rw [liveWorld_stays.1]
  exact linksAgree_world0

/--
The contract of the extracted `Metadata<E, u64, VecU64>` at the model storage for the journal
proofs. A live handle also knows `linksAgree` of the disk of its world. An open also asks for
room for `n` commits (`RoomFor n`). Every other field is the field of `realContract`. It has
no hypothesis.
-/
noncomputable def storeContract
    (n : Nat) : Contract (realOps Storage U64 V64 Unit) :=
  (realContract.withInv stable_linksAgree fun _ _ ho => ho.wf.links).withOpen
    fun cfg w => RoomFor n cfg.partition w

/-- A live handle of `storeContract n` is a live handle of `realContract` in a world whose disk
has `linksAgree`. -/
theorem storeContract_live_iff
    (n : Nat) (s : Store) (w : World) :
    (storeContract n).Live s w ↔ realContract.Live s w ∧ w.disk.linksAgree := Iff.rfl

/-- A world admits an open at `storeContract n` when it admits one at `realContract` and has
room for `n` commits. -/
theorem storeContract_openable_iff
    (n : Nat) (cfg : Config Unit) (w : World) :
    (storeContract n).Openable cfg w ↔
      realContract.Openable cfg w ∧ RoomFor n cfg.partition w := Iff.rfl

/-- Room at open is a theorem at `storeContract n`: a store that `init` returns in a world
that admits an open has room for `n` commits. -/
theorem storeContract_openRoom
    (n : Nat) : OpenRoom (storeContract n) n :=
  fun ctx cfg w ho => openRoom_store n ctx cfg w ho.1 ho.2

/-- A contract that asks for room for `n` commits at open gives room for every `m ≤ n`. -/
theorem storeContract_openRoom_le
    {m n : Nat} (h : m ≤ n) : OpenRoom (storeContract n) m :=
  fun ctx cfg w ho => openRoom_store m ctx cfg w ho.1 (ho.2.mono h)

/-- The premises of a commit and of its frame can hold together at `storeContract n`: some
handle is live in some world with room for a commit and entries that fit one blob page. -/
theorem storeContract_live (n : Nat) :
    ∃ s w, (storeContract n).Live s w ∧ 0 < ((storeContract n).abs s).headroom ∧
      (storeContract n).Fits s :=
  ⟨liveStore, liveWorld, ⟨liveStore_live.1, linksAgree_liveWorld⟩, liveStore_live.2.1,
    liveStore_live.2.2⟩

/-- The premise of `init` at `storeContract n` and the proviso of its error and crash clauses
hold for a first open, for every `n` the version counter can count: an empty disk, nothing
pending, any oracle. -/
theorem storeContract_openable
    {n : Nat} (hn : n + 1 < 2 ^ 64) (cfg : Config Unit)
    (choices : List Nat) :
    (storeContract n).Openable cfg (World.init choices) ∧
      (storeContract n).ResetSafe cfg (World.init choices) :=
  ⟨⟨(realContract_openable cfg choices).1, roomFor_empty hn cfg.partition rfl rfl⟩,
    (realContract_openable cfg choices).2⟩

/-- No world admits an open at `storeContract n` when `n` commits exceed what the version
counter can count. So the bound of `storeContract_openable` is exact. -/
theorem storeContract_openable_lt
    {n : Nat} {cfg : Config Unit} {w : World}
    (h : (storeContract n).Openable cfg w) : n + 1 < 2 ^ 64 :=
  h.2.lt

/-! ## Every other field is the field of `realContract` -/

theorem storeContract_abs
    (n : Nat) : (storeContract n).abs = realContract.abs := rfl

theorem storeContract_durable (n : Nat) :
    (storeContract n).durable = realContract.durable := rfl

theorem storeContract_part
    (n : Nat) : (storeContract n).part = realContract.part := rfl

theorem storeContract_valid
    (n : Nat) : (storeContract n).Valid = realContract.Valid := rfl

theorem storeContract_fits
    (n : Nat) : (storeContract n).Fits = realContract.Fits := rfl

theorem storeContract_crc
    (n : Nat) : (storeContract n).Crc = realContract.Crc := rfl

theorem storeContract_resetSafe (n : Nat) :
    (storeContract n).ResetSafe = realContract.ResetSafe := rfl

theorem storeContract_putS
    (n : Nat) : (storeContract n).putS = realContract.putS := rfl

theorem storeContract_removeS (n : Nat) :
    (storeContract n).removeS = realContract.removeS := rfl

theorem storeContract_syncF
    (n : Nat) : (storeContract n).syncF = realContract.syncF := rfl

theorem storeContract_startF
    (n : Nat) : (storeContract n).startF = realContract.startF := rfl

theorem storeContract_waitF
    (n : Nat) : (storeContract n).waitF = realContract.waitF := rfl

theorem storeContract_destroyF (n : Nat) :
    (storeContract n).destroyF = realContract.destroyF := rfl

theorem storeContract_initF
    (n : Nat) : (storeContract n).initF = realContract.initF := rfl

/-- The live handles do not depend on the room an open asks for. -/
theorem storeContract_live_eq
    (m n : Nat) : (storeContract m).Live = (storeContract n).Live :=
  rfl

theorem storeContract_inflight (n : Nat) :
    (storeContract n).inflight = realContract.inflight := rfl

theorem storeContract_torn
    (n : Nat) : (storeContract n).Torn = realContract.Torn := rfl

/-- The exception of the next commit of `x`, read in two worlds: the same when the steps
between them kept the cells the valid buffers of its copies read (`tornAt_frame`). A journal
call names it in the world it starts in, and the commit starts later, after steps of the
journal that do not touch the buffers of the store. -/
theorem storeTorn_frame
    (n : Nat) {x : Store} {w w' : World} (hb : Buf.Bufs w (bufsOf x._0 ++ []))
    (hk : Buf.Keeps (Buf.foot w (bufsOf x._0 ++ [])) w w') (d : Disk) :
    (storeContract n).Torn x w' d ↔ (storeContract n).Torn x w d :=
  tornAt_frame (bufShows_of_bufs hb) hk d

/-- The CRC proviso of the next commit of `x`, read in two worlds (`storeTorn_frame`). -/
theorem storeCrc_frame
    (n : Nat) {x : Store} {w w' : World} (hb : Buf.Bufs w (bufsOf x._0 ++ []))
    (hk : Buf.Keeps (Buf.foot w (bufsOf x._0 ++ [])) w w') :
    (storeContract n).Crc x w' ↔ (storeContract n).Crc x w :=
  ⟨fun h d hd => h d ((storeTorn_frame n hb hk d).mpr hd),
    fun h d hd => h d ((storeTorn_frame n hb hk d).mp hd)⟩

end Commonware.Proofs.Metadata.Real
