import Commonware.Proofs.JournalRealScopeRest
import Commonware.Proofs.JournalRealUpper
import Commonware.Proofs.PagedWriterRoom
import Commonware.Proofs.PagedWriterClientReboot

/-!
# The scope of a reopen across `sync` and `commit`

`RepS` (`JournalRealScopeRest.lean`) keeps every crash state of the world of a handle in the scope
of a reopen. The sync and the commit of the journal keep it in every world they pass through:

```text
 fact     what the call does to it                         walk
 names    names no new blob                                sync_names, commit_names
 room     writes page current_page of the tail only,       blobs_start_room, commit_room,
          inside a whole blob and a page (CfgFits)         sync_room (PagedAlways.start_sync_lenLe)
 wm       the commit of the checkpoint writes bounds.end   SyncD, StopD (copies of the start)
 vroom    the commit writes the next version, which the     sync_vroom
          margin of the view keeps six below 2^64
```
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedInv Commonware.Proofs.PagedJournal
open Commonware.Proofs.PagedTip (un)
open Commonware.Proofs.PagedAlways (LenLe)
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked)
open Commonware.Proofs.Durability
open Commonware.Proofs.Journal.Model
open Commonware.Proofs.FixedJournal.R3Always
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Metadata)
open Commonware.Proofs.FixedJournal.R3Pub (TornView JCfg homeOf)

/-! ## The room of the tail blob -/

section room

variable {G : Geom} {lo : Nat} {home : Config Unit}

/-- The object of the tail of `blobs`, linked under the name of blob `lo`, holds at most `B`
bytes. -/
def RoomJ (G : Geom) (lo : Nat) (blobs : Writable Storage) (B : Nat) : Disk → Prop :=
  FileIn blobs.tail.blob.val.id ⟨G.part, G.key lo⟩ (LenLe B)

/-- `RoomJ` reads the objects of the blob partition only. -/
theorem roomJ_local (G : Geom) (lo : Nat) (blobs : Writable Storage) (B : Nat) :
    Disk.LocalTo G.part (RoomJ G lo blobs B) := by
  rintro d d' hs ⟨g, hg, hn, hq⟩
  exact ⟨g, hs.left _ g hg (.inl ⟨_, hn, rfl⟩), hn, hq⟩

/--
From a world at rest, `Writable::start_sync` keeps the object of the tail at most `B` bytes long
in every visited world: the wait for the sync of the predecessor writes nothing, and the start
of the sync of the tail writes page `current_page`, which ends at or before `B`
(`PagedAlways.start_sync_lenLe`).

Premises: a world at rest, `Holds`, every crash state of `w` holds at most `B` bytes in the tail,
and the page `current_page` of the tail ends at or before `B`.
-/
theorem blobs_start_room
    (hpart : G.part ≠ home.partition) (blobs : Writable Storage) (n k : U64) {w : World}
    (hr : Rest home w) (hh : Holds G lo blobs n k w) {B : Nat}
    (hB : CrashSafe (RoomJ G lo blobs B) w)
    (hcp : (cpOf blobs.tail + 1) * (psOf blobs.tail + 12) ≤ B) :
    (Writable.start_sync.closure_0 blobs).Always (SafeAt (RoomJ G lo blobs B)) w := by
  obtain ⟨-, hfit, hsm, -⟩ := id hh
  refine start_sync_walk hpart blobs n hr hh ⟨tame_of_rest hr, hB⟩ fun _ _ _ t₁ _ _ hv => ?_
  have hstart := (t₁.inv.rel.crashSafe_iff t₁.inv.held.plain).mp
    (by rw [t₁.name]; exact hv.2)
  have hU := PagedAlways.start_sync_lenLe PagedAlways.blobDropAlways_close
    PagedInv.blobDropSafe_close t₁.inv hfit hsm
    (B := B) (fun c hc => hstart c hc) hcp
  rw [t₁.name] at hU
  exact hU

/--
From a world at rest, `Inner::commit` keeps the object of the tail at most `B` bytes long in
every visited world: the start of the sync of the blobs keeps it (`blobs_start_room`), the await
and the exits write nothing. Premises as `R3Always.commit_always`, the bound in every crash state
of `w`, and page `current_page` ending at or before `B`.
-/
theorem commit_room
    {A : Type} (j : Inner Storage A) (k : U64) {w : World} (hr : Rest home w)
    (hpart : G.part ≠ home.partition) (hh : Holds G lo j.blobs j.bounds.«end» k w)
    (hap : Apart j.checkpoint.metadata j.blobs w)
    (h2 : j.checkpoint.metadata._0.state.blobs.size = 2) {B : Nat}
    (hB : CrashSafe (RoomJ G lo j.blobs B) w)
    (hcp : (cpOf j.blobs.tail + 1) * (psOf j.blobs.tail + 12) ≤ B) :
    (Inner.commit.closure_0 j).Always (SafeAt (RoomJ G lo j.blobs B)) w :=
  commit_walk j k hr hpart hh hap h2 (blobs_start_room hpart j.blobs j.bounds.«end» k hr hh hB hcp)


/--
From a world at rest, `Inner::sync` keeps the object of the tail at most `B` bytes long in every
visited world: the commit of the checkpoint writes no blob of the blob partition
(`persist_always`). Premises: `SyncReady`, the bound in every crash state of `w`, and page
`current_page` ending at or before `B`.
-/
theorem sync_room
    {A : Type} (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w) {B : Nat} (hB : CrashSafe (RoomJ G lo j.blobs B) w)
    (hcp : (cpOf j.blobs.tail + 1) * (psOf j.blobs.tail + 12) ≤ B) :
    (Inner.sync.closure_0 j).Always (SafeAt (RoomJ G lo j.blobs B)) w := by
  refine sync_walk j k hr
    (blobs_start_room hr.part j.blobs j.bounds.«end» k hr.rest hr.holds hB hcp)
    fun _ w₂ hpost hv₂ => ?_
  obtain ⟨hkept₂, hkeep₂, hrest₂, -⟩ := hpost
  have hlive₂ : (storeContract 0).Live j.checkpoint.metadata w₂ :=
    (hkept₂.liveRest hr.live hr.home hr.rest.rest hrest₂.rest hkeep₂).1
  exact (persist_always hr.part j.checkpoint j.perBlob
    j.bounds.start j.bounds.«end» hlive₂ hr.home hr.room hr.keys (tame_of_rest hrest₂)
    (I := RoomJ G lo j.blobs B) (roomJ_local G lo j.blobs B) hv₂.2).mono
    fun v hv => (⟨hv.1, fun d hd => (hv.2 d hd).1⟩ : SafeAt _ v)


end room

/-! ## The versions of the copies of the store -/

section vroom

/-- Each copy of the store in partition `part` has a version at least six below 2^64. -/
def VroomD (part : String) (d : Disk) : Prop :=
  ∀ i, i < 2 → (copyOf (copyBytes d part i)).1.toNat + 1 + 4 < 2 ^ 64

/-- `VroomD` is a function of the two copies. -/
theorem vroomD_of_view {part : String} {d d₀ : Disk}
    (he : copiesView part d = copiesView part d₀) (h : VroomD part d₀) : VroomD part d := by
  intro i hi
  rw [← copyIn_copiesView hi, he, copyIn_copiesView hi]
  exact h i hi

/-- Every crash state of the world of a live store with no started sync and room for four
commits meets `VroomD`: its copies are older than the next version (`LiveIdle.copiesR`). -/
theorem vroomD_rest
    {s : Store} {w : World} {home : Config Unit}
    (hl : (storeContract 0).Live s w) (hh : ((storeContract 0).abs s).home = home)
    (hq : (storeContract 0).inflight s w = none)
    (hn : 4 ≤ ((storeContract 0).abs s).headroom) : CrashSafe (VroomD home.partition) w := by
  have hli : LiveIdle s w := Journal.HealthyInit.liveIdle_of_quiet hl hq
  have hpart : s._0.partition = home.partition :=
    congrArg (fun c : Config Unit => c.partition) hh
  intro d hd i hi
  have hc := (hli.copiesR (n := 4) hn d hd i hi).2
  rw [hpart] at hc
  exact hc

/-- A colliding torn image of a commit of store `s` has copies of `TornView s`. -/
theorem tornView_of_collision {s : Store} {w : World} {part : String} {d : Disk}
    (hp : s._0.partition = part) (h : CollisionOn w s._0 d) :
    TornView s w (copiesView part d) := by
  have ht := tgt_lt_two s._0
  subst hp
  unfold TornView
  rw [copyIn_copiesView ht, copyIn_copiesView (by omega)]
  exact h

/-- `Metadata::sync` of a store with room for five commits keeps every copy's version six below
2^64 in every crash state of every world it passes through, but for a colliding torn image of
its commit: the commit writes the next version over one copy and keeps the other
(`crashOf_copy_or`). Premises: a live handle (idle, busy or failed), a store that fits one blob
page, a tame start world whose crash states meet `VroomD`. -/
theorem sync_vroom_always
    (s : Store) (w : World) (hl : Metadata.Real.Live s w) (hroom : 5 ≤ (absOf s).headroom)
    (hs : Small s._0)
    (ht : Tame w) (hst : CrashSafe (VroomD s._0.partition) w) :
    (Metadata.sync.closure_0 s).Always
      (SafeAt fun d => VroomD s._0.partition d ∨ CollisionOn w s._0 d) w := by
  refine sync_live_always s w hl (by omega) hs ht (fun d hd => .inl (hst d hd)) ?_
  rintro s1 w1 hs1 hi - hcol v - hc d hd
  have hp : s1._0.partition = s._0.partition := by rcases hs1 with rfl | rfl <;> rfl
  have hnx : s1._0.state.next_version = s._0.state.next_version := by
    rcases hs1 with rfl | rfl <;> rfl
  have hn : newBytes s1._0 = newBytes s._0 := by rcases hs1 with rfl | rfl <;> rfl
  have hnext : s1._0.state.next_version.toNat + 1 + 4 < 2 ^ 64 := by
    rw [hnx]
    have := s._0.state.next_version.toNat_lt
    simp only [absOf] at hroom
    omega
  have hnew : (newBytes s1._0).size < 2 ^ 63 := by
    rw [hn, newBytes_size]
    unfold Small at hs
    omega
  by_cases hx : CollisionOn w s._0 d
  · exact .inr hx
  · left
    intro i hi'
    have h' := (crashOf_copy_or hi hc hnext hnew hd hi').2
    rw [hp] at h'
    exact h'.resolve_right fun h => hx ((hcol d).mp h)

/-- `Checkpoint::persist` keeps every copy's version six below 2^64 in every crash state of every
world it passes through, but for a colliding torn image of its commit
(`sync_vroom_always` at the store that `persist` stages). Premises: a usable store under `home` with
room for five commits, entries that fit one commit, a tame start world whose crash states meet
`VroomD`. -/
theorem vroom_persist_always
    {home : Config Unit} (cp : Checkpoint Storage) (ipb b wm : U64)
    {w : World} (hlive : (storeContract 0).Live cp.metadata w)
    (hroom : 5 ≤ ((storeContract 0).abs cp.metadata).headroom)
    (hfit : (storeContract 0).Fits (persistS (storeContract 0) cp ipb b wm).metadata)
    (hhome : ((storeContract 0).abs cp.metadata).home = home) (ht : Tame w)
    (hst : CrashSafe (VroomD home.partition) w) :
    (Checkpoint.persist.closure_0 cp ipb b wm).Always (SafeAt fun d => VroomD home.partition d ∨
      TornView (persistS (storeContract 0) cp ipb b wm).metadata w
        (copiesView home.partition d)) w := by
  have hv := (storeContract 0).valid_of_live _ _ hlive
  have hs := staged_persistS (storeContract 0) cp ipb b wm
  have habs := hs.1 hv
  have hl' := hs.2.1 w hlive
  have hpart : (persistS (storeContract 0) cp ipb b wm).metadata._0.partition = home.partition := by
    have h1 : ((storeContract 0).abs (persistS (storeContract 0) cp ipb b wm).metadata).home =
        home := by rw [habs]; exact hhome
    exact congrArg (fun c : Config Unit => c.partition) h1
  have hroom' : 5 ≤ (absOf (persistS (storeContract 0) cp ipb b wm).metadata).headroom := by
    have h1 : ((storeContract 0).abs (persistS (storeContract 0) cp ipb b wm).metadata).headroom =
        ((storeContract 0).abs cp.metadata).headroom := by rw [habs]
    exact h1 ▸ hroom
  have h := sync_vroom_always _ w hl'.1 hroom' hfit ht (by rw [hpart]; exact hst)
  have h' := h.mono (V' := SafeAt fun d => VroomD home.partition d ∨
      TornView (persistS (storeContract 0) cp ipb b wm).metadata w (copiesView home.partition d))
    fun v hv => ⟨hv.1, fun d hd => by
      rcases hv.2 d hd with h1 | h1
      · rw [hpart] at h1
        exact .inl h1
      · exact .inr (tornView_of_collision hpart h1)⟩
  rw [M.always_congr_erase (Proofs.Checkpoint.persist_erase (storeContract 0) cp ipb b wm hv),
    M.always_congr_erase (Proofs.Checkpoint.sync_closure_erase (storeContract 0) _)]
  exact M.always_bind.mpr ⟨h', fun r w1 hr => M.always_pure.mpr (h'.result_ok hr)⟩

variable {A : Type} {G : Geom} {lo : Nat} {home : Config Unit}

/--
From a world at rest, `Inner::sync` keeps every copy's version six below 2^64 in every crash
state of every world it passes through, but for a torn image of its commit of the checkpoint
whose checksum verifies (`TornView`): the sync of the blobs writes no copy (`StopD`), the wait
writes nothing, and the commit of `persist` writes the next version (`vroom_persist_always`).

Premises: `SyncReady`, room for five commits, a store with no started sync.
-/
theorem sync_vroom
    [PagedInv.PathEnv] (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w)
    (hroom : 5 ≤ ((storeContract 0).abs j.checkpoint.metadata).headroom)
    (hq : (storeContract 0).inflight j.checkpoint.metadata w = none) :
    (Inner.sync.closure_0 j).Always (SafeAt fun d => VroomD home.partition d ∨
      TornView (syncStore j) w (copiesView home.partition d)) w := by
  have hc : CrashSafe (VroomD home.partition) w := vroomD_rest hr.live hr.home hq (by omega)
  refine sync_walk j k hr ((start_sync_always hr.part j.blobs j.bounds.«end» hr.rest
      hr.holds).mono fun _ h => h.mono fun d hd => ?_) fun _ w₂ hpost _ => ?_
  · obtain ⟨⟨d₀, hd₀, he⟩, -⟩ := hd
    exact .inl (vroomD_of_view he (hc d₀ hd₀))
  obtain ⟨hkept₂, hkeep₂, hrest₂, -⟩ := hpost
  have hlive₂ : (storeContract 0).Live j.checkpoint.metadata w₂ :=
    (hkept₂.liveRest hr.live hr.home hr.rest.rest hrest₂.rest hkeep₂).1
  have hpf := Journal.Model.persist_frame j.checkpoint j.perBlob j.bounds.start
    j.bounds.«end» (bufs_left hr.apart.bufs) hkeep₂
  have hP := vroom_persist_always j.checkpoint j.perBlob j.bounds.start j.bounds.«end»
    hlive₂ hroom (FixedJournal.Real.fits_persist_la hlive₂ hr.keys
      j.perBlob j.bounds.start j.bounds.«end») hr.home (tame_of_rest hrest₂)
    (vroomD_rest hlive₂ hr.home (quiet_world hq) (by omega))
  exact hP.mono fun v hv => (⟨hv.1, fun d hd => (hv.2 d hd).imp id
    fun ht => (R3Pub.tornView_frame hpf.1 hpf.2).mp ht⟩ : SafeAt _ v)


end vroom

/-! ## The scope in every world of `sync` and `commit` -/

section clauses

variable {A : Type} [commonware_codec.codec.FixedSize A]

/-- The names of the scope read names only. -/
theorem namesS_only (cfg : JCfg) (lo : Nat) : NamesOnly (NamesS (A := A) cfg lo) := by
  rintro d d' hn ⟨h1, h2⟩
  exact ⟨by rw [← hn]; exact h1, by rw [← hn]; exact h2⟩

/-- A partition is not its name with a suffix. -/
theorem ne_append_self {p q : String} (hq : q ≠ "") : p ≠ p ++ q := by
  intro h
  have h1 := congrArg String.length h
  rw [String.length_append] at h1
  have h2 : q.length ≠ 0 := fun h0 => hq (String.length_eq_zero_iff.mp h0)
  omega

/-- In a crash state of a tame world, the facts that the walks keep give `ScopeJ` at the bound
`m` of the backed positions. -/
theorem scopeJ_of
    {cfg : JCfg} {v : Nat → A} {p k m : Nat} {d : Disk} (hwf : d.WellFormed)
    (hk : KeepsR (A := A) cfg v p k m d)
    (hup : ∀ x : U64, LawsW.Backed (geomOf (A := A) cfg) (loOf cfg p) d x → x.toNat ≤ m)
    (hm : m < (loOf cfg p + 1) * cfg.items_per_blob.val.toNat) (hp : p < 2 ^ 64)
    (hn : NamesS (A := A) cfg (loOf cfg p) d) (hw : WmS cfg (loOf cfg p) d)
    (hr : RoomS (A := A) cfg (loOf cfg p) d) (hv : VroomD (homeOf cfg.partition).partition d) :
    ScopeJ (A := A) cfg (loOf cfg p) m d := by
  obtain ⟨x, hx, hxl⟩ := hw
  have hwm : wmAt cfg d = x.toNat := by
    unfold wmAt
    rw [hx]
    rfl
  exact
    { wf := hwf
      legacy := hn.1
      only := hn.2
      lo_lt := by unfold loOf; exact Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hp
      room := hr
      vroom := hv
      wm_room := .inl ⟨x, hx⟩
      wm_lo := by rw [hwm]; exact hxl
      wm_lt := wmAt_lt hk hup hm
      upper := hup
      m_lt := hm }

/-- The bound on the tail blob that `RoomS` asks: one page below the file limit. -/
noncomputable def roomB (cfg : JCfg) : Nat := fileMax - dataOffset - (psOfCfg cfg + 12)

/-- At rest the object of the tail holds at most `roomB` bytes in every crash state: it is linked
under the name of blob `lo`, which leaves room for a page (`RepS.room`). -/
theorem roomJ_of_rest
    {a : View A JCfg} {j : Inner Storage A} {w : World} (h : RepI a j w) (hs : RepS a j w) :
    CrashSafe (RoomJ (geomOf (A := A) a.cfg) (loOf a.cfg a.start) j.blobs (roomB a.cfg)) w := by
  obtain ⟨k, -, hr, -⟩ := h.ready
  obtain ⟨-, -, -, -, -, -, g, t, -⟩ := hr.holds
  have hT : CrashSafe (FileIn j.blobs.tail.blob.val.id g.nm fun _ => True) w :=
    (t.inv.rel.crashSafe_iff t.inv.held.plain).mpr fun _ _ => trivial
  intro d hd
  obtain ⟨f, hf, hn, -⟩ := hT d hd
  rw [t.name] at hn
  have h1 := hs.room d hd _ f hf hn
  refine ⟨f, hf, hn, ?_⟩
  show f.durable.size ≤ roomB a.cfg
  unfold roomB
  omega

/-- In a crash state of a tame world, a bound on the object of the tail bounds every object under
the name of blob `lo`: a crash state links each name once. -/
theorem roomS_of_roomJ {cfg : JCfg} {lo : Nat} {blobs : Writable Storage} {w : World}
    {d : Disk} (ht : Tame w) (hd : crashStates w d)
    (h : RoomJ (geomOf (A := A) cfg) lo blobs (roomB cfg) d) : RoomS (A := A) cfg lo d := by
  obtain ⟨g, hg, hn, hle⟩ := h
  have hwd := ht.disk.crashStates hd
  have hps : psOfCfg cfg < 2 ^ 16 := (PagedBuild.WriterEnv.pageSizeOf cfg.page_cache).val.toNat_lt
  intro i f hf hfn
  have h1 := PagedClient.bytesAt_of_file hwd.names hg hn
  have h2 := PagedClient.bytesAt_of_file hwd.names hf hfn
  have hlg := (crashStates_clean hd hg).1
  have hlf := (crashStates_clean hd hf).1
  have he : f.durable = g.durable := by
    have h3 := h2.symm.trans h1
    simpa [File.visible, hlg, hlf, applyLog] using h3
  rw [he]
  have h4 : g.durable.size ≤ roomB cfg := hle
  unfold roomB at h4
  unfold fileMax dataOffset at h4 ⊢
  omega

/-- The page `current_page` of the tail ends one page below the file limit, when a whole blob and
two pages fit it (`CfgFits`): the tail holds the items of one blob. -/
theorem cp_room {cfg : JCfg} {lo : Nat} {blobs : Writable Storage} {g : Ghost} {n : U64}
    {w : World} (t : TailAt (geomOf (A := A) cfg) lo blobs.tail g n w)
    (hf : CfgFits (A := A) cfg) :
    (cpOf blobs.tail + 1) * (psOf blobs.tail + 12) ≤ roomB cfg := by
  have hps : psOf blobs.tail = psOfCfg cfg := t.ps
  have hpos : 0 < psOf blobs.tail := t.inv.shape.ps_pos
  have hsz : PagedInv.sizeOf blobs.tail = (geomOf (A := A) cfg).bytesBelow lo n.toNat := t.size
  have hb : (geomOf (A := A) cfg).bytesBelow lo n.toNat ≤
      cfg.items_per_blob.val.toNat * (FixedRecovery.chunk A).toNat :=
    Nat.mul_le_mul_right _ (Nat.min_le_left _ _)
  have h1 : cpOf blobs.tail * psOf blobs.tail ≤
      cfg.items_per_blob.val.toNat * (FixedRecovery.chunk A).toNat := by
    have : PagedInv.sizeOf blobs.tail = cpOf blobs.tail * psOf blobs.tail +
        un blobs.tail.buffer.len := rfl
    omega
  rw [hps] at h1 hpos ⊢
  have h2 : cpOf blobs.tail ≤
      cfg.items_per_blob.val.toNat * (FixedRecovery.chunk A).toNat / psOfCfg cfg :=
    (Nat.le_div_iff_mul_le hpos).mpr h1
  unfold CfgFits at hf
  unfold roomB
  generalize hQ : cfg.items_per_blob.val.toNat * (FixedRecovery.chunk A).toNat / psOfCfg cfg = Q
    at h2 hf
  have h3 : (cpOf blobs.tail + 1) * (psOfCfg cfg + 12) ≤ (Q + 1) * (psOfCfg cfg + 12) :=
    Nat.mul_le_mul_right _ (by omega)
  have h4 : (Q + 2) * (psOfCfg cfg + 12) = (Q + 1) * (psOfCfg cfg + 12) + (psOfCfg cfg + 12) := by
    rw [show Q + 2 = (Q + 1) + 1 from rfl, Nat.add_mul, Nat.one_mul]
  omega

end clauses

/-! ## `commit` and `sync` at `KeepsS` -/

section inner

variable {A : Type} [commonware_codec.codec.FixedSize A]

/-- What an awaited `Inner::commit` from the boxed state of a handle of view `a` leaves, in the
scope of a reopen: on Ok the boxed state of a handle of the committed view with the scope. -/
def commitPostS
    (a : View A JCfg) (j : Inner Storage A) (w : World) :
    Post (core.result.Result (Inner Storage A) JError) where
  ok r w' :=
    match r with
    | .Ok j' => RepI a.committed j' w' ∧ RepS a.committed j' w'
    | .Err _ => SafeAt (SyncCrash (KeepsS (A := A)) a (fun d => False ∨ TornJ j w d)) w'
  crash w' := SafeAt (SyncCrash (KeepsS (A := A)) a (fun d => False ∨ TornJ j w d)) w'

/-- What an awaited `Inner::sync` from the boxed state of a handle of view `a` leaves, in the
scope of a reopen: on Ok the boxed state of a handle of the persisted view with the scope. -/
def syncPostS
    (a : View A JCfg) (j : Inner Storage A) (w : World) :
    Post (core.result.Result (Inner Storage A) JError) where
  ok r w' :=
    match r with
    | .Ok j' => RepI a.persisted j' w' ∧ RepS a.persisted j' w'
    | .Err _ => SafeAt (SyncCrash (KeepsS (A := A)) a (fun d => TornR j w d ∨ TornJ j w d)) w'
  crash w' := SafeAt (SyncCrash (KeepsS (A := A)) a (fun d => TornR j w d ∨ TornJ j w d)) w'

section commit

variable [PagedInv.PathEnv]

/--
`Inner::commit` from the boxed state of a handle of view `a` with the scope: in every world it
passes through, every crash state keeps the items of `a`, backs no position past its size and is
in the scope of a reopen (`KeepsS`), or holds a whole torn tail page (`TornJ`), a checksum
coincidence. The commit names no new blob (`commit_names`), writes no copy of the checkpoint
(`StopD`) and writes page `current_page` of the tail only (`commit_room`).

Premises: `RepI a j w`, `RepS a j w`, items of nonzero size.
- Ok j': `RepI a.committed j' w'` and `RepS a.committed j' w'`. Err: the crash clause. Panic,
  divergence: never.
- crash: the same as Err, in every world the run passes through.
-/
theorem commit_innerS [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (a : View A JCfg) (j : Inner Storage A) (w : World) (h : RepI a j w) (hs : RepS a j w)
    (hit : 0 < (FixedRecovery.chunk A).toNat) :
    wpv (SafeAt (SyncCrash (KeepsS (A := A)) a (fun d => False ∨ TornJ j w d)))
      (Inner.commit.closure_0 j) (commitPostS a j w) w := by
  obtain ⟨k, -, hr, -⟩ := h.ready
  obtain ⟨-, -, -, -, -, -, g, t, -⟩ := hr.holds
  have hU := commit_innerU a j w h hit
  have hm := R3Live.commit_model j k hr.rest hr.part hr.holds hr.apart hr.live.1.valid.two
  have hN := commit_names j k hr.rest hr.part hr.holds hr.apart hr.live.1.valid.two
    (namesS_only (A := A) a.cfg (loOf a.cfg a.start)) hs.names
  have hSt := R3Always.commit_always j k hr.rest hr.part hr.holds hr.apart hr.live.1.valid.two
  have hR := commit_room j k hr.rest hr.part hr.holds hr.apart hr.live.1.valid.two
    (roomJ_of_rest h hs)
    (cp_room t hs.fits)
  have hv0 := vroomD_rest hr.live hr.home h.cp_quiet (by have := hs.margin; omega)
  have hst : a.start < 2 ^ 64 := by rw [← h.start]; exact UInt64.toNat_lt _
  have hall := (hU.2.and (hN.and (hSt.and hR))).mono (V' := fun v =>
      SafeAt (SyncCrash (KeepsS (A := A)) a (fun d => False ∨ TornJ j w d)) v ∧
      SafeAt (NamesS (A := A) a.cfg (loOf a.cfg a.start)) v ∧
      SafeAt (R3Always.StopD (geomOf (A := A) a.cfg) (loOf a.cfg a.start)
        (homeOf a.cfg.partition) k w) v ∧
      SafeAt (RoomJ (geomOf (A := A) a.cfg) (loOf a.cfg a.start) j.blobs (roomB a.cfg)) v)
    fun v ⟨h1, h2, h3, h4⟩ => ⟨⟨h1.1, fun d hd => by
      rcases h1.2 d hd with ⟨hk, hup⟩ | hT
      · obtain ⟨⟨d₀, hd₀, he⟩, -⟩ := h3.2 d hd
        obtain ⟨x, hx, hxl⟩ := hs.wm d₀ hd₀
        exact .inl ⟨hk, scopeJ_of (h1.1.disk.crashStates hd) hk hup h.end_lt hst (h2.2 d hd)
          ⟨x, by rw [durableOf_copies he]; exact hx, hxl⟩
          (roomS_of_roomJ h1.1 hd (h4.2 d hd)) (vroomD_of_view he (hv0 d₀ hd₀))⟩
      · exact .inr hT⟩, h2, h3, h4⟩
  have hw := Commonware.Proofs.Interface.wpv_withV ⟨Journal.wp_and hU.1 hm, hall⟩
  refine ⟨wp_mono hw.1 ?_ (fun h => h.1) (fun _ h => h.2.1) (fun h => h.1),
    hall.mono fun _ h => h.1⟩
  intro r w' ⟨⟨hq, hpost⟩, hv⟩
  cases r with
  | Err e => exact hv.1
  | Ok j' =>
    obtain ⟨hk', hold, hok⟩ := hpost
    obtain ⟨-, -, -, -, -, hcp, -, -, -, -⟩ := hok j' rfl
    refine ⟨hq,
      { names := hv.2.1.2
        wm := fun d hd => ?_
        room := fun d hd => roomS_of_roomJ hv.1.1 hd (hv.2.2.2.2 d hd)
        margin := ?_
        fits := hs.fits }⟩
    · obtain ⟨⟨d₀, hd₀, he⟩, -⟩ := hv.2.2.1.2 d hd
      obtain ⟨x, hx, hxl⟩ := hs.wm d₀ hd₀
      refine ⟨x, ?_, hxl⟩
      show wmOf (durableOf (homeOf a.cfg.partition).partition d) = some x
      rw [durableOf_copies he]
      exact hx
    · show a.room + 4 ≤ ((storeContract 0).abs j'.checkpoint.metadata).headroom
      rw [hcp]
      exact hs.margin

end commit

/--
`Inner::sync` from the boxed state of a handle of view `a` with the scope, with a sync left: in
every world it passes through, every crash state keeps the items of `a`, backs no position past its
size and is in the scope of a reopen (`KeepsS`), or holds a torn image of its commit of the
checkpoint (`TornR`) or a whole torn tail page (`TornJ`), both a checksum coincidence. The sync
names no new blob (`sync_names`), commits `bounds.end` as watermark (`SyncD`), writes the next
version of the store (`sync_vroom`) and page `current_page` of the tail only (`sync_room`).

Premises: `RepI a j w`, `RepS a j w`, `0 < a.room`, items of nonzero size.
- Ok j': `RepI a.persisted j' w'` and `RepS a.persisted j' w'`. Err: the crash clause. Panic,
  divergence: never.
- crash: the same as Err, in every world the run passes through.
-/
theorem sync_innerS [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (a : View A JCfg) (j : Inner Storage A) (w : World) (h : RepI a j w) (hs : RepS a j w)
    (hroom0 : 0 < a.room) (hit : 0 < (FixedRecovery.chunk A).toNat) :
    wpv (SafeAt (SyncCrash (KeepsS (A := A)) a (fun d => TornR j w d ∨ TornJ j w d)))
      (Inner.sync.closure_0 j) (syncPostS a j w) w := by
  obtain ⟨k, -, hr, -⟩ := h.ready
  obtain ⟨-, -, -, -, -, -, g, t, -⟩ := hr.holds
  have hU := sync_innerU a j w h hroom0 hit
  have hm := R3Main.sync_model j k hr h.opens
  have hN1 := sync_names j k hr (q := a.cfg.partition) (ne_append_self (by decide))
    (I := fun d => d.names a.cfg.partition = [])
    (fun d d' hn h1 => by simp only at h1 ⊢; rw [← hn]; exact h1)
    (fun d d' hS h1 => by simp only at h1 ⊢; rw [← hS.names]; exact h1)
    (fun d hd => (hs.names d hd).1)
  have hN2 := sync_names j k hr (q := blobsName a.cfg.partition) hr.part
    (I := fun d => d.names (blobsName a.cfg.partition) = [] ∨
      d.names (blobsName a.cfg.partition) = [(geomOf (A := A) a.cfg).key (loOf a.cfg a.start)])
    (fun d d' hn h1 => by simp only at h1 ⊢; rw [← hn]; exact h1)
    (fun d d' hS h1 => by simp only at h1 ⊢; rw [← hS.names]; exact h1)
    (fun d hd => (hs.names d hd).2)
  have hV := sync_vroom j k hr (by have := hs.margin; omega) h.cp_quiet
  have hR := sync_room j k hr (roomJ_of_rest h hs) (cp_room t hs.fits)
  have hst : a.start < 2 ^ 64 := by rw [← h.start]; exact UInt64.toNat_lt _
  have hend : loOf a.cfg a.start * a.cfg.items_per_blob.val.toNat ≤ j.bounds.«end».toNat := by
    rw [h.size]; exact h.lo_le
  have hall := (hU.2.and (hm.2.and (hN1.and (hN2.and (hV.and hR))))).mono (V' := fun v =>
      SafeAt (SyncCrash (KeepsS (A := A)) a (fun d => TornR j w d ∨ TornJ j w d)) v ∧
      SafeAt (fun d => d.names a.cfg.partition = []) v ∧
      SafeAt (fun d => d.names (blobsName a.cfg.partition) = [] ∨
        d.names (blobsName a.cfg.partition) =
          [(geomOf (A := A) a.cfg).key (loOf a.cfg a.start)]) v ∧
      SafeAt (RoomJ (geomOf (A := A) a.cfg) (loOf a.cfg a.start) j.blobs (roomB a.cfg)) v)
    fun v ⟨h1, h2, h3, h4, h5, h6⟩ => ⟨⟨h1.1, fun d hd => by
      by_cases htv : TornView (syncStore j) w (copiesView (homeOf a.cfg.partition).partition d)
      · exact .inr (.inl (tornR_of_view hr htv))
      rcases h1.2 d hd with ⟨hk, hup⟩ | hT
      · obtain ⟨-, ho, -⟩ := h2.2 d hd
        have hw : WmS a.cfg (loOf a.cfg a.start) d := by
          rcases ho with ⟨d₀, hd₀, he⟩ | ⟨-, he | ht'⟩
          · obtain ⟨x, hx, hxl⟩ := hs.wm d₀ hd₀
            exact ⟨x, by rw [show durableOf (homeOf a.cfg.partition).partition d =
              durableOf (homeOf a.cfg.partition).partition d₀ from he]; exact hx, hxl⟩
          · refine ⟨j.bounds.«end», ?_, .inr hend⟩
            rw [show durableOf (homeOf a.cfg.partition).partition d = syncEntries j from he]
            exact wmOf_persisted _ _ _ _
          · exact absurd ht' htv
        exact .inl ⟨hk, scopeJ_of (h1.1.disk.crashStates hd) hk hup h.end_lt hst
          ⟨h3.2 d hd, h4.2 d hd⟩ hw (roomS_of_roomJ h1.1 hd (h6.2 d hd))
          ((h5.2 d hd).resolve_right htv)⟩
      · exact .inr hT⟩, h3, h4, h6⟩
  have hw := Commonware.Proofs.Interface.wpv_withV ⟨Journal.wp_and hU.1 hm.1, hall⟩
  refine ⟨wp_mono hw.1 ?_ (fun h => h.1) (fun _ h => h.2.1) (fun h => h.1),
    hall.mono fun _ h => h.1⟩
  intro r w' ⟨⟨hq, hpost⟩, hv⟩
  cases r with
  | Err e => exact hv.1
  | Ok j' =>
    have hd := hpost.2 j' rfl
    refine ⟨hq,
      { names := fun d hd' => ⟨hv.2.1.2 d hd', hv.2.2.1.2 d hd'⟩
        wm := fun d hd' => ?_
        room := fun d hd' => roomS_of_roomJ hv.1.1 hd' (hv.2.2.2.2 d hd')
        margin := ?_
        fits := hs.fits }⟩
    · refine ⟨j.bounds.«end», ?_, .inr hend⟩
      show wmOf (durableOf (homeOf a.cfg.partition).partition d) = some j.bounds.«end»
      rw [show durableOf (homeOf a.cfg.partition).partition d = syncEntries j from
        hd.durable d hd']
      exact wmOf_persisted _ _ _ _
    · have h1 := hd.room
      have h2 := hs.margin
      show a.room - 1 + 4 ≤ ((storeContract 0).abs j'.checkpoint.metadata).headroom
      omega

end inner

/-! ## The clauses at the handle, at `KeepsS` -/

section handle

open commonware_storage.journal.contiguous.fixed (Journal)

variable {A : Type} [commonware_codec.codec.FixedSize A]
  [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A]

/-- The clause `torn_crc` with the scope: the exception passes the check of a reopen
(`torn_crc_clauseU`). -/
theorem torn_crc_clauseS
    (a : View A JCfg) (s : Journal Storage A) (w : World) (d : Disk)
    (h : RealRepS a s w) (ht : RealTornU s w d) : CrcOf (realOps (A := A)) a.cfg d :=
  torn_crc_clauseU a s w d h.1 ht

omit [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A] in
/-- The scope reads no answer of the oracle. -/
theorem RepS.withTape
    {a : View A JCfg} {j : Inner Storage A} {w : World} (h : RepS a j w) (τ : Nat → Nat) :
    RepS a j (w.withTape τ) := by
  have hc : ∀ {P : Disk → Prop}, CrashSafe P w → CrashSafe P (w.withTape τ) :=
    fun hP d hd => hP d ((crashStates_congr rfl rfl d).mp hd)
  exact ⟨hc h.names, hc h.wm, hc h.room, h.margin, h.fits⟩

omit [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A] in
/-- The clause `rep_tape` with the scope. -/
theorem rep_tape_clauseS
    (a : View A JCfg) (s : Journal Storage A) (w : World) (τ : Nat → Nat) (h : RealRepS a s w) :
    RealRepS a s (w.withTape τ) :=
  ⟨h.1.withTape τ, h.2.withTape τ⟩

/-- The clause `sync_spec` at `KeepsS`: `sync_innerS` through the handle. -/
theorem sync_clauseS [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hit : 0 < (FixedRecovery.chunk A).toNat) (a : View A JCfg)
    (s : Journal Storage A) (w : World) (h : RealRepS a s w) (hr : 0 < a.room) :
    wpv (SafeAt (SyncCrash (KeepsS (A := A)) a (RealTornU s w)))
      (call ((realOps (A := A)).sync s))
      (syncPost RealRepS (KeepsS (A := A)) a fun _ => RealTornU s w) w := by
  have hw : wpv (SafeAt (SyncCrash (KeepsS (A := A)) a (RealTornU s w)))
      (Inner.sync.closure_0 s._0 >>= fun r => pure (rewrap s r))
      (syncPost RealRepS (KeepsS (A := A)) a fun _ => RealTornU s w) w := by
    refine wpv_rewrap (Q := syncPostS a s._0 w) (sync_innerS a s._0 w h.1 h.2 hr hit) ?_
      (fun _ h => h) id id
    intro r w' hq _
    cases r with
    | Ok j' => exact hq
    | Err e => exact hq
  have hc : call ((realOps (A := A)).sync s) = Journal.sync.closure_0 s := by
    simp only [call, realOps, Journal.sync, pure_bind]
  have he : (Journal.sync.closure_0 s).erase =
      (Inner.sync.closure_0 s._0 >>= fun r => pure (rewrap s r)).erase := by
    rw [sync_body, M.erase_onDrop]
  rw [hc]
  exact (wpv_congr_erase he _ _ _).mpr hw

section commit

variable [PagedInv.PathEnv]

/-- The clause `commit_spec` at `KeepsS`: `commit_innerS` through the handle. -/
theorem commit_clauseS [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hit : 0 < (FixedRecovery.chunk A).toNat) (a : View A JCfg)
    (s : Journal Storage A) (w : World) (h : RealRepS a s w) :
    wpv (SafeAt (SyncCrash (KeepsS (A := A)) a (RealTornU s w)))
      (call ((realOps (A := A)).commit s))
      (commitPost RealRepS (KeepsS (A := A)) a fun _ => RealTornU s w) w := by
  have hk : ∀ w', SafeAt (SyncCrash (KeepsS (A := A)) a (fun d => False ∨ TornJ s._0 w d)) w' →
      SafeAt (SyncCrash (KeepsS (A := A)) a (RealTornU s w)) w' := by
    rintro w' ⟨ht, hc⟩
    refine ⟨ht, fun d hd => ?_⟩
    rcases hc d hd with h1 | h1 | h1
    · exact .inl h1
    · exact h1.elim
    · exact .inr (.inr h1)
  have hw : wpv (SafeAt (SyncCrash (KeepsS (A := A)) a (fun d => False ∨ TornJ s._0 w d)))
      (Inner.commit.closure_0 s._0 >>= fun r => pure (rewrap s r))
      (commitPost RealRepS (KeepsS (A := A)) a fun _ => RealTornU s w) w := by
    refine wpv_rewrap (Q := commitPostS a s._0 w) (commit_innerS a s._0 w h.1 h.2 hit) ?_
      (fun _ h => hk _ h) id id
    intro r w' hq _
    cases r with
    | Ok j' => exact hq
    | Err e => exact hk _ hq
  have hc : call ((realOps (A := A)).commit s) = Journal.commit.closure_0 s := by
    simp only [call, realOps, Journal.commit, pure_bind]
  have he : (Journal.commit.closure_0 s).erase =
      (Inner.commit.closure_0 s._0 >>= fun r => pure (rewrap s r)).erase := by
    rw [commit_body, M.erase_onDrop]
  rw [hc]
  exact wpv_mono ((wpv_congr_erase he _ _ _).mpr hw) (fun _ _ h => h) id (fun _ h => h) id hk

end commit

end handle

end Commonware.Proofs.Interface.Journal.Real
