import Commonware.Proofs.FixedJournalRecoverEnv
import Commonware.Proofs.FixedJournalLawsRealOpsSum
import Commonware.Proofs.FixedJournalLawsWriterBacked
import Commonware.Proofs.MetadataRealInitOpen
import Commonware.Proofs.MetadataRealStore
import Commonware.Proofs.PagedWriterScanLoop
import Commonware.Std.FormatAlloc

/-!
# Recovery::open at the model storage: the operations that need no writer

`OpenLaws` (`FixedJournalRecoverEnv.lean`) assumes one fact per operation that the recovery path
of `Recovery::open` calls. This file proves the facts that do not depend on the paged writer,
at the model storage and at `storeContract n`, in the shape with one relation for a return and
one for a crash (`stepPost2`, `AtRest`).

```text
 std operations with a body   div_ceil_eq, unwrap_or_eq, first_eq, with_capacity_eq,
                              deref_mut_eq, sort_perm, sat_mul_eq
 Storage::scan                scan_m       same disk, same crash states, names of the partition
 Storage::open                open_blob_m  HomeStep on return, QuietStep at a crash, no listed
                                           blob needed, the backing in bytes is kept
 the old shape is false       openLaws_one_relation_false
```

The backing is `LawsW.Backed G lo`: valid pages under the names of the blobs. An open keeps it
because every crash state after it shows under every name the bytes of a crash state before
(`old_bytes_open`), and a blob that backs a positive number of bytes exists.

Not here: `Storage::scan` bounds nothing. A vector of names has fewer than `2^59` entries in
Rust, and the model disk has no such bound, so a walk needs the premise that the partition
links fewer than `2^59` names. `scan_m` gives the names as a permutation of those of the disk.
-/

namespace Commonware.Proofs.FixedJournal

/-- The name of the blob partition of a journal: `{p}-blobs`. The generated
`format!("{}-blobs", partition)` builds this text (`Commonware.Std.Fmt.format_blobs`). -/
def blobsName (p : String) : String :=
  p ++ "-blobs"

end Commonware.Proofs.FixedJournal

namespace Commonware.Proofs.FixedJournal.R3Open

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Metadata
open Commonware.Proofs.Metadata.Real Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal.Recover (dceil smul)

export Commonware.Proofs.FixedJournal.Recover (smul_eq dceil_eq div_ceil_eq)
open commonware_storage.metadata (Config)

/-! ## Bytes under a name in crash states

`MetadataRealInitOpen.lean` shows that an open, whatever it returns and wherever it stops,
leaves in every crash state the bytes under every name that a crash state before showed
(`old_bytes_open`, `old_bytes_cut_open`). The backing of the journal is a statement about
the bytes under the names of its blobs, so it is kept.
-/

/-- An object of a crash state has no pending mutation. -/
theorem crash_log_nil {X : Disk} (cuts : Nat → Nat → Cut) (pick : BlobName → Nat)
    (bare : BlobName → Bool) (parts : List String) {id : Nat} {g : File}
    (h : (X.crash cuts pick bare parts).files[id]? = some g) : g.log = [] := by
  rw [Disk.crash_getElem?_crashFile] at h
  cases hf : X.files[id]? with
  | none => rw [hf] at h; cases h
  | some f =>
    rw [hf] at h
    cases h
    unfold Disk.crashFile
    split <;> rfl

/-- An object of a crash state of a world has no pending mutation. -/
theorem crashStates_log_nil {w : World} {d : Disk} (h : crashStates w d) {id : Nat} {g : File}
    (hf : d.files[id]? = some g) : g.log = [] := by
  obtain ⟨order, choices, cuts, pick, bare, parts, -, rfl⟩ := h
  exact crash_log_nil cuts pick bare parts hf

/-- On a disk with one object per name, the bytes under a name are the visible bytes of the
object linked under it. -/
theorem bytesAt_of_named {d : Disk} (hd : d.namesDistinct) {id : Nat} {g : File}
    {nm : BlobName} (hf : d.files[id]? = some g) (hn : g.name = some nm) :
    bytesAt d nm = g.visible := by
  have hl : d.lookup nm = some id := by
    rw [Disk.storage_lookup_eq_some_iff]
    refine ⟨⟨g, hf, hn⟩, fun j g' hj hg' hn' => ?_⟩
    have := hd j id g' g nm hg' hf hn' hn
    omega
  unfold bytesAt Disk.find
  rw [hl]
  simp only [hf, Option.map_some]

/-- The bytes under a name that links no object are empty. Otherwise they are the visible
bytes of an object linked under the name. -/
theorem bytesAt_cases (d : Disk) (nm : BlobName) :
    bytesAt d nm = #[] ∨ ∃ (id : Nat) (g : File), d.files[id]? = some g ∧ g.name = some nm ∧
      bytesAt d nm = g.visible := by
  unfold bytesAt
  cases hfind : d.find nm with
  | none => exact .inl rfl
  | some x =>
    obtain ⟨id, g⟩ := x
    obtain ⟨hf, hn, -⟩ := Disk.find_some hfind
    exact .inr ⟨id, g, hf, hn, rfl⟩

/-- No positive number of logical bytes is a valid prefix of an empty file. -/
theorem validPrefix_empty {ps L : Nat} (h : Commonware.Proofs.PagedJournal.ValidPrefix ps #[] L) :
    L = 0 := by
  obtain ⟨h1, h2⟩ := h
  by_cases hm : L % ps = 0
  · by_cases hq : L / ps = 0
    · have := Nat.div_add_mod L ps
      rw [hq, hm] at this
      omega
    · have := (h1 0 (Nat.pos_of_ne_zero hq)).1
      simp at this
  · have := (h2 hm).1
    simp at this

/-- A disk with one object per name and no pending mutation. Every crash state of a world
with a well formed disk is one. -/
structure Settled (d : Disk) : Prop where
  names : d.namesDistinct
  logs : ∀ (id : Nat) (g : File), d.files[id]? = some g → g.log = []

theorem settled_of_crashState {w : World} (hwf : w.disk.WellFormed) {d : Disk}
    (h : crashStates w d) : Settled d :=
  ⟨(Disk.WellFormed.crashStates hwf h).names, fun _ _ hf => crashStates_log_nil h hf⟩

/-- A blob that backs a positive number of bytes on a settled disk backs them on every
settled disk that shows the same bytes under its name. -/
theorem blobBacked_of_bytes {ps L : Nat} {nm : BlobName} {d d' : Disk} (hd : Settled d)
    (hd' : Settled d') (hb : bytesAt d' nm = bytesAt d nm) (hL : 0 < L)
    (h : LawsW.BlobBacked ps nm L d) : LawsW.BlobBacked ps nm L d' := by
  obtain ⟨id, g, hf, hn, hv⟩ := h
  have h1 : bytesAt d nm = g.durable := by
    rw [bytesAt_of_named hd.names hf hn]
    show applyLog g.durable g.log = _
    rw [hd.logs id g hf]
    rfl
  rcases bytesAt_cases d' nm with h0 | ⟨id', g', hf', hn', hv'⟩
  · rw [hb, h1] at h0
    rw [h0] at hv
    have := validPrefix_empty hv
    omega
  · have e : g'.visible = g'.durable := by
      show applyLog g'.durable g'.log = _
      rw [hd'.logs id' g' hf']
      rfl
    have e2 : g'.durable = g.durable := by rw [← e, ← hv', hb, h1]
    exact ⟨id', g', hf', hn', by rw [e2]; exact hv⟩

/-- The backing of a journal with items and blobs of positive size on a settled disk is the
backing on every settled disk that shows the same bytes under every name. -/
theorem backed_of_bytes {G : LawsW.Geom} {lo : Nat} (hi : 0 < G.item) (hp : 0 < G.perBlob)
    {d d' : Disk} (hd : Settled d) (hd' : Settled d') (hb : bytesAt d' = bytesAt d) {n : U64}
    (h : LawsW.Backed G lo d n) : LawsW.Backed G lo d' n := by
  intro b hlo hlt
  refine blobBacked_of_bytes hd hd' (congrFun hb _) ?_ (h b hlo hlt)
  unfold LawsW.Geom.bytesBelow
  generalize b * G.perBlob = k at hlt
  exact Nat.mul_pos (by omega) hi

/-- A step whose crash states show under every name the bytes of a crash state before loses
no backing of a journal with items and blobs of positive size. -/
theorem backedKept_of_oldBytes {G : LawsW.Geom} {lo : Nat} (hi : 0 < G.item)
    (hp : 0 < G.perBlob) {w w' : World} (hwf : w.disk.WellFormed) (hwf' : w'.disk.WellFormed)
    (h : Old bytesAt w w') : BackedKept (LawsW.Backed G lo) w w' := by
  intro n hs d' hd'
  obtain ⟨d, hd, e⟩ := h d' hd'
  exact backed_of_bytes hi hp (settled_of_crashState hwf hd) (settled_of_crashState hwf' hd') e
    (hs d hd)

/-! ## Storage::scan of a blob partition at the model storage -/

section model

variable {H : Nat → Prop} {BlobPart : String → Prop} {home : Config Unit} {w : World}

/-- A world at rest for the journal is ready for a request. -/
theorem ready_of_rest (hr : RealOps.RestH H BlobPart home w) : Ready w :=
  ⟨hr.rest.idle, hr.rest.fresh, hr.wf⟩

/-- A completed step that touches blob partitions only keeps the objects of the partition of
`home` and the stored replies, and every crash state shows old store copies of `home`. -/
theorem homeKept_of_foreign (n : Nat) (hhome : ¬ BlobPart home.partition) {w' : World}
    (hk : LawsW.ForeignKept BlobPart w w') : HomeKept n home w w' :=
  ⟨⟨hk.2.2.2.1 home.partition hhome, hk.2.2.2.2⟩, hk.2.1 home.partition hhome⟩

/-- The scan of a partition, awaited in a world at rest: it returns in `w.after` of the
request with the reply of the model, or dies in `w.cutAt` of it. -/
theorem scan_exact (hr : LawsW.Rest w) (s : Storage) (p : String) :
    wp (scanFut s p) (LawsW.exactPost w (.scan p) fun r =>
      ∃ r0, (w.completion (.scan p)).1 = .names r0 ∧ r = resOf List.toArray r0) w := by
  rw [wp_scanFut hr.idle hr.fresh]
  split
  · exact rfl
  · intro r0 h0
    exact ⟨rfl, r0, h0, rfl⟩

/-- An Ok reply to a scan lists the names linked in the partition, in some order. -/
theorem scan_reply {p : String} {l : List Bytes}
    (h : (w.completion (.scan p)).1 = .names (.Ok l)) : l.Perm (w.disk.names p) := by
  simp only [World.completion, Disk.complete, Disk.completeScan] at h
  repeat' split at h
  all_goals first
    | (cases h; exact permute_perm _ _)
    | (cases h; done)

/--
`Storage::scan` of a blob partition, awaited, at the model storage. It does not panic and
does not diverge. Premises: a world at rest for the journal, `name` is a blob partition and
the partition of `home` is not one.

- Ok or error: the world is at rest again on the same disk, every handle of the store opened
  with `home` stays usable, and the crash states are those of before. An Ok result lists the
  names linked in the partition, in some order.
- Crash: the crash states are those of before.
-/
theorem scan_m (n : Nat) (Backed : Disk → U64 → Prop) (hhome : ¬ BlobPart home.partition)
    (ctx : Storage) (name : String) (w : World) (hr : RealOps.RestH H BlobPart home w)
    (hb : BlobPart name) :
    wp (do let f ← commonware_runtime.Storage.scan ctx name; Future.await f)
      (stepPost2 (AtRest (RealOps.RestH H BlobPart home) (HomeStep n home Backed))
        (QuietStep home Backed) w fun r w' =>
          w'.disk = w.disk ∧ ∀ names, r = .Ok names →
            names.toList.Perm (w.disk.names name)) w := by
  have hex : wp (do let f ← commonware_runtime.Storage.scan ctx name; Future.await f)
      (LawsW.exactPost w (.scan name) fun r =>
        ∃ r0, (w.completion (.scan name)).1 = .names r0 ∧ r = resOf List.toArray r0) w := by
    simp only [storage_scan, pure_bind]
    exact scan_exact hr.rest ctx name
  have hfo : wp (do let f ← commonware_runtime.Storage.scan ctx name; Future.await f)
      (LawsW.stepPost2 (LawsW.ForeignKept BlobPart) (LawsW.ForeignCrash BlobPart) w fun r w' =>
        w' = w.after (.scan name) ∧
          ∃ r0, (w.completion (.scan name)).1 = .names r0 ∧ r = resOf List.toArray r0) w := by
    simp only [storage_scan, pure_bind]
    exact LawsW.wp_foreign hr.rest (scan_exact hr.rest ctx name) fun P hP =>
      (outside_scan ctx (fun h : name = P => hP (h ▸ hb))).bind fun _ => M.within_pure _
  refine wp_mono (wp_and hex hfo) ?_ (fun h => h.1.elim) ?_ (fun h => h.1.elim)
  · rintro r w' ⟨⟨hw', r0, h0, hr0⟩, hk, -⟩
    subst hw'
    have hdisk : (w.after (.scan name)).disk = w.disk := by
      rw [World.after_disk]
      exact completion_scan_disk w name
    refine ⟨⟨⟨homeKept_of_foreign n hhome hk, fun m hs d hd => hs d
      ((crashStates_after_of_disk_eq hr.rest.idle (completion_scan_disk w name) d).mp hd)⟩,
      hr.after _ (fun _ _ _ h => by cases h)⟩, hdisk, fun names hn => ?_⟩
    subst hr0
    cases r0 with
    | Err e => cases hn
    | Ok l =>
      have hl : names = l.toArray := (core.result.Result.Ok.inj hn).symm
      subst hl
      simpa using scan_reply h0
  · rintro w' ⟨hw', hc⟩
    have hw'' : w' = w.cutAt (.scan name) := hw'
    subst hw''
    exact ⟨hc home.partition hhome, fun m hs d hd => hs d
      ((crashStates_cutAt_of_leavesNothing hr.rest.idle rfl d).mp hd)⟩

end model

/-! ## Storage::open of a blob of a blob partition at the model storage -/

section model

variable {H : Nat → Prop} {BlobPart : String → Prop} {home : Config Unit} {w : World}

/--
`Storage::open` of the blob `key` of a blob partition, awaited, at the model storage. It does
not panic and does not diverge. Premises: a world at rest for the journal, `name` is a blob
partition and the partition of `home` is not one, items and blobs of positive size. The blob
need not exist: an open that creates it loses nothing either.

- Ok or error: the world is at rest again, every handle of the store opened with `home`
  stays usable, every crash state shows old store copies of `home` and still backs every position
  that all crash states backed before. An Ok result is a handle of an object linked under the
  name, with a settled link and its lease held (`Opened`), in `w.after` of the request.
- Crash: every crash state shows old store copies of `home` and still backs every position
  that all crash states backed before.
-/
theorem open_blob_m (n : Nat) (G : LawsW.Geom) (lo : Nat) (hi : 0 < G.item)
    (hp : 0 < G.perBlob) (hhome : ¬ BlobPart home.partition) (ctx : Storage) (name : String)
    (key : Array U8) (w : World) (hr : RealOps.RestH H BlobPart home w) (hb : BlobPart name) :
    wp (do let f ← commonware_runtime.Storage.«open» ctx name key; Future.await f)
      (stepPost2
        (AtRest (RealOps.RestH H BlobPart home)
          (HomeStep n home (LawsW.Backed G lo)))
        (QuietStep home (LawsW.Backed G lo)) w fun r w' =>
          w' = w.after (.open name key 0 0) ∧ RealOps.Opened name key r w') w := by
  have hex : wp (do let f ← commonware_runtime.Storage.«open» ctx name key; Future.await f)
      (LawsW.exactPost w (.open name key 0 0) fun r =>
        ∃ r0, (w.completion (.open name key 0 0)).1 = .opened r0 ∧ r = LawsW.openedAs r0) w := by
    simp only [storage_open, pure_bind]
    exact LawsW.open_exact hr.rest ctx name key
  have hfo := LawsW.open_foreign (T := BlobPart) ctx name key hb hr.rest
  have hrd := ready_of_rest hr
  refine wp_mono (wp_and hex hfo) ?_ (fun h => h.1.elim) ?_ (fun h => h.1.elim)
  · rintro r w' ⟨⟨hw', r0, h0, hr0⟩, hk, -⟩
    subst hw'
    subst hr0
    have hrest := hr.after (.open name key 0 0) fun _ _ _ h =>
      hhome ((Request.open.inj h).1 ▸ hb)
    exact ⟨⟨⟨homeKept_of_foreign n hhome hk, backedKept_of_oldBytes hi hp hr.wf hrest.wf
      (old_bytes_open hrd name key 0 0)⟩, hrest⟩, rfl, RealOps.opened_of_reply h0⟩
  · rintro w' ⟨hw', hc⟩
    have hw'' : w' = w.cutAt (.open name key 0 0) := hw'
    subst hw''
    exact ⟨hc home.partition hhome, backedKept_of_oldBytes hi hp hr.wf hr.wf
      (old_bytes_cut_open hrd name key 0 0)⟩

end model

/-! ## The law shape with one relation is false at the model storage -/

/--
`OpenLaws` with one step relation `L` for a return and for a crash is false at the model
storage for every `L` that keeps a usable handle of the checkpoint store usable. `BlobStep`,
`FloorStep b` and `OStep b` (with the home of that handle) are such relations. The crash world
of an awaited scan has the scan in flight, and no store handle is usable in it. So no guards
and no blob partition make the bundle true at the generated operations: a theorem that takes
it at such a relation says nothing about them. The restated laws give a crash its own
relation, which speaks about crash states only.

Premises: a store `s` usable and idle in a world `w` whose disk has `linksAgree`
(`liveStore_idle` and `linksAgree_liveWorld` give one: the store `init` returns on an
empty partition), and `L` keeps `s` usable.
-/
theorem openLaws_one_relation_false
    (n : Nat) (L : World → World → Prop) {s : Store}
    {w : World} (hs : LiveIdle s w) (hla : w.disk.linksAgree)
    (hL : ∀ w w', L w w' → (storeContract n).Live s w → (storeContract n).Live s w')
    (G : Recover.Guards Storage) (BlobPart : String → Prop) (p : String) (hp : BlobPart p) :
    ¬ Recover.OpenLaws L G BlobPart (Recover.openOps Storage) := by
  intro R
  have hl : Live s { w with tape := fun _ => 1 } := LawsW.live_tape (.inl hs) _
  have hi : ({ w with tape := fun _ => 1 } : World).pending = [] := hs.idle
  have h := R.scan_spec (default : Storage) p { w with tape := fun _ => 1 } hp
  have h' : wp (scanFut (default : Storage) p)
      (stepPost L { w with tape := fun _ => 1 }
        fun (r : RRes (Array (Array U8))) w' => ∀ names, r = .Ok names → names.size < 2 ^ 59 ∧
          ∀ nm ∈ names, G.listed p nm w') { w with tape := fun _ => 1 } := h
  rw [wp_scanFut hi (LawsW.fresh_of_live hl)] at h'
  have hc : L { w with tape := fun _ => 1 }
      (World.cutAt { w with tape := fun _ => 1 } (.scan p)) := by
    have h1 : World.tape { w with tape := fun _ => 1 }
        (World.pos { w with tape := fun _ => 1 }) = 1 := rfl
    rw [ite_eq_left_of_eq_true _ _ (eq_true h1)] at h'
    exact h'
  exact LawsW.cutAt_not_live hi (fun id he => by cases he)
    (hL _ _ hc ⟨hl, hla⟩).1

/-! ## The std operations of the open path, as theorems

Each of these was a field of `OpenLaws` while the operation had no Lean definition. The
operation has a body in the Std models now, and its fact is the equation lemma of that model.
-/

section std

variable (E : Type) [commonware_runtime.Storage E]
  [commonware_runtime.Blob (commonware_runtime.Storage.Blob E)]
  [core.marker.Destruct (commonware_runtime.Storage.Blob E)]

/-- `Option::unwrap_or`: "Returns the contained `Some` value or a provided default." -/
theorem unwrap_or_eq (o : Option U64) (d : U64) :
    (Recover.openOps E).unwrapOr o d = pure (o.getD d) :=
  core.option.Option.unwrap_or_eq o d

/-- `slice::first`: "Returns the first element of the slice, or `None` if it is empty." -/
theorem first_eq (a : Array U64) : (Recover.openOps E).first a = pure a[0]? :=
  core.slice.Slice.first_eq a

/-- `Vec::with_capacity` of a capacity below `2^59` items of 8 bytes returns the empty vector.
Above `isize::MAX` bytes it panics. -/
theorem with_capacity_eq (c : Usize) (h : c.val.toNat < 2 ^ 59) :
    (Recover.openOps E).withCapacity c = pure #[] :=
  alloc.vec.Vec_Global.with_capacity_u64 c h

/-- `DerefMut for Vec`: the contents as a slice. Writing the slice back gives the vector. -/
theorem deref_mut_eq (v : Recover.Idx) :
    (Recover.openOps E).derefMut v = pure (v, fun a => pure a) :=
  alloc.vec.Vec.deref_mut_eq v

/-- `sort_unstable` reorders the slice in place. -/
theorem sort_perm (a : Array U64) :
    ∃ a', (Recover.openOps E).sort a = pure ((), a') ∧ a'.toList.Perm a.toList :=
  core.slice.Slice.sort_unstable_perm a

/-- `u64::saturating_mul`: "Saturating integer multiplication." -/
theorem sat_mul_eq (a b : U64) : (Recover.openOps E).satMul a b = pure (smul a b) :=
  Recover.sat_mul_eq a b

end std

end Commonware.Proofs.FixedJournal.R3Open
