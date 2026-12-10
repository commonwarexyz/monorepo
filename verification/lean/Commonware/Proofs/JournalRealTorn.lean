import Commonware.Proofs.JournalRealUpper
import Commonware.Proofs.JournalRealCrc

/-!
# The torn tail page of the fixed journal, and the items a crash shows from above

`Inner::sync` and `Inner::commit` rewrite the page the items end in. A crash inside that write
can leave a slot that holds neither its old nor its new value and whose CRC-32C verifies by
coincidence (`TornPage`, `JournalRealUpper.lean`): a reopen then trusts more bytes of that
page than were written. A checksum coincidence is out of scope by the owner's rule, so it is
named as an exception, `TornJ`, which passes the page check of a reopen (`tornJ_crc`). With it
every crash state backs no position past the size of the journal (`KeepsU`):

```text
 where                     every crash state                          from
 at rest (a handle)        backs no position past size                RepI.upper
 inside sync, commit       the same, or holds TornJ or TornR          sync_backed_le,
                                                                      commit_backed_le
 inside append (no I/O)    a crash state of the start: as at rest     append_inner, RepI.upper
```
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open Commonware.Proofs.Paged Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedTip (un)
open Commonware.Proofs.Metadata.Real (bytesAt)
open Commonware.Proofs.FixedJournal
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.FixedJournal.R3Pub (JCfg homeOf)
open Commonware.Proofs.Journal.Model (Backed SyncReady TailAt)
open commonware_storage.journal.contiguous.fixed (Inner Journal)

variable {A : Type} [commonware_codec.codec.FixedSize A]

/-! ## The torn tail page -/

/--
Disk `d` shows, under the name that the tail blob of `j` has in `w`, bytes whose page
`current_page` is a whole torn page over bytes the blob held in a crash state of `w`
(`TornPage`): it validates to a slot that holds neither its value there nor its value in a page
image whose record claims at most the buffered bytes, and whose CRC-32C verifies. Its least
member: part of the new slot landed, so that the slot claims more bytes than were written and
holds the CRC-32C of that many leading bytes of the page.
-/
def TornJ (j : Inner Storage A) (w : World) (d : Disk) : Prop :=
  ∃ nm, FileIn j.blobs.tail.blob.val.id nm (fun _ => True) w.disk ∧
    TornPage (OldAt w j.blobs.tail.blob.val.id nm) (psOf j.blobs.tail) (cpOf j.blobs.tail)
      (un j.blobs.tail.buffer.len) (bytesAt d nm)

/-- Slot `s` of a CRC record is one of its two slots. -/
theorem slotIndex_lt (s : Slot) : slotIndex s < 2 := by
  cases s <;> decide

/-- A whole torn page passes the page check of a reopen: the slot it validates to verifies. -/
theorem pageCrc_of_tornPage {P : Bytes → Prop} {ps cp l : Nat} {d : Disk} {part : String}
    {n : Bytes} (h : TornPage P ps cp l (bytesAt d ⟨part, n⟩)) : PageCrc ps part d := by
  obtain ⟨⟨c0, img, keep, tail, o, -, -, -, -, -, hres, -⟩, hsz⟩ := h
  obtain ⟨-, hver⟩ := pageResult_slot hres
  exact ⟨n, cp, slotIndex (slotChecksum (pageAt ps (bytesAt d ⟨part, n⟩) cp) o).slot,
    slotIndex_lt _, hsz, (slotCrc_iff _ _).mpr hver⟩

/-- A crash state whose tail blob holds a whole torn page shows it to a reopen: `TornJ`.

Premises: `TailAt` of the tail in `w`, a crash state `d` of a tame world, and the torn page in
the file of the tail blob of `d`. -/
theorem tornJ_of_fileIn
    {j : Inner Storage A} {w v : World} {G : Geom} {lo : Nat} {g : Ghost}
    {n : U64} (t : TailAt G lo j.blobs.tail g n w) {d : Disk} (hv : Tame v)
    (hd : crashStates v d)
    (h : FileIn j.blobs.tail.blob.val.id ⟨G.part, G.key lo⟩
      (TornPage (OldAt w j.blobs.tail.blob.val.id ⟨G.part, G.key lo⟩) G.ps (cpOf j.blobs.tail)
        (un j.blobs.tail.buffer.len)) d) : TornJ j w d := by
  obtain ⟨f, hf, hn, hp⟩ := h
  have hnd := Disk.namesDistinct_crashStates hv.disk.names hd
  have hb : bytesAt d ⟨G.part, G.key lo⟩ = f.durable := by
    unfold bytesAt
    rw [Disk.find_of_named hnd hf hn]
    simp [File.visible, (crashStates_clean hd hf).1, applyLog]
  refine ⟨⟨G.part, G.key lo⟩, ⟨g.f, t.inv.held.plain.file, by rw [t.inv.held.plain.name, t.name],
    trivial⟩, ?_⟩
  rw [hb, t.ps]
  exact hp

/-! ## The instance with the upper bound -/

/-- Disk `d` keeps the items `p .. k` of a journal with configuration `cfg` (`KeepsR`) and backs
no position above `m`: no item at or above `m` lies in the blobs a reopen reads. -/
def KeepsU
    (cfg : JCfg) (v : Nat → A) (p k m : Nat) (d : Disk) : Prop :=
  KeepsR (A := A) cfg v p k m d ∧
    ∀ x : U64, Backed (geomOf (A := A) cfg) (loOf cfg p) d x → x.toNat ≤ m

/-- The exception of `sync` and `commit` at a handle: a torn image of the commit of the
checkpoint that `Inner::sync` stages (`TornR`), or a whole torn page of the tail blob (`TornJ`). -/
def RealTornU
    (s : Journal Storage A) (w : World) (d : Disk) : Prop :=
  TornR s._0 w d ∨ TornJ s._0 w d

/-- A handle's world is tame, and every crash state keeps the items of its view and backs no
position past its size (`RepI.kept`, `RepI.upper`). Premise: items of nonzero size. -/
theorem RepI.keptU
    {a : View A JCfg} {j : Inner Storage A} {w : World} (h : RepI a j w)
    (hit : 0 < (FixedRecovery.chunk A).toNat) : SafeAt (KeptBy (KeepsU (A := A)) a) w :=
  ⟨h.kept.1, fun d hd => ⟨h.kept.2 d hd, h.upper hit d hd⟩⟩

/-- In every crash state of a world the sync or commit of a handle passes through: the items of
the view, and no position past its size, or the exception of the call. -/
theorem upper_or_torn
    {a : View A JCfg} {j : Inner Storage A} {w v : World} {k : U64}
    (h : RepI a j w)
    (hr : SyncReady (geomOf (A := A) a.cfg) (loOf a.cfg a.start) (homeOf a.cfg.partition) j k w)
    {T : Disk → Prop} (hv : SafeAt (SyncCrash (KeepsR (A := A)) a T) v)
    (hu : UpperAt (geomOf (A := A) a.cfg) (loOf a.cfg a.start) j.blobs w j.bounds.«end» v) :
    SafeAt (SyncCrash (KeepsU (A := A)) a (fun d => T d ∨ TornJ j w d)) v := by
  obtain ⟨-, -, -, -, -, -, g, t, -⟩ := hr.holds
  refine ⟨hv.1, fun d hd => ?_⟩
  rcases hv.2 d hd with hk | ht
  · by_cases hT : FileIn j.blobs.tail.blob.val.id
        ⟨(geomOf (A := A) a.cfg).part, (geomOf (A := A) a.cfg).key (loOf a.cfg a.start)⟩
        (TornPage (OldAt w j.blobs.tail.blob.val.id
          ⟨(geomOf (A := A) a.cfg).part, (geomOf (A := A) a.cfg).key (loOf a.cfg a.start)⟩)
          (geomOf (A := A) a.cfg).ps (cpOf j.blobs.tail) (un j.blobs.tail.buffer.len)) d
    · exact .inr (.inr (tornJ_of_fileIn t hv.1 hd hT))
    · refine .inl ⟨hk, fun x hx => ?_⟩
      rcases hu d hd x hx with h1 | h1
      · rw [h.size] at h1
        exact h1
      · exact absurd h1 hT
  · exact .inr (.inl ht)

/-- What an awaited `Inner::sync` from the boxed state of a handle of view `a` leaves, with the
upper bound: the post of `sync_spec` over the boxed state at `KeepsU`. -/
def syncPostU
    (a : View A JCfg) (j : Inner Storage A) (w : World) :
    Post (core.result.Result (Inner Storage A) JError) where
  ok r w' :=
    match r with
    | .Ok j' => RepI a.persisted j' w'
    | .Err _ => SafeAt (SyncCrash (KeepsU (A := A)) a (fun d => TornR j w d ∨ TornJ j w d)) w'
  crash w' := SafeAt (SyncCrash (KeepsU (A := A)) a (fun d => TornR j w d ∨ TornJ j w d)) w'

/--
`Inner::sync` from the boxed state of a handle of view `a`, with a sync left: in every world it
passes through, every crash state keeps the items of `a` and backs no position past its size,
or holds a torn image of its commit of the checkpoint (`TornR`) or a whole torn tail page
(`TornJ`), both a checksum coincidence.

Premises: `RepI a j w`, `0 < a.room`, items of nonzero size.
- Ok j': `RepI a.persisted j' w'`. Err: the crash clause. Panic, divergence: never.
- crash: the same as Err, in every world the run passes through.
-/
theorem sync_innerU
    (a : View A JCfg) (j : Inner Storage A) (w : World) (h : RepI a j w)
    (hroom0 : 0 < a.room) (hit : 0 < (FixedRecovery.chunk A).toNat) :
    wpv (SafeAt (SyncCrash (KeepsU (A := A)) a (fun d => TornR j w d ∨ TornJ j w d)))
      (Inner.sync.closure_0 j) (syncPostU a j w) w := by
  obtain ⟨k, -, hr, -⟩ := h.ready
  have hs := sync_inner a j w h hroom0
  have hu := sync_backed_le j k hr h.tip_le (by rw [h.size]; exact h.end_lt)
    (by rw [h.size]; exact h.lo_le) hit
  have hal := (hs.2.and hu).mono fun v hv => upper_or_torn h hr hv.1 hv.2
  have hw := Commonware.Proofs.Interface.wpv_withV ⟨hs.1, hal⟩
  refine ⟨wp_mono hw.1 ?_ id (fun _ h => h.2) id, hal⟩
  intro r w' ⟨hq, hv⟩
  cases r with
  | Ok j' => exact hq
  | Err e => exact hv

/-- What an awaited `Inner::commit` from the boxed state of a handle of view `a` leaves, with the
upper bound. -/
def commitPostU
    (a : View A JCfg) (j : Inner Storage A) (w : World) :
    Post (core.result.Result (Inner Storage A) JError) where
  ok r w' :=
    match r with
    | .Ok j' => RepI a.committed j' w'
    | .Err _ => SafeAt (SyncCrash (KeepsU (A := A)) a (fun d => False ∨ TornJ j w d)) w'
  crash w' := SafeAt (SyncCrash (KeepsU (A := A)) a (fun d => False ∨ TornJ j w d)) w'

section commit

variable [PagedInv.PathEnv]

/--
`Inner::commit` from the boxed state of a handle of view `a`: in every world it passes through,
every crash state keeps the items of `a` and backs no position past its size, or holds a whole
torn tail page (`TornJ`), a checksum coincidence.

Premises: `RepI a j w`, items of nonzero size.
- Ok j': `RepI a.committed j' w'`. Err: the crash clause. Panic, divergence: never.
- crash: the same as Err, in every world the run passes through.
-/
theorem commit_innerU
    (a : View A JCfg) (j : Inner Storage A) (w : World) (h : RepI a j w)
    (hit : 0 < (FixedRecovery.chunk A).toNat) :
    wpv (SafeAt (SyncCrash (KeepsU (A := A)) a (fun d => False ∨ TornJ j w d)))
      (Inner.commit.closure_0 j) (commitPostU a j w) w := by
  obtain ⟨k, -, hr, -⟩ := h.ready
  have hs := commit_inner a j w h
  have hu := commit_backed_le j k hr.rest hr.part hr.holds hr.apart hr.live.1.valid.two
    h.tip_le (by rw [h.size]; exact h.end_lt) (by rw [h.size]; exact h.lo_le) hit
  have hV : ∀ v, SafeAt (KeptBy (KeepsR (A := A)) a) v →
      SafeAt (SyncCrash (KeepsR (A := A)) a fun _ => False) v :=
    fun _ hv => ⟨hv.1, fun d hd => .inl (hv.2 d hd)⟩
  have hal := (hs.2.and hu).mono fun v hv => upper_or_torn h hr (hV v hv.1) hv.2
  have hw := Commonware.Proofs.Interface.wpv_withV ⟨hs.1, hal⟩
  refine ⟨wp_mono hw.1 ?_ id (fun _ h => h.2) id, hal⟩
  intro r w' ⟨hq, hv⟩
  cases r with
  | Ok j' => exact hq
  | Err e => exact hv

end commit

/-! ## The clauses at the handle -/

variable [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A]

/-- The clause `torn_crc`: the exception passes the check of a reopen. A torn commit of the
checkpoint leaves a copy that ends in its CRC-32C (`tornR_crc`). A torn tail page holds a slot
that verifies, in the blob partition `{p}-blobs` (`pageCrc_of_tornPage`). -/
theorem torn_crc_clauseU
    (a : View A JCfg) (s : Journal Storage A) (w : World) (d : Disk)
    (h : RealRep a s w) (ht : RealTornU s w d) : CrcOf (realOps (A := A)) a.cfg d := by
  obtain ⟨k, -, hr, -⟩ := RepI.ready h
  rcases ht with ht | ⟨nm, ⟨f, hf, hn, -⟩, hp⟩
  · exact ⟨_, rfl, .inl (tornR_crc hr ht)⟩
  · obtain ⟨-, -, -, -, -, -, g, t, -⟩ := hr.holds
    rw [t.inv.held.plain.file] at hf
    cases hf
    rw [t.inv.held.plain.name, t.name] at hn
    cases hn
    rw [t.ps] at hp
    exact ⟨_, rfl, .inr (.inr (pageCrc_of_tornPage hp))⟩


/-- The clause `sync_spec` with the upper bound: `sync_innerU` through the handle. -/
theorem sync_clauseU
    (hit : 0 < (FixedRecovery.chunk A).toNat) (a : View A JCfg)
    (s : Journal Storage A) (w : World) (h : RealRep a s w) (hr : 0 < a.room) :
    wpv (SafeAt (SyncCrash (KeepsU (A := A)) a (RealTornU s w)))
      (call ((realOps (A := A)).sync s))
      (syncPost RealRep (KeepsU (A := A)) a fun _ => RealTornU s w) w := by
  have hw : wpv (SafeAt (SyncCrash (KeepsU (A := A)) a (RealTornU s w)))
      (Inner.sync.closure_0 s._0 >>= fun r => pure (rewrap s r))
      (syncPost RealRep (KeepsU (A := A)) a fun _ => RealTornU s w) w := by
    refine wpv_rewrap (Q := syncPostU a s._0 w) (sync_innerU a s._0 w h hr hit) ?_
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

/-- The clause `commit_spec` with the upper bound: `commit_innerU` through the handle. -/
theorem commit_clauseU
    (hit : 0 < (FixedRecovery.chunk A).toNat) (a : View A JCfg)
    (s : Journal Storage A) (w : World) (h : RealRep a s w) :
    wpv (SafeAt (SyncCrash (KeepsU (A := A)) a (RealTornU s w)))
      (call ((realOps (A := A)).commit s))
      (commitPost RealRep (KeepsU (A := A)) a fun _ => RealTornU s w) w := by
  have hk : ∀ w', SafeAt (SyncCrash (KeepsU (A := A)) a (fun d => False ∨ TornJ s._0 w d)) w' →
      SafeAt (SyncCrash (KeepsU (A := A)) a (RealTornU s w)) w' := by
    rintro w' ⟨ht, hc⟩
    refine ⟨ht, fun d hd => ?_⟩
    rcases hc d hd with h1 | h1 | h1
    · exact .inl h1
    · exact h1.elim
    · exact .inr (.inr h1)
  have hw : wpv (SafeAt (SyncCrash (KeepsU (A := A)) a (fun d => False ∨ TornJ s._0 w d)))
      (Inner.commit.closure_0 s._0 >>= fun r => pure (rewrap s r))
      (commitPost RealRep (KeepsU (A := A)) a fun _ => RealTornU s w) w := by
    refine wpv_rewrap (Q := commitPostU a s._0 w) (commit_innerU a s._0 w h hit) ?_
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

/--
The clause `append_spec` with the upper bound, for `u64` items on the fast path: the append
issues no request, so every crash state of every world it passes through is one of the start,
which backs no position past the size (`RepI.upper`), less than the size after the append.

Premises: the handle stands for view `a` (`RealRep`), and the append is in scope (`AppendFits`).
- Ok (s', pos): `pos = a.size` and `s'` stands for the view with one more item. Err, panic,
  divergence: never.
- crash: every crash state keeps the items of `a` and backs no position past `a.size + 1`.
-/
theorem append_clauseU [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (a : View U64 JCfg) (s : Journal Storage U64) (w : World) (x : U64)
    (h : RealRep a s w) (hf : AppendFits a) :
    wpv (SafeAt (KeptBy (KeepsU (A := U64)) (a.step (.append x))))
      (call ((realOps (A := U64)).append s x)) (appendPost RealRep (KeepsU (A := U64)) a x) w := by
  have hit : 0 < (FixedRecovery.chunk U64).toNat := by decide
  have hI : SafeAt (KeptBy (KeepsU (A := U64)) (a.step (.append x))) w := by
    obtain ⟨ht, hc⟩ := RepI.keptU h hit
    refine ⟨ht, fun d hd => ⟨(hc d hd).1, fun y hy => ?_⟩⟩
    have := (hc d hd).2 y hy
    show y.toNat ≤ a.size + 1
    omega
  have hw : wpv (SafeAt (KeptBy (KeepsU (A := U64)) (a.step (.append x))))
      (Inner.append.closure_0 s._0 x >>= fun r => pure (rewrapAppend s r))
      (appendPost RealRep (KeepsU (A := U64)) a x) w := by
    have hi := append_inner a s._0 w x h hf hI
    refine wpv_bind_of hi ?_ id (fun _ h => h.elim) id
    intro r w' hq
    rw [wpv_pure]
    rcases r with ⟨j', pos⟩ | e
    · exact ⟨⟨hq.1, hq.2.1⟩, (RepI.keptU (a := a.step (.append x)) hq.2.1 hit :)⟩
    · exact hq.elim
  have hc : call ((realOps (A := U64)).append s x) = Journal.append.closure_0 s x := by
    simp only [call, realOps, Journal.append, pure_bind]
  rw [hc]
  exact (wpv_congr_erase (append_body s x) _ _ _).mpr hw

end Commonware.Proofs.Interface.Journal.Real
