import Commonware.Proofs.JournalRealPinPageWalk
import Commonware.Proofs.JournalRealScopeWalk

/-!
# The exception of sync and commit of the fixed journal, pinned at the world of the crash

`Live.torn_pin` (`Interface/JournalSpec.lean`) asks that the exception of a sync or a commit,
in a crash at world `v`, hold a unit that a reopen checks and that is torn at `v` (`TornPinV`):
a copy of the checkpoint, or a CRC slot of a page of a section blob, that verifies with bytes no
crash of `v` leaves when each pending write and resize lands entirely or not at all. The clauses
of `JournalRealClauses.lean` and `JournalRealScopeWalk.lean` name the exception from the world of
the call. Here it is pinned at the world of the crash, in every world the call passes through:

```text
 exception of the call          what holds at the world v of the crash     from
 TornR: a torn copy of the      a copy of the checkpoint torn at v          sync_pinR
 checkpoint commit              (CopyTornIn)
 TornJX: a whole torn tail      the slot of the tail page torn at v         backed_le_or_big,
 page backing a position past   (PageTorn): the page validates to a slot    sync_pinJ,
 the size                       claiming more than the buffered bytes       commit_pinJ
```
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open Commonware.Proofs.Paged Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedTip (un)
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.FixedJournal.R3Pub (JCfg homeOf)
open Commonware.Proofs.Journal.Model (Backed SyncReady TailAt)
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.fixed (Inner Journal)

/-! ## A clause pinned in every world of the call -/

section pin

variable {S' A' C' : Type} {Rep : View A' C' → S' → World → Prop}
  {Keeps : C' → (Nat → A') → Nat → Nat → Nat → Disk → Prop} {a : View A' C'}
  {m : M (core.result.Result S' JError)} {w : World} {T : Disk → Prop} {T' : World → Disk → Prop}

/-- A clause of `sync` whose exception `T` is named from the world of the call holds with the
exception `T'`, when in every world `v` the call passes through every crash state of `v` on
which `T` holds meets `T' v`. -/
theorem syncPost_pin
    (hs : wpv (SafeAt (SyncCrash Keeps a T)) m (syncPost Rep Keeps a fun _ => T) w)
    (hp : m.Always (fun v => ∀ d, crashStates v d → T d → T' v d) w) :
    wpv (fun v => SafeAt (SyncCrash Keeps a (T' v)) v) m (syncPost Rep Keeps a T') w := by
  have hal : m.Always (fun v => SafeAt (SyncCrash Keeps a (T' v)) v) w :=
    (hs.2.and hp).mono fun _ ⟨h1, h2⟩ => ⟨h1.1, fun d hd => (h1.2 d hd).imp id (h2 d hd)⟩
  have hw := Commonware.Proofs.Interface.wpv_withV ⟨hs.1, hal⟩
  refine ⟨wp_mono hw.1 ?_ id (fun _ h => h.2) id, hal⟩
  intro r w' ⟨hq, hv⟩
  cases r with
  | Ok s' => exact hq
  | Err e => exact hv

/-- `syncPost_pin` for `commit`. -/
theorem commitPost_pin
    (hs : wpv (SafeAt (SyncCrash Keeps a T)) m (commitPost Rep Keeps a fun _ => T) w)
    (hp : m.Always (fun v => ∀ d, crashStates v d → T d → T' v d) w) :
    wpv (fun v => SafeAt (SyncCrash Keeps a (T' v)) v) m (commitPost Rep Keeps a T') w := by
  have hal : m.Always (fun v => SafeAt (SyncCrash Keeps a (T' v)) v) w :=
    (hs.2.and hp).mono fun _ ⟨h1, h2⟩ => ⟨h1.1, fun d hd => (h1.2 d hd).imp id (h2 d hd)⟩
  have hw := Commonware.Proofs.Interface.wpv_withV ⟨hs.1, hal⟩
  refine ⟨wp_mono hw.1 ?_ id (fun _ h => h.2) id, hal⟩
  intro r w' ⟨hq, hv⟩
  cases r with
  | Ok s' => exact hq
  | Err e => exact hv

end pin

/-! ## A position past the size needs a slot that claims more than the buffered bytes -/

section big

variable {G : Geom} {lo : Nat}

/--
A crash state that backs a position past the end `n` of the tail shows page `current_page` of
the tail blob whole, validating to a slot that claims more than the buffered bytes (`BigSlot`):
the items of the tail end in that page, and a reopen trusts a page as far as its slot claims.

Premises: `TailAt` of the tail with end `n` in blob `lo` short of its end, less than one page
buffered, items of nonzero size, a crash state with one object per name, and a backed position
past `n`.
-/
theorem backed_le_or_big {blobs : Writable Storage} {g : Ghost} {n : U64} {w v : World}
    (t : TailAt G lo blobs.tail g n w) (hsm : SmallTip blobs.tail)
    (hlt : n.toNat < (lo + 1) * G.perBlob) (hit : 0 < G.item) (hlo : lo * G.perBlob ≤ n.toNat)
    {d : Disk} (hd : crashStates v d) (hnd : d.namesDistinct) {x : U64}
    (hx : Backed G lo d x) (hxn : n.toNat < x.toNat) :
    BigSlot ⟨G.part, G.key lo⟩ G.ps (cpOf blobs.tail) (un blobs.tail.buffer.len) d := by
  obtain ⟨id', f, hf, hn, hv⟩ := hx lo (Nat.le_refl _) (by omega)
  have hps : 0 < G.ps := t.ps ▸ t.inv.shape.ps_pos
  have hl : un blobs.tail.buffer.len < G.ps := t.ps ▸ hsm
  have hb : bytesAt d ⟨G.part, G.key lo⟩ = f.durable := by
    unfold bytesAt
    rw [Disk.find_of_named hnd hf hn]
    simp [File.visible, (crashStates_clean hd hf).1, applyLog]
  -- The valid prefix ends past the buffered bytes of page `current_page`.
  have hsz : cpOf blobs.tail * G.ps + un blobs.tail.buffer.len = G.bytesBelow lo n.toNat := by
    have := t.size
    unfold PagedInv.sizeOf at this
    rw [t.ps] at this
    exact this
  have hL : cpOf blobs.tail * G.ps + un blobs.tail.buffer.len < G.bytesBelow lo x.toNat := by
    unfold LawsW.Geom.bytesBelow at hsz ⊢
    have hlt' : n.toNat < lo * G.perBlob + G.perBlob := by
      rw [Nat.add_mul, Nat.one_mul] at hlt
      exact hlt
    have hm1 : min G.perBlob (n.toNat - lo * G.perBlob) = n.toNat - lo * G.perBlob :=
      Nat.min_eq_right (by omega)
    have hm2 : n.toNat - lo * G.perBlob + 1 ≤ min G.perBlob (x.toNat - lo * G.perBlob) :=
      Nat.le_min.mpr ⟨by omega, by omega⟩
    rw [hm1] at hsz
    have h3 := Nat.mul_le_mul_right G.item hm2
    rw [Nat.succ_mul] at h3
    omega
  obtain ⟨hwh, y, hy, hlen⟩ :=
    PagedScan.validPrefix_page (q := cpOf blobs.tail) hps hv (by omega)
  refine ⟨by rw [hb]; exact hwh, y, by rw [hb]; exact hy, ?_⟩
  rcases hlen with h2 | h2 <;> omega

end big

/-! ## The exceptions at a handle -/

variable {A : Type} [commonware_codec.codec.FixedSize A]

/-- The partition of the copies of the checkpoint store of the boxed state `j`. -/
noncomputable abbrev cpPart (j : Inner Storage A) : String :=
  ((storeContract 0).abs j.checkpoint.metadata).home.partition

/-- The exception of a sync at handle `s` from world `w`, in a crash at world `v`: a torn image
of the commit of the checkpoint that `Inner::sync` makes (`TornR`), with a copy of the
checkpoint that verifies and is torn at `v` (`CopyTornIn`). -/
def RealTornP (s : Journal Storage A) (w v : World) (d : Disk) : Prop :=
  TornR s._0 w d ∧ Interface.Metadata.CopyTornIn (cpPart s._0) v d

/-- A page of the tail blob of `j`, under the name that blob has in world `w`, holds a CRC slot
that verifies and is torn at world `v` (`PageTorn`). -/
def TailPageTorn (j : Inner Storage A) (w v : World) (d : Disk) : Prop :=
  ∃ nm, FileIn j.blobs.tail.blob.val.id nm (fun _ => True) w.disk ∧
    PageTorn (psOf j.blobs.tail) nm.partition (· = nm.name) v d

/-- The exception of a sync or a commit at handle `s` from world `w` with the bound from above,
in a crash at world `v`: `RealTornP`, or a whole torn tail page (`TornJ`) whose slot is torn at
`v` (`TailPageTorn`). -/
def RealTornS (s : Journal Storage A) (w v : World) (d : Disk) : Prop :=
  RealTornP s w v d ∨ (TornJ s._0 w d ∧ TailPageTorn s._0 w v d)

variable [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A]

/-- The clause `torn_pin`: the exception is a copy of the checkpoint of the journal torn at the
world of the crash (`TornPasses`, its first disjunct). -/
theorem torn_pin_clause (a : View A JCfg) (s : Journal Storage A) (w v : World) (d : Disk)
    (h : RealRep a s w) (ht : RealTornP s w v d) : TornPinV (realOps (A := A)) a v d := by
  obtain ⟨k, -, hr, -⟩ := RepI.ready h
  have hc := ht.2
  unfold cpPart at hc
  rw [hr.home] at hc
  exact ⟨_, rfl, .inl hc⟩

omit [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A] in
/-- The key of the oldest blob of the view that a handle stands for is a key of that view: the
items of the view start in it (`View.keys`). -/
theorem key_lo_mem {a : View A JCfg} {j : Inner Storage A} {w : World} (h : RepI a j w) :
    a.keys a.cfg.items_per_blob.val.toNat ((geomOf (A := A) a.cfg).key (loOf a.cfg a.start)) := by
  have hst : a.start < 2 ^ 64 := by rw [← h.start]; exact j.bounds.start.toNat_lt
  have hlo : loOf a.cfg a.start ≤ a.start := Nat.div_le_self _ _
  have hv : Std.beValue ((geomOf (A := A) a.cfg).key (loOf a.cfg a.start)) =
      loOf a.cfg a.start := by
    show Std.beValue (Std.beBytes 8 (loOf a.cfg a.start).toUInt64.toNat) = _
    rw [Metadata.Real.beValue_beBytes_mod]
    simp only [Nat.toUInt64_eq, UInt64.toNat_ofNat']
    omega
  refine ⟨by rw [hv]; exact Nat.le_refl _, ?_⟩
  rw [hv]
  exact (Nat.le_div_iff_mul_le (ipb_pos a.cfg)).mpr h.lo_le

/-- The clause `torn_pin` with the bound from above: a torn copy of the checkpoint as
`torn_pin_clause`, or a page of the tail blob, in `{p}-blobs` under the key of the oldest section
of the view, whose slot is torn at the world of the crash (`TornPasses`, its third disjunct). -/
theorem torn_pin_clauseS (a : View A JCfg) (s : Journal Storage A) (w v : World) (d : Disk)
    (h : RealRepS a s w) (ht : RealTornS s w v d) : TornPinV (realOps (A := A)) a v d := by
  rcases ht with ht | ⟨-, nm, ⟨f, hf, hn, -⟩, hp⟩
  · exact torn_pin_clause a s w v d h.1 ht
  · obtain ⟨k, -, hr, -⟩ := RepI.ready h.1
    obtain ⟨-, -, -, -, -, -, g, t, -⟩ := hr.holds
    rw [t.inv.held.plain.file] at hf
    cases hf
    rw [t.inv.held.plain.name, t.name] at hn
    cases hn
    rw [t.ps] at hp
    exact ⟨_, rfl, .inr (.inr (hp.mono fun n hn => by subst hn; exact key_lo_mem h.1))⟩

/-! ## The worlds of a call at the handle -/

/-- `Journal::sync` passes through the worlds of `Inner::sync` on its boxed state. -/
theorem sync_always_handle {P : World → Prop} (s : Journal Storage A) {w : World}
    (h : (Inner.sync.closure_0 s._0).Always P w) :
    (call ((realOps (A := A)).sync s)).Always P w := by
  have hc : call ((realOps (A := A)).sync s) = Journal.sync.closure_0 s := by
    simp only [call, realOps, Journal.sync, pure_bind]
  have he : (Journal.sync.closure_0 s).erase =
      (Inner.sync.closure_0 s._0 >>= fun r => pure (rewrap s r)).erase := by
    rw [sync_body, M.erase_onDrop]
  rw [hc, M.always_congr_erase he]
  exact M.always_bind.mpr ⟨h, fun _ _ hr => M.always_pure.mpr (h.result_ok hr)⟩

/-- `Journal::commit` passes through the worlds of `Inner::commit` on its boxed state. -/
theorem commit_always_handle {P : World → Prop} (s : Journal Storage A) {w : World}
    (h : (Inner.commit.closure_0 s._0).Always P w) :
    (call ((realOps (A := A)).commit s)).Always P w := by
  have hc : call ((realOps (A := A)).commit s) = Journal.commit.closure_0 s := by
    simp only [call, realOps, Journal.commit, pure_bind]
  have he : (Journal.commit.closure_0 s).erase =
      (Inner.commit.closure_0 s._0 >>= fun r => pure (rewrap s r)).erase := by
    rw [commit_body, M.erase_onDrop]
  rw [hc, M.always_congr_erase he]
  exact M.always_bind.mpr ⟨h, fun _ _ hr => M.always_pure.mpr (h.result_ok hr)⟩

/-! ## The clauses with the exception pinned -/

/-- The clause `sync_spec` with the exception pinned at the world of the crash: `sync_clause`,
whose exception is `TornR` of the world of the call, and `sync_pinR`, which pins it. -/
theorem sync_clauseP (a : View A JCfg) (s : Journal Storage A) (w : World) (h : RealRep a s w)
    (hr : 0 < a.room) :
    wpv (fun v => SafeAt (SyncCrash (KeepsR (A := A)) a (RealTornP s w v)) v)
      (call ((realOps (A := A)).sync s))
      (syncPost RealRep (KeepsR (A := A)) a (RealTornP s w)) w := by
  obtain ⟨k, -, hready, -⟩ := RepI.ready h
  have hpart : cpPart s._0 = (homeOf a.cfg.partition).partition := by
    unfold cpPart
    rw [hready.home]
  refine syncPost_pin (sync_clause a s w h hr) (sync_always_handle s
    ((sync_pinR s._0 k hready).mono fun v hv d hd ht => ⟨ht, ?_⟩))
  rw [hpart]
  exact hv d hd ht

omit [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A] in
/-- The key of a blob has eight bytes: a section key. -/
theorem geom_key_size (cfg : JCfg) (b : Nat) : ((geomOf (A := A) cfg).key b).size = 8 :=
  R3Open.blobKey_size _

omit [commonware_codec.codec.Write A] [commonware_codec.codec.EncodeSize A] in
/-- The page exception of a world of a sync or a commit: a whole torn tail page that backs a
position past the size (`TornJX`) has its slot torn at a world `v` where `PinJ` holds. -/
theorem tornJX_pin {a : View A JCfg} {j : Inner Storage A} {w v : World} {k : U64}
    (h : RepI a j w)
    (hr : SyncReady (geomOf (A := A) a.cfg) (loOf a.cfg a.start) (homeOf a.cfg.partition) j k w)
    (hit : 0 < (FixedRecovery.chunk A).toNat) (hv : Tame v)
    (hp : PinJ ⟨(geomOf (A := A) a.cfg).part, (geomOf (A := A) a.cfg).key (loOf a.cfg a.start)⟩
      (geomOf (A := A) a.cfg).ps (cpOf j.blobs.tail) (un j.blobs.tail.buffer.len) v)
    {d : Disk} (hd : crashStates v d) (ht : TornJX a j w d) :
    TornJ j w d ∧ TailPageTorn j w v d := by
  obtain ⟨hj, x, hb, hlt⟩ := ht
  obtain ⟨-, -, hsm, -, -, -, g, t, -⟩ := hr.holds
  have hbig := backed_le_or_big t hsm (by rw [h.size]; exact h.end_lt) hit
    (by rw [h.size]; exact h.lo_le) hd (Disk.namesDistinct_crashStates hv.disk.names hd) hb
    (by rw [h.size]; exact hlt)
  refine ⟨hj, ⟨(geomOf (A := A) a.cfg).part, (geomOf (A := A) a.cfg).key (loOf a.cfg a.start)⟩,
    ⟨g.f, t.inv.held.plain.file, by rw [t.inv.held.plain.name, t.name], trivial⟩, ?_⟩
  rw [t.ps]
  exact hp d hd hbig

/-- The clause `sync_spec` with the bound from above and the exception pinned at the world of
the crash: `sync_clauseS`, `sync_pinR` for the checkpoint, `sync_pinJ` for the tail page. -/
theorem sync_clauseSP [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hit : 0 < (FixedRecovery.chunk A).toNat) (a : View A JCfg)
    (s : Journal Storage A) (w : World) (h : RealRepS a s w) (hr : 0 < a.room) :
    wpv (fun v => SafeAt (SyncCrash (KeepsS (A := A)) a (RealTornS s w v)) v)
      (call ((realOps (A := A)).sync s))
      (syncPost RealRepS (KeepsS (A := A)) a (RealTornS s w)) w := by
  obtain ⟨k, -, hready, -⟩ := RepI.ready h.1
  have hpart : cpPart s._0 = (homeOf a.cfg.partition).partition := by
    unfold cpPart
    rw [hready.home]
  have hs := sync_clauseS hit a s w h hr
  have hP := sync_always_handle s ((sync_pinR s._0 k hready).and
    (sync_pinJ s._0 hready h.1.tip_le (geom_key_size a.cfg _)))
  refine syncPost_pin hs ((hs.2.and hP).mono fun v ⟨hv0, hv1, hv2⟩ d hd ht => ?_)
  rcases ht with ht | ht
  · refine .inl ⟨ht, ?_⟩
    rw [hpart]
    exact hv1 d hd ht
  · exact .inr (tornJX_pin h.1 hready hit hv0.1 hv2 hd ht)

section commit

variable [PagedInv.PathEnv]

/-- The clause `commit_spec` with the bound from above and the exception pinned at the world of
the crash: `commit_clauseS` and `commit_pinJ` for the tail page. -/
theorem commit_clauseSP [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (hit : 0 < (FixedRecovery.chunk A).toNat) (a : View A JCfg)
    (s : Journal Storage A) (w : World) (h : RealRepS a s w) :
    wpv (fun v => SafeAt (SyncCrash (KeepsS (A := A)) a (RealTornS s w v)) v)
      (call ((realOps (A := A)).commit s))
      (commitPost RealRepS (KeepsS (A := A)) a (RealTornS s w)) w := by
  obtain ⟨k, -, hready, -⟩ := RepI.ready h.1
  have hs := commit_clauseS hit a s w h
  have hP := commit_always_handle s (commit_pinJ s._0 hready.rest hready.part hready.holds
    hready.apart hready.live.1.valid.two h.1.tip_le (geom_key_size a.cfg _))
  refine commitPost_pin hs ((hs.2.and hP).mono fun v ⟨hv0, hv2⟩ d hd ht => ?_)
  rcases ht with ht | ht
  · exact ht.elim
  · exact .inr (tornJX_pin h.1 hready hit hv0.1 hv2 hd ht)

end commit

end Commonware.Proofs.Interface.Journal.Real
