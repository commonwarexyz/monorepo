import Commonware.Proofs.AwaitMarks
import Commonware.Std.WrapperLaws
import Commonware.Std.BufferLawsAlways
import Commonware.Proofs.MetadataRealWriteSeal
import Commonware.Proofs.MetadataRealWriteSlice
import Commonware.Proofs.MetadataRealWriteSliceLaws

/-!
# The overwrite path of `write_next_version`, and the end of every commit

```text
 bb38 (overwrite)   version at 0..8, checksum at the end, take, freeze     storage.rs:425-441
 bb58               write_at(0, data, options).await?                       446-454
 bb123              start_sync().await when pipelined                       482-490
 bb171              clear modified, version, IoBufMut::from, record_pending 492-499
```

Every buffer call is crossed by its law (`Std/BufferLaws*.lean`), so the requests of the plan
are owed in every world the buffer calls before them leave (`Aside`). The requests perform no
cell operation (`noCell_wholeOps`), so the written buffer and the buffer of the kept copy are
valid with the same bytes where they return, and `IoBufMut::from` gives the buffer of the
sealed copy (`from_seal`).
-/

namespace Commonware.Proofs.Metadata.Real

open Commonware Commonware.Runtime Commonware.Glue Commonware.Buf
open commonware_storage.metadata.storage (Inner Wrapper Info)
open commonware_runtime.iobuf.buf (IoBufMut IoBuf)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Std (beBytes crc32)
open Commonware.Std.Collections (find)

/-- `V` is kept by every buffer call: by `Stays` of the cells of the handles the call takes. -/
abbrev BufStable (V : World → Prop) : Prop :=
  ∀ (w : World) (hs : List Handle), StaysStable (foot w hs) V

/-! ## The requests of a plan perform no cell operation -/

theorem noCell_syncOps (b : Blob) (pipelined : Bool) : (syncOps b pipelined).Within NoCell := by
  unfold syncOps
  cases pipelined
  · exact M.within_pure _
  · exact (((M.within_issue (A := NoCell) (r := .sync b.id) trivial).bind fun _ =>
      M.within_pure _).bind fun _ => M.within_pure _)

theorem noCell_writeFut (b : Blob) (off : U64) (bytes : Bytes) (sync : Bool) :
    (writeFut b off bytes sync).Within NoCell :=
  (within_write_at b _ _ _ trivial fun _ => trivial).bind fun _ => M.within_pure _

theorem noCell_wholeOps (b : Blob) (bytes : Bytes) (pipelined : Bool) :
    (wholeOps b bytes pipelined).Within NoCell := by
  unfold wholeOps
  refine (noCell_writeFut b _ _ _).bind fun r => ?_
  cases r with
  | Err e => exact M.within_pure _
  | Ok _ => exact noCell_syncOps b _

theorem noCell_shrinkOps (b : Blob) (bytes : Bytes) (pipelined : Bool) :
    (shrinkOps b bytes pipelined).Within NoCell := by
  unfold shrinkOps
  refine (noCell_writeFut b _ _ _).bind fun r => ?_
  cases r with
  | Err e => exact M.within_pure _
  | Ok _ =>
    refine ((within_resize b _ trivial fun _ => trivial).bind fun _ => M.within_pure _).bind
      fun r => ?_
    cases r with
    | Err e => exact M.within_pure _
    | Ok _ =>
      cases pipelined
      · simp only [Bool.false_eq_true, ↓reduceIte]
        refine ((within_sync b trivial fun _ => trivial).bind fun _ => M.within_pure _).bind
          fun r => ?_
        cases r with
        | Err e => exact M.within_pure _
        | Ok _ => exact M.within_pure _
      · simp only [↓reduceIte]
        exact noCell_syncOps b _

/-- `Q`, and the handles `hs` valid where the computation returns, with their cells and bytes of
`w`, and no cell changed. -/
abbrev keepBufs {α : Type} (Q : Post α) (hs : List Handle) (w : World) : Post α where
  ok a w' := Q.ok a w' ∧ Bufs w' hs ∧ Unmoved hs w w' ∧ Keeps (foot w hs) w w' ∧
    w'.cells = w.cells
  panic := Q.panic
  crash := Q.crash
  div := Q.div

/-- A computation with no cell operation keeps the handles `hs` valid with their bytes. -/
theorem wpv_noCell {α : Type} {m : M α} (hm : m.Within NoCell) {V : World → Prop}
    {Q : Post α} {hs : List Handle} {w : World} (h : wpv V m Q w) (hb : Bufs w hs) :
    wpv V m (keepBufs Q hs w) w := by
  refine ⟨wp_mono (wp_and_wpd h.1 (wpd_within (noCell_stable w.cells) hm rfl)) ?_
    (fun h => h.1) (fun _ h => h.1) (fun h => h.1), h.2⟩
  rintro a w' ⟨hq, hc⟩
  exact ⟨hq, (Buf.frame hb (Buf.keeps_of_cells hc)).1, (Buf.frame hb (Buf.keeps_of_cells hc)).2,
    Buf.keeps_of_cells hc, hc⟩

/-- What the requests of a commit leave when they start with the written buffer `y` and the
handles `hs` valid in `w1`: `commitPost fr`, and `y` with `hs` valid, with their cells and bytes
of `w1`. -/
abbrev opsPostBufs (fr : List Handle) (w0 : World) (s : InnerS)
    (Q : Post (RRes SyncHandle × InnerS)) (y : IoBuf) (hs : List Handle) (w1 : World) :
    Post (RRes (Option SyncHandle)) :=
  keepBufs (commitPost fr w0 s Q) (.buf y :: hs) w1

/-! ## The write of the frozen copy -/

/--
The clone of the written buffer `y` and `Blob::write_at` of the clone, up to the write
request (storage.rs:446-450, 549-576). The clone, the conversion into `IoBufs` and the read of
its bytes are buffer calls that keep `hs` aside, then the request writes the bytes `y` shows.
The clone moves the share count of `y`, so `y` is not aside: it stays valid with `hs`, shows
its bytes and reaches its cells or new ones (`Buf.clone_foot`).

Premises: `y` is valid with `hs` and shows `a`, `V` is kept by `Stays fp` for
every `fp` and holds in `w`, `Q` accepts a crash in every world that differs from `w` only in
the cells of `y`, and the write and what follows are owed in every world aside from `w` where
`V` holds.

* Ok, Err, panic, divergence: those of the write and what follows.
* Crash: when the clone overflows the share count of `y` (`Buf.clone_spared`), in a world that
  differs from `w` only in the cells of `y`, and those of the write and what follows.
-/
theorem write_at_laws {β : Type} {b : Blob} {off : U64} {y : IoBuf}
    {hs : List Handle} {a : Bytes} {opts : commonware_runtime.WriteOptions} {k : RRes Unit → M β}
    {V : World → Prop} {Q : Post β} {w : World}
    (hb : Bufs w (.buf y :: hs)) (hy : view w (.buf y) = some a)
    (hVs : BufStable V) (hV : V w) (hcr : ∀ w', Stays (foot w [.buf y]) w w' → Q.crash w')
    (h : ∀ w1, Aside [.buf y] hs w w1 → Bufs w1 (.buf y :: hs) → view w1 (.buf y) = some a →
      FootFrom (foot w [.buf y]) w w1 [.buf y] → V w1 →
      wpv V (writeFut b off a (syncBit opts) >>= k) Q w1) :
    wpv V (core.clone.Clone.clone y >>= fun c =>
      commonware_runtime.Blob.write_at (Self := SBlob) b off c opts >>= fun f =>
        Future.await f >>= k) Q w := by
  refine wpv_buf (wp_and (wp_and (clone_spared hb) (clone_fresh y w hb)) (clone_foot y w hb))
    (clone_always y hb) (hVs _ _) hV ?_ (fun h => h.1.1.elim) (fun w' h => hcr w' h.1.1)
    (fun h => h.1.1.elim)
  rintro c w1 ⟨⟨⟨hb1, hv1, hk1, hu1⟩, hc1⟩, hf1⟩ hst1 hV1
  rw [sblob_write_at_world, pure_bind]
  show wpv V ((core.convert.From.«from» (Self := IoBufs) c >>= fun io =>
    Buf.ioBytes io >>= fun bytes => writeFut b off bytes (syncBit opts)) >>= k) Q w1
  simp only [bind_assoc]
  refine wpv_buf (buf_into_bufs hb1) (buf_into_bufs_always c hb1) (hVs _ _) hV1 ?_
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro io w2 ⟨hb2, hv2, hk2, hu2⟩ hst2 hV2
  refine wpv_buf (ioBytes_spec hb2) (ioBytes_always hb2) (hVs _ _) hV2 ?_
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro bytes w3 ⟨rfl, hv3⟩ - hV3
  have hba : bytes = a := by
    rw [hv2, hv1, hy] at hv3
    exact (Option.some.inj hv3).symm
  subst hba
  have hym : Handle.buf y ∈ Handle.buf y :: hs := List.mem_cons_self ..
  have ha1 : Aside [.buf y] hs w w1 :=
    (Aside.refl (Buf.forget hb)).spare (FootFrom.sub fun _ hx => hx) hst1
      (Buf.forget (Buf.perm hb1 (List.Perm.swap _ _ _))) hk1
      fun x hx => hu1 x (List.mem_cons_of_mem _ hx)
  refine h _ (ha1.step hc1 hst2 (Buf.forget (Buf.perm hb2 (List.Perm.swap _ _ _)))
    (keeps_tail hk2)) (Buf.forget hb2) ?_ (hf1.keeps (keeps_mono hk2 (foot_mono fun _ hx => by
      rw [List.mem_singleton] at hx; subst hx; exact hym))
      (bufs_left (hs := [_]) (Buf.forget hb1))) hV3
  rw [hu2 _ hym, hu1 _ hym, hy]

/-- `write_at_laws` where the await of the write owes the cleanup `d` of what the caller holds
there. A run does not run it: the premises and outcomes are those of `write_at_laws`. -/
theorem write_at_laws_owing {β : Type} {b : Blob} {off : U64} {y : IoBuf}
    {hs : List Handle} {a : Bytes} {opts : commonware_runtime.WriteOptions} {k : RRes Unit → M β}
    {d : List (M Unit)} {V : World → Prop} {Q : Post β} {w : World}
    (hb : Bufs w (.buf y :: hs)) (hy : view w (.buf y) = some a)
    (hVs : BufStable V) (hV : V w) (hcr : ∀ w', Stays (foot w [.buf y]) w w' → Q.crash w')
    (h : ∀ w1, Aside [.buf y] hs w w1 → Bufs w1 (.buf y :: hs) → view w1 (.buf y) = some a →
      FootFrom (foot w [.buf y]) w w1 [.buf y] → V w1 →
      wpv V (writeFut b off a (syncBit opts) >>= k) Q w1) :
    wpv V (core.clone.Clone.clone y >>= fun c =>
      commonware_runtime.Blob.write_at (Self := SBlob) b off c opts >>= fun f =>
        M.withDrops d (Future.await f) >>= k) Q w := by
  rw [wpv_congr_erase (m' := core.clone.Clone.clone y >>= fun c =>
      commonware_runtime.Blob.write_at (Self := SBlob) b off c opts >>= fun f =>
        Future.await f >>= k) (by simp only [M.erase_bind, M.erase_withDrops])]
  exact write_at_laws hb hy hVs hV hcr h

/-- `IoBufMut::from` of the written buffer `y`, the release of the buffer `td` that the target
copy held, then the sealed handle, from a world where the requests left `y`, `td` and the
buffer of the kept copy valid: what `commitPost` asks after Ok. `td` reaches the cells of the
copies' buffers of `w0` or new cells, so its release changes no other cell of `w0`. -/
theorem from_seal {s s2 : InnerS} {w0 w : World} {fr : List Handle} (hv : Valid w0 s)
    (hsm : Small s)
    (hq : s.state.pending = none) (hm : Mid s s2) {L : Lengths}
    (hL : ∀ (i : Nat) (e : KV), s.map.entries[i]? = some e →
      find e.1 L.entries = some ⟨⟨(16 + 17 * i).toUInt64⟩, ⟨9⟩⟩)
    (sy : Option SyncHandle) {y : IoBuf} {td : IoBufMut}
    (hb : Bufs w (.buf y :: .mut td :: .mut (copy s (cur s)).data :: fr))
    (hy : view w (.buf y) = some (newBytes s))
    (hk : view w (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)))
    (hca : CellsAt s fr (.buf y) w0 w) (htdF : FootFrom (foot w0 (bufsOf s)) w0 w [.mut td])
    {V : World → Prop} (hVs : BufStable V) (hV : V w)
    {Q : Post (RRes SyncHandle × InnerS)}
    (hQ : (commitPost fr w0 s Q).ok (.Ok sy) w) :
    wpv V (core.convert.From.«from» (Self := IoBufMut) y >>= fun m =>
      core.mem.drop_glue td >>= fun _ =>
      pure (.Ok (handleOf sy), sealed s2 s.state.next_version (tgt s) L m sy)) Q w := by
  have hc := hv.cursor
  refine wpv_buf (wp_and (into_mut_spared hb) (into_mut_fresh y w hb)) (into_mut_always y hb)
    (hVs _ _) hV ?_ (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
  rintro m w1 ⟨⟨hbm, hvm, -, hkm, hu⟩, hfm⟩ hst hV1
  have hbd : Bufs w1 (.mut td :: .mut m :: .mut (copy s (cur s)).data :: fr) :=
    Buf.perm hbm (List.Perm.swap _ _ _)
  have hbt : Bufs w [.mut td] := bufs_left (fr := .mut (copy s (cur s)).data :: fr) (Buf.forget hb)
  have htd1 : FootFrom (foot w [.buf y, .mut td]) w w1 [.mut td] :=
    footFrom_spared (FootFrom.sub fun _ hx => by
        rw [List.mem_singleton] at hx; subst hx
        exact List.mem_cons_of_mem _ (List.mem_cons_self ..))
      (hkm.mono fun _ hx => by
        rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..) hbt
  have htdF1 : FootFrom (foot w0 (bufsOf s)) w0 w1 [.mut td] :=
    footFrom_spared htdF (hkm.mono fun _ hx => by
      rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..) hbt

  -- The release of the buffer the target copy held.
  refine wpv_buf (Buf.drop_mut hbd) (Buf.drop_mut_always td hbd) (hVs _ _) hV1 ?_
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro - w2 ⟨hb2, hk2, hu2⟩ hst2 hV2
  rw [wpv_pure]
  have hmk : Handle.mut (copy s (cur s)).data ∈ (.mut m :: .mut (copy s (cur s)).data :: fr) :=
    List.mem_cons_of_mem _ (List.mem_cons_self ..)
  have hk2' : view w2 (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)) := by
    rw [hu2 _ hmk, hu _ (List.mem_cons_of_mem _ (List.mem_cons_self ..))]; exact hk
  have hm2 : view w2 (.mut m) = some (newBytes s) := by
    rw [hu2 _ (List.mem_cons_self ..)]; exact hvm.trans hy
  have hkk : Spared (.mut (copy s (cur s)).data :: fr) w0 w2 :=
    (hca.spared.trans hkm.tail).trans (spared_of_keeps (keeps_mono hk2 (foot_mono
      fun _ hx => List.mem_cons_of_mem _ hx)))
  have hfk : FootFrom (foot w0 (bufsOf s)) w0 w2 [.mut (copy s (cur s)).data] :=
    footFrom_spared (FootFrom.sub fun _ hx => by
        rw [List.mem_singleton] at hx; subst hx; exact mem_bufsOf hc)
      (hkk.mono fun _ hx => by
        rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..)
      (bufs_left (hs := [_]) (fr := fr) hca.bufs0)
  have hbm1 : Bufs w1 [.mut m, .mut (copy s (cur s)).data] :=
    bufs_left (fr := fr) (Buf.forget hbd)
  have hfm2 : FootFrom (foot w0 (bufsOf s)) w0 w2 [.mut m] :=
    (hca.fresh.trans hca.out.1 hfm).keeps (keeps_mono hk2 (foot_mono fun _ hx => by
      rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..))
      (bufs_left (hs := [_]) (fr := [_]) hbm1)
  have hst02 : Buf.Stays (foot w [.buf y, .mut td]) w w2 :=
    (hst.mono (foot_mono fun _ hx => by
      rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..)).step htd1 hst2
  exact ⟨hQ _ w2 ⟨_, hst02⟩
    (committed_sealed hv hsm hq hm hL sy (bufs_left (fr := fr) hb2) hm2 hk2')
    (sealed_bufs hc hm sy hb2) hkk.tail
    (fun x hx => (hu2 x (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hx))).trans
      ((hu x (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hx))).trans (hca.unmovedFr x hx)))
    ((hca.out.step hca.fresh (CellsOut.of_stays hst)).step htdF1 (CellsOut.of_stays hst2))
    (sealed_footFrom hc hm sy (hfm2.append hfk)), hV2⟩

/-! ## The handle after a failed request -/

/-- The second of the named handles may be forgotten. -/
theorem bufs_drop2 {w : World} {a b : Handle} {hs : List Handle} (h : Bufs w (a :: b :: hs)) :
    Bufs w (a :: hs) :=
  Buf.forget (Buf.perm h (List.Perm.swap _ _ _))

/-- A handle that a call keeps aside still reaches the cells it reached. -/
theorem footFrom_step {fp : List Nat} {w0 w w' : World} {x : Handle} {hs : List Handle}
    (h : FootFrom fp w0 w [x]) (hb : Bufs w (x :: hs)) (hk : Keeps (foot w (x :: hs)) w w') :
    FootFrom fp w0 w' [x] :=
  h.keeps (keeps_mono hk (foot_mono fun _ hx => by
    rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..))
    (bufs_left (hs := [_]) hb)

/-- The buffers of a handle in the middle of a commit: the buffer of its target copy and that
of the kept copy. -/
theorem Mid.bufs {s s2 : InnerS} {w : World} {fr : List Handle} (hm : Mid s s2)
    (hc : cur s < 2)
    (hb : Bufs w (.mut (wat s2.state.blobs (tgt s)).data :: .mut (copy s (cur s)).data :: fr)) :
    Bufs w (bufsOf s2 ++ fr) := by
  refine bufs_of_tgt (S := s2) hc ?_
  have hK : copy s2 (cur s) = copy s (cur s) := hm.kept
  rw [hK]
  exact hb

/-- The buffers of a handle in the middle of a commit reach the cells that the buffer of its
target copy and that of the kept copy reach. -/
theorem Mid.footFrom {s s2 : InnerS} {fp : List Nat} {w0 w : World} (hm : Mid s s2)
    (hc : cur s < 2)
    (h : FootFrom fp w0 w [.mut (wat s2.state.blobs (tgt s)).data, .mut (copy s (cur s)).data]) :
    FootFrom fp w0 w (bufsOf s2) := by
  have hK : copy s2 (cur s) = copy s (cur s) := hm.kept
  refine h.mono fun x hx => ?_
  have hx' : ∀ i, i < 2 → x = .mut (copy s2 i).data →
      x ∈ ([.mut (wat s2.state.blobs (tgt s)).data, .mut (copy s (cur s)).data] : List Handle) := by
    intro i hi hxi
    rcases (by unfold tgt; omega : i = tgt s ∨ i = cur s) with rfl | rfl
    · rw [hxi]; exact List.mem_cons_self ..
    · rw [hxi, hK]; exact List.mem_cons_of_mem _ (List.mem_cons_self ..)
  simp only [bufsOf, List.mem_cons, List.not_mem_nil, or_false] at hx
  rcases hx with rfl | rfl
  · exact hx' 0 (by decide) rfl
  · exact hx' 1 (by decide) rfl

/-- The release of the frozen copy `y`, then a return: owed in every world the release leaves,
with the other handles valid, spared and showing their bytes. -/
theorem wpv_drop_buf_ret {β : Type} {y : IoBuf} {hs : List Handle} {a : β} {V : World → Prop}
    {Q : Post β} {w : World} (hb : Bufs w (.buf y :: hs)) (hVs : BufStable V) (hV : V w)
    (h : ∀ w', Stays (foot w [.buf y]) w w' → Bufs w' hs → Spared hs w w' → Unmoved hs w w' →
      Q.ok a w') :
    wpv V (core.mem.drop_glue y >>= fun _ => pure a) Q w :=
  wpv_buf (Buf.drop_buf hb) (Buf.drop_buf_always y hb) (hVs _ _) hV
    (fun _ w' hp hst hV' => by
      rw [wpv_pure]; exact ⟨h w' hst hp.1 hp.2.1 hp.2.2, hV'⟩)
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)

/--
What `commitPost` asks after a request failed, with the handle `s2` the code returns, in a
world `w''` that the release of the frozen copy `y` leaves: the buffers of `s2` are the buffer
`td` of the target copy and the kept buffer, which the requests started with in `w1` next to
`y`. The requests changed no cell, and the release changed only cells of `y`.

Premises: `td` reaches the cells of the copies' buffers of `w0` or new cells, the cells of the
commit up to `w1` (`CellsAt`), the post of the requests in `w'`, and what the release of `y`
leaves (`Buf.drop_buf`).
-/
theorem err_exit_of {s s2 : InnerS} {w0 w1 w' w'' : World} {fr : List Handle} (hv : Valid w0 s)
    (hm : Mid s s2) {y : IoBuf} {td : IoBufMut} (htd : (wat s2.state.blobs (tgt s)).data = td)
    (htdF : FootFrom (foot w0 (bufsOf s)) w0 w1 [.mut td]) (hca : CellsAt s fr (.buf y) w0 w1)
    {Q : Post (RRes SyncHandle × InnerS)} {e : commonware_runtime.Error}
    (hw : (opsPostBufs fr w0 s Q y (.mut td :: .mut (copy s (cur s)).data :: fr) w1).ok
      (.Err e) w')
    (hst : Stays (foot w' [.buf y]) w' w'')
    (hb'' : Bufs w'' (.mut td :: .mut (copy s (cur s)).data :: fr))
    (hsp : Spared (.mut td :: .mut (copy s (cur s)).data :: fr) w' w'')
    (hu'' : Unmoved (.mut td :: .mut (copy s (cur s)).data :: fr) w' w'') :
    Q.ok (.Err e, s2) w'' := by
  have hc := hv.cursor
  obtain ⟨hQ, hb', hu', -, hcw⟩ := hw
  have hca' := hca.cells hcw fun x hx => hu' x (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hx))
  have hkk : Spared [.mut (copy s (cur s)).data] w0 w' :=
    hca'.spared.mono fun _ hx => by
      rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..
  have hfk : FootFrom (foot w0 (bufsOf s)) w0 w' [.mut (copy s (cur s)).data] :=
    footFrom_spared (FootFrom.sub fun _ hx => by
        rw [List.mem_singleton] at hx; subst hx; exact mem_bufsOf hc)
      hkk (bufs_left (hs := [_]) (fr := fr) hca.bufs0)
  have hft : FootFrom (foot w0 (bufsOf s)) w0 w' [.mut td] :=
    fun c hcm => htdF c (by rwa [Buf.foot_of_cells hcw] at hcm)
  have hbk : Bufs w' [.mut td, .mut (copy s (cur s)).data] :=
    bufs_left (fr := fr) (Buf.forget hb')
  refine hQ s2 w'' ⟨_, hst⟩ (hm.sameBlobs hv) ?_
    (hca'.frame.trans (hsp.mono fun _ hx => List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hx)))
    (fun x hx => (hu'' x (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hx))).trans
      (hca'.unmovedFr x hx))
    (hca'.out.step hca'.fresh (CellsOut.of_stays hst))
    (hm.footFrom hc (by
      rw [htd]; exact footFrom_spared (hft.append hfk)
        (hsp.mono fun _ hx => List.mem_append_left fr hx) hbk))
  exact hm.bufs hc (by rw [htd]; exact hb'')

/-! ## The end of the overwrite path -/

/-- The exit of the overwrite path: the frozen copy drops while its flag says it is owned. -/
theorem bb456_eq (ret : RRes SyncHandle) (y : IoBuf) (s2 : InnerS) (flag : Bool) :
    Piece.bb456 ret y s2 flag = (do core.mem.drop_glue_if flag y; pure (ret, s2)) := rfl

/-- The end of the overwrite path: `IoBufMut::from` turns the written buffer back into a
buffer, the buffer the target copy held is released, and the new one becomes that of the target
copy, sealed with the lengths it had. The conversion consumed the frozen copy, so the exit drops
nothing more. -/
theorem bb171_eq (s2 : InnerS) (nv : U64) (t : Usize) (data : IoBuf)
    (sy : Option SyncHandle) (ht : t.val.toNat < s2.state.blobs.size) :
    Piece.bb171 nv t data sy s2 = (do
      let m ← core.convert.From.«from» (Self := IoBufMut) data
      core.mem.drop_glue (wat s2.state.blobs t.val.toNat).data
      pure (.Ok (handleOf sy),
        sealed s2 nv t.val.toNat (wat s2.state.blobs t.val.toNat).lengths m sy)) := by
  unfold Piece.bb171
  simp only [index_wrap, set_wrap, ht, Array.size_setIfInBounds, wat_set_self, pure_bind,
    alloc.collections.btree.set.BTreeSet.clear_eq, Array.setIfInBounds_setIfInBounds,
    record_pending_eq, bb456_eq, core.mem.drop_glue_if, Bool.false_eq_true, ite_false, bb460_eq]
  rfl

/-- After the write of a store that fits one page: a started sync when pipelined, else
nothing, then `from_seal`. The requests started in `w1` with `y`, the buffer `td` of the
target copy and the kept buffer valid, and `td` reaches the cells of the copies' buffers of
`w0` or new cells. -/
theorem bb123_laws {lent : List (InnerS → M Unit)} {s s2 : InnerS} {w0 w1 : World}
    {fr : List Handle} (hv : Valid w0 s)
    (hsm : Small s)
    (hq : s.state.pending = none) (hm : Mid s s2) {t : Usize} (ht : t.val.toNat = tgt s)
    (hL : ∀ (i : Nat) (e : KV), s.map.entries[i]? = some e →
      find e.1 (wat s2.state.blobs (tgt s)).lengths.entries =
        some ⟨⟨(16 + 17 * i).toUInt64⟩, ⟨9⟩⟩)
    (pipelined : Bool) {y : IoBuf} {td : IoBufMut} (hy : view w1 (.buf y) = some (newBytes s))
    (hk : view w1 (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)))
    (htd : (wat s2.state.blobs (tgt s)).data = td)
    (htdF : FootFrom (foot w0 (bufsOf s)) w0 w1 [.mut td])
    (hca : CellsAt s fr (.buf y) w0 w1) {V : World → Prop} (hVs : BufStable V)
    {Q : Post (RRes SyncHandle × InnerS)} {w : World}
    (h : wpv V (syncOps (copy s (tgt s)).blob pipelined)
      (opsPostBufs fr w0 s Q y (.mut td :: .mut (copy s (cur s)).data :: fr) w1) w) :
    wpv V (Piece.bb123 lent pipelined s.state.next_version t y true s2 true) Q w := by
  have hc := hv.cursor
  have ht2 : t.val.toNat < s2.state.blobs.size := by rw [ht, hm.two]; exact tgt_lt hc
  have hblob : (wat s2.state.blobs t.val.toNat).blob = (copy s (tgt s)).blob := by
    rw [ht]; exact hm.blob
  have hfin : ∀ sy w', (opsPostBufs fr w0 s Q y
      (.mut td :: .mut (copy s (cur s)).data :: fr) w1).ok (.Ok sy) w' → V w' →
      wpv V (Piece.bb171 s.state.next_version t y sy s2) Q w' := by
    rintro sy w' ⟨hQ, hb', hu', -, hc'⟩ hV'
    have hu2 : Unmoved (.mut (copy s (cur s)).data :: fr) w1 w' :=
      fun x hx => hu' x (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ hx))
    rw [bb171_eq _ _ _ _ _ ht2, ht, htd]
    exact from_seal hv hsm hq hm hL sy hb'
      (by rw [hu' _ (List.mem_cons_self ..)]; exact hy)
      (by rw [hu2 _ (List.mem_cons_self ..)]; exact hk)
      (hca.cells hc' hu2) (fun c hcm => htdF c (by rwa [Buf.foot_of_cells hc'] at hcm))
      hVs hV' hQ
  unfold Piece.bb123
  cases pipelined with
  | true =>
    simp only [syncOps, ite_true, wpv_bind] at h
    simp only [ite_true, index_wrap ht2, sblob_start_sync, pure_bind, wpv_bind, hblob,
      wpv_withDrops]
    refine wpv_mono_v h ?_ id (fun _ => id) id
    intro hd w' hw _
    simp only [Post.bindV_ok, wpv_pure] at hw ⊢
    exact hfin _ _ hw.1 hw.2
  | false =>
    simp only [syncOps, Bool.false_eq_true, ite_false, wpv_pure] at h
    simp only [Bool.false_eq_true, ite_false, ite_true]
    exact hfin _ _ h.1 h.2

/--
The write of the whole copy, then `bb123_laws`. An error returns with the handle as it is.
Premises: `y` shows the new copy and is valid with the buffer `td` of the target copy of `s2`
and the buffer of the kept copy, which shows its bytes of `w0`. `td` reaches the cells of the
copies' buffers or new cells. `Q` accepts a crash in every world that differs from `w0` only in
the cells of the copies' buffers (the clone of `y`), and the plan holds in every world aside
from `w0` where `V` holds.
-/
theorem bb58_laws {lent : List (InnerS → M Unit)} {s s2 : InnerS} {w0 : World} {fr : List Handle}
    (hv : Valid w0 s) (hsm : Small s)
    (hq : s.state.pending = none) (hm : Mid s s2) {t : Usize} (ht : t.val.toNat = tgt s)
    (hL : ∀ (i : Nat) (e : KV), s.map.entries[i]? = some e →
      find e.1 (wat s2.state.blobs (tgt s)).lengths.entries =
        some ⟨⟨(16 + 17 * i).toUInt64⟩, ⟨9⟩⟩)
    (pipelined : Bool) (opts : commonware_runtime.WriteOptions)
    (hopt : syncBit opts = !pipelined) {y : IoBuf} {td : IoBufMut}
    (htd : (wat s2.state.blobs (tgt s)).data = td)
    {V : World → Prop} (hVs : BufStable V) {Q : Post (RRes SyncHandle × InnerS)}
    {w : World} (hb : Bufs w (.buf y :: .mut td :: .mut (copy s (cur s)).data :: fr))
    (hy : view w (.buf y) = some (newBytes s))
    (hk : view w (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)))
    (ha0 : Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w0 w)
    (hyF : FootFrom (foot w0 (bufsOf s)) w0 w [.buf y])
    (htdF : FootFrom (foot w0 (bufsOf s)) w0 w [.mut td])
    (hV : V w) (hcr : ∀ w1, Stays (foot w0 (bufsOf s)) w0 w1 → Q.crash w1)
    (h : ∀ w1, Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w0 w1 → V w1 →
      wpv V (wholeOps (copy s (tgt s)).blob (newBytes s) pipelined)
        (commitPost fr w0 s Q) w1) :
    wpv V (Piece.bb58 lent pipelined s.state.next_version t y true opts s2 true) Q w := by
  have hc := hv.cursor
  have ht2 : t.val.toNat < s2.state.blobs.size := by rw [ht, hm.two]; exact tgt_lt hc
  have hblob : (wat s2.state.blobs t.val.toNat).blob = (copy s (tgt s)).blob := by
    rw [ht]; exact hm.blob
  unfold Piece.bb58
  simp only [index_wrap ht2, pure_bind, hblob]
  refine write_at_laws_owing hb hy hVs hV (fun w' hst => hcr w' (ha0.stays.step hyF hst))
    fun w1 ha hb1 hy1 hf1 hV1 => ?_
  have hg := ha0.trans hyF ha.tail
  have hca : CellsAt s fr (.buf y) w0 w1 := CellsAt.of_aside hg (hyF.trans ha0.len hf1)
  have htd1 : FootFrom (foot w0 (bufsOf s)) w0 w1 [.mut td] :=
    footFrom_spared htdF (ha.spared.mono fun _ hx => by
        rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..)
      (bufs_left (hs := [_]) ha.bufs0)
  have h1 := wpv_noCell (noCell_wholeOps _ _ _) (h w1 hg hV1) hb1
  simp only [wholeOps, wpv_bind, hopt] at h1 ⊢
  refine wpv_mono_v h1 ?_ id (fun _ => id) id
  intro r w' hw _
  cases r with
  | Ok u =>
    simp only [Post.bindV_ok, branch_ok, pure_bind] at hw ⊢
    exact bb123_laws hv hsm hq hm ht hL pipelined hy1
      (by rw [ha.unmoved _ (List.mem_cons_of_mem _ (List.mem_cons_self ..))]; exact hk)
      htd htd1 hca hVs hw
  | Err e =>
    simp only [Post.bindV_ok, branch_err, residual_err, pure_bind, wpv_pure, bb456_eq,
      core.mem.drop_glue_if, ite_true] at hw ⊢
    exact wpv_drop_buf_ret hw.1.2.1 hVs hw.2 fun w'' hst hb'' hsp hu'' =>
      err_exit_of hv hm htd htd1 hca hw.1 hst hb'' hsp hu''

/-- The write options of the one write of the overwrite path (storage.rs:449-453). -/
def overOpts (pipelined : Bool) : commonware_runtime.WriteOptions :=
  if pipelined then ⟨2⟩ else ⟨(1 : U8) ||| 2⟩

/--
The overwrite path from a buffer that frames the staged entries (storage.rs:425-454): the
version and the checksum go into the buffer of the target copy in place (`as_mut`, `as_ref`),
the buffer is taken (`mem::take`, which calls `Default`) and frozen, and a store of at most
one page is written whole (`bb58_laws`).

Premises: the buffer of the target copy in `s1` shows `hd ++ entries ++ tl` and is
valid with the buffer of the kept copy, which shows its bytes of `w0`. `V` is kept by
`Stays fp` for every `fp` and holds in `w`. `Q` accepts a crash in every world that differs
from `w0` only in the cells of the copies' buffers. In every world aside from `w0` where `V`
holds the plan holds.

* Ok, Err, panic, crash, divergence: as the plan says (`commitPost`). The buffer calls add a
  crash in a world that differs from `w0` only in the cells of the copies' buffers (the clone
  of the frozen copy) and nothing else.
-/
theorem bb38_over_laws {lent : List (InnerS → M Unit)} {s s1 : InnerS} {w0 : World}
    {fr : List Handle} (hv : Valid w0 s) (hsm : Small s)
    (hq : s.state.pending = none) (hm : Mid s s1) {t : Usize} (ht : t.val.toNat = tgt s)
    (pipelined : Bool) {hd tl : Bytes} (h8 : hd.size = 8) (h4 : tl.size = 4)
    (hL : ∀ (i : Nat) (e : KV), s.map.entries[i]? = some e →
      find e.1 (wat s1.state.blobs (tgt s)).lengths.entries =
        some ⟨⟨(16 + 17 * i).toUInt64⟩, ⟨9⟩⟩)
    {V : World → Prop} (hVs : BufStable V) {Q : Post (RRes SyncHandle × InnerS)}
    {w : World}
    (hb : Bufs w (.mut (wat s1.state.blobs (tgt s)).data :: .mut (copy s (cur s)).data :: fr))
    (hdv : view w (.mut (wat s1.state.blobs (tgt s)).data) =
      some (hd ++ encBody s.map.entries ++ tl))
    (hk : view w (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)))
    (ha0 : Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w0 w)
    (hBF : FootFrom (foot w0 (bufsOf s)) w0 w [.mut (wat s1.state.blobs (tgt s)).data])
    (hV : V w) (hcr : ∀ w1, Stays (foot w0 (bufsOf s)) w0 w1 → Q.crash w1)
    (h : ∀ w1, Aside (bufsOf s) (.mut (copy s (cur s)).data :: fr) w0 w1 → V w1 →
      wpv V (wholeOps (copy s (tgt s)).blob (newBytes s) pipelined)
        (commitPost fr w0 s Q) w1) :
    wpv V (Piece.bb38 lent pipelined s.state.next_version t true s1) Q w := by
  have hc := hv.cursor
  have hlt : tgt s < s1.state.blobs.size := hm.two ▸ tgt_lt hc
  have ht1 : t.val.toNat < s1.state.blobs.size := by rw [ht]; exact hlt
  have hN := framed_size hd tl s.map.entries h8 h4
  have hsmall : s.map.entries.length ≤ 240 := hsm
  have hst : stamp s.state.next_version (hd ++ encBody s.map.entries ++ tl) = newBytes s :=
    stamp_framed _ hd tl _ h8 h4
  generalize hd ++ encBody s.map.entries ++ tl = A at hdv hN hst
  have hBt : (wat s1.state.blobs t.val.toNat).data = (wat s1.state.blobs (tgt s)).data := by
    rw [ht]
  generalize (wat s1.state.blobs (tgt s)).data = B at hb hdv hBt hBF
  have hlB : len B = A.size := (view_size hb hdv).symm

  -- The arrays the code computes with.
  have a1 := index_mut_range A 0 8 ⟨by decide, by show 8 ≤ _; omega⟩
  have a2 := put_whole (A.extract (0 : Usize).val.toNat (8 : Usize).val.toNat)
    (beBytes 8 s.state.next_version.toNat) (by
      rw [beBytes_size, Array.size_extract]; show 8 = min 8 _ - 0; omega)
  have a3 := splice_eq A (0 : Usize).val.toNat (8 : Usize).val.toNat
    (beBytes 8 s.state.next_version.toNat) (by rw [beBytes_size]; rfl)
  have hB1 : (writeAt A (0 : Usize).val.toNat (beBytes 8 s.state.next_version.toNat)).size =
      A.size := writeAt_size (by rw [beBytes_size]; show 0 + 8 ≤ _; omega)
  obtain ⟨ci, b0, hci⟩ : ∃ ci : Usize, Usize.sub ⟨A.size.toUInt64⟩ 4 = pure ci ∧
      ci.val.toNat = A.size - 4 := by
    have h4' : (4 : Usize).val.toNat = 4 := rfl
    have hn : (⟨A.size.toUInt64⟩ : Usize).val.toNat = A.size := toNat_toUInt64 (by omega)
    refine ⟨_, usize_sub _ _ (by rw [h4', hn]; omega), ?_⟩
    rw [h4', hn]; exact toNat_toUInt64 (by omega)
  have b2 := index_to (writeAt A (0 : Usize).val.toNat (beBytes 8 s.state.next_version.toNat)) ci
    (by rw [hci, hB1]; omega)
  have c1 := index_mut_from
    (writeAt A (0 : Usize).val.toNat (beBytes 8 s.state.next_version.toNat)) ci
    (by rw [hci, hB1]; omega)
  have hstB : writeAt (writeAt A (0 : Usize).val.toNat (beBytes 8 s.state.next_version.toNat))
      ci.val.toNat (beBytes 4 (crc32 ((writeAt A (0 : Usize).val.toNat
        (beBytes 8 s.state.next_version.toNat)).extract 0 ci.val.toNat)).toNat) =
      newBytes s := by rw [← hst, hci]; rfl
  generalize hB1d : writeAt A (0 : Usize).val.toNat (beBytes 8 s.state.next_version.toNat) = B1
    at hB1 b2 c1 hstB
  have c2 := put_whole (B1.extract ci.val.toNat B1.size)
    (beBytes 4 (crc32 (B1.extract 0 ci.val.toNat)).toNat) (by
      rw [beBytes_size, Array.size_extract, hci, hB1]; omega)
  have c3 := splice_eq B1 ci.val.toNat B1.size
    (beBytes 4 (crc32 (B1.extract 0 ci.val.toNat)).toNat) (by rw [beBytes_size, hci, hB1]; omega)
  have hB2 : (writeAt B1 ci.val.toNat (beBytes 4 (crc32 (B1.extract 0 ci.val.toNat)).toNat)).size
      = B1.size := by rw [writeAt_size (by rw [beBytes_size, hci, hB1]; omega)]
  have hsize : (newBytes s).size < 2 ^ 64 := by
    unfold newBytes; rw [encCopy_size]; omega
  have hfull : Usize.le ⟨(newBytes s).size.toUInt64⟩ ⟨(4096 : U32).toUInt64⟩ = true := by
    have h1 : ((newBytes s).size.toUInt64).toNat = (newBytes s).size := toNat_toUInt64 hsize
    have h2 : ((4096 : U32).toUInt64).toNat = 4096 := by decide
    have h3 : (newBytes s).size ≤ 4096 := by unfold newBytes; rw [encCopy_size]; omega
    simp only [Usize.le, RInt.le, decide_eq_true_eq]
    show (((newBytes s).size.toUInt64).toNat : Int) ≤ (((4096 : U32).toUInt64).toNat : Int)
    rw [h1, h2]; omega

  -- The version: `as_mut`, the write of eight bytes, the end of the borrow.
  unfold Piece.bb38
  simp only [ite_true, index_wrap ht1, hBt, pure_bind, bind_assoc]
  refine wpv_buf (wp_and (wp_and (Laws.as_mut_full hb hdv) (as_mut_end hb))
    (as_mut_fresh B w hb))
    (as_mut_always B hb) (hVs _ _) hV ?_ (fun h => h.1.1.elim) (fun _ h => h.1.1.elim)
    (fun h => h.1.1.elim)
  rintro ⟨r1, k1⟩ w1 ⟨⟨⟨hw1, hr1, hk1⟩, he1⟩, hfr1⟩ - hV1
  subst w1
  simp only at hr1
  subst hr1
  simp only [a1, a2, a3, _root_.bytes.buf.buf_mut.BufMut.put_u64, pure_bind, bind_assoc]
  rw [hB1d]
  refine wpv_buf (wp_and (hk1 _ (.mut (copy s (cur s)).data :: fr) B1 hb hB1)
    (hfr1 _ _ B1 hb (hB1.trans hlB.symm)))
    ((he1 B1).2 _ _ hb) (hVs _ _) hV1
    ?_ (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
  rintro b1 w2 ⟨⟨hb2, hv2, hl2, -, hf2, hu2⟩, hfb1⟩ hst2 hV2
  have ha2 := ha0.step hBF hst2 hb2 hf2
  have hF2 : FootFrom (foot w0 (bufsOf s)) w0 w2 [.mut b1] := hBF.trans ha0.len hfb1
  have hlb1 : len b1 = r1.size := hl2.trans hlB

  -- The checksum: the length, `as_ref`, the CRC of all but the last four bytes.
  simp only [set_wrap ht1, index_wrap, Array.size_setIfInBounds, ht1, wat_set_self, mut_len'_eq,
    hlb1, b0, pure_bind, bind_assoc]
  refine wpv_buf (Laws.as_ref_full hb2 hv2) (as_ref_always b1 hb2) (hVs _ _) hV2 ?_
    (fun h => h.elim) (fun _ h => h.elim) (fun h => h.elim)
  rintro r w3 ⟨rfl, rfl⟩ - hV3
  simp only [b2, commonware_cryptography.crc32.Crc32.checksum_eq, pure_bind, bind_assoc,
    index_wrap, Array.size_setIfInBounds, ht1, wat_set_self]
  refine wpv_buf (wp_and (wp_and (Laws.as_mut_full hb2 hv2) (as_mut_end hb2))
    (as_mut_fresh b1 _ hb2)) (as_mut_always b1 hb2) (hVs _ _) hV3 ?_ (fun h => h.1.1.elim)
    (fun _ h => h.1.1.elim) (fun h => h.1.1.elim)
  rintro ⟨r4, k4⟩ w4 ⟨⟨⟨rfl, hr4, hk4⟩, he4⟩, hfr4⟩ - hV4
  simp only at hr4
  subst hr4
  simp only [c1, _root_.bytes.buf.buf_mut.BufMut.put_u32, c2, c3, pure_bind, bind_assoc]
  refine wpv_buf (wp_and (hk4 _ (.mut (copy s (cur s)).data :: fr) _ hb2 hB2)
    (hfr4 _ _ _ hb2 (hB2.trans (view_size hb2 hv2))))
    ((he4 _).2 _ _ hb2) (hVs _ _) hV4
    ?_ (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
  rintro b2' w5 ⟨⟨hb5, hv5, -, -, hf5, hu5⟩, hfb2⟩ hst5 hV5
  have ha5 := ha2.step hF2 hst5 hb5 hf5
  have hF5 : FootFrom (foot w0 (bufsOf s)) w0 w5 [.mut b2'] := hF2.trans ha2.len hfb2

  -- The buffer is taken, `Default` puts an empty one in its place, and it is frozen.
  simp only [set_wrap, index_wrap, Array.size_setIfInBounds, ht1, wat_set_self, core.mem.take,
    pure_bind, bind_assoc, Array.setIfInBounds_setIfInBounds]
  refine wpv_buf (wp_and (default_mut hb5) (default_mut_fresh w5)) (default_mut_always hb5)
    (hVs _ _) hV5 ?_ (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
  rintro d w6 ⟨⟨hb6, -, -, hf6, hu6⟩, hdF⟩ hst6 hV6
  have hb6' : Bufs w6 (.mut b2' :: .mut (copy s (cur s)).data :: fr) := Buf.forget hb6
  have hb6d : Bufs w6 (.mut b2' :: .mut d :: .mut (copy s (cur s)).data :: fr) :=
    Buf.perm hb6 (List.Perm.swap _ _ _)
  have hv6 : view w6 (.mut b2') = some (newBytes s) := by
    rw [hu6 _ (List.mem_cons_self ..), hv5, hstB]
  have ha6 := ha5.step (FootFrom.nil _ _ _) hst6 hb6' (keeps_tail hf6)
  have hF6 : FootFrom (foot w0 (bufsOf s)) w0 w6 [.mut b2'] := hF5.keeps (keeps_mono hf6
    (foot_mono fun _ hx => by rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..))
    (bufs_left (hs := [_]) hb5)
  have hD6 : FootFrom (foot w0 (bufsOf s)) w0 w6 [.mut d] :=
    (FootFrom.nil _ _ _).trans ha5.len hdF
  refine wpv_buf (wp_and (Laws.freeze_full hb6d hv6) (freeze_fresh b2' w6 hb6d))
    (freeze_always b2' hb6d)
    (hVs _ _) hV6 ?_ (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
  rintro y w7 ⟨⟨hb7, hv7, hf7, hu7⟩, hfy⟩ hst7 hV7
  have hbl : blen y = (newBytes s).size := by
    obtain ⟨a, ha, has⟩ := buf_view hb7
    rw [hv7] at ha
    rw [← has, ← Option.some.inj ha]
  have hmem : Handle.mut (copy s (cur s)).data ∈ (Handle.mut (copy s (cur s)).data :: fr) :=
    List.mem_cons_self ..
  have hk7 : view w7 (.mut (copy s (cur s)).data) = some (copiesOf w0 s (cur s)) := by
    rw [hu7 _ (List.mem_cons_of_mem _ hmem), hu6 _ (List.mem_cons_of_mem _ hmem), hu5 _ hmem,
      hu2 _ hmem]
    exact hk
  have ha7 := ha6.step hF6 hst7 (Buf.forget (Buf.perm hb7 (List.Perm.swap _ _ _)))
    (keeps_tail hf7)
  have hy7 : FootFrom (foot w0 (bufsOf s)) w0 w7 [.buf y] := hF6.trans ha6.len hfy
  have hD7 : FootFrom (foot w0 (bufsOf s)) w0 w7 [.mut d] := hD6.keeps (keeps_mono hf7
    (foot_mono fun _ hx => by rw [List.mem_singleton] at hx; subst hx; exact List.mem_cons_self ..))
    (bufs_left (hs := [_]) hb6)
  have hm' := hm.set hc { wat s1.state.blobs (tgt s) with data := d } hm.blob
  have htd : (wat (s1.state.blobs.setIfInBounds (tgt s)
      { wat s1.state.blobs (tgt s) with data := d }) (tgt s)).data = d := by
    rw [wat_set_self hlt]
  have hL' : ∀ (i : Nat) (e : KV), s.map.entries[i]? = some e →
      find e.1 (wat (s1.state.blobs.setIfInBounds (tgt s)
        { wat s1.state.blobs (tgt s) with data := d }) (tgt s)).lengths.entries =
        some ⟨⟨(16 + 17 * i).toUInt64⟩, ⟨9⟩⟩ := by
    intro i e he; rw [wat_set_self hlt]; exact hL i e he
  simp only [buf_len'_eq, hbl, widen_u32, widen_usize, hfull, ite_true, pure_bind]
  rw [ht]

  -- The write options, then the write of the whole copy.
  cases pipelined with
  | true =>
    simp only [ite_true, dont_cache_eq, pure_bind]
    exact bb58_laws hv hsm hq hm' ht hL' true _ (by decide) htd hVs hb7 hv7
      hk7 ha7 hy7 hD7 hV7 hcr h
  | false =>
    simp only [Bool.false_eq_true, ite_false, sync_eq, dont_cache_eq, bitor_eq, pure_bind]
    exact bb58_laws hv hsm hq hm' ht hL' false _ (by decide) htd hVs hb7 hv7
      hk7 ha7 hy7 hD7 hV7 hcr h

end Commonware.Proofs.Metadata.Real
