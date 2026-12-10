import Commonware.Proofs.AwaitMarks
import Commonware.Glue.ReadManyLaws
import Commonware.Proofs.PagedReadReplay

/-!
# The world of a replay: started reads and what they keep

A replay reads a blob through `Blob::start_read_many`. Each batch is one read request that is
pending from its start on. The reader keeps the handle in a queue, awaits it later, or drops
it (a seek, a failed fill). A dropped handle leaves its read pending: it can still complete at
any later step of any task, or never.

```text
 ReadFoot id        the footprint of a replay of blob id: the only requests it issues are
                    reads of that blob
 S                  any predicate on worlds that every effect of the footprint keeps
 Env S g id v q w   S holds, tickets are in order, blob id is steady and shows v, and every
                    batch of the queue q is the handle of a started read of its pages
```

Every theorem about the reader carries an arbitrary such `S` from the world before to every
world after: the world of a return and the world of a crash. Two instances are proved here.
`stable_crashSafe`: the crash states stay inside an invariant on disks (DESIGN.md section 7).
`stable_disk`: when only reads are pending, the disk does not change.

The storage model and the laws of started reads are `Runtime/ReadMany.lean`,
`Runtime/ReadTicketLaws.lean` and `Glue/ReadManyLaws.lean`.
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedRead

open Commonware Commonware.Runtime Commonware.Glue Commonware.Proofs.Paged
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.read (PageReader Replay ReplayBuf BufferState Inflight)

/-- The footprint of a replay of blob `id`: it issues reads of that blob and nothing else. -/
def ReadFoot (id : Nat) : Eff → Prop
  | .issue r => ∃ off len, r = .read id off len
  | _ => True

theorem readFoot_spares {id : Nat} {e : Eff} (h : ReadFoot id e) : Eff.Spares id e := by
  cases e with
  | issue r =>
    obtain ⟨off, len, rfl⟩ := h
    exact Request.spares_read id id off len
  | _ => trivial

theorem readFoot_of_ticketRead {id : Nat} {e : Eff} (h : e.TicketRead) : ReadFoot id e := by
  cases e <;> first | trivial | exact False.elim h

/-- Every buffer effect is in the footprint of a reader: it is not an issue. -/
theorem bufEff_readFoot {id : Nat} : ∀ e, Buf.BufEff e → ReadFoot id e
  | .cell _, _ => trivial
  | .draw, _ => trivial

/-- The footprint of starting reads of blob `id`: effects of `ReadFoot id` that change no
cell. Starting a read touches no buffer, so an `S` stable here may read cells. -/
def StartFoot (id : Nat) (e : Eff) : Prop := ReadFoot id e ∧ NoCell e

/-- A crash invariant on disks is kept by every effect of the footprint, at a return and at a
crash: a read in flight adds no crash state. -/
theorem stable_crashSafe (id : Nat) (I : Disk → Prop) :
    World.Stable (ReadFoot id) fun w => Tame w ∧ CrashSafe I w := by
  constructor
  · intro e he w r w' hw hx
    cases e with
    | issue q =>
      obtain ⟨off, len, rfl⟩ := he
      exact CrashSafe.exec_issue_leavesNothing hw.2 hw.1 rfl hx
    | draw => exact ⟨hw.1.exec_next (by intro q h; cases h) hx,
        hw.2.exec_next hw.1 (by intro q h; cases h) hx⟩
    | emit ev => exact ⟨hw.1.exec_next (by intro q h; cases h) hx,
        hw.2.exec_next hw.1 (by intro q h; cases h) hx⟩
    | wait t => exact ⟨hw.1.exec_next (by intro q h; cases h) hx,
        hw.2.exec_next hw.1 (by intro q h; cases h) hx⟩
    | poll t => exact ⟨hw.1.exec_next (by intro q h; cases h) hx,
        hw.2.exec_next hw.1 (by intro q h; cases h) hx⟩
    | cell c => exact ⟨hw.1.exec_next (by intro q h; cases h) hx,
        hw.2.exec_next hw.1 (by intro q h; cases h) hx⟩
    | yield => exact ⟨hw.1.exec_next (by intro q h; cases h) hx,
        hw.2.exec_next hw.1 (by intro q h; cases h) hx⟩
    | task op => exact ⟨hw.1.exec_next (by intro q h; cases h) hx,
        hw.2.exec_next hw.1 (by intro q h; cases h) hx⟩
    | weak q o => exact ⟨hw.1.exec_next (by intro q h; cases h) hx,
        hw.2.exec_next hw.1 (by intro q h; cases h) hx⟩
    | tls key put => exact ⟨hw.1.exec_next (by intro q h; cases h) hx,
        hw.2.exec_next hw.1 (by intro q h; cases h) hx⟩
  · intro e he w w' hw hx
    cases e with
    | issue q => exact absurd hx (exec_issue_ne_crash w w' q)
    | draw => exact ⟨hw.1.exec_crash (by intro q h; cases h) hx,
        hw.2.exec_crash hw.1 (by intro q h; cases h) hx⟩
    | emit ev => exact ⟨hw.1.exec_crash (by intro q h; cases h) hx,
        hw.2.exec_crash hw.1 (by intro q h; cases h) hx⟩
    | wait t => exact ⟨hw.1.exec_crash (by intro q h; cases h) hx,
        hw.2.exec_crash hw.1 (by intro q h; cases h) hx⟩
    | poll t => exact ⟨hw.1.exec_crash (by intro q h; cases h) hx,
        hw.2.exec_crash hw.1 (by intro q h; cases h) hx⟩
    | cell c => exact ⟨hw.1.exec_crash (by intro q h; cases h) hx,
        hw.2.exec_crash hw.1 (by intro q h; cases h) hx⟩
    | yield => exact ⟨hw.1.exec_crash (by intro q h; cases h) hx,
        hw.2.exec_crash hw.1 (by intro q h; cases h) hx⟩
    | task op => exact ⟨hw.1.exec_crash (by intro q h; cases h) hx,
        hw.2.exec_crash hw.1 (by intro q h; cases h) hx⟩
    | weak q o => exact ⟨hw.1.exec_crash (by intro q h; cases h) hx,
        hw.2.exec_crash hw.1 (by intro q h; cases h) hx⟩
    | tls key put => exact ⟨hw.1.exec_crash (by intro q h; cases h) hx,
        hw.2.exec_crash hw.1 (by intro q h; cases h) hx⟩

/-- Every pending request is a read. -/
def OnlyReads (w : World) : Prop := ∀ p ∈ w.pending, ∃ i off len, p.req = .read i off len

/-- While only reads are pending, the disk never changes: at a return and at a crash. -/
theorem stable_disk (id : Nat) (d : Disk) :
    World.Stable (ReadFoot id) fun w => w.disk = d ∧ OnlyReads w := by
  refine World.stable_of_steps
    (fun w w' hd hp _ _ h => ⟨hd.trans h.1, fun q hq => h.2 q (hp ▸ hq)⟩) ?_ ?_
  · intro w i fate h
    cases hp : w.pending[i]? with
    | none =>
      have hw : w.completeAt i fate = w := by simp [World.completeAt, hp]
      rw [hw]
      exact h
    | some p =>
      obtain ⟨hd, hpend⟩ := World.completeAt_disk w i fate p hp
      obtain ⟨j, off, len, hreq⟩ := h.2 p (List.mem_of_getElem? hp)
      refine ⟨?_, fun q hq => h.2 q (List.mem_of_mem_eraseIdx (hpend ▸ hq))⟩
      rw [hd, hreq, complete_read_disk]
      exact h.1
  · intro w r hr h
    obtain ⟨off, len, rfl⟩ := hr
    refine ⟨h.1, fun q hq => ?_⟩
    rcases List.mem_append.mp hq with hq | hq
    · exact h.2 q hq
    · rw [List.mem_singleton.mp hq]
      exact ⟨id, off, len, rfl⟩

section batches

/-- A queued batch of a reader of shape `g` on blob `id`: its handle is the handle of a started
read of its pages, which lie among the stored pages. -/
def BatchOk (g : Geom) (id : Nat) (v : Bytes) (w : World) (x : Inflight) : Prop :=
  ∃ t, x.read = readHandle t ∧
    ReadTicket t id (x.first_page.toNat * g.pps) (x.pages.val.toNat * g.pps) v w ∧
    0 < x.pages.val.toNat ∧ x.first_page.toNat + x.pages.val.toNat ≤ g.full

/-- What a replay keeps in every world it reaches. -/
def Env (S : World → Prop) (g : Geom) (id : Nat) (v : Bytes) (q : List Inflight) (w : World) :
    Prop :=
  S w ∧ w.TicketsOk ∧ Steady id v w ∧ ∀ x ∈ q, BatchOk g id v w x

/-- Every queued batch holds the handle of a started read. -/
theorem Env.reads {S : World → Prop} {g : Geom} {id : Nat} {v : Bytes} {q : List Inflight}
    {w : World} (h : Env S g id v q w) : ∀ x ∈ q, ∃ t, x.read = readHandle t :=
  fun x hx => (h.2.2.2 x hx).imp fun _ ht => ht.1

/-- Every effect of a footprint within `ReadFoot` keeps `Env` for an `S` it keeps, at a
return and at a crash. -/
theorem env_stable_of {F : Eff → Prop} {S : World → Prop} {id : Nat}
    (hF : ∀ e, F e → ReadFoot id e) (hS : World.Stable F S) (g : Geom) (v : Bytes)
    (q : List Inflight) : World.Stable F (Env S g id v q) := by
  constructor
  · rintro e he w r w' ⟨hs, ht, hst, hq⟩ hx
    refine ⟨hS.next e he w r w' hs hx, World.ticketsOk_stable.next e trivial w r w' ht hx,
      (steady_stable id v).next e (readFoot_spares (hF e he)) w r w' hst hx, fun x hxq => ?_⟩
    obtain ⟨t, h1, h2, h3, h4⟩ := hq x hxq
    exact ⟨t, h1, (readTicket_stable t id _ _ v).next e (readFoot_spares (hF e he)) w r w' h2 hx,
      h3, h4⟩
  · rintro e he w w' ⟨hs, ht, hst, hq⟩ hx
    refine ⟨hS.crash e he w w' hs hx, World.ticketsOk_stable.crash e trivial w w' ht hx,
      (steady_stable id v).crash e (readFoot_spares (hF e he)) w w' hst hx, fun x hxq => ?_⟩
    obtain ⟨t, h1, h2, h3, h4⟩ := hq x hxq
    exact ⟨t, h1, (readTicket_stable t id _ _ v).crash e (readFoot_spares (hF e he)) w w' h2 hx,
      h3, h4⟩

/-- Every effect of the footprint keeps `Env`, at a return and at a crash. -/
theorem env_stable {S : World → Prop} {id : Nat} (hS : World.Stable (ReadFoot id) S) (g : Geom)
    (v : Bytes) (q : List Inflight) : World.Stable (ReadFoot id) (Env S g id v q) :=
  env_stable_of (fun _ h => h) hS g v q

/-- A smaller queue needs less. -/
theorem Env.mono {S : World → Prop} {g : Geom} {id : Nat} {v : Bytes} {q q' : List Inflight}
    {w : World} (h : Env S g id v q w) (hsub : ∀ x ∈ q', x ∈ q) : Env S g id v q' w :=
  ⟨h.1, h.2.1, h.2.2.1, fun x hx => h.2.2.2 x (hsub x hx)⟩

/-- `Env` is satisfiable: it holds in an idle world for a blob that an open of the run holds,
with the bytes the blob shows and an empty queue. -/
theorem env_of_idle {S : World → Prop} {g : Geom} {id : Nat} {w : World} (hs : S w)
    (hp : w.pending = []) (hd : w.done = []) (hu : w.disk.unfinishedEmpty) {f : File}
    (hf : w.disk.files[id]? = some f) (hl : f.lease = .held) : Env S g id f.visible [] w :=
  ⟨hs, World.ticketsOk_of_idle hp hd, Steady.of_idle hu hf hl hp, fun _ h => nomatch h⟩

/-- The start of one read is within the footprint. -/
theorem within_start_one (b : Blob) (off : U64) (len : Usize)
    (opts : commonware_runtime.ReadOptions) :
    (do
      let fut ← commonware_runtime.Blob.start_read_many b #[(off, len)] opts
      Future.await fut).Within (StartFoot b.id) := by
  rw [blob_start_read_one_await]
  exact (M.within_issue ⟨⟨_, _, rfl⟩, fun _ h => nomatch h⟩).bind fun _ => M.within_pure _

/-- The await of a read handle is within the footprint: ticket reads, then the buffer effects
that make the buffer of the reply. -/
theorem within_await_read (t id : Nat) :
    (commonware_runtime.utils.handle.Handle.await (readHandle t)).Within (ReadFoot id) :=
  (readHandle_within t).mono fun e h => h.elim readFoot_of_ticketRead (bufEff_readFoot e)

/--
Starting one read, as `start_batch` does it (start, box, await): it never dies. The handle is
the handle of a ticket whose invariant holds from here on, and `Env` is kept.
-/
theorem wp_start_one {α : Type} {S : World → Prop} {g : Geom} {v : Bytes} {q : List Inflight}
    (b : Blob) (hS : World.Stable (StartFoot b.id) S) (off : U64) (len : Usize)
    (opts : commonware_runtime.ReadOptions) {w : World} (henv : Env S g b.id v q w)
    (k : commonware_runtime.utils.handle.Handle ReadBufs → M α) (Q : Post α)
    (hk : ∀ t w', Env S g b.id v q w' → ReadTicket t b.id off.toNat len.val.toNat v w' →
      wp (k (readHandle t)) Q w') :
    wp (do
      let fut ← commonware_runtime.Blob.start_read_many b #[(off, len)] opts
      let boxed ← futures_util.future.future.FutureExt.boxed fut
      let h ← Future.await boxed
      k h) Q w := by
  have heq : (do
      let fut ← commonware_runtime.Blob.start_read_many b #[(off, len)] opts
      let boxed ← futures_util.future.future.FutureExt.boxed fut
      let h ← Future.await boxed
      k h) = (do
        let fut ← commonware_runtime.Blob.start_read_many b #[(off, len)] opts
        Future.await fut) >>= k := by
    simp only [bind_assoc]
    rfl
  rw [heq, wp_bind]
  refine wp_mono (wp_and_within (env_stable_of (fun _ h => h.1) hS g v q)
    (within_start_one b off len opts) henv
    (wp_blob_start_read_one b off len opts henv.2.1 henv.2.2.1)) ?_ False.elim
    (fun _ h => False.elim h.1) False.elim
  rintro h w' ⟨⟨t, rfl, hticket, -⟩, henv'⟩
  exact hk t w' henv' hticket

end batches


section wait

/-- What the wait for a batch returns, from world `w` to `w'` with the handles `hs` held
throughout: one new buffer that shows the bytes of its pages as the blob shows them, valid with
`hs`, or a read error of that range. `hs` keep their cells and their bytes. -/
def BatchResult (g : Geom) (v : Bytes) (x : Inflight) (hs : List Buf.Handle) (w w' : World)
    (res : RRes commonware_runtime.iobuf.bufs.IoBufsMut) : Prop :=
  Buf.Keeps (Buf.foot w hs) w w' ∧ Buf.Unmoved hs w w' ∧
    ((∃ bufs, res = .Ok bufs ∧ Buf.Bufs w' (.muts bufs :: hs) ∧
        Buf.view w' (.muts bufs) = some (v.extract (x.first_page.toNat * g.pps)
          (x.first_page.toNat * g.pps + x.pages.val.toNat * g.pps)) ∧
        x.first_page.toNat * g.pps + x.pages.val.toNat * g.pps ≤ v.size ∧
        x.pages.val.toNat * g.pps < 2 ^ 63) ∨
      ∃ e0, res = .Err (ofModel e0) ∧ Buf.Bufs w' hs ∧
        ReadError (x.first_page.toNat * g.pps) (x.pages.val.toNat * g.pps) v e0)

/--
`Inflight::wait` ("Wait for the batch's bytes") on a queued batch, in every world: it returns
the bytes of the batch in a new buffer, or a read error, or the process dies at the wait.
Premises: `Env`, the batch is queued, the handles `hs` held are valid. Outcomes: ok with
`BatchResult`, a crash at the wait. It never panics and never hangs, and `Env` is kept in
every case.
-/
theorem wp_inflight_wait {S : World → Prop} {g : Geom} {id : Nat} {v : Bytes}
    {q : List Inflight} {hs : List Buf.Handle} (hS : World.Stable (ReadFoot id) S) (x : Inflight)
    {w : World} (henv : Env S g id v q w) (hx : BatchOk g id v w x) (hb : Buf.Bufs w hs) :
    wp (Inflight.wait.closure_0 x)
      { ok := fun res w' => Env S g id v q w' ∧ BatchResult g v x hs w w' res,
        crash := fun w' => Env S g id v q w' } w := by
  obtain ⟨t, hread, hticket, hpos, hle⟩ := hx
  unfold Inflight.wait.closure_0
  simp only [M.onDrops_pure_bind, wp_onDrops, wp_withDrops_bind, M.onDrop_pure_bind, wp_onDrop,
    hread, pure_bind]
  rw [wp_bind]
  refine wp_mono (wp_and_within (env_stable hS g v q) (within_await_read t id) henv
    (wp_handle_await_read_spec hticket hb)) ?_ False.elim (fun _ h => h.2) False.elim
  rintro res w' ⟨⟨-, r0, -, hres, hout⟩, henv'⟩
  have hk := hout.1
  have hu := hout.2.1
  cases r0 with
  | Ok bytes =>
    have hlt := ReadResult.size_lt hres
    obtain ⟨hbv, hin⟩ := hres
    have hin' : x.first_page.toNat * g.pps + x.pages.val.toNat * g.pps ≤ v.size := by
      rcases hin with h | h
      · exact h
      · have := Nat.mul_pos hpos (show 0 < g.pps from Nat.succ_pos _)
        omega
    obtain ⟨y, rfl, hb', hv⟩ := hout.one
    have hback : (#[y] : Array commonware_runtime.iobuf.bufs.IoBufsMut).back? = some y := rfl
    -- The vector is empty after the pop: its drop drops no element.
    have hdrop : core.mem.drop_glue (#[y] : Array commonware_runtime.iobuf.bufs.IoBufsMut).pop =
        pure () := rfl
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
      alloc.vec.Vec.pop, core.option.Option.ok_or_eq, hback, handle_drop_readHandle, hdrop,
      M.unwinding_pure, wp_pure]
    have h63 : x.pages.val.toNat * g.pps < 2 ^ 63 := by
      rw [hbv, Array.size_extract] at hlt
      omega
    refine ⟨henv', hk, hu, Or.inl ⟨y, rfl, hb', ?_, hin', h63⟩⟩
    rw [hv, hbv]
  | Err e0 =>
    obtain ⟨-, -, rfl, hb'⟩ := hout
    simp only [Post.bind_ok, core.ops.try_trait.Try.branch, pure_bind,
      core.ops.try_trait.FromResidual.from_residual, from_self, handle_drop_readHandle,
      M.unwinding_pure, wp_pure]
    exact ⟨henv', hk, hu, Or.inr ⟨e0, rfl, hb', hres⟩⟩

end wait


section start


/--
`PageReader::start_batch` for a page at or below the stored pages: "Start a read of up to
`batch_pages` consecutive physical pages from `first_page`, or `None` when no stored page
remains there." It never fails, never dies and never panics. With a page left it issues one
read of `min(remaining pages, batch_pages)` whole pages and returns its handle.
-/
theorem wp_start_batch {S : World → Prop} {img : Img} {g : Geom} {v : Bytes} {q : List Inflight}
    (rd : PageReader Blob) (hS : World.Stable (StartFoot rd.blob.val.id) S)
    (hrd : ReaderOk img g rd)
    (fp : U64) (hfp : fp.toNat ≤ g.full) {w : World} (henv : Env S g rd.blob.val.id v q w) :
    wp (PageReader.start_batch.closure_0 rd fp)
      { ok := fun res w' => Env S g rd.blob.val.id v q w' ∧
          ((g.full ≤ fp.toNat ∧ res = .Ok none) ∨
            (fp.toNat < g.full ∧ ∃ x, res = .Ok (some x) ∧ x.first_page = fp ∧
              x.pages.val.toNat = min (g.full - fp.toNat) rd.batch_pages.val.toNat ∧
              BatchOk g rd.blob.val.id v w' x)) } w := by
  unfold PageReader.start_batch.closure_0
  have hpend := hrd.pend
  have hpps := hrd.pps_eq
  have hpbs := hrd.pbs_eq
  have hpbslt := rd.physical_blob_size.toNat_lt
  have hmul : fp.toNat * (g.ps + 12) ≤ g.full * (g.ps + 12) := Nat.mul_le_mul_right _ hfp
  have hlt : fp.toNat * rd.physical_page_size.val.toNat < 2 ^ 64 := by rw [hpps]; omega
  have estart : (fp * rd.physical_page_size.val).toNat = fp.toNat * (g.ps + 12) := by
    rw [u64_mul_val hlt, toNat_toUInt64 hlt, hpps]
  simp only [M.onDrops_pure_bind, wp_onDrops, wp_withDrops_bind, M.onDrop_pure_bind, wp_onDrop,
    widen_usize_u64, pure_bind,
    core.num.U64.checked_mul, hlt, ite_true, core.option.Option.ok_or_eq,
    core.ops.try_trait.Try.branch, u64_ge_eq, estart, hpend, hpbs]
  by_cases hge : g.full ≤ fp.toNat
  · have hle : g.full * (g.ps + 12) ≤ fp.toNat * (g.ps + 12) := Nat.mul_le_mul_right _ hge
    simp only [hle, decide_true, ite_true, wp_pure]
    exact ⟨henv, Or.inl ⟨hge, trivial⟩⟩
  · have hlt' : fp.toNat < g.full := by omega
    have hnle : ¬ (g.full * (g.ps + 12) ≤ fp.toNat * (g.ps + 12)) := by
      intro hle
      have := Nat.le_of_mul_le_mul_right hle (Nat.succ_pos _)
      omega
    have hsubmul : g.full * (g.ps + 12) - fp.toNat * (g.ps + 12) =
        (g.full - fp.toNat) * (g.ps + 12) := (Nat.sub_mul _ _ _).symm
    simp only [hnle, decide_false, Bool.false_eq_true, ite_false]
    rw [u64_sub_eq (by rw [estart, hpbs]; exact hmul), estart, hpbs, hsubmul]
    have ediff : ((g.full - fp.toNat) * (g.ps + 12)).toUInt64.toNat =
        (g.full - fp.toNat) * (g.ps + 12) := toNat_toUInt64 (by rw [← hsubmul]; omega)
    simp only [pure_bind, u64_beq_eq, u64_zero_n, hpps, show ¬ (g.ps + 12 = 0) by omega,
      decide_false, Bool.not_false, massert_true]
    rw [u64_div_eq (by rw [hpps]; omega), ediff, hpps, Nat.mul_div_cancel _ (Nat.succ_pos _)]
    have ecnt : (g.full - fp.toNat).toUInt64.toNat = g.full - fp.toNat :=
      toNat_toUInt64 (by
        have := Nat.le_mul_of_pos_right g.full (show 0 < g.ps + 12 from Nat.succ_pos _)
        omega)
    simp only [pure_bind, u64_min_eq, ecnt, u64_toUsize]
    have hbatch := hrd.batch
    have hbl := usize_lt rd.batch_pages
    have hm0 : 0 < min (g.full - fp.toNat) rd.batch_pages.val.toNat := by omega
    have hmle : min (g.full - fp.toNat) rd.batch_pages.val.toNat ≤ g.full - fp.toNat :=
      Nat.min_le_left _ _
    have hmmul : min (g.full - fp.toNat) rd.batch_pages.val.toNat * (g.ps + 12) ≤
        (g.full - fp.toNat) * (g.ps + 12) := Nat.mul_le_mul_right _ hmle
    have em : (⟨(min (g.full - fp.toNat) rd.batch_pages.val.toNat).toUInt64⟩ : Usize).val.toNat =
        min (g.full - fp.toNat) rd.batch_pages.val.toNat := toNat_toUInt64 (by omega)
    rw [usize_mul_eq (by rw [em, hpps]; omega), em, hpps]
    simp only [pure_bind, ArcBlob.start_read_many_eq]
    have elen : (usz (min (g.full - fp.toNat) rd.batch_pages.val.toNat * (g.ps + 12))).val.toNat =
        min (g.full - fp.toNat) rd.batch_pages.val.toNat * (g.ps + 12) := usz_n (by omega)
    refine wp_start_one rd.blob.val hS _ _ _ henv _ _ ?_
    intro t w' henv' hticket
    rw [wp_pure]
    rw [estart, elen] at hticket
    refine ⟨henv', Or.inr ⟨hlt', _, rfl, rfl, em, t, rfl, ?_, ?_, ?_⟩⟩
    · dsimp only
      rw [em]
      exact hticket
    · dsimp only
      rw [em]
      exact hm0
    · dsimp only
      rw [em]
      omega

end start

end Commonware.Proofs.PagedRead
