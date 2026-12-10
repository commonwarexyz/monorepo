import Commonware.Glue.StorageBlob
import Commonware.Glue.SyncHandle
import Commonware.Glue.Drop
import Commonware.Glue.ReadLaws
import Commonware.Runtime.ReadManyLaws
import Commonware.Std.BufferLawsAlways

/-!
# The extracted read handle is a batch of read tickets

Extracted code calls `Blob::start_read_many`, awaits the future it returns, keeps the `Handle`
in a queue, and later awaits the handle or drops it. This file carries that to the model, in
every world, with other reads of the same blob pending in between.

```text
 extracted                                        model
 fut <- Blob.start_read_many b #[(off, len)] o    t <- issue (read b.id off len)
 h <- await fut                                   h = readHandle t, the handle of ticket t
 ... other batches, other work ...                ... the same work ...
 r <- Handle.await h                              r0 <- awaitBytes t,  r <- readOne r0
 drop h                                           nothing: the read stays pending
```

`readOne r0` makes the buffer of the reply in memory (`Buf.readOut`). What extracted code
holds afterwards is `ReadsOut`: one new buffer per range that shows the bytes of its range,
valid with the handles held before, which keep their cells and their bytes.

- `blob_start_read_one_await`, `blob_start_read_many_await`, `handle_await_read`: equations of
  computations with no hypothesis on the world. `storageBlob_start_read_many_world`: the
  transport lemma at the spelling `Storage.Blob Storage`.
- `wp_readsRes`, `wp_readsRes_poll`: the conversion of a reply, run by an await or a poll.
- `wp_blob_start_read_one`, `wp_handle_await_read`, `wp_handle_await_read_spec`,
  `wp_handle_poll_read`: the rules for one range, on top of `ReadTicket` and `Steady` of
  `Runtime/ReadTicketLaws.lean`. They hold with any requests pending that are no write, resize
  or close of the blob.
- `wp_blob_start_read_many`, `wp_handle_await_reads`: the list form.
- `blob_start_read_many_then_drop`, `wp_drop_glue_readHandle`, `handle_drop_readHandle`: a
  dropped handle changes nothing and leaves its reads pending. Its reply is never made into
  buffers (see "Dropping a read handle" below). `blob_start_sync_then_drop`,
  `wp_drop_syncHandle`: a dropped sync handle changes nothing and the sync stays pending.
- `blob_start_read_one_then_await`, `blob_start_read_one_quiet`: one range awaited at once is
  `Blob.read_at`, and on an idle world with a failure-free oracle it returns the bytes.
-/

namespace Commonware.Glue

open Commonware Commonware.Runtime

/-- What a read handle resolves to: the buffers of its batch. -/
abbrev ReadBufs := Array commonware_runtime.iobuf.bufs.IoBufsMut

/-- What extracted code receives for the reply of one ticket: the reply as that of a batch of
one range, in memory. -/
def readOne (r : Res Bytes) : M (RRes ReadBufs) := readsRes (oneReply r)

/--
What extracted code holds after the reply `r0` of a batch was converted to `r`, from world
`w` to `w'`, with the handles `hs` held throughout. For bytes: one new buffer per range, in
range order, each showing the bytes of its range, valid together with `hs`. For an error: the
error converted, and `hs` still valid. Either way `hs` keep their cells and their bytes.
-/
def ReadsOut (hs : List Buf.Handle) (w w' : World) (r0 : Res (List Bytes)) (r : RRes ReadBufs) :
    Prop :=
  Buf.Keeps (Buf.foot w hs) w w' ∧ Buf.Unmoved hs w w' ∧
    match r0 with
    | .Ok bs => ∃ ys : List commonware_runtime.iobuf.bufs.IoBufsMut, r = .Ok ys.toArray ∧
        Buf.Bufs w' (ys.map .muts ++ hs) ∧ ys.map (fun y => Buf.view w' (.muts y)) = bs.map some
    | .Err e => r = .Err (ofModel e) ∧ Buf.Bufs w' hs

/-! ## Footprints -/

/-- An effect that is no cell operation. -/
def NoCell (e : Eff) : Prop := ∀ c, e ≠ .cell c

theorem noCell_of_ticketRead {e : Eff} (h : e.TicketRead) : NoCell e := by
  intro c hc
  subst hc
  exact h

/-- The cells are kept by every effect that is no cell operation, at a return and at a crash. -/
theorem cells_stable (cs : List CellSlot) : World.Stable NoCell fun w => w.cells = cs :=
  ⟨fun _ he _ _ _ hw hx => (World.exec_cells he hx).trans hw,
    fun _ _ _ _ hw hx => (World.exec_crash_cells hx).trans hw⟩

/-- Handles valid in `w` stay valid and show the same bytes in a world with the same cells. -/
theorem bufs_of_cells {w w' : World} {hs : List Buf.Handle} (hb : Buf.Bufs w hs)
    (hc : w'.cells = w.cells) : Buf.Bufs w' hs ∧ Buf.Unmoved hs w w' :=
  Buf.frame hb (Buf.keeps_of_cells hc)

/-- Every buffer effect spares every blob: it issues nothing. -/
theorem bufEff_spares {id : Nat} : ∀ e, Buf.BufEff e → Eff.Spares id e
  | .cell _, _ => trivial
  | .draw, _ => trivial

/-- The conversion of a reply performs buffer effects only. -/
theorem readsRes_within (r0 : Res (List Bytes)) : (readsRes r0).Within Buf.BufEff := by
  cases r0 with
  | Err e => exact M.within_pure _
  | Ok bs =>
    refine M.Within.bind ?_ fun _ => M.within_pure _
    induction bs with
    | nil => exact M.within_pure _
    | cons a l ih =>
      rw [List.mapM_cons]
      exact (Buf.readOut_within _ _).bind fun _ => ih.bind fun _ => M.within_pure _

/-- A read handle is made of ticket reads and of the buffer effects that make its buffers. -/
theorem readHandle_within (t : Nat) :
    (readHandle t).fut.Within fun e => e.TicketRead ∨ Buf.BufEff e := by
  show (awaitBytes t >>= fun r => readsRes (oneReply r)).Within _
  exact ((M.ticketOnly_awaitBytes t).mono fun _ h => .inl h).bind fun r =>
    (readsRes_within (oneReply r)).mono fun _ h => .inr h

theorem readsHandle_within (k : Nat) (ts : List Nat) :
    (readsHandle k ts).fut.Within fun e => e.TicketRead ∨ Buf.BufEff e := by
  show (readsFut k ts >>= fun r => readsRes r).Within _
  exact ((ticketOnly_readsFut k ts).mono fun _ h => .inl h).bind fun r =>
    (readsRes_within r).mono fun _ h => .inr h

/-! ## The conversion of a reply -/

section conv

variable {w : World} {hs : List Buf.Handle}

/-- The buffers of a list of replies, made one after the other. Premises: the handles `hs`
are valid, each reply is shorter than 2^63 bytes. Outcomes: ok as stated only. -/
theorem wp_mapM_readOut (bs : List Bytes) (hb : Buf.Bufs w hs)
    (hsz : ∀ b ∈ bs, b.size < 2 ^ 63) :
    wp (bs.mapM fun bytes => Buf.readOut bytes (readCapacity bytes))
      { ok := fun ys w' => Buf.Bufs w' (ys.map .muts ++ hs) ∧
          ys.map (fun y => Buf.view w' (.muts y)) = bs.map some ∧
          Buf.Keeps (Buf.foot w hs) w w' ∧ Buf.Unmoved hs w w' } w := by
  induction bs generalizing w hs with
  | nil =>
    rw [List.mapM_nil, wp_pure]
    exact ⟨hb, rfl, Buf.keeps_refl _ _, fun _ _ => rfl⟩
  | cons a l ih =>
    rw [List.mapM_cons, wp_bind]
    refine wp_mono (Buf.readOut_spec a (readCapacity a) hb (hsz a (List.mem_cons_self ..))) ?_
      id (fun _ h => h) id
    rintro y w1 ⟨hb1, hv1, -, hk1, hu1⟩
    rw [Post.bind_ok, wp_bind]
    refine wp_mono (ih hb1 fun b hb => hsz b (List.mem_cons_of_mem _ hb)) ?_ id (fun _ h => h) id
    rintro ys w2 ⟨hb2, hv2, hk2, hu2⟩
    rw [Post.bind_ok, wp_pure]
    refine ⟨?_, ?_, Buf.keeps_trans_foot hk1 (Buf.keeps_tail hk2), fun x hx => ?_⟩
    · show Buf.Bufs w2 (.muts y :: (ys.map .muts ++ hs))
      exact Buf.perm hb2 List.perm_middle
    · rw [List.map_cons, List.map_cons, hv2, hu2 _ (List.mem_cons_self ..), hv1]
    · exact (hu2 x (List.mem_cons_of_mem _ hx)).trans (hu1 x hx)

/--
The conversion of a reply `r0`: `ReadsOut`. Premises: the handles `hs` are valid, the bytes
of an Ok reply are each shorter than 2^63 (`ReadsResult.size_lt`, `ReadResult.size_lt`).
Outcomes: ok as stated, never a panic, a crash or divergence.
-/
theorem wp_readsRes (r0 : Res (List Bytes)) (hb : Buf.Bufs w hs)
    (hsz : ∀ bs, r0 = .Ok bs → ∀ b ∈ bs, b.size < 2 ^ 63) :
    wp (readsRes r0) { ok := fun r w' => ReadsOut hs w w' r0 r } w := by
  cases r0 with
  | Err e =>
    simp only [readsRes, wp_pure]
    exact ⟨Buf.keeps_refl _ _, fun _ _ => rfl, rfl, hb⟩
  | Ok bs =>
    simp only [readsRes]
    rw [wp_bind]
    refine wp_mono (wp_mapM_readOut bs hb (hsz bs rfl)) ?_ id (fun _ h => h) id
    rintro ys w' ⟨hb', hv, hk, hu⟩
    rw [Post.bind_ok, wp_pure]
    exact ⟨hk, hu, ys, rfl, hb', hv⟩

/-- A poll of the buffers of a list of replies makes them all, then goes on in `g`. -/
theorem wp_poll_mapM_readOut_bind {β : Type} (bs : List Bytes)
    (g : List commonware_runtime.iobuf.bufs.IoBufsMut → Future β)
    {Q : Post (Option β × Future β)}
    (h : wp (bs.mapM fun bytes => Buf.readOut bytes (readCapacity bytes))
      { ok := fun ys w' => wp (Future.poll (g ys)) Q w', panic := Q.panic, crash := Q.crash,
        div := Q.div } w) :
    wp (Future.poll ((bs.mapM fun bytes => Buf.readOut bytes (readCapacity bytes)) >>= g))
      Q w := by
  induction bs generalizing g w with
  | nil =>
    rw [List.mapM_nil, wp_pure] at h
    rw [List.mapM_nil, pure_bind]
    exact h
  | cons a l ih =>
    rw [List.mapM_cons, wp_bind] at h
    rw [List.mapM_cons, bind_assoc]
    refine Buf.readOut_poll_bind (wp_mono h ?_ id (fun _ h => h) id)
    intro y w1 hy
    rw [Post.bind_ok, wp_bind] at hy
    simp only [bind_assoc, pure_bind]
    refine ih (fun ys => g (y :: ys)) (wp_mono hy ?_ id (fun _ h => h) id)
    intro ys w2 hys
    rw [Post.bind_ok, wp_pure] at hys
    exact hys

/--
A poll of the conversion of a reply runs it to its end and is ready with its result.
Premise: the conversion meets, at each outcome, what `Q` asks of a ready poll. Outcomes:
those of the conversion.
-/
theorem wp_readsRes_poll {r0 : Res (List Bytes)}
    {Q : Post (Option (RRes ReadBufs) × Future (RRes ReadBufs))}
    (h : wp (readsRes r0)
      { ok := fun r w' => Q.ok (some r, M.unreachable) w', panic := Q.panic, crash := Q.crash,
        div := Q.div } w) :
    wp (Future.poll (readsRes r0)) Q w := by
  cases r0 with
  | Err e =>
    simp only [readsRes, wp_pure, wp_poll_pure] at h ⊢
    exact h
  | Ok bs =>
    simp only [readsRes] at h ⊢
    refine wp_poll_mapM_readOut_bind bs _ ?_
    rw [wp_bind] at h
    refine wp_mono h ?_ id (fun _ h => h) id
    intro ys w' hy
    rw [Post.bind_ok, wp_pure] at hy
    dsimp only
    rw [wp_poll_pure]
    exact hy

end conv

/-- `ReadsOut` from a world with the same cells as `w`: what a wait or a poll in between
changes is no cell. -/
theorem ReadsOut.of_cells {hs : List Buf.Handle} {w w1 w' : World} {r0 : Res (List Bytes)}
    {r : RRes ReadBufs} (hb : Buf.Bufs w hs) (hc : w1.cells = w.cells)
    (h : ReadsOut hs w1 w' r0 r) : ReadsOut hs w w' r0 r := by
  obtain ⟨hk, hu, hr⟩ := h
  exact ⟨Buf.keeps_trans_foot (Buf.keeps_of_cells hc) hk,
    fun x hx => (hu x hx).trans ((bufs_of_cells hb hc).2 x hx), hr⟩

/-- The reply of one ticket with bytes: one new buffer that shows them. -/
theorem ReadsOut.one {hs : List Buf.Handle} {w w' : World} {bytes : Bytes} {r : RRes ReadBufs}
    (h : ReadsOut hs w w' (oneReply (.Ok bytes)) r) :
    ∃ y, r = .Ok #[y] ∧ Buf.Bufs w' (.muts y :: hs) ∧ Buf.view w' (.muts y) = some bytes := by
  obtain ⟨-, -, ys, rfl, hb, hv⟩ := h
  rcases ys with _ | ⟨y, _ | ⟨z, t⟩⟩
  · simp at hv
  · simp only [List.map_cons, List.map_nil, List.cons.injEq, and_true] at hv
    exact ⟨y, rfl, hb, hv⟩
  · simp at hv

/-! ## Transport -/

@[simp, wp_simps] theorem storageBlob_start_read_many_world (b : Blob)
    (ranges : Array (U64 × Usize)) (options : commonware_runtime.ReadOptions) :
    commonware_runtime.Blob.start_read_many (Self := StorageBlob) b ranges options =
      pure (startReadManyAtFut b ranges) := rfl

/-- The handle of a batch of one range is the handle of its ticket, for every start position. -/
theorem readsHandle_single (k t : Nat) : readsHandle k [t] = readHandle t := by
  unfold readsHandle readHandle readsHandleFut
  rw [readsFut_single, bind_assoc]
  congr 1
  refine bind_congr fun r => ?_
  cases r <;> simp only [pure_bind, oneReply]

/-- The future of `Blob::start_read_many` for ranges that share one buffer: issue the reads,
return the handle of their tickets. -/
theorem startReadManyAtFut_eq (b : Blob) (ranges : Array (U64 × Usize))
    (hf : batchFits (rangesOf ranges) = true) :
    startReadManyAtFut b ranges = (do
      let x ← b.startReadTickets (rangesOf ranges)
      pure (readsHandle x.2 x.1)) := by
  simp only [startReadManyAtFut, Blob.start_read_many_fits b hf, Blob.startReads, bind_assoc,
    pure_bind, readsHandle]

/-- The future of `Blob::start_read_many` for one range: one issue and the handle of its ticket. -/
theorem startReadManyAtFut_single (b : Blob) (off : U64) (len : Usize) :
    startReadManyAtFut b #[(off, len)] = (do
      let t ← M.issue (.read b.id off.toNat len.val.toNat)
      pure (readHandle t)) := by
  have hr : rangesOf #[(off, len)] = [(off.toNat, len.val.toNat)] := rfl
  unfold startReadManyAtFut
  rw [hr, Blob.start_read_many_single, bind_assoc]
  refine bind_congr fun t => ?_
  rw [pure_bind, ← readsHandle_single 0 t]
  rfl

/--
The extracted call of `Blob::start_read_many` and the await of its future, in every world: the
issues of its reads and the handle of their tickets, for ranges that share one buffer. The read
options have no effect.
-/
theorem blob_start_read_many_await (b : Blob) (ranges : Array (U64 × Usize))
    (options : commonware_runtime.ReadOptions) (hf : batchFits (rangesOf ranges) = true) :
    (do
      let fut ← commonware_runtime.Blob.start_read_many b ranges options
      Future.await fut) = (do
      let x ← b.startReadTickets (rangesOf ranges)
      pure (readsHandle x.2 x.1)) := by
  rw [blob_start_read_many_world, pure_bind]
  exact startReadManyAtFut_eq b ranges hf

/-- The extracted call for one range and the await of its future: one issue of a read. -/
theorem blob_start_read_one_await (b : Blob) (off : U64) (len : Usize)
    (options : commonware_runtime.ReadOptions) :
    (do
      let fut ← commonware_runtime.Blob.start_read_many b #[(off, len)] options
      Future.await fut) = (do
      let t ← M.issue (.read b.id off.toNat len.val.toNat)
      pure (readHandle t)) := by
  rw [blob_start_read_many_world, pure_bind]
  exact startReadManyAtFut_single b off len

/-- The extracted await of a one-range read handle, in every world: the await of its ticket,
then its reply in memory. -/
theorem handle_await_read (t : Nat) :
    commonware_runtime.utils.handle.Handle.await (readHandle t) = (do
      let r ← awaitBytes t
      readOne r) := rfl

/-- The extracted await of the read handle of a batch: the await of the model handle future,
then its reply in memory. -/
theorem handle_await_reads (k : Nat) (ts : List Nat) :
    commonware_runtime.utils.handle.Handle.await (readsHandle k ts) = (do
      let r ← readsFut k ts
      readsRes r) := rfl

/--
The extracted call for one range, the await of its future and the await of the handle with
nothing in between: `Blob.read_at`, then its reply in memory as a vector of one buffer.
-/
theorem blob_start_read_one_then_await (b : Blob) (off : U64) (len : Usize)
    (options : commonware_runtime.ReadOptions) :
    (do
      let fut ← commonware_runtime.Blob.start_read_many b #[(off, len)] options
      let h ← Future.await fut
      commonware_runtime.utils.handle.Handle.await h) = (do
      let r ← b.read_at off.toNat len.val.toNat
      readOne r) := by
  rw [← bind_assoc, blob_start_read_one_await, bind_assoc]
  unfold Blob.read_at
  rw [bind_assoc]
  refine bind_congr fun t => ?_
  rw [pure_bind]
  rfl

/-! ## One range: rules for every world a run can reach -/

section one

variable {w : World} {t bid off len : Nat} {v0 : Bytes} {hs : List Buf.Handle}

/-- The bytes of a one-range reply are fewer than 2^63. Premise: the read's reply is a
`ReadResult`. -/
theorem oneReply_size_lt {r0 : Res Bytes} (hres : ReadResult off len v0 r0) :
    ∀ bs, oneReply r0 = .Ok bs → ∀ b ∈ bs, b.size < 2 ^ 63 := by
  intro bs hbs b hb
  cases r0 with
  | Ok bytes =>
    injection hbs with hbs
    subst hbs
    rw [List.mem_singleton.mp hb]
    exact hres.size_lt
  | Err e => cases hbs

/-- What an Ok result of a one-range handle is: one buffer that shows the range of `v0`. -/
theorem readOne_eq_ok {w0 w' : World} {r0 : Res Bytes} {bufs : ReadBufs}
    (hres : ReadResult off len v0 r0) (h : ReadsOut hs w0 w' (oneReply r0) (.Ok bufs)) :
    ∃ y, bufs = #[y] ∧ Buf.Bufs w' (.muts y :: hs) ∧
      Buf.view w' (.muts y) = some (v0.extract off (off + len)) ∧
      (off + len ≤ v0.size ∨ len = 0) := by
  cases r0 with
  | Ok bytes =>
    obtain ⟨y, hy, hb, hv⟩ := h.one
    injection hy with hy
    rw [hres.1] at hv
    exact ⟨y, hy, hb, hv, hres.2.1⟩
  | Err e =>
    obtain ⟨-, -, hr, -⟩ := h
    cases hr

/-- What an error of a one-range handle is: a read error of the range, converted. -/
theorem readOne_eq_err {w0 w' : World} {r0 : Res Bytes} {e : commonware_runtime.Error}
    (hres : ReadResult off len v0 r0) (h : ReadsOut hs w0 w' (oneReply r0) (.Err e)) :
    ∃ e0, e = ofModel e0 ∧ ReadError off len v0 e0 := by
  cases r0 with
  | Ok bytes =>
    obtain ⟨-, -, ys, hr, -⟩ := h
    cases hr
  | Err e0 =>
    obtain ⟨-, -, hr, -⟩ := h
    injection hr with hr
    exact ⟨e0, hr, hres⟩

/--
The extracted `Blob::start_read_many` for one range on a steady blob, whatever else is
pending. It returns the handle of a ticket whose invariant holds from here on, and the blob
is still steady and shows the same bytes. The call never dies, never panics and never hangs.
-/
theorem wp_blob_start_read_one (b : Blob) (off : U64) (len : Usize)
    (options : commonware_runtime.ReadOptions) (ht : w.TicketsOk) (hs : Steady b.id v0 w) :
    wp (do
        let fut ← commonware_runtime.Blob.start_read_many b #[(off, len)] options
        Future.await fut)
      { ok := fun h w' => ∃ t, h = readHandle t ∧
          ReadTicket t b.id off.toNat len.val.toNat v0 w' ∧ Steady b.id v0 w' } w := by
  rw [blob_start_read_one_await, wp_bind]
  show wp (M.lift (.op (.issue (.read b.id off.toNat len.val.toNat)) .ret)) _ w
  rw [wp_op]
  cases hx : w.exec (.issue (.read b.id off.toNat len.val.toNat)) with
  | next t w1 =>
    obtain ⟨hticket, hs1⟩ := ReadTicket.of_issue ht hs hx
    simp only [Post.bind_ok, wp_pure]
    exact ⟨t, rfl, hticket, hs1⟩
  | crash w1 => exact absurd hx (exec_issue_ne_crash w w1 _)
  | hang => simp [World.exec] at hx

/--
Liveness under the failure-free premise. On an idle world whose oracle answers 0 from here
on, a batch of one range that is in bounds and does not overflow, awaited right away, returns
one new buffer that shows the bytes of the range, valid with the handles `hs` held before:
nothing fails, nothing is reordered, and the process does not die.
-/
theorem blob_start_read_one_quiet (b : Blob) (off : U64) (len : Usize)
    (options : commonware_runtime.ReadOptions) (hi : w.pending = []) (hf : w.Fresh)
    (hq : w.Quiet) {f : File} (hh : w.disk.handle? b.id = some f)
    (hin : off.toNat + len.val.toNat ≤ f.visible.size)
    (ho : ¬(u64Max < off.toNat + dataOffset + len.val.toNat ∨ bufMax < len.val.toNat))
    (hb : Buf.Bufs w hs) :
    wp (do
        let fut ← commonware_runtime.Blob.start_read_many b #[(off, len)] options
        let h ← Future.await fut
        commonware_runtime.utils.handle.Handle.await h)
      { ok := fun r w' => ∃ y, r = .Ok #[y] ∧ Buf.Bufs w' (.muts y :: hs) ∧
          Buf.view w' (.muts y) =
            some (f.visible.extract off.toNat (off.toNat + len.val.toNat)) } w := by
  have h0 : w.tape w.pos = 0 := by simpa using hq 0
  have hread : wp (b.read_at off.toNat len.val.toNat)
      { ok := fun r _ => r = .Ok (f.visible.extract off.toNat (off.toNat + len.val.toNat)) }
      w := by
    rw [wp_read_at hi hf (by rw [hh]; exact fun h => nomatch h)]
    simp only [h0, Nat.zero_ne_one, ↓reduceIte]
    intro r hr
    cases r with
    | Ok data =>
      obtain ⟨hd, -⟩ := completion_read_ok hh hr
      rw [hd]
    | Err e =>
      rcases completion_read_err hh hr with ⟨c, hc, -⟩ | ⟨-, hov⟩ | ⟨-, hs⟩
      · simp [World.fateOf, h0] at hc
      · exact absurd hov ho
      · omega
  have hro : (b.read_at off.toNat len.val.toNat).Within NoCell := by
    unfold Blob.read_at
    exact (M.within_issue fun c h => nomatch h).bind fun t =>
      (M.ticketOnly_awaitBytes t).mono fun _ => noCell_of_ticketRead
  rw [blob_start_read_one_then_await, wp_bind]
  refine wp_mono (wp_and_within (cells_stable w.cells) hro rfl hread) ?_ id
    (fun _ h => h.1.elim) id
  rintro r w1 ⟨rfl, hc⟩
  rw [Post.bind_ok]
  have h63 : bufMax < 2 ^ 63 := by decide
  refine wp_mono (wp_readsRes _ (bufs_of_cells hb hc).1 fun bs hbs x hx => ?_) ?_ id
    (fun _ h => h) id
  · injection hbs with hbs
    subst hbs
    rw [List.mem_singleton.mp hx, Array.size_extract]
    omega
  intro r w' hout
  exact hout.one

/--
The extracted await of a one-range read handle in terms of the wait step of its ticket: the
reply in memory, or the process dies at the wait. It never panics and never hangs.
-/
theorem wp_handle_await_read (h : ReadTicket t bid off len v0 w) (Q : Post (RRes ReadBufs)) :
    wp (commonware_runtime.utils.handle.Handle.await (readHandle t)) Q w =
      ((∀ r w', w.exec (.wait t) = .next (.bytes r) w' → wp (readOne r) Q w') ∧
        ∀ w', w.exec (.wait t) = .crash w' → Q.crash w') := by
  rw [handle_await_read, wp_bind, wp_awaitBytes_read h]
  simp only [Post.bind_ok, Post.bind_crash]

/--
The extracted await of a one-range read handle keeps the invariant. Its result is the reply
`r0` of the ticket, the range of `v0` or a read error (`readOne_eq_ok`, `readOne_eq_err`),
in memory: `ReadsOut` for the handles `hs` held before. Premises: the ticket's invariant and
`hs` valid. Outcomes: ok as stated, a crash at the wait with the invariant, never a panic or
divergence.
-/
theorem wp_handle_await_read_spec (h : ReadTicket t bid off len v0 w) (hb : Buf.Bufs w hs) :
    wp (commonware_runtime.utils.handle.Handle.await (readHandle t))
      { ok := fun r w' => ReadTicket t bid off len v0 w' ∧
          ∃ r0, w'.reply? t = some (.bytes r0) ∧ ReadResult off len v0 r0 ∧
            ReadsOut hs w w' (oneReply r0) r,
        crash := fun w' => ReadTicket t bid off len v0 w' } w := by
  rw [handle_await_read, wp_bind]
  refine wp_mono (wp_and_within (cells_stable w.cells)
    ((M.ticketOnly_awaitBytes t).mono fun _ => noCell_of_ticketRead) rfl
    (wp_awaitBytes_read_spec h)) ?_ id (fun _ h => h.1) id
  rintro r0 w1 ⟨⟨h1, hrep, hres⟩, hc⟩
  rw [Post.bind_ok]
  refine wp_mono (wp_and_within ((readTicket_stable t bid off len v0).and
      ((World.reply_stable t (.bytes r0)).mono fun _ _ => trivial))
    ((readsRes_within _).mono fun e he => bufEff_spares e he) ⟨h1, hrep⟩
    (wp_readsRes (oneReply r0) (bufs_of_cells hb hc).1 (oneReply_size_lt hres))) ?_ id
    (fun _ h => h.2.1) id
  rintro r w' ⟨hout, h2, hrep2⟩
  exact ⟨h2, r0, hrep2, hres, hout.of_cells hb hc⟩

/--
One poll of a one-range read handle: the handle's budget draw, then the poll of its completion,
whose wait draws once more. A draw that is not 0 is pending with the same handle whatever the
ticket holds (the task budget of the receiver every backend hands out). After two 0 the oracle
completes pending requests as at every poll. Then:

```text
 no reply of t          (none, the same handle)                  the handle is still pending
 reply bytes r          (some y, the spent handle)               y: the reply r in memory,
                                                                 made by this poll (readOne r)
 reply invalidHandle    panic
 reply of another kind  panic
```

The premise asks each case of `Q`. Outcomes: those of the cases.
-/
theorem wp_poll_once_readHandle (t : Nat)
    {Q : Post (Option (RRes ReadBufs) × Handle ReadBufs)}
    (h : (w.draw.1 ≠ 0 → Q.ok (none, readHandle t) w.draw.2) ∧
      (w.draw.1 = 0 →
        ((w.draw.2.draw.1 ≠ 0 → Q.ok (none, readHandle t) w.draw.2.draw.2) ∧
          (w.draw.2.draw.1 = 0 →
            (w.draw.2.draw.2.background (fun _ => true)
              w.draw.2.draw.2.pending.length).reply? t = none →
              Q.ok (none, readHandle t) (w.draw.2.draw.2.background
                (fun _ => true) w.draw.2.draw.2.pending.length)) ∧
          (∀ r, w.draw.2.draw.1 = 0 →
            (w.draw.2.draw.2.background (fun _ => true)
              w.draw.2.draw.2.pending.length).reply? t = some (.bytes r) →
            r ≠ .Err .invalidHandle →
            wp (readOne r)
              { ok := fun y w' => Q.ok (some y, .spent) w', panic := Q.panic,
                crash := Q.crash, div := Q.div }
              (w.draw.2.draw.2.background (fun _ => true) w.draw.2.draw.2.pending.length)) ∧
          (∀ reply, w.draw.2.draw.1 = 0 →
            (w.draw.2.draw.2.background (fun _ => true)
              w.draw.2.draw.2.pending.length).reply? t = some reply →
            (∀ r, reply = .bytes r → r = .Err .invalidHandle) → Q.panic)))) :
    wp (commonware_runtime.utils.handle.Handle.poll_once (readHandle t)) Q w := by
  rw [commonware_runtime.utils.handle.Handle.wp_poll_once]
  refine ⟨h.1, fun hd => ?_⟩
  obtain ⟨h1, h2, h3, h4⟩ := h.2 hd
  rw [commonware_runtime.utils.handle.Handle.pollFut_eq, wp_bind]
  show wp (Future.poll (awaitBytes t >>= fun r => readsRes (oneReply r))) _ w.draw.2
  rw [wp_poll_awaitBytes_bind]
  refine ⟨fun hd' => ?_, fun hd' hn => ?_, fun r hd' hrep hne => ?_,
    fun reply hd' hrep hbad => h4 reply hd' hrep hbad⟩
  · rw [Post.bind_ok, wp_pure]
    exact h1 hd'
  · rw [Post.bind_ok, wp_pure]
    exact h2 hd' hn
  · refine wp_readsRes_poll (wp_mono (h3 r hd' hrep hne) ?_ id (fun _ h => h) id)
    intro y w' hy
    rw [Post.bind_ok, wp_pure]
    exact hy

/--
A single poll of a one-range read handle can be pending after the read completed: in every
world a scheduling draw that is not 0 returns `none` and the same handle, whatever the ticket
holds. The handle of `Blob::start_read_many` is a oneshot receiver in every backend.
-/
theorem readHandle_poll_can_pend (t : Nat) (w : World) (hd : w.draw.1 ≠ 0) :
    wp (commonware_runtime.utils.handle.Handle.poll_once (readHandle t))
      { ok := fun x w' => x = (none, readHandle t) ∧ w' = w.draw.2 } w := by
  exact commonware_runtime.utils.handle.Handle.wp_poll_once_pends _ hd

/--
One poll of a one-range read handle under its invariant, in every world. It is pending with
the same handle, or ready with the reply `r0` of the ticket in memory, made by this poll:
`ReadsOut` for the handles `hs` held before. Pending says nothing about the ticket: the
scheduling draw of the poll can answer pending after the reply was stored. Premises: the
ticket's invariant and `hs` valid. Outcomes: ok as stated. A poll never dies, and here it never
panics and never hangs.
-/
theorem wp_handle_poll_read (h : ReadTicket t bid off len v0 w) (hb : Buf.Bufs w hs) :
    wp (commonware_runtime.utils.handle.Handle.poll_once (readHandle t))
      { ok := fun x w' => ReadTicket t bid off len v0 w' ∧
          (x = (none, readHandle t) ∨
            ∃ r0 y, x = (some y, .spent) ∧ w'.reply? t = some (.bytes r0) ∧
              ReadResult off len v0 r0 ∧ ReadsOut hs w w' (oneReply r0) y) } w := by
  have hd := (readTicket_stable t bid off len v0).next .draw trivial w _ _ h rfl
  have hd' := (readTicket_stable t bid off len v0).next .draw trivial w.draw.2 _ _ hd rfl
  have hb' := (readTicket_stable t bid off len v0).next (.poll t) trivial w.draw.2.draw.2 _ _
    hd' rfl
  have hc : (w.draw.2.draw.2.background (fun _ => true)
      w.draw.2.draw.2.pending.length).cells = w.cells := by
    rw [World.background_cells]
    rfl
  refine wp_poll_once_readHandle t ⟨fun _ => ⟨hd, .inl rfl⟩,
    fun _ => ⟨fun _ => ⟨hd', .inl rfl⟩, fun _ _ => ⟨hb', .inl rfl⟩, fun r _ hrep _ => ?_,
      fun reply _ hrep hbad => ?_⟩⟩
  · have hres : ReadResult off len v0 r := by
      rcases hb'.reply_cases with hn | ⟨r', hr, hres⟩
      · rw [hrep] at hn
        cases hn
      · rw [hrep] at hr
        cases hr
        exact hres
    refine wp_mono (wp_and_within ((readTicket_stable t bid off len v0).and
        ((World.reply_stable t (.bytes r)).mono fun _ _ => trivial))
      ((readsRes_within _).mono fun e he => bufEff_spares e he) ⟨hb', hrep⟩
      (wp_readsRes (oneReply r) (bufs_of_cells hb hc).1 (oneReply_size_lt hres))) ?_ id
      (fun _ h => h.1) id
    rintro y w' ⟨hout, h2, hrep2⟩
    exact ⟨h2, .inr ⟨r, y, rfl, hrep2, hres, hout.of_cells hb hc⟩⟩
  · rcases hb'.reply_cases with hn | ⟨r', hr, hres⟩
    · rw [hrep] at hn
      cases hn
    · rw [hrep] at hr
      cases hr
      exact hres.ne_invalidHandle (hbad _ rfl)

end one

/-! ## Several ranges -/

section many

variable {w : World} {bid k : Nat} {v0 : Bytes} {ts : List Nat} {ranges : List (Nat × Nat)}
  {hs : List Buf.Handle}

/--
`h` is the read handle of the batch: the handle the start returned, or the handle a pending
poll of such a handle returned.
-/
def IsReadsHandle (ts : List Nat) (ranges : List (Nat × Nat)) (v0 : Bytes) (k : Nat)
    (h : Handle ReadBufs) : Prop :=
  ∃ fut, ReadsHandle ts ranges v0 k fut ∧ h = ⟨readsHandleFut fut⟩

/-- The handle the start returned is the read handle of its batch. -/
theorem isReadsHandle_start (ts : List Nat) (ranges : List (Nat × Nat)) (v0 : Bytes) (k : Nat) :
    IsReadsHandle ts ranges v0 k (readsHandle k ts) :=
  ⟨_, readsHandle_start ts ranges v0 k, rfl⟩

/-- The model handle future of a batch changes no cell: it waits for tickets only. -/
theorem readsHandle_noCell {fut : Future (Res (List Bytes))}
    (hf : ReadsHandle ts ranges v0 k fut) : fut.Within NoCell := by
  obtain ⟨j, -, rfl⟩ := hf
  exact (ticketOnly_readsRest _ _ _ _).mono fun _ => noCell_of_ticketRead

/-- What an Ok result of a batch is: one buffer per range, showing the range of `v0`, in range
order. -/
theorem readsOut_eq_ok {w0 w' : World} {r0 : Res (List Bytes)} {bufs : ReadBufs}
    (hres : ReadsResult ranges v0 r0) (h : ReadsOut hs w0 w' r0 (.Ok bufs)) :
    ∃ ys : List commonware_runtime.iobuf.bufs.IoBufsMut, bufs = ys.toArray ∧
      Buf.Bufs w' (ys.map .muts ++ hs) ∧
      ys.map (fun y => Buf.view w' (.muts y)) = (ranges.map (rangeOf v0)).map some ∧
      ∀ r ∈ ranges, InRange v0 r := by
  cases r0 with
  | Ok bs =>
    obtain ⟨-, -, ys, hr, hb, hv⟩ := h
    injection hr with hr
    rw [hres.1] at hv
    exact ⟨ys, hr, hb, hv, hres.2⟩
  | Err e =>
    obtain ⟨-, -, hr, -⟩ := h
    cases hr

/-- What an error of a batch is: a read error of one of its ranges, converted. -/
theorem readsOut_eq_err {w0 w' : World} {r0 : Res (List Bytes)} {e : commonware_runtime.Error}
    (hres : ReadsResult ranges v0 r0) (h : ReadsOut hs w0 w' r0 (.Err e)) :
    ∃ e0, e = ofModel e0 ∧ ∃ r ∈ ranges, ReadError r.1 r.2 v0 e0 := by
  cases r0 with
  | Ok bs =>
    obtain ⟨-, -, ys, hr, -⟩ := h
    cases hr
  | Err e0 =>
    obtain ⟨-, -, hr, -⟩ := h
    injection hr with hr
    exact ⟨e0, hr, hres⟩

/--
The extracted `Blob::start_read_many` on a steady blob, whatever else is pending. It returns
the read handle of tickets whose invariant holds from here on, or, only for ranges that cannot
share one buffer (`batchFits` false), a handle that holds `OffsetOverflow` with no read issued.
The blob is still steady and shows the same bytes. The call never dies, never panics and never
hangs.
-/
theorem wp_blob_start_read_many (b : Blob) (ranges : Array (U64 × Usize))
    (options : commonware_runtime.ReadOptions) (ht : w.TicketsOk) (hs : Steady b.id v0 w) :
    wp (do
        let fut ← commonware_runtime.Blob.start_read_many b ranges options
        Future.await fut)
      { ok := fun h w' => w'.TicketsOk ∧ Steady b.id v0 w' ∧
          ((∃ ts k, h = readsHandle k ts ∧ ReadTickets ts b.id (rangesOf ranges) v0 w') ∨
            (batchFits (rangesOf ranges) = false ∧
              h = ⟨readsHandleFut (pure (.Err .offsetOverflow))⟩)) } w := by
  rw [blob_start_read_many_world, pure_bind]
  show wp (startReadManyAtFut b ranges) _ w
  unfold startReadManyAtFut
  rw [wp_bind]
  refine wp_mono (wp_start_read_many b (rangesOf ranges) ht hs) ?_ id (fun _ h => h) id
  rintro fut w1 ⟨ht1, hs1, ⟨ts, k, rfl, hts⟩ | ⟨hf, rfl⟩⟩
  · simp only [Post.bind_ok, wp_pure]
    exact ⟨ht1, hs1, .inl ⟨ts, k, rfl, hts⟩⟩
  · simp only [Post.bind_ok, wp_pure]
    exact ⟨ht1, hs1, .inr ⟨hf, by first | rfl | trivial⟩⟩

/-- `wp_blob_start_read_many` for ranges that share one buffer: always the read handle of its
tickets. -/
theorem wp_blob_start_read_many_fits (b : Blob) (ranges : Array (U64 × Usize))
    (options : commonware_runtime.ReadOptions) (hf : batchFits (rangesOf ranges) = true)
    (ht : w.TicketsOk) (hs : Steady b.id v0 w) :
    wp (do
        let fut ← commonware_runtime.Blob.start_read_many b ranges options
        Future.await fut)
      { ok := fun h w' => ∃ ts k, h = readsHandle k ts ∧ w'.TicketsOk ∧ Steady b.id v0 w' ∧
          ReadTickets ts b.id (rangesOf ranges) v0 w' } w := by
  rw [blob_start_read_many_await b ranges options hf, wp_bind]
  refine wp_mono (wp_startReadTickets b (rangesOf ranges) ht hs) ?_ id (fun _ h => h) id
  rintro x w1 ⟨ht1, hs1, hts⟩
  simp only [Post.bind_ok, wp_pure]
  exact ⟨x.1, x.2, rfl, ht1, hs1, hts⟩

/--
The extracted await of the read handle of a batch, in every world. It keeps the invariant and
returns the result `r0` of the model handle, every range of `v0` in range order or a read
error of one of the ranges (`readsOut_eq_ok`, `readsOut_eq_err`), in memory: `ReadsOut` for the
handles `hs` held before. Premises: the tickets' invariant, the handle, `hs` valid. Outcomes:
ok as stated, a crash at one of its waits with the invariant, never a panic or divergence.
-/
theorem wp_handle_await_reads {h : Handle ReadBufs} (hT : ReadTickets ts bid ranges v0 w)
    (hh : IsReadsHandle ts ranges v0 k h) (hb : Buf.Bufs w hs) :
    wp (commonware_runtime.utils.handle.Handle.await h)
      { ok := fun r w' => ReadTickets ts bid ranges v0 w' ∧
          ∃ r0, ReadsResult ranges v0 r0 ∧ ReadsOut hs w w' r0 r,
        crash := fun w' => ReadTickets ts bid ranges v0 w' } w := by
  obtain ⟨fut, hf, rfl⟩ := hh
  show wp (readsHandleFut fut) _ w
  unfold readsHandleFut
  rw [wp_bind]
  refine wp_mono (wp_and_within (cells_stable w.cells) (readsHandle_noCell hf) rfl
    (wp_readsHandle_spec hT hf)) ?_ id (fun _ h => h.1) id
  rintro r0 w1 ⟨⟨h1, hr⟩, hc⟩
  rw [Post.bind_ok]
  refine wp_mono (wp_and_within (readTickets_stable ts bid ranges v0)
    ((readsRes_within r0).mono fun e he => bufEff_spares e he) h1
    (wp_readsRes r0 (bufs_of_cells hb hc).1 fun bs hbs => ReadsResult.size_lt (hbs ▸ hr))) ?_
    id (fun _ h => h.2) id
  rintro r w' ⟨hout, h2⟩
  exact ⟨h2, r0, hr, hout.of_cells hb hc⟩

end many

/-! ## Dropping a read handle

In Rust the backend makes the buffers of a reply and sends them into a oneshot channel. A
dropped handle drops them: at its drop when the reply was sent before, or at the send, which
finds the receiver gone and hands the value back to the backend, which drops it (tokio-1.52.3
src/sync/oneshot.rs:622-649 and 1245-1262). The model has one world and no backend memory. The
buffers of a reply are made by the poll that reads the reply (`readsRes`), and a dropped
handle never reads it. Its request stays pending, completes in a later background pass, and its
reply stays as bytes in the world (`Core/Exec.lean`).

```text
                     Rust                                   model
 read completes      backend makes buffers, sends them      reply bytes stored in the world
 handle dropped      receiver drops them (sent before)      nothing
 completes later     send fails, backend drops them         reply bytes stored, never read
```

What a proof may conclude: a dropped read handle changes nothing the caller holds, and none of
its buffers is ever among the caller's handles. What it may not conclude: when the process gets
that memory back. Rust holds it from the backend's allocation until the drop of the handle or
the send of the reply, whichever comes later.
-/

/--
The future of a read handle of one range owes nothing before its first poll: it starts with the
wait of its ticket and has no scope mark.
-/
@[simp] theorem cancel_readHandle (t : Nat) : M.cancel (readHandle t).fut = pure () :=
  M.ext fun _ => rfl

/-- The future of the read handle of a batch owes nothing before its first poll. -/
@[simp] theorem cancel_readsHandle (k : Nat) (ts : List Nat) :
    M.cancel (readsHandle k ts).fut = pure () := by
  apply M.ext
  intro n
  unfold readsHandle readsHandleFut readsFut readsRest
  generalize startAt k ts = l
  cases l with
  | nil =>
    have hu : unstart ts.length k ([] : List Bytes) = [] := by simp [unstart]
    simp only [awaitReads, map_pure, pure_bind, finishReads, hu]
    rfl
  | cons t l => rfl

/-- The future of a sync handle owes nothing before its first poll: it starts with the wait of
its ticket. -/
@[simp] theorem cancel_syncHandle (t : Nat) : M.cancel (syncHandle t).fut = pure () :=
  M.ext fun _ => rfl

/--
A read handle drops without running anything in the model. `Blob::start_read_many`: "Dropping
the handle abandons them, and unlike a sync, an abandoned read may be cancelled or left to
finish." The drop is the cancel of the handle's future, which starts with the wait of its
ticket. The buffers of the reply are not made (see the section doc).
-/
theorem drop_readHandle (t : Nat) : Destruct.drop (readHandle t) = pure () := by
  rw [drop_handle, cancel_readHandle]

/-- The read handle of a batch drops without running anything. -/
theorem drop_readsHandle (k : Nat) (ts : List Nat) :
    Destruct.drop (readsHandle k ts) = pure () := by
  rw [drop_handle, cancel_readsHandle]

/-- A sync handle drops without running anything: the sync stays pending. -/
theorem drop_syncHandle (t : Nat) : Destruct.drop (syncHandle t) = pure () := by
  rw [drop_handle, cancel_syncHandle]

/-- A read handle drops without running anything in the model, in the spelling of generated
code, which calls `Handle.drop` where Rust drops a handle. The buffers of the reply are not
made (see the section doc). -/
@[simp] theorem handle_drop_readHandle (t : Nat) :
    commonware_runtime.utils.handle.Handle.drop (readHandle t) = pure () :=
  cancel_readHandle t

/-- A sync handle drops without running anything, in the spelling of generated code. -/
@[simp] theorem handle_drop_syncHandle (t : Nat) :
    commonware_runtime.utils.handle.Handle.drop (syncHandle t) = pure () :=
  cancel_syncHandle t

/--
Not every handle of read buffers drops without effect: the drop runs what its future owes, and a
future made by \`M.onDrop\` owes its cleanup. Here the cleanup issues a sync of blob 0.
-/
theorem drop_readHandle_false :
    ¬ ∀ h : Handle ReadBufs, Destruct.drop h = pure () := by
  intro h
  have := congrArg (fun m : M Unit => m.tree 0)
    (h ⟨M.onDrop (do let _ ← M.issue (.sync 0); pure ()) (pure (.Ok #[]))⟩)
  simp [drop_handle, M.cancel, M.onDrop, Prog.cancel, Prog.runAll] at this
  cases this

/--
Starting a batch whose ranges share one buffer and dropping its handle is exactly the issue of
its reads: they stay pending and complete when the oracle says so, or never.
-/
theorem blob_start_read_many_then_drop (b : Blob) (ranges : Array (U64 × Usize))
    (options : commonware_runtime.ReadOptions) (hf : batchFits (rangesOf ranges) = true) :
    (do
      let fut ← commonware_runtime.Blob.start_read_many b ranges options
      let h ← Future.await fut
      Destruct.drop h) = (do
      let _ ← b.startReadTickets (rangesOf ranges)
      pure ()) := by
  rw [← bind_assoc, blob_start_read_many_await b ranges options hf]
  simp only [bind_assoc, pure_bind, drop_readsHandle]

/-- The same for one range: the read request is issued and stays pending. -/
theorem blob_start_read_one_then_drop (b : Blob) (off : U64) (len : Usize)
    (options : commonware_runtime.ReadOptions) :
    (do
      let fut ← commonware_runtime.Blob.start_read_many b #[(off, len)] options
      let h ← Future.await fut
      Destruct.drop h) = (do
      let _ ← M.issue (.read b.id off.toNat len.val.toNat)
      pure ()) := by
  rw [← bind_assoc, blob_start_read_one_await]
  simp only [bind_assoc, pure_bind, drop_readHandle]

/--
Starting a sync and dropping its handle is exactly the issue of the sync: it stays pending and
completes when the oracle says so, or never. `Blob::start_sync` (runtime lib.rs:1025): "It
continues even if the returned `Handle` is dropped."
-/
theorem blob_start_sync_then_drop (b : Blob) :
    (do
      let fut ← commonware_runtime.Blob.start_sync b
      let h ← Future.await fut
      Destruct.drop h) = (do
      let _ ← M.issue (.sync b.id)
      pure ()) := by
  rw [← bind_assoc, blob_start_sync_await]
  simp only [bind_assoc, pure_bind, drop_syncHandle]

/--
The drop of a read handle by the destructor of extracted code: it returns at once in the same
world. Nothing completes, no answer is consumed, and every \`ReadTicket\` and \`Steady\` fact of
that world still holds. Premises: none. Outcomes: ok only, in the same world.
-/
theorem wp_drop_glue_readHandle (t : Nat) (Q : Post Unit) (w : World) :
    wp (core.mem.drop_glue (readHandle t)) Q w = Q.ok () w := by
  rw [drop_glue_handle, drop_readHandle, wp_pure]

/-- The same for the read handle of a batch. -/
theorem wp_drop_glue_readsHandle (k : Nat) (ts : List Nat) (Q : Post Unit) (w : World) :
    wp (core.mem.drop_glue (readsHandle k ts)) Q w = Q.ok () w := by
  rw [drop_glue_handle, drop_readsHandle, wp_pure]

/--
The drop of a sync handle by generated code: it returns at once in the same world. The sync
stays pending and completes when the oracle says so, or never: `Blob::start_sync` "continues
even if the returned `Handle` is dropped". Premises: none. Outcomes: ok only, in the same
world.
-/
theorem wp_drop_syncHandle (t : Nat) (Q : Post Unit) (w : World) :
    wp (commonware_runtime.utils.handle.Handle.drop (syncHandle t)) Q w = Q.ok () w := by
  rw [handle_drop_syncHandle, wp_pure]

end Commonware.Glue
