import Commonware.Proofs.PagedWriterFoot
import Commonware.Proofs.PagedWriterInvLaws

/-!
# The blob of a paged writer: the write through buffer memory

`Proofs/PagedWriterSyncRules.lean` states `write_at` for an `IoBufs` value built from its
bytes. The generated `IoBufs` is a handle into the memory of the world, so here the write
takes a handle and the bytes it shows in the world of the call, through the memory form of
the glue (`Glue.wp_writeAtFut`, `Buf.ioBytes_spec`).

```text
 SyncState::write_at(blob, off, bufs, o)
   wait_for_pending                only waits for a ticket: cells unchanged
   bufs.into() -> io               hinto: io shows the bytes, the rest of the world unchanged
   Blob::write_at(io)              writes the bytes io shows: cells unchanged
   Blob::sync (SYNC on Dirty)      cells unchanged
```

Each continuation receives, next to the storage facts of the value rules, that the handles
`hs` the caller holds are valid and that their cells are unchanged (`Keeps`). So a fact about
the bytes those handles show, such as the invariant of the tip buffer, survives the write.
-/

namespace Commonware.Proofs.PagedSync.Laws

open Commonware Commonware.Runtime Commonware.Glue Commonware.Buf
open commonware_runtime.utils.buffer (SyncState Completion)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedFoot (OwnBlob wp_cells within_blob_sync)
open Commonware.Proofs.PagedFoot (within_waitPending_io tkOk_of_rel)
open Commonware.Proofs.PagedTip.Laws (Rest wp_seq)
open Commonware.Proofs.PagedInv (held_rest syncRel_rest)

variable {w : World} {id : Nat} {f : File} {nm : BlobName} {bytes : Bytes}

/-! ## Frames -/

theorem keeps_cells {fp : List Nat} {w₁ w₂ w₃ : World} (h : Keeps fp w₁ w₂)
    (hc : w₃.cells = w₂.cells) : Keeps fp w₁ w₃ :=
  ⟨by rw [hc]; exact h.1, fun i hi => by rw [hc]; exact h.2 i hi⟩

/-- Two steps that keep the cells of one footprint keep them. -/
theorem keeps_trans' {fp : List Nat} {w₁ w₂ w₃ : World} (h₁ : Keeps fp w₁ w₂)
    (h₂ : Keeps fp w₂ w₃) : Keeps fp w₁ w₃ :=
  ⟨Nat.le_trans h₁.1 h₂.1, fun i hi => (h₂.2 i hi).trans (h₁.2 i hi)⟩

/-- A crash shows what it showed before when the disk and the requests in flight are as
before. -/
theorem crashSafe_rest {I : Disk → Prop} {w' : World} (h : CrashSafe I w) (hr : Rest w w') :
    CrashSafe I w' := by
  obtain ⟨hd, hp, -⟩ := hr
  intro d hd'
  apply h d
  unfold crashStates inflight at hd' ⊢
  rw [hd, hp] at hd'
  exact hd'

/-! ## One write of the model blob -/

/--
One `Blob::write_at` of the extracted class on the model blob for a buffer handle `io`,
awaited in an idle world. The bytes written are those `io` shows in the world of the call.

Premises: nothing pending, `Held`, `io` valid with the other handles `hs` and showing
`bytes`, a nonempty write inside the file limit.

Outcomes.
- ok `Ok`: an idle world in which the write is logged with its SYNC bit.
- ok `Err e`: an idle fresh world in which any subset of the bytes landed on a crash content
  of before.
- In both, no cell changed.
- crash: any subset of the bytes landed on a crash content of before.
- panic, div: none.
-/
theorem wp_blob_write {b : Blob} {io : IoBufs} {hs : List Handle} (hi : w.pending = [])
    (hh : Held b.id f nm w) (hio : Bufs w (.bufs io :: hs)) (hv : view w (.bufs io) = some bytes)
    (hb : bytes.size ≠ 0) (offset : U64)
    (hr : offset.toNat + dataOffset + bytes.size ≤ fileMax)
    (o : commonware_runtime.WriteOptions) (Q : Post (RRes Unit))
    (hcrash : ∀ w', CrashSafe (FileIn b.id nm (Torn f offset.toNat bytes)) w' → Q.crash w')
    (herr : ∀ e w', w'.cells = w.cells → w'.pending = [] → w'.Fresh →
      CrashSafe (FileIn b.id nm (Torn f offset.toNat bytes)) w' → Q.ok (.Err e) w')
    (hok : ∀ w', w'.cells = w.cells → w'.pending = [] →
      Held b.id { f with log := f.log ++ [.write offset.toNat bytes (syncBit o)] } nm w' →
      Q.ok (.Ok ()) w') :
    wp (do
        let fut ← commonware_runtime.Blob.write_at b offset io o
        Future.await fut) Q w := by
  rw [blob_write_at_world, pure_bind]
  refine wp_writeAtFut b offset io o ?_
  show wp (pure io) _ w
  rw [wp_pure]
  refine ⟨hs, hio, fun bytes' hv' => ?_⟩
  rw [hv, Option.some.injEq] at hv'
  subst hv'
  rw [wp_writeFut hi hh.fresh hh.handle_ne]
  split
  · exact hcrash _ (crashSafe_cut_write hi hh.plain hb hr _)
  · intro r hr'
    cases r with
    | Ok u =>
      refine hok _ rfl hi ⟨hh.fresh.after _,
        diskStable_wellFormed _ _ _ _ _ _ hh.wf, ?_⟩
      rw [World.after_disk, Commonware.Proofs.Paged.completion_write_ok hh.plain hb hr hr']
      exact hh.plain.logMuts _
    | Err e =>
      exact herr _ _ rfl hi (hh.fresh.after _)
        (crashSafe_after_write hi hh.wf hh.plain hb hr _)

/-! ## `SyncState::write_at` -/

/-- Two steps that keep the cells of the handles keep them. -/
theorem keeps_trans {hs : List Handle} {w₁ w₂ w₃ : World} (h₁ : Keeps (foot w₁ hs) w₁ w₂)
    (h₂ : Keeps (foot w₂ hs) w₂ w₃) : Keeps (foot w₁ hs) w₁ w₃ :=
  keeps_trans_foot h₁ h₂

/-- `wp_writeAt` without a lent. -/
theorem wp_writeAt_nil {Impl1 : Type} [core.marker.Destruct Impl1]
    [core.convert.Into Impl1 IoBufs] {b : Blob} {s : SyncState} {hs : List Handle}
    {ks : List Nat}
    {E : World → Prop} (hh : Held b.id f nm w) (hrel : SyncRel b.id f w s) (bufs : Impl1)
    (hinto : ∀ w₁ : World, w₁.cells = w.cells →
      wp (core.convert.Into.into (T := IoBufs) bufs)
        { ok := fun io w₂ => Bufs w₂ (.bufs io :: hs) ∧ view w₂ (.bufs io) = some bytes
            ∧ Keeps (foot w hs) w w₂ ∧ Keeps ks w w₂ ∧ Rest w₁ w₂ } w₁)
    (hdrop : ∀ w₁ : World, w₁.cells = w.cells →
      wp (core.mem.drop_glue bufs)
        { ok := fun _ w₂ => Bufs w₂ hs ∧ E w₂ ∧ Keeps ks w w₂ ∧ Rest w₁ w₂ } w₁)
    (hE : ∀ w', Keeps (foot w hs) w w' → E w')
    (hb : bytes.size ≠ 0) (offset : U64)
    (hr : offset.toNat + dataOffset + bytes.size ≤ fileMax)
    (o : commonware_runtime.WriteOptions) (Q : Post (RRes Unit × SyncState))
    (hcrash : ∀ w', CrashSafe (FileIn b.id nm (Torn f offset.toNat bytes)) w' → Q.crash w')
    (herr : ∀ e s' w', Bufs w' hs → E w' → Keeps ks w w' →
      w'.pending = [] → w'.Fresh →
      CrashSafe (FileIn b.id nm (Torn f offset.toNat bytes)) w' → Q.ok (.Err e, s') w')
    (hok : ∀ w' f', Bufs w' hs → Keeps (foot w hs) w w' → Keeps ks w w' →
      Held b.id f' nm w' →
      SyncRel b.id f' w' (written o) →
      f'.visible = applyWrite f.visible offset.toNat bytes →
      (∀ c, Cuts f' c →
        if syncBit o then Landed f offset.toNat bytes c else Torn f offset.toNat bytes c) →
      Q.ok (.Ok (), written o) w') :
    wp (writeAt s b offset bufs o) Q w := by
  have hsub : ∀ {w' : World}, CrashSafe (FileIn b.id nm (Cuts f)) w' →
      CrashSafe (FileIn b.id nm (Torn f offset.toNat bytes)) w' :=
    fun h => CrashSafe.file_mono (fun c hc => Torn.of_cuts hc _ _) h
  unfold writeAt
  simp only [List.map_nil, M.unwinding_nil]
  rw [wp_onDrops, wp_bind,
    (waitPending_unwLe_nil _ _).wp_eq (waitPending_noPanic hh hrel)]
  refine wp_cells (within_waitPending_io (id := b.id) (tkOk_of_rel hrel)) ?_
  refine wp_waitPending hh hrel _ (fun w' h _ => hcrash w' (hsub h))
    (fun e w' hi' hh' hrel' hc => ?_) (fun w₁ f₁ hh₁ hrel₁ hset hc₁ => ?_)
  · -- The wait failed: the argument is dropped.
    simp only [Post.bind_ok]
    refine wp_seq (hdrop w' hc) ?_ False.elim (fun _ => False.elim) False.elim
    rintro _ w₂ ⟨hb₂, hk₂, hks₂, hr₂⟩
    rw [wp_pure]
    exact herr e s w₂ hb₂ hk₂ hks₂ (by rw [hr₂.2.1]; exact hi')
      (held_rest hh' hr₂).fresh
      (hsub (crashSafe_rest ((hrel'.crashSafe_iff hh'.plain).mpr fun _ h => h) hr₂))
  · have hi₁ := hrel₁.idle_waited
    have htorn : ∀ {w' : World} {g : File}, Settled f₁ g →
        CrashSafe (FileIn b.id nm (Torn g offset.toNat bytes)) w' →
        CrashSafe (FileIn b.id nm (Torn f offset.toNat bytes)) w' :=
      fun hg h => CrashSafe.file_mono (fun c hc => (hc.settled hg).settled hset) h
    simp only [Post.bind_ok]
    -- The conversion into a handle.
    refine wp_seq (hinto w₁ hc₁) ?_ False.elim (fun _ => False.elim) False.elim
    rintro io w₂ ⟨hio, hv, hk₂, hks₂, hr₂⟩
    -- A step that changes no cell keeps all of it.
    have hfr : ∀ w', w'.cells = w₂.cells →
        Bufs w' hs ∧ Keeps (foot w hs) w w' ∧ Keeps ks w w' := fun w' hc =>
      ⟨(Buf.frame (w' := w') (forget hio) (keeps_of_cells hc)).1, keeps_cells hk₂ hc,
        keeps_cells hks₂ hc⟩
    have hh₂ := held_rest hh₁ hr₂
    have hi₂ : w₂.pending = [] := by rw [hr₂.2.1]; exact hi₁
    cases hsb : syncBit o with
    | false =>
      have hw : written o = .Dirty := by simp [written, hsb]
      simp only [Bool.false_eq_true, ite_false]
      rw [wp_call_await_drops]
      refine wp_blob_write hi₂ hh₂ hio hv hb offset hr o _
        (fun w' h => hcrash w' (htorn (Settled.refl _) h))
        (fun e w' hc' hi' hf' h => ?_) (fun w₃ hc₃ hi₃ hh₃ => ?_)
      · rw [Post.bind_ok, wp_pure]
        have ⟨hb', hk', hks'⟩ := hfr w' hc'
        exact herr e _ w' hb' (hE w' hk')
          hks' hi' hf' (htorn (Settled.refl _) h)
      · rw [Post.bind_ok, wp_pure]
        have ⟨hb₃, hk₃, hks₃⟩ := hfr w₃ hc₃
        have := hok w₃ _ hb₃ hk₃ hks₃ hh₃ (hw ▸ .dirty hi₃)
          (by rw [visible_log_write, hset.1])
          (fun c hc => by
            have h := cuts_log_write _ _ _ c hc
            rw [hsb] at h ⊢
            exact h.settled hset)
        rwa [hw] at this
    | true =>
      have hw : written o = .Clean := by simp [written, hsb]
      simp only [ite_true]
      have hcl : ∀ (w' : World) (g : File), Bufs w' hs → Keeps (foot w hs) w w' →
          Keeps ks w w' → Held b.id g nm w' → w'.pending = [] →
          (∀ m ∈ g.log, m.pinned = true) → g.visible = applyWrite f₁.visible offset.toNat bytes →
          (∀ c, Cuts g c → Landed f₁ offset.toNat bytes c) → Q.ok (.Ok (), .Clean) w' := by
        intro w' g hb' hk' hks' hg hi' hpin hvis hcuts
        have := hok w' g hb' hk' hks' hg (hw ▸ .clean hi' hpin) (by rw [hvis, hset.1])
          (fun c hc => by rw [hsb]; exact (hcuts c hc).settled hset)
        rwa [hw] at this
      have hcase : (∀ m ∈ f₁.log, m.pinned = true) →
          wp (do
            let r ← M.withDrops (pure () :: [])
              (← commonware_runtime.Blob.write_at b offset io o)
            pure (r, SyncState.Clean)) Q w₂ := by
        intro hpin
        rw [wp_call_await_drops]
        refine wp_blob_write hi₂ hh₂ hio hv hb offset hr o _
          (fun w' h => hcrash w' (htorn (Settled.refl _) h)) (fun e w' hc' hi' hf' h => ?_)
          (fun w₃ hc₃ hi₃ hh₃ => ?_)
        · rw [Post.bind_ok, wp_pure]
          have ⟨hb', hk', hks'⟩ := hfr w' hc'
          exact herr e _ w' hb' (hE w' hk')
            hks' hi' hf' (htorn (Settled.refl _) h)
        · rw [Post.bind_ok, wp_pure]
          have ⟨hb₃, hk₃, hks₃⟩ := hfr w₃ hc₃
          refine hcl w₃ _ hb₃ hk₃ hks₃ hh₃ hi₃ (fun m hm => ?_)
            (visible_log_write _ _ _) (fun c hc => ?_)
          · rcases List.mem_append.mp hm with h | h
            · exact hpin m h
            · rw [List.mem_singleton.mp h]
              exact hsb
          · have h := cuts_log_write _ _ _ c hc
            rwa [hsb] at h
      have hrel₂ := syncRel_rest hrel₁ hr₂
      cases s with
      | Clean => cases hrel₂ with | clean _ hpin => exact hcase hpin
      | Pending c => cases hrel₂ with | clean _ hpin => exact hcase hpin
      | Dirty =>
        show wp (do
            let r ← M.withDrops (pure () :: [])
              (← commonware_runtime.Blob.write_at b offset io (withoutSync o))
            match r with
            | .Err e => pure (.Err e, SyncState.Dirty)
            | .Ok _ => do
              let r2 ← M.withDrops (pure () :: [])
                (← commonware_runtime.Blob.sync b)
              match r2 with
              | .Err e => pure (.Err e, SyncState.Dirty)
              | .Ok _ => pure (.Ok (), SyncState.Clean)) Q w₂
        rw [wp_call_await_drops]
        refine wp_blob_write hi₂ hh₂ hio hv hb offset hr (withoutSync o) _
          (fun w' h => hcrash w' (htorn (Settled.refl _) h)) (fun e w' hc' hi' hf' h => ?_)
          (fun w₃ hc₃ hi₃ hh₃ => ?_)
        · rw [Post.bind_ok, wp_pure]
          have ⟨hb', hk', hks'⟩ := hfr w' hc'
          exact herr e _ w' hb' (hE w' hk')
            hks' hi' hf' (htorn (Settled.refl _) h)
        · rw [syncBit_withoutSync] at hh₃
          have hsub2 : ∀ {w' : World}, CrashSafe (FileIn b.id nm (Cuts _)) w' →
              CrashSafe (FileIn b.id nm (Torn f offset.toNat bytes)) w' :=
            fun h => CrashSafe.file_mono
              (fun c hc => (cuts_log_write offset.toNat bytes false c hc).settled hset) h
          rw [Post.bind_ok, wp_call_await_drops]
          -- The sync of the blob, which keeps every cell.
          refine wp_cells within_blob_sync (wp_blob_sync hi₃ hh₃ _
            (fun w' h _ => hcrash w' (hsub2 h)) (fun e w' hi' hf' h hc => ?_)
            (fun w₄ hi₄ hh₄ hc => ?_))
          · rw [Post.bind_ok, wp_pure]
            have ⟨hb', hk', hks'⟩ := hfr w' (hc.trans hc₃)
            exact herr e _ w' hb' (hE w' hk') hks' hi' hf' (hsub2 h)
          · rw [Post.bind_ok, wp_pure]
            have hs := settle_all { f₁ with log := f₁.log ++ [.write offset.toNat bytes false] }
            have ⟨hb₄, hk₄, hks₄⟩ := hfr w₄ (hc.trans hc₃)
            refine hcl w₄ _ hb₄ hk₄ hks₄ hh₄ hi₄ (by rw [hs.1]; simp)
              (by rw [File.visible_settle, visible_log_write]) (fun c hc => ?_)
            rw [(cuts_of_log_nil hs.1 c).mp hc, hs.2, visible_log_write]
            exact ⟨_, Cuts.visible f₁, rfl⟩

/-! ## A vector of bytes as the argument -/

/--
`SyncState::write_at` on the model blob for any buffer argument that converts into a handle
showing `bytes`. Wherever it stops, any subset of the bytes landed on a crash content of
before. Ok: a read sees the write, and the state is `Clean` exactly for a SYNC write.

Premises: `Held` and `SyncRel` (the invariant of the blob), a nonempty write inside the file
limit, and the buffer argument. `hinto`: in a world with the cells of the start, the
conversion returns a handle valid with `hs` that shows `bytes`, keeps the cells of `hs` and
the cells `ks`, and changes nothing outside buffer memory. `hdrop`: the drop of the
argument, on the error path of the wait, keeps `hs` valid, meets the error frame `E` of the
caller and keeps the cells `ks`, and changes nothing outside buffer memory. `hE`: a world
where the cells of `hs` are kept meets `E`. A drop that moves a shared count gives `Spared`
for `E`, the drop of a vector gives `Keeps`. The other steps change no cell. For every
`lent`: a run that is not dropped runs none of the cleanups of the lender.

Outcomes.
- ok `Ok`: `Held` and `SyncRel b.id f' w' (written o)` for a file `f'` that a read sees with
  the write applied. Without SYNC a crash may still tear the write, with SYNC every crash
  content holds all of it.
- ok `Err e`: nothing pending, any subset of the bytes landed on a crash content of before.
- In both, the handles `hs` are valid and the cells `ks` are kept (`Keeps`). On `Ok` the
  cells of `hs` are kept, on `Err` the world meets `E`.
- crash: any subset of the bytes landed on a crash content of before.
- panic, div: none.
-/
theorem wp_writeAt {Impl1 : Type} [core.marker.Destruct Impl1]
    [core.convert.Into Impl1 IoBufs] {b : Blob} {s : SyncState} {hs : List Handle}
    {ks : List Nat}
    {E : World → Prop} (hh : Held b.id f nm w) (hrel : SyncRel b.id f w s) (bufs : Impl1)
    (hinto : ∀ w₁ : World, w₁.cells = w.cells →
      wp (core.convert.Into.into (T := IoBufs) bufs)
        { ok := fun io w₂ => Bufs w₂ (.bufs io :: hs) ∧ view w₂ (.bufs io) = some bytes
            ∧ Keeps (foot w hs) w w₂ ∧ Keeps ks w w₂ ∧ Rest w₁ w₂ } w₁)
    (hdrop : ∀ w₁ : World, w₁.cells = w.cells →
      wp (core.mem.drop_glue bufs)
        { ok := fun _ w₂ => Bufs w₂ hs ∧ E w₂ ∧ Keeps ks w w₂ ∧ Rest w₁ w₂ } w₁)
    (hE : ∀ w', Keeps (foot w hs) w w' → E w')
    (hb : bytes.size ≠ 0) (offset : U64)
    (hr : offset.toNat + dataOffset + bytes.size ≤ fileMax)
    (o : commonware_runtime.WriteOptions) (Q : Post (RRes Unit × SyncState))
    (hcrash : ∀ w', CrashSafe (FileIn b.id nm (Torn f offset.toNat bytes)) w' → Q.crash w')
    (herr : ∀ e s' w', Bufs w' hs → E w' → Keeps ks w w' →
      w'.pending = [] → w'.Fresh →
      CrashSafe (FileIn b.id nm (Torn f offset.toNat bytes)) w' → Q.ok (.Err e, s') w')
    (hok : ∀ w' f', Bufs w' hs → Keeps (foot w hs) w w' → Keeps ks w w' →
      Held b.id f' nm w' →
      SyncRel b.id f' w' (written o) →
      f'.visible = applyWrite f.visible offset.toNat bytes →
      (∀ c, Cuts f' c →
        if syncBit o then Landed f offset.toNat bytes c else Torn f offset.toNat bytes c) →
      Q.ok (.Ok (), written o) w') {lent : List (SyncState → M Unit)} :
    wp (writeAt s b offset bufs o lent) Q w := by
  rw [(writeAt_unwLe s b offset bufs o lent).wp_eq (M.result_ne_panic
    (wp_writeAt_nil hh hrel bufs hinto hdrop hE hb offset hr o _ (fun _ _ => trivial)
      (fun _ _ _ _ _ _ _ _ _ => trivial) (fun _ _ _ _ _ _ _ _ _ => trivial)))]
  exact wp_writeAt_nil hh hrel bufs hinto hdrop hE hb offset hr o Q hcrash herr hok

/--
`Into<IoBufs>` of a `Vec<u8>`, from a world `w₁` with the cells of `w`: a new handle,
valid with the handles `hs`, that shows the bytes of the vector. The cells of `hs` and every
cell in `ks` are kept, nothing outside buffer memory changes. Premises: `hs` valid in `w`,
every cell in `ks` exists in `w` and lies outside `foot w []`, the vector holds fewer than
2^63 bytes (as every Rust `Vec<u8>` does). No panic, crash or divergence.
-/
theorem vec_into_spec {hs : List Handle} {ks : List Nat}
    (v : alloc.vec.Vec U8 alloc.alloc.Global) (hb : Bufs w hs) (hv : v.size < 2 ^ 63)
    (hks : ∀ c ∈ ks, c < w.cells.length ∧ c ∉ foot w []) (w₁ : World)
    (hc : w₁.cells = w.cells) :
    wp (core.convert.Into.into (T := IoBufs) v)
      { ok := fun io w₂ => Bufs w₂ (.bufs io :: hs) ∧ view w₂ (.bufs io) = some v
          ∧ Keeps (foot w hs) w w₂ ∧ Keeps ks w w₂ ∧ Rest w₁ w₂ } w₁ := by
  have hk₁ : Keeps (foot w hs) w w₁ := keeps_of_cells hc
  have hn₁ : foot w₁ [] = foot w [] := foot_of_cells hc
  show wp (core.convert.From.«from» (Self := IoBufs) v) _ w₁
  refine wp_mono (wp_and (bufs_from_vec v (Buf.frame hb hk₁).1 hv)
      (bufs_from_vec_stays v w₁ (by omega)))
    (fun io w₂ h => ?_) (fun h => h.1.elim) (fun _ h => h.1.elim) (fun h => h.1.elim)
  obtain ⟨⟨hb₂, hv₂, hk₂, -⟩, hs₂⟩ := h
  rw [foot_of_cells hc] at hk₂
  refine ⟨hb₂, hv₂, keeps_trans' hk₁ hk₂, ⟨?_, fun c hcm => ?_⟩,
    PagedTip.Laws.Stays.rest hs₂⟩
  · rw [← hc]; exact hs₂.2.2.2.2.2.2.2.2.2.1
  · obtain ⟨hlt, hnf⟩ := hks c hcm
    rw [hn₁] at hs₂
    rw [hs₂.2.2.2.2.2.2.2.2.2.2 c (by rw [hc]; exact hlt) hnf, hc]

/-- The drop of a `Vec<u8>` changes nothing: the `hdrop` premise of `wp_writeAt`. -/
theorem vec_drop_spec {hs : List Handle} {ks : List Nat}
    (v : alloc.vec.Vec U8 alloc.alloc.Global) (hb : Bufs w hs) (w₁ : World)
    (hc : w₁.cells = w.cells) :
    wp (core.mem.drop_glue v)
      { ok := fun _ w₂ => Bufs w₂ hs ∧ Keeps (foot w hs) w w₂ ∧ Keeps ks w w₂
          ∧ Rest w₁ w₂ } w₁ := by
  rw [show core.mem.drop_glue v = pure () from
    Commonware.Std.dropSlice_pure (fun _ => rfl) v.toList, wp_pure]
  exact ⟨(Buf.frame hb (keeps_of_cells hc)).1, keeps_of_cells hc, keeps_of_cells hc,
    Rest.refl w₁⟩

end Commonware.Proofs.PagedSync.Laws
