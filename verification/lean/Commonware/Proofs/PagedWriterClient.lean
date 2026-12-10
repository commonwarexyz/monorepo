import Commonware.Proofs.PagedWriterAlways
import Commonware.Proofs.PagedWriterFootOpsTrunc
import Commonware.Proofs.PagedWriterFootOpsFrame
import Commonware.Proofs.PagedWriterLocal
import Commonware.Proofs.PagedWriterSessionAppend
import Commonware.Proofs.PagedViewRead
import Commonware.Proofs.PagedViewLaws
import Commonware.Proofs.Glue.CrashRunExample
import Commonware.Glue.Destructors
import Commonware.Runtime.DeathPoints
import Commonware.Proofs.PagedSyncShapes

/-!
# The paged writer as an invariant over its public operations

One invariant on a writer value and the world, `Live s w nm A S`, and one predicate on the
disks a crash can leave, `Recoverable id nm ps S`. Both are about bytes.

```text
 Live s w nm A S       the writer holds the logical bytes A, S is a prefix of what the last
                       completed sync made durable, the pages below current_page are valid,
                       less than one page is buffered and the next flush fits the file limit
 Recoverable id nm ps S
                       the blob is linked under nm and its bytes hold S as a recoverable
                       prefix: the valid pages of S, page by page (PrefixHeld)

 operation             from Live s w nm A S            crash safety
 Writer::append        Live s' w' nm (A ++ data) S     no request: every visited world
                                                       holds S
 Writer::size          returns A.size                  no effect
 Writer::read_into     the bytes of A, for a range     no request, no cell that existed
                       at or above current_page        changes
 Writer::try_read_sync_into
                       true and the bytes of A, for a  no request, no cell that existed
                       range at or above current_page  changes
 Writer::sync          Ok: Live s' w' nm A A           Recoverable S in every visited world
 Writer::start_sync    Ok: Live s' w' nm A S           Recoverable S in every visited world
 Writer::wait_for_sync Ok: Live s' w' nm A S           Recoverable S in every visited world
```

Every row is about the generated function at the real destructor `Blob.close`. An Err
return drops the writer, so the only operation left to a client after it is a restart. A
client program is any sequence of these calls: each call starts where the previous one
returned, so `Live` holds before every call and `Recoverable S` holds at every crash point,
with `S` the bytes of the last successful sync.

Covered appends: those that keep less than one page buffered (`SmallTip`). The flush of a
full page calls `IoBufs::iter`, which is not generated, and `CacheRef::cache_pages`, which
inserts each page through `Cache::get_or_insert_mut` of commonware_utils, generated over
hashbrown table operations that have no model. So no call that fills the page is covered.
-/

namespace Commonware.Proofs.PagedClient

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedJournal (PrefixHeld IsPre synced)
open Commonware.Proofs.PagedTip (un)

/-- The destructor of the blob handle in this file is `Blob.close`. -/
example : (inferInstance : core.marker.Destruct Blob) = ⟨Blob.close⟩ := rfl

/-! ## The invariant and the crash predicate -/

/-- The disks a crash may leave: the blob behind handle `id` is linked under `nm` and its
bytes hold `S` as a recoverable prefix. -/
def Recoverable (id : Nat) (nm : BlobName) (ps : Nat) (S : Bytes) : Disk → Prop :=
  FileIn id nm fun c => PrefixHeld ps c S

/--
The invariant of a writer `s` in world `w` on the blob named `nm`. The writer holds the
logical bytes `A`. `S` is a prefix of the bytes the last completed sync made durable. The
pages below `current_page` are valid (`AllFull`), less than one page is buffered and the
flush of the buffered page fits the file limit of the model.
-/
structure Live {Phase : Type} (s : Writer Blob Phase) (w : World) (nm : BlobName)
    (A S : Bytes) : Prop where
  inv : ∃ g, Inv s w g ∧ g.nm = nm ∧ AllFull s g.f.visible ∧ dataOf w s g.f = A ∧
    IsPre S (synced (psOf s) g)
  small : SmallTip s
  fits : Fits s

section live

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {nm : BlobName} {A S : Bytes}

/-- A prefix of the bytes. -/
theorem isPre_extract (A : Bytes) {n : Nat} (hn : n ≤ A.size) : IsPre (A.extract 0 n) A := by
  have h := PagedJournal.IsPre.extract (IsPre.refl A) hn hn (Nat.le_refl _)
  rwa [PagedJournal.extract_self] at h

/-- What the last completed sync made durable is a prefix of what the writer holds. -/
theorem synced_isPre {g : Ghost} (h : Inv s w g) : IsPre (synced (psOf s) g) (dataOf w s g.f) := by
  obtain ⟨hpre, hle⟩ := PagedJournal.Inv.synced_prefix h
  rw [← hpre]
  exact isPre_extract _ (by rw [PagedJournal.dataOf_size h]; exact hle)

/-- Of two prefixes of the same bytes the shorter is a prefix of the longer. -/
theorem isPre_of_common {a b c : Bytes} (ha : IsPre a c) (hb : IsPre b c)
    (hle : a.size ≤ b.size) : IsPre a b :=
  ⟨hle, fun j hj => (ha.2 j hj).trans (hb.2 j (by omega)).symm⟩

/-- The synced bytes have the synced length. -/
theorem synced_size {g : Ghost} (h : Inv s w g) :
    (synced (psOf s) g).size = syncedLen (psOf s) g := by
  obtain ⟨hpre, hle⟩ := PagedJournal.Inv.synced_prefix h
  rw [← hpre, Array.size_extract, PagedJournal.dataOf_size h]
  omega

/-- The synced prefix is a prefix of the logical bytes. -/
theorem Live.isPre (h : Live s w nm A S) : IsPre S A := by
  obtain ⟨g, hi, -, -, hA, hS⟩ := h.inv
  exact hS.trans (hA ▸ synced_isPre hi)

/-- A live writer is safe: every crash of its world leaves bytes that hold `S`. -/
theorem Live.safeAt (h : Live s w nm A S) : SafeAt (Recoverable s.blob.val.id nm (psOf s) S) w := by
  obtain ⟨g, hi, hnm, hfull, -, hS⟩ := h.inv
  have h0 := PagedAlways.safeAt_of_inv hi
  unfold PagedAlways.okI at h0
  rw [hnm] at h0
  exact PagedAlways.safeAt_file_mono (fun c hc => (PagedJournal.Inv.prefixHeld hi hfull hc).pre hS)
    h0

/-- The length of the logical bytes is inside the file limit of the model. -/
theorem Live.size_lt (h : Live s w nm A S) : A.size < 2 ^ 63 := by
  obtain ⟨g, hi, -, -, hA, -⟩ := h.inv
  have hsz := PagedJournal.dataOf_size hi
  rw [hA] at hsz
  have hf := h.fits
  have hsm := h.small
  unfold Fits at hf
  unfold SmallTip at hsm
  unfold PagedInv.sizeOf at hsz
  have hd : un s.buffer.len / psOf s = 0 := Nat.div_eq_of_lt hsm
  rw [hd, Nat.add_zero] at hf
  unfold fileMax dataOffset at hf
  have : cpOf s * psOf s + un s.buffer.len ≤ (cpOf s + 1) * (psOf s + 12) := by
    rw [Nat.add_mul, Nat.one_mul, Nat.mul_add]
    omega
  omega

/-- The relation of a sync state does not read the oracle. -/
theorem syncRel_withTape {id : Nat} {f : File} {w : World} {st : SyncState}
    (h : SyncRel id f w st) (τ : Nat → Nat) : SyncRel id f (w.withTape τ) st := by
  cases h with
  | clean h1 h2 => exact .clean h1 h2
  | dirty h1 => exact .dirty h1
  | busy t h1 h2 => exact .busy t h1 h2
  | done t r h1 h2 h3 h4 => exact .done t r h1 h2 h3 h4

/-- `Live` does not read the oracle: it holds with every tape. -/
theorem Live.withTape (h : Live s w nm A S) (τ : Nat → Nat) : Live s (w.withTape τ) nm A S := by
  obtain ⟨g, hi, hnm, hfull, hA, hS⟩ := h.inv
  have hk : Buf.Keeps (Buf.foot w (handles s)) w (w.withTape τ) := Buf.keeps_of_cells rfl
  have hh : PagedSync.Held s.blob.val.id g.f g.nm (w.withTape τ) :=
    ⟨⟨hi.held.fresh.done, hi.held.fresh.pending⟩, hi.held.wf, hi.held.plain⟩
  refine ⟨⟨g, hi.frame hk hh (syncRel_withTape hi.rel τ) (CountKept.of_cells rfl), hnm, hfull,
    ?_, hS⟩, h.small, h.fits⟩
  unfold dataOf
  rw [(hi.shape.frame hk).2]
  exact hA

/-- A step that changes no cell that existed, and of the rest of the world only the oracle
position, keeps `Live`. -/
theorem Live.of_stays (h : Live s w nm A S) {w' : World} (hst : Buf.Stays [] w w') :
    Live s w' nm A S := by
  obtain ⟨g, hi, hnm, hfull, hA, hS⟩ := h.inv
  have hst' : Buf.Stays (Buf.foot w []) w w' := Buf.stays_foot_nil.mpr hst
  have hb : Buf.Bufs w (handles s) := hi.shape.tip.bufs
  have hk : Buf.Keeps (Buf.foot w (handles s)) w w' := PagedTip.Laws.keeps_of_stays_nil hst' hb
  have hrest := PagedTip.Laws.Stays.rest hst
  refine ⟨⟨g, hi.frame hk (held_rest hi.held hrest) (syncRel_rest hi.rel hrest)
    (CountKept.of_stays_nil hst' hb hk), hnm, hfull, ?_, hS⟩, h.small, h.fits⟩
  unfold dataOf
  rw [(hi.shape.frame hk).2]
  exact hA

end live

/-! ## Operations without I/O -/

section pure

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {nm : BlobName} {A S : Bytes}

/--
`Writer::append` of `data` that keeps less than one page buffered: Ok, and the writer holds
`A ++ data` with the same synced prefix.

Premises: `Live s w nm A S`, the buffered bytes and `data` together are less than one page,
`hb`: the writer's handles and the other handles `hs` of the caller are valid together.
Outcomes. A `wpv` fact: the call writes and allocates buffer memory and runs no I/O.
- ok: `Ok (s', v)` with `v` the old length `A.size`, the same blob and cache,
  `Live s' w' nm (A ++ data) S` in the new world. The handles `hs` stay valid with the
  writer's, are spared (`Buf.Spared`) and show the same bytes (`Buf.Unmoved`). Outside
  buffer memory the world is as before (`Rest`).
- Err, panic, crash, divergence: never.
- Every visited world: every crash state holds `S`.
-/
theorem live_append
    (h : Live s w nm A S) (data : Array U8)
    (hd : (tipOf w s).size + data.size < psOf s) {hs : List Buf.Handle}
    (hb : Buf.Bufs w (handles s ++ hs)) :
    wpv (SafeAt (Recoverable s.blob.val.id nm (psOf s) S)) (Writer.append.closure_0 s data)
      { ok := fun r w' => ∃ (v : U64) (s' : Writer Blob Phase), r = .Ok (s', v) ∧
          v.toNat = A.size ∧ s'.blob = s.blob ∧ s'.cache_ref = s.cache_ref ∧
          Live s' w' nm (A ++ data) S ∧ Buf.Bufs w' (handles s' ++ hs) ∧
          Buf.Spared hs w w' ∧ Buf.Unmoved hs w w' ∧ PagedTip.Laws.Rest w w' } w := by
  obtain ⟨g, hi, hnm, hfull, hA, hS⟩ := h.inv
  refine wpv_mono (PagedSession.append_small s w g hi data hd h.fits hb
    (Buf.safeAt_cellBlind _) h.safeAt) (fun r w' hr => ?_) id (fun _ h => h) id (fun _ h => h)
  obtain ⟨v, b', rfl, hv, hi', hc', hd', -, hf', hb', hk, hu, hrest, -⟩ := hr
  have h1 : (tipOf w s ++ data).size = un b'.len := by
    rw [← hc']; exact hi'.shape.tip_size
  refine ⟨v, _, rfl, ?_, rfl, rfl, ⟨⟨g, hi', hnm, hf' hfull, by rw [hd', hA], hS⟩, ?_, ?_⟩,
    hb', hk, hu, hrest⟩
  · rw [hv, ← PagedJournal.dataOf_size hi, hA]
  · show un b'.len < psOf s
    rw [← h1, Array.size_append]
    exact hd
  · have hf := h.fits
    unfold Fits at hf ⊢
    show (cpOf s + un b'.len / psOf s + 1) * (psOf s + 12) + dataOffset ≤ fileMax
    rw [← h1, Array.size_append, Nat.div_eq_of_lt hd]
    rw [Nat.div_eq_of_lt h.small] at hf
    exact hf

/--
`Writer::size` returns the length of the logical bytes: total, no effect.

Premises: `Live s w nm A S`. Outcomes: ok with `v`, `v.toNat = A.size`, as an equation.
Panic, crash, divergence: never.
-/
theorem live_size (h : Live s w nm A S) :
    ∃ v : U64, Writer.size s = pure v ∧ v.toNat = A.size := by
  obtain ⟨g, hi, -, -, hA, -⟩ := h.inv
  have hsz := PagedJournal.dataOf_size hi
  rw [hA] at hsz
  have hlt := h.size_lt
  have hsum : s.buffer.offset.toNat + un s.buffer.len = A.size := by
    rw [hsz, hi.shape.tip_off]
    rfl
  refine ⟨s.buffer.offset + s.buffer.len.val, ?_, ?_⟩
  · unfold Writer.size
    have hc : s.buffer.offset.toNat + un s.buffer.len < 2 ^ 64 := by omega
    simp only [PagedTip.size_eq, hc, ite_true]
  · rw [PagedTip.size_toNat _ (by omega), hsum]

/-- The bytes of an appended array from a start inside the second part. -/
theorem extract_append_right {α : Type} (a v : Array α) {i j : Nat} (hi : a.size ≤ i) :
    (a ++ v).extract i j = v.extract (i - a.size) (j - a.size) := by
  rw [Array.extract_append, Array.extract_empty_of_size_le_start hi, Array.empty_append]

/-- The tip buffer of a live writer ends where its bytes end. -/
theorem Live.tip_sum (h : Live s w nm A S) :
    s.buffer.offset.toNat + un s.buffer.len = A.size := by
  obtain ⟨g, hi, -, -, hA, -⟩ := h.inv
  have hsz := PagedJournal.dataOf_size hi
  rw [hA] at hsz
  have hoff := hi.shape.tip_off
  rw [hsz, hoff]
  rfl

/-- A range at or above `current_page` that ends at or below `A.size` meets the premises of the
reads of the tip buffer (`PagedView.Laws.writer_read_into_buffered`,
`PagedView.Laws.writer_try_read_sync_buffered`), and the tip holds the bytes of `A` there. -/
theorem Live.tip_range (h : Live s w nm A S) (buf : Array U8) (offset : U64)
    (hlo : cpOf s * psOf s ≤ offset.toNat) (hend : offset.toNat + buf.size ≤ A.size) :
    buf.size ≤ Raw.isizeMax ∧ s.buffer.offset.toNat + un s.buffer.len < 2 ^ 64 ∧
      s.buffer.offset.toNat ≤ offset.toNat ∧
      offset.toNat + buf.size ≤ s.buffer.offset.toNat + un s.buffer.len ∧
      (PagedTip.Laws.prefixBytes w s.buffer).size ≤ offset.toNat - s.buffer.offset.toNat ∧
      PagedView.Laws.bufferedRange w s.buffer offset buf.size =
        A.extract offset.toNat (offset.toNat + buf.size) := by
  obtain ⟨g, hi, -, -, hA, -⟩ := h.inv
  have hsz := PagedJournal.dataOf_size hi
  rw [hA] at hsz
  have hlt := h.size_lt
  have hoff := hi.shape.tip_off
  have hsum : s.buffer.offset.toNat + un s.buffer.len = A.size := by
    rw [hsz, hoff]
    rfl
  -- Less than a page is buffered, so the prefix of the tip is empty.
  have hpre : (PagedTip.Laws.prefixBytes w s.buffer).size = 0 := by
    have hl := hi.shape.tip.len_eq
    have hw := hi.shape.tip.prefix_whole
    have hsm : un s.buffer.len < un s.buffer.page_size := by
      rw [hi.shape.tip_ps]; exact h.small
    have hle : (PagedTip.Laws.prefixBytes w s.buffer).size < un s.buffer.page_size := by omega
    exact Nat.eq_zero_of_dvd_of_lt (Nat.dvd_of_mod_eq_zero hw) hle
  have hP : (payload (psOf s) g.f.visible (cpOf s)).size = s.buffer.offset.toNat := by
    have h1 := PagedJournal.dataOf_size hi
    have h2 := hi.shape.tip_size
    unfold dataOf PagedInv.sizeOf at h1
    rw [Array.size_append] at h1
    omega
  refine ⟨by unfold Raw.isizeMax; omega, by omega, by omega, by omega,
    by rw [hpre]; exact Nat.zero_le _, ?_⟩
  unfold PagedView.Laws.bufferedRange
  rw [← hA]
  unfold dataOf
  rw [extract_append_right _ _ (by omega), hP,
    Nat.sub_add_comm (by omega : s.buffer.offset.toNat ≤ offset.toNat)]
  rfl

/--
`Writer::read_into` of a range at or above `current_page`: Ok, and the buffer gets exactly
those bytes of `A`. Ranges below `current_page` go through the page cache and are not
covered: `CacheRef::read_cached` looks pages up in its hashbrown table, whose functions are
uninterpreted declarations, and a miss reaches `CacheRef::read_after_page_fault`, which is not
generated.

Premises: `Live s w nm A S`, the range starts at or above `current_page * page_size` and ends
at or below `A.size`.
Outcomes. A `wp` fact: the copy reads the tip's buffer memory.
- ok: `Ok` with `A.extract offset (offset + buf.size)`. No cell that existed changed, and of
  the rest of the world only the oracle position moved (`Stays []`): every valid buffer handle
  of the caller stays valid with the same bytes (`PagedTip.Laws.keeps_of_stays_nil`,
  `Buf.frame`). The writer is still `Live` with the same `A` and `S`.
- Err, panic, crash, divergence: never.
-/
theorem live_read (h : Live s w nm A S) (buf : Array U8) (offset : U64)
    (hlo : cpOf s * psOf s ≤ offset.toNat) (hend : offset.toNat + buf.size ≤ A.size) :
    wp (Writer.read_into.closure_0 s buf offset)
      { ok := fun r w' => Buf.Stays [] w w' ∧ Live s w' nm A S ∧
          r = (.Ok (), A.extract offset.toNat (offset.toNat + buf.size)) } w := by
  obtain ⟨g, hi, -, -, -, -⟩ := h.inv
  obtain ⟨h1, h2, h3, h4, h5, hX⟩ := h.tip_range buf offset hlo hend
  refine wp_mono (PagedView.Laws.writer_read_into_buffered s hi.shape.tip buf offset h1 h2 h3 h4
    h5) (fun r w' ⟨hst, _, _, _, hr⟩ => ⟨hst, h.of_stays hst, ?_⟩) id (fun _ h => h) id
  rw [hr, hX]

/--
`Writer::read_into`, for a range at or above `current_page`, returns those bytes of `A`, and a
death at any point of it keeps `S` recoverable: every crash state of every world the call
passes through, for any fuel and any oracle answers, holds `S`.

Premises: those of `live_read`. The claim on crash states is made at each visited world whose
disk is well formed, as `M.crashSafe_of_wp` asks.

Outcomes. A `wpv` fact, so a run with undefined behaviour does not meet it.
- ok: as `live_read`: `Ok` with `A.extract offset (offset + buf.size)` in a world that keeps
  every cell that existed and the disk (`Stays []`), the writer still `Live`.
- Err, panic, crash, divergence: never.
- every visited world: `Recoverable S` in each crash state.
-/
theorem live_read_always (h : Live s w nm A S) (buf : Array U8) (offset : U64)
    (hlo : cpOf s * psOf s ≤ offset.toNat) (hend : offset.toNat + buf.size ≤ A.size) :
    wpv (fun v => v.disk.WellFormed → CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) v)
      (Writer.read_into.closure_0 s buf offset)
      { ok := fun r w' => Buf.Stays [] w w' ∧ Live s w' nm A S ∧
          r = (.Ok (), A.extract offset.toNat (offset.toNat + buf.size)) } w :=
  wpv_of_wp (live_read h buf offset hlo hend) fun _ ⟨_, hv⟩ hwfv => M.crashSafe_of_wp
    (Q := { ok := fun _ w' => CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) w' })
    (fun τ => wp_mono (live_read (h.withTape τ) buf offset hlo hend)
      (fun _ _ hr => crashSafe_of_stays (h.withTape τ).safeAt.2 hr.1) id (fun _ h => h) id)
    (fun _ _ h => h) (fun _ h => h.elim) id id hv hwfv

/-- A run with undefined behaviour meets every `M.Always` claim in the worlds before it, and no
`wpv` claim. So `live_read_always` and the other claims at every visited world of the paged
writer (`replay_always`, `write_page_image_crashSafe_always`,
`write_page_image_old_new_or_collision_always`) are `wpv` claims. -/
example (V : World → Prop) (Q : Post Unit) (w : World) (hV : V w) :
    (M.ub : M Unit).Always V w ∧ ¬ wpv V (M.ub : M Unit) Q w :=
  ⟨M.always_ub hV, fun h => by simpa using h.1⟩

/--
`Writer::try_read_sync_into` of a range at or above `current_page`: true, and the buffer gets
exactly those bytes of `A`. Ranges below `current_page` look pages up in the page cache, whose
hashbrown table functions are uninterpreted declarations, and are not covered.

Premises: those of `live_read`.
Outcomes. A `wp` fact: the copy reads the tip's buffer memory.
- ok: `(true, A.extract offset (offset + buf.size))`, in a world that keeps every cell that
  existed and the disk (`Stays []`). The writer is still `Live` with the same `A` and `S`.
- panic, crash, divergence: never.
-/
theorem live_try_read (h : Live s w nm A S) (buf : Array U8) (offset : U64)
    (hlo : cpOf s * psOf s ≤ offset.toNat) (hend : offset.toNat + buf.size ≤ A.size) :
    wp (Writer.try_read_sync_into s buf offset)
      { ok := fun r w' => Buf.Stays [] w w' ∧ Live s w' nm A S ∧
          r = (true, A.extract offset.toNat (offset.toNat + buf.size)) } w := by
  obtain ⟨g, hi, -, -, -, -⟩ := h.inv
  obtain ⟨h1, h2, h3, h4, h5, hX⟩ := h.tip_range buf offset hlo hend
  refine wp_mono (PagedView.Laws.writer_try_read_sync_buffered s hi.shape.tip buf offset h1 h2
    h3 h4 h5) (fun r w' ⟨hst, _, _, _, hr⟩ => ⟨hst, h.of_stays hst, ?_⟩) id (fun _ h => h) id
  rw [hr, hX]

/-- A death at any point of `Writer::try_read_sync_into`, for a range at or above
`current_page`, keeps `S` recoverable, at each visited world whose disk is well formed, as
`M.crashSafe_of_wp` asks. The premises and the outcomes of the call are those of
`live_try_read`. -/
theorem live_try_read_always (h : Live s w nm A S) (buf : Array U8) (offset : U64)
    (hlo : cpOf s * psOf s ≤ offset.toNat) (hend : offset.toNat + buf.size ≤ A.size) :
    M.Always (Writer.try_read_sync_into s buf offset)
      (fun v => v.disk.WellFormed → CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) v) w :=
  fun _ ⟨_, hv⟩ hwfv => M.crashSafe_of_wp
    (Q := { ok := fun _ w' => CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) w' })
    (fun τ => wp_mono (live_try_read (h.withTape τ) buf offset hlo hend)
      (fun _ _ hr => crashSafe_of_stays (h.withTape τ).safeAt.2 hr.1) id (fun _ h => h) id)
    (fun _ _ h => h) (fun _ h => h.elim) id id hv hwfv

end pure

/-! ## Operations that issue requests -/

section io

open Commonware.Proofs.PagedFootOps
open Commonware.Proofs.PagedFoot (OwnBlob)

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {nm : BlobName} {A S : Bytes}

/-- The postcondition of a writer call: `Ok` satisfies `ok`. `Err` (the writer is dropped)
and a crash leave every crash state holding `S`. Never a panic, never divergence. -/
def livePost {α : Type} (id : Nat) (nm : BlobName) (ps : Nat) (S : Bytes)
    (ok : α → World → Prop) : Post (RRes α) where
  ok r w' :=
    match r with
    | .Ok x => ok x w'
    | .Err _ => CrashSafe (Recoverable id nm ps S) w'
  panic := False
  crash w' := CrashSafe (Recoverable id nm ps S) w'
  div := False

/-- The crash contents a writer call may leave, as `okI` states them, hold `S`. -/
theorem okI_recoverable {g : Ghost} (hi : Inv s w g) (hnm : g.nm = nm)
    (hfull : AllFull s g.f.visible) (hS : IsPre S (synced (psOf s) g)) (d : Disk)
    (hd : PagedAlways.okI s g d) : Recoverable s.blob.val.id nm (psOf s) S d := by
  unfold PagedAlways.okI at hd
  rw [hnm] at hd
  exact hd.mono fun c hc => (PagedJournal.Inv.prefixHeld hi hfull hc).pre hS

/-- `crashOk` of a live writer is the crash predicate. -/
theorem crashOk_recoverable {g : Ghost} (hi : Inv s w g) (hnm : g.nm = nm)
    (hfull : AllFull s g.f.visible) (hS : IsPre S (synced (psOf s) g)) {w' : World}
    (h : crashOk s g w') : CrashSafe (Recoverable s.blob.val.id nm (psOf s) S) w' :=
  fun d hd => okI_recoverable hi hnm hfull hS d (h d hd)

/-- In a `Clean` state with every byte flushed, the synced bytes are all the bytes. -/
theorem synced_clean {s' : Writer Blob Phase} {w' : World} {g' : Ghost} (hi : Inv s' w' g')
    (hc : cleanB s'.sync_state = true) (hf : Flushed s') :
    synced (psOf s') g' = dataOf w' s' g'.f := by
  obtain ⟨hpre, -⟩ := PagedJournal.Inv.synced_prefix hi
  rw [← hpre, PagedJournal.Inv.syncedLen_clean hi hc hf, ← PagedJournal.dataOf_size hi,
    PagedJournal.extract_self]

/--
`Writer::sync`. Ok: every byte the writer holds is durable, so the synced prefix becomes all
of `A`.

Premises: `Live s w nm A S`. Any sync state: a sync started by `start_sync` may be in
flight. Other tasks with requests of their own are not covered.
Outcomes.
- Ok `s'`: `Live s' w' nm A A`, the same blob and cache, state `Clean`.
- Err: the writer is dropped, every crash state holds `S`.
- Panic: never. Crash: every crash state holds `S`. Divergence: never.
- Every visited world, for every fuel: every crash state holds `S`.
-/
theorem live_sync [LawProof.OwnerDropsRun RawBytes.callerOwners] (h : Live s w nm A S) :
    wpv (SafeAt (Recoverable s.blob.val.id nm (psOf s) S)) (Writer.sync.closure_0 s)
      (livePost s.blob.val.id nm (psOf s) S fun s' w' =>
        Live s' w' nm A A ∧ s'.blob = s.blob ∧ s'.cache_ref = s.cache_ref ∧
          s'.sync_state = .Clean) w := by
  obtain ⟨g, hi, hnm, hfull, hA, hS⟩ := h.inv
  have hv := PagedAlways.wpv_sync blobDropSafe_close PagedAlways.blobDropAlways_close hi h.fits
    h.small
  have hu := PagedLocal.wpd_of_until (until_sync_shape (B := fun _ => False) within_drop_close s
    hi.shape.fields h.small h.fits (tkOk_of_syncRel hi.rel)) w
  refine ⟨wp_mono (wp_and_wpd hv.wp hu) (fun r w' hr => ?_) (fun hp => hp.1)
    (fun w' hc => crashOk_recoverable hi hnm hfull hS hc.1) (fun hd => hd.1), ?_⟩
  · obtain ⟨hr1, hr2⟩ := hr
    cases r with
    | Err e => exact crashOk_recoverable hi hnm hfull hS hr1
    | Ok s' =>
      obtain ⟨⟨g', hi', hnm', hdata, -, hfull', -⟩, hcl, hfl, hb, hcr, -⟩ := hr1
      obtain ⟨-, -, -, hsm', hft', hst', -, -⟩ := hr2 s' rfl
      refine ⟨⟨⟨g', hi', hnm'.trans hnm, hfull' hfull, hdata.trans hA, ?_⟩, hsm', hft'⟩,
        hb, hcr, hst'⟩
      rw [synced_clean hi' hcl hfl, hdata, hA]
      exact IsPre.refl A
  · exact hv.always.mono fun w' hs => hs.mono fun d hd => okI_recoverable hi hnm hfull hS d hd


/-- An `Ok` return of `Writer::start_sync` with less than one page buffered keeps the tip
buffer, `current_page` and the cache. Premises: `Shape`, `SmallTip`, `hst`, as
`until_flush_internal`. `Fits` is not used. -/
theorem until_start_sync_keeps [LawProof.OwnerDropsRun RawBytes.callerOwners]
    (s : Writer Blob Phase) {w0 : World} (hs : Shape s w0)
    (hsm : SmallTip s)
    (_hfit : Fits s) (hst : TkOk s.sync_state) :
    (Writer.start_sync.closure_0 s).Until (OwnBlob s.blob.val.id) (fun _ => False)
      (fun r => ∀ x, r = .Ok x → x.1.buffer = s.buffer ∧
        x.1.current_page = s.current_page ∧ x.1.cache_ref = s.cache_ref) := by
  rw [start_sync_writer_eq]
  unfold startSyncW
  refine M.until_onDrop (within_drop_writer within_drop_close s) ?_
  refine (until_flush_internal s hs.fields hsm hst true false
    (PagedFootOps.lent_drop_writer within_drop_close s)).bind fun x hx => ?_
  obtain ⟨r, s1⟩ := x
  obtain ⟨hb, hcr, hbuf, hcp, hk, -⟩ := hx
  have hid : s1.blob.val.id = s.blob.val.id := by rw [hb]
  cases r with
  | Err e => exact until_drop_err within_drop_close s1 hid _ fun _ h => nomatch h
  | Ok _ =>
    refine (until_id hid (until_startSyncSt hk s1.blob.val fun e he st => by
      rw [List.mem_singleton] at he
      subst he
      exact within_drop_writer within_drop_close { s1 with sync_state := st })).bind
      fun y _ => ?_
    exact M.until_pure _ fun x h => by cases h; exact ⟨hbuf, hcp, hcr⟩

/--
`Writer::start_sync`. Ok: the flush reached the blob and a sync may be in flight. Its
completion is not observed yet, so the synced prefix stays `S`.

Premises: `Live s w nm A S`. Other tasks with requests of their own are not covered.
Outcomes.
- Ok `(s', handle)`: `Live s' w' nm A S`, the same blob and cache.
- Err: the writer is dropped, every crash state holds `S`.
- Panic: never. Crash: every crash state holds `S`. Divergence: never.
- Every visited world, for every fuel: every crash state holds `S`.
-/
theorem live_start_sync (h : Live s w nm A S) :
    wpv (SafeAt (Recoverable s.blob.val.id nm (psOf s) S)) (Writer.start_sync.closure_0 s)
      (livePost s.blob.val.id nm (psOf s) S fun x w' =>
        Live x.1 w' nm A S ∧ x.1.blob = s.blob ∧ x.1.cache_ref = s.cache_ref) w := by
  obtain ⟨g, hi, hnm, hfull, hA, hS⟩ := h.inv
  have hv := PagedAlways.wpv_start_sync blobDropSafe_close PagedAlways.blobDropAlways_close hi
    h.fits h.small
  have hu := start_sync_keeps_spec blobDropSafe_close s w g hi h.fits h.small
  refine ⟨wp_mono (Buf.wp_and hv.wp hu) (fun r w' hr => ?_) (fun hp => hp.1)
    (fun w' hc => crashOk_recoverable hi hnm hfull hS hc.1) (fun hd => hd.1), ?_⟩
  · obtain ⟨hr1, hr2⟩ := hr
    cases r with
    | Err e => exact crashOk_recoverable hi hnm hfull hS hr1
    | Ok x =>
      obtain ⟨⟨g', hi', hnm', hdata, hsl, hfull', -⟩, -, -, hb, hcr, -, -⟩ := hr1
      obtain ⟨hbuf, hcp, -⟩ := hr2.2 x rfl
      have hps : psOf x.1 = psOf s := by unfold psOf; rw [hcr]
      have hsm' : SmallTip x.1 := by
        unfold SmallTip
        rw [hbuf, hps]
        exact h.small
      have hft' : Fits x.1 := by
        have hf := h.fits
        unfold Fits at hf ⊢
        unfold cpOf
        rw [hbuf, hps, hcp]
        exact hf
      refine ⟨⟨⟨g', hi', hnm'.trans hnm, hfull' hfull, hdata.trans hA, ?_⟩, hsm', hft'⟩, hb, hcr⟩
      have h1 := synced_isPre hi
      have h2 := synced_isPre hi'
      rw [hA] at h1
      rw [hdata, hA] at h2
      exact hS.trans (isPre_of_common h1 h2 (by rw [synced_size hi, synced_size hi']; exact hsl))
  · exact hv.always.mono fun w' hs => hs.mono fun d hd => okI_recoverable hi hnm hfull hS d hd

/-- `Writer::wait_for_sync` issues nothing. Its error path drops the writer. Every visited world
is safe for each crash invariant `I` that holds at the start. -/
theorem wait_for_sync_always_of
    {g : Ghost} {I : Disk → Prop} (hi : Inv s w g) (hs : SafeAt I w) :
    (Writer.wait_for_sync.closure_0 s).Always (SafeAt I) w := by
  rw [wait_for_sync_writer_eq]
  unfold waitSyncW
  rw [M.always_onDrop]
  refine M.UnwLe.always_bind (waitPending_unwLe_nil _ _) (waitPending_noPanic hi.held hi.rel) ?_
  -- The wait changes no cell: on an error the writer is dropped in an idle world.
  have hw := (noIssue_waitPending hi.rel).always hs
  refine PagedAlways.always_bind_safe hw
    (PagedFoot.wp_cells (PagedFoot.within_waitPending_io (id := s.blob.val.id)
        (PagedFoot.tkOk_of_rel hi.rel))
      (Q := {
        ok := fun x w1 => ∀ e, x.1 = .Err e → w1.pending = [] ∧ w1.Fresh ∧
          w1.cells = w.cells
        panic := True, crash := fun _ => True, div := True })
      (wp_waitPending hi.held hi.rel _ (fun _ _ _ => trivial)
        (fun _ _ hi1 hh1 _ hc1 _ _ => ⟨hi1, hh1.fresh, hc1⟩)
        (fun _ _ _ _ _ _ _ he => nomatch he))) fun x w1 hs1 hx => ?_
  obtain ⟨r, st1⟩ := x
  cases r with
  | Err e =>
    obtain ⟨hi1, hf1, hc1⟩ := hx e rfl
    obtain ⟨ha1, ho1⟩ := CountKept.of_cells hc1 hi.alive hi.out
    exact (M.always_safeAt_bind_noIssue fun _ => M.noIssue_pure _).mpr
      (PagedAlways.drop_writer_always_bufs PagedAlways.blobDropAlways_close blobDropSafe_close
        { s with sync_state := st1 } (hs := []) hi1 hf1 ha1
        (Buf.frame hi.shape.tip.bufs (Buf.keeps_of_cells hc1)).1 (by simpa [handles] using ho1)
        hs1)
  | Ok _ => exact M.always_pure.mpr hs1

/-- `wait_for_sync_always_of` for `okI` of a writer with the invariant. -/
theorem wait_for_sync_always
    {g : Ghost} (hi : Inv s w g) :
    (Writer.wait_for_sync.closure_0 s).Always (SafeAt (PagedAlways.okI s g)) w :=
  wait_for_sync_always_of hi (PagedAlways.safeAt_of_inv hi)

/--
`Writer::wait_for_sync`. Ok: a sync in flight completed. The synced prefix is kept. A
completed sync makes every byte durable, so `Writer::sync` after it raises it to `A`.

Premises: `Live s w nm A S`. Other tasks with requests of their own are not covered.
Outcomes.
- Ok `s'`: `Live s' w' nm A S`, only the sync state of the writer changed.
- Err: the writer is dropped, every crash state holds `S`.
- Panic: never. Crash: every crash state holds `S`. Divergence: never.
- Every visited world, for every fuel: every crash state holds `S`.
-/
theorem live_wait_for_sync (h : Live s w nm A S) :
    wpv (SafeAt (Recoverable s.blob.val.id nm (psOf s) S)) (Writer.wait_for_sync.closure_0 s)
      (livePost s.blob.val.id nm (psOf s) S fun s' w' =>
        Live s' w' nm A S ∧ s' = { s with sync_state := waited s.sync_state }) w := by
  obtain ⟨g, hi, hnm, hfull, hA, hS⟩ := h.inv
  have hw := wait_for_sync_spec blobDropSafe_close s w g hi
  refine ⟨wp_mono hw (fun r w' hr => ?_) (fun hp => hp)
    (fun w' hc => crashOk_recoverable hi hnm hfull hS hc) (fun hd => hd), ?_⟩
  · cases r with
    | Err e => exact crashOk_recoverable hi hnm hfull hS hr
    | Ok s' =>
      obtain ⟨rfl, ⟨g', hi', hnm', hdata, hsl, hfull', -⟩, -⟩ := hr
      refine ⟨⟨⟨g', hi', hnm'.trans hnm, hfull' hfull, hdata.trans hA, ?_⟩, h.small, h.fits⟩,
        rfl⟩
      have h1 := synced_isPre hi
      have h2 := synced_isPre hi'
      rw [hA] at h1
      rw [hdata, hA] at h2
      exact hS.trans (isPre_of_common h1 h2 (by rw [synced_size hi, synced_size hi']; exact hsl))
  · exact (wait_for_sync_always hi).mono fun w' hs =>
      hs.mono fun d hd => okI_recoverable hi hnm hfull hS d hd

end io

end Commonware.Proofs.PagedClient
