import Commonware.Proofs.PagedWriterSyncRules
import Commonware.Proofs.PagedFields
import Commonware.Proofs.ArcBlob
import Commonware.Proofs.PagedTipDrain
import Commonware.Proofs.PagedTipLaws
import Commonware.Core.AtomicLaws
import Commonware.Core.WeakCounter

/-!
# The invariant of the paged writer

`Writer` in `runtime/src/utils/buffer/paged/writer.rs` keeps, next to its blob, the number of
full pages on the blob (`current_page`), the checksum of the partial page it last flushed
(`partial_page_state`), the checksum a rewrite must keep (`durable_page_state`), the
durability state (`sync_state`) and the tip buffer. `Inv` relates them to the file of the
storage model and to every crash content of that file.

```text
 what a read sees (visible)        | page 0 | ... | page cp-1 | page cp (if flushed) |
                                     full, valid               validates to partial_page_state,
                                                               starts like the tip buffer
 every crash content               | page 0 | ... | page K-1 | page K ............. | anything
                                     equal to the snapshot     torn rewrite of d0 that keeps
                                     (K <= cp)                 its checksum a (if there is one)
```

The ghost `K, snap, dpage` is what the last completed sync made durable. It trails the
visible file over unsynced flushes, as `durable_page_state` trails `partial_page_state`.
`durable_page_state` names the checksum of `dpage` while the tip page is page `K` and the
state is not `Clean`. In a `Clean` state the visible file is the only crash content, the
ghost is the visible file, and `flush_internal` refreshes `durable_page_state` before use.

The tip buffer is a pair of handles into the memory of the world. Its bytes are the bytes
those handles show in `w` (`tipOf`), and its shape is `PagedTip.Laws.Inv` in `w`.

```text
 field          reads                                  kept by
 held, rel      disk, pending, done, next              Rest: a buffer step changes neither
 shape.tip      the cells of the tip's handles          Keeps of their foot (an I/O step),
                                                        Rely (a step of another task)
 vis, dur_part  tipOf w s, the bytes those cells show   the same two
 sizeOf, Fits   the fields offset and len only          every step
```
-/

namespace Commonware.Proofs.PagedInv

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedTip (un)

/-- Empty class kept only until `FixedJournal*` drops `[PathEnv]`. -/
class PathEnv : Prop

instance : PathEnv := ⟨⟩

/-- Dropping a `CacheRef` runs no I/O and changes nothing a proof can see: the generated drop
glue drops the lock of the cache, whose model has no destructor. In Rust the drop decrements
the counts of two `Arc` and frees the cache with the last reference. The stack erases `Arc`,
so there is no count to change. It cannot panic. -/
theorem PathEnv.drop_cache (c : cache.CacheRef) : core.mem.drop_glue c = pure () := rfl

/-- `Option::as_ref` of a shared option is the option (references are erased). -/
theorem PathEnv.as_ref {T : Type} (o : Option T) : core.option.Option.as_ref o = pure o := rfl

/-- `Widen<u64> for NonZeroU16` is `u64::from(self.get())`, by the model in `Std`. -/
theorem widen_u64_eq (x : core.num.nonzero.NonZero U16) :
    commonware_utils.Widen.widen (Self := core.num.nonzero.NonZero U16) (T := U64) x =
      pure x.val.toUInt64 := rfl

/-- `usize as u64` keeps the value. -/
theorem usize_toU64_val (x : Usize) : Usize.toU64 x = x.val :=
  RInt.toInt_inj.mp (RInt.toInt_cast_of_inRange (U := U64) x (RInt.inRange_toInt (T := Usize) x))

/-- `Widen<u64> for usize` keeps the value. -/
theorem widen_usize_u64_eq (x : Usize) :
    commonware_utils.Widen.widen (Self := Usize) (T := U64) x = pure x.val := by
  first
    | rfl
    | exact (congrArg pure (usize_toU64_val x) : (pure (Usize.toU64 x) : M U64) = pure x.val)

/-! ## Pages of a physical file -/

/-- Page `i` of a physical file with logical page size `ps`. -/
def pageAt (ps : Nat) (c : Bytes) (i : Nat) : Bytes :=
  c.extract (i * (ps + 12)) ((i + 1) * (ps + 12))

/-- A page that `validate_page` accepts as full: its checksum covers `ps` bytes. -/
def FullPage (ps : Nat) (p : Bytes) : Prop := ∃ a, pageResult p = some a ∧ a.len.toNat = ps

/-- What the last completed sync made durable. -/
structure Ghost where
  /-- The file of the blob. -/
  f : File
  /-- The name of the blob. -/
  nm : BlobName
  /-- The number of durable full pages. -/
  K : Nat
  /-- The durable full pages. -/
  snap : Bytes
  /-- The durable partial page `K` and its checksum, if there is one. -/
  dpage : Option (Bytes × ActiveChecksum)

/--
The invariant on the bytes of the blob in a crash state: the durable full pages are intact
and the durable partial page is a torn rewrite that keeps its checksum and the bytes it
covers (`Kept`). Nothing is said about later pages.
-/
def Dur (ps : Nat) (g : Ghost) (c : Bytes) : Prop :=
  g.K * (ps + 12) ≤ c.size ∧ (∀ i, i < g.K → pageAt ps c i = pageAt ps g.snap i) ∧
    ∀ d0 a, g.dpage = some (d0, a) →
      (g.K + 1) * (ps + 12) ≤ c.size ∧ Kept d0 a (pageAt ps c g.K)

/-! ## The invariant -/

section inv

variable {Phase : Type}

/-- The logical page size of the writer: `cache_ref.page_size()`. -/
def psOf (s : Writer Blob Phase) : Nat := (WriterEnv.pageSizeOf s.cache_ref).val.toNat

/-- `current_page` as a number. -/
def cpOf (s : Writer Blob Phase) : Nat := s.current_page.toNat

/-- The handles the writer holds: the prefix chunks and the tail of its tip buffer. -/
def handles (s : Writer Blob Phase) : List Buf.Handle :=
  [.bufs s.buffer.«prefix», .mut s.buffer.tail]

/-- The bytes the writer has buffered, as its handles show them in `w`. -/
def tipOf (w : World) (s : Writer Blob Phase) : Bytes := PagedTip.Laws.content w s.buffer

/-- The fields of a writer that involve no I/O, in `w`: the tip buffer satisfies its
invariant (the writer holds no other handle), has the page size of the cache and starts at
`current_page`, and `durable_page_state` is unset when no partial page was flushed. -/
structure Shape (s : Writer Blob Phase) (w : World) : Prop where
  ps_pos : 0 < psOf s
  tip : PagedTip.Laws.Inv w [] s.buffer
  tip_ps : un s.buffer.page_size = psOf s
  tip_off : s.buffer.offset.toNat = cpOf s * psOf s
  ds_none : s.partial_page_state = none → s.durable_page_state = none

/-- The fields of `Shape` that read no world. A footprint (`M.Until`, `M.Within`) is a fact
about every run in no particular world, so the walks of the writer's methods take these, and
what they say of a returned writer is these too: a method may move the tip to new memory. -/
structure Fields (s : Writer Blob Phase) : Prop where
  ps_pos : 0 < psOf s
  tip_ps : un s.buffer.page_size = psOf s
  tip_off : s.buffer.offset.toNat = cpOf s * psOf s
  ds_none : s.partial_page_state = none → s.durable_page_state = none

theorem Shape.fields {s : Writer Blob Phase} {w : World} (h : Shape s w) : Fields s :=
  ⟨h.ps_pos, h.tip_ps, h.tip_off, h.ds_none⟩

/-- What a read of the blob sees, `v`, for buffered bytes `t`: `current_page` pages, then
one more page exactly when `partial_page_state` is set. That page validates to it, is
partial, its other slot is inert, and `t` starts with the bytes it covers. Whether the pages
below `current_page` are valid is not part of it: see `AllFull`. -/
structure Vis (s : Writer Blob Phase) (t v : Bytes) : Prop where
  size : v.size = (cpOf s + if s.partial_page_state.isSome then 1 else 0) * (psOf s + 12)
  part : ∀ a, s.partial_page_state = some a →
    pageResult (pageAt (psOf s) v (cpOf s)) = some a ∧ a.len.toNat < psOf s ∧
      inertB (pageAt (psOf s) v (cpOf s)) a = true ∧
      a.len.toNat ≤ t.size ∧
      ∀ j, j < a.len.toNat → t[j]? = (pageAt (psOf s) v (cpOf s))[j]?

/--
Every page below `current_page` of the bytes `v` is a valid full page. This is not part of
`Inv`: `Recovery::open` validates only the last valid page ("Earlier pages are not scanned"),
so a blob that a crash left with a torn interior page opens with such a page below
`current_page`. Every method keeps `AllFull` (it writes at or after `current_page`), `open`
gives it for a blob whose earlier pages are valid, and `truncate` gives it when the pages
below the new size are valid, which is what a forward scan establishes. The statements about
valid prefixes of crash states need it.
-/
def AllFull (s : Writer Blob Phase) (v : Bytes) : Prop :=
  ∀ i, i < cpOf s → FullPage (psOf s) (pageAt (psOf s) v i)

/--
The invariant of a writer `s` in world `w`, for a ghost `g`.

- `held`, `rel`: the blob is a plain handle of a fresh, well formed world, and `sync_state`
  describes what is pending (`SyncRel`).
- `shape`, `vis`: the fields without I/O and what a read sees, with the tip buffer in `w`.
- `K_le`, `snap_eq`, `dur`, `dur_part`: the ghost. The first `K` visible pages are the
  snapshot, every crash content satisfies `Dur`, and the durable partial page `d0` validates
  to its checksum and is partial with an inert other slot. While it is the tip page, the tip
  starts with the bytes it covers and the flushed partial page covers at least as much.
- `ds_dirty`, `ds_clean`: outside `Clean`, `durable_page_state` is the checksum of the durable
  partial page while the tip page is page `K`, and unset after the tip moved on. In `Clean`
  the ghost is the visible file.
- `alive`, `out`: the count cell of the blob's `Arc` holds a reference (the writer's own), so a
  drop or a clone of it is defined, and no handle of the tip reaches that cell.
-/
structure Inv (s : Writer Blob Phase) (w : World) (g : Ghost) : Prop where
  held : Held s.blob.val.id g.f g.nm w
  rel : SyncRel s.blob.val.id g.f w s.sync_state
  shape : Shape s w
  vis : Vis s (tipOf w s) g.f.visible
  K_le : g.K ≤ cpOf s
  snap_eq : ∀ i, i < g.K → pageAt (psOf s) g.f.visible i = pageAt (psOf s) g.snap i
  dur : ∀ c, Cuts g.f c → Dur (psOf s) g c
  dur_part : ∀ d0 a, g.dpage = some (d0, a) →
    d0.size = psOf s + 12 ∧ pageResult d0 = some a ∧ a.len.toNat < psOf s ∧
      inertB d0 a = true ∧
      (g.K = cpOf s → (∀ j, j < a.len.toNat → (tipOf w s)[j]? = d0[j]?) ∧
        ∀ p, s.partial_page_state = some p → a.len.toNat ≤ p.len.toNat)
  ds_dirty : cleanB s.sync_state = false →
    s.durable_page_state = if g.K = cpOf s then g.dpage.map (·.2) else none
  ds_clean : cleanB s.sync_state = true →
    g.K = cpOf s ∧ g.snap = g.f.visible ∧
      g.dpage = s.partial_page_state.map fun a => (pageAt (psOf s) g.f.visible (cpOf s), a)
  alive : s.blob.Alive w
  out : s.blob.strong.id ∉ Buf.foot w (handles s)

/-- The invariant of a writer: `Inv` for some ghost. Every public method keeps it. -/
def WriterInv (s : Writer Blob Phase) (w : World) : Prop := ∃ g, Inv s w g

/-- In every state a crash leaves the blob linked under its name with bytes that satisfy
`Dur`: the form of DESIGN.md section 7. -/
theorem Inv.crashSafe {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g) :
    CrashSafe (FileIn s.blob.val.id g.nm (Dur (psOf s) g)) w :=
  (h.rel.crashSafe_iff h.held.plain).mpr h.dur

end inv

/-! ## The invariant across steps -/

section step

variable {Phase : Type}

open Commonware.Buf (Keeps foot Rely)
open Commonware.Proofs.PagedTip.Laws (Rest)

/-- The handle of a blob reads only the disk, the requests and the ticket counter. -/
theorem held_rest {id : Nat} {f : File} {nm : BlobName} {w w' : World} (h : Held id f nm w)
    (hr : Rest w w') : Held id f nm w' := by
  obtain ⟨hd, hp, hdn, hn, -⟩ := hr
  refine ⟨⟨?_, ?_⟩, ?_, ?_⟩
  · rw [hdn, hn]; exact h.fresh.done
  · rw [hp, hn]; exact h.fresh.pending
  · rw [hd]; exact h.wf
  · rw [hd]; exact h.plain

/-- The relation of a sync state reads only the requests in flight and done. -/
theorem syncRel_rest {id : Nat} {f : File} {w w' : World} {st : SyncState}
    (h : SyncRel id f w st) (hr : Rest w w') : SyncRel id f w' st := by
  obtain ⟨-, hp, hdn, -⟩ := hr
  have hrep : ∀ t, w'.reply? t = w.reply? t := fun t => by
    simp only [World.reply?, hdn]
  cases h with
  | clean h1 h2 => exact .clean (by rw [hp]; exact h1) h2
  | dirty h1 => exact .dirty (by rw [hp]; exact h1)
  | busy t h1 h2 => exact .busy t (by rw [hp]; exact h1) (by rw [hrep]; exact h2)
  | done t r h1 h2 h3 h4 =>
    exact .done t r (by rw [hp]; exact h1) (by rw [hrep]; exact h2) h3 h4

/-- The buffered bytes are as many as the field `len` says. -/
theorem Shape.tip_size {s : Writer Blob Phase} {w : World} (h : Shape s w) :
    (tipOf w s).size = un s.buffer.len :=
  h.tip.content_size

/-- An effect that keeps the cells of the tip's handles keeps the shape and the bytes. -/
theorem Shape.frame {s : Writer Blob Phase} {w w' : World} (h : Shape s w)
    (hk : Keeps (foot w (handles s)) w w') : Shape s w' ∧ tipOf w' s = tipOf w s := by
  obtain ⟨hi, hc, -⟩ := h.tip.frame hk
  exact ⟨⟨h.ps_pos, hi, h.tip_ps, h.tip_off, h.ds_none⟩, hc⟩

/-- A step after which the tip's handles are valid and show the same bytes keeps the shape
and the bytes. A buffer law gives both for the handles it spares. -/
theorem Shape.move {s : Writer Blob Phase} {w w' : World} (h : Shape s w)
    (hb : Buf.Bufs w' (handles s)) (hu : Buf.Unmoved (handles s) w w') :
    Shape s w' ∧ tipOf w' s = tipOf w s := by
  obtain ⟨hi, hc⟩ := h.tip.of_views hb (hu _ (by simp [handles])) (hu _ (by simp [handles]))
  exact ⟨⟨h.ps_pos, hi, h.tip_ps, h.tip_off, h.ds_none⟩, hc⟩

/-- A step of other tasks while the writer holds its handles keeps the shape and the bytes. -/
theorem Shape.rely {s : Writer Blob Phase} {w w' : World} (h : Shape s w)
    (hr : Rely (handles s) w w') : Shape s w' ∧ tipOf w' s = tipOf w s := by
  obtain ⟨hi, hc, -⟩ := h.tip.rely hr
  exact ⟨⟨h.ps_pos, hi, h.tip_ps, h.tip_off, h.ds_none⟩, hc⟩

/-- A step that changes no cell keeps the shape and the bytes of the tip. -/
theorem Shape.of_cells {s : Writer Blob Phase} {w w' : World} (h : Shape s w)
    (hc : w'.cells = w.cells) : Shape s w' ∧ tipOf w' s = tipOf w s :=
  h.frame (Buf.keeps_of_cells hc)

/-! ### The count cell of the blob's `Arc`

A step keeps the count of the writer's `Arc` when it changes no cell outside the tip's
footprint and the tip's handles then reach only cells of that footprint or new cells. Buffer
calls on other handles keep it when those handles reach no cell of it either. -/

/-- What a step from `w` to `w'` leaves of the count cell of the writer's blob: from a live
count outside the tip's footprint, a live count outside the tip's footprint. -/
def CountKept (s : Writer Blob Phase) (w w' : World) : Prop :=
  s.blob.Alive w → s.blob.strong.id ∉ foot w (handles s) →
    s.blob.Alive w' ∧ s.blob.strong.id ∉ foot w' (handles s)

theorem CountKept.refl (s : Writer Blob Phase) (w : World) : CountKept s w w :=
  fun ha ho => ⟨ha, ho⟩

theorem CountKept.trans {s : Writer Blob Phase} {w₁ w₂ w₃ : World} (h₁ : CountKept s w₁ w₂)
    (h₂ : CountKept s w₂ w₃) : CountKept s w₁ w₃ :=
  fun ha ho => let ⟨a, o⟩ := h₁ ha ho; h₂ a o

/-- A cell that holds a value exists. -/
theorem lt_of_holds {T : Type} [Cell T] {w : World} {i : Nat} {x : T} {l : LockState}
    (h : w.Holds i x l) : i < w.cells.length := by
  rcases Nat.lt_or_ge i w.cells.length with h1 | h1
  · exact h1
  · have h' : w.cells[i]? = some ⟨Cell.enc x, l⟩ := h
    rw [List.getElem?_eq_none h1] at h'
    exact nomatch h'

/-- A live count outside the tip's footprint across a step that changed, of the cells of `w`,
only cells of that footprint, after which the handles `hs` reach cells of that footprint or
new cells: live, and outside the footprint of `hs`. The tip laws state both premises for the
tip they return. -/
theorem count_out {s : Writer Blob Phase} {w w' : World} {hs : List Buf.Handle}
    (ha : s.blob.Alive w) (ho : s.blob.strong.id ∉ foot w (handles s))
    (hc : Buf.CellsOut (foot w (handles s)) w w')
    (hf : Buf.FootFrom (foot w (handles s)) w w' hs) :
    s.blob.Alive w' ∧ s.blob.strong.id ∉ foot w' hs := by
  obtain ⟨n, l, hh, h1⟩ := ha
  have hh' : w.cells[s.blob.strong.id]? = some ⟨Cell.enc n, l⟩ := hh
  exact ⟨⟨n, l, hc.slot ho hh', h1⟩, hf.not_mem ho (lt_of_holds hh)⟩

/-- A step that keeps the count cell keeps a live count live. -/
theorem alive_of_keeps {T : Type} {a : Std.Arc T} {w w' : World} (ha : a.Alive w)
    (hk : Keeps [a.strong.id] w w') : a.Alive w' := by
  obtain ⟨n, l, hh, h1⟩ := ha
  refine ⟨n, l, ?_, h1⟩
  show w'.cells[a.strong.id]? = some ⟨Cell.enc n, l⟩
  rw [hk.2 _ (List.mem_singleton_self _)]
  exact hh

/-- A step that changes no cell keeps a live count live. -/
theorem alive_of_cells {T : Type} {a : Std.Arc T} {w w' : World} (ha : a.Alive w)
    (hc : w'.cells = w.cells) : a.Alive w' := by
  obtain ⟨n, l, hh, h1⟩ := ha
  refine ⟨n, l, ?_, h1⟩
  show w'.cells[a.strong.id]? = some ⟨Cell.enc n, l⟩
  rw [hc]
  exact hh

/-- A step that changed, of the cells of `w`, only cells of `fp` keeps a live count outside
`fp` live. -/
theorem alive_of_cellsOut {T : Type} {a : Std.Arc T} {w w' : World} {fp : List Nat}
    (ha : a.Alive w) (hc : Buf.CellsOut fp w w') (hn : a.strong.id ∉ fp) : a.Alive w' := by
  obtain ⟨n, l, hh, h1⟩ := ha
  have hh' : w.cells[a.strong.id]? = some ⟨Cell.enc n, l⟩ := hh
  exact ⟨n, l, hc.slot hn hh', h1⟩

/-- A step that keeps every cell of `w` keeps a live count live. -/
theorem alive_of_keeps_range {T : Type} {a : Std.Arc T} {w w' : World} (ha : a.Alive w)
    (hk : Keeps (List.range w.cells.length) w w') : a.Alive w' := by
  obtain ⟨n, l, hh, h1⟩ := ha
  refine ⟨n, l, ?_, h1⟩
  have hlt := lt_of_holds hh
  show w'.cells[a.strong.id]? = some ⟨Cell.enc n, l⟩
  rw [hk.2 _ (List.mem_range.mpr hlt)]
  exact hh

/-- A step that changed, of the cells of `w`, only cells of `fp` keeps a cell of `w`
outside `fp`. -/
theorem keeps_one {fp : List Nat} {w w' : World} {c : Nat} (h : Buf.CellsOut fp w w')
    (hlt : c < w.cells.length) (hc : c ∉ fp) : Keeps [c] w w' :=
  ⟨h.1, fun i hi => by rw [List.mem_singleton] at hi; subst hi; exact h.2 _ hlt hc⟩

/-- No cell of `w` changed, then of those only `c`: of the cells of `w` only `c` changed. -/
theorem cellsOut_nil_trans {c : Nat} {w w₁ w₂ : World} (h₁ : Buf.CellsOut [] w w₁)
    (h₂ : Buf.CellsOut [c] w₁ w₂) : Buf.CellsOut [c] w w₂ :=
  (h₁.mono fun _ h => absurd h List.not_mem_nil).trans h₂ fun _ _ h => h

/-- A step that keeps every cell of `w` changed no cell of `w`. -/
theorem cellsOut_of_keepsRange {w w' : World} (h : Buf.Keeps (List.range w.cells.length) w w') :
    Buf.CellsOut [] w w' :=
  ⟨h.1, fun c hc _ => h.2 c (List.mem_range.mpr hc)⟩

/-- No cell of `w` changed, then no cell of `w` changed again. -/
theorem cellsOut_nil_keeps {fp : List Nat} {w w₁ w₂ : World} (h₁ : Buf.CellsOut fp w w₁)
    (h₂ : Buf.Keeps (List.range w.cells.length) w₁ w₂) : Buf.CellsOut fp w w₂ :=
  ⟨Nat.le_trans h₁.1 h₂.1, fun c hc hn => (h₂.2 c (List.mem_range.mpr hc)).trans (h₁.2 c hc hn)⟩

/-- After a step that changed no cell of `w`, handles that were valid in `w` reach the cells
they reached in `w`. -/
theorem foot_of_cellsOut_nil {w w' : World} {hs : List Buf.Handle} (hb : Buf.Bufs w hs)
    (hc : Buf.CellsOut [] w w') : Buf.foot w' hs = Buf.foot w hs :=
  Buf.foot_keeps hb ⟨hc.1, fun c hm => hc.2 c (Buf.foot_lt hb c hm) List.not_mem_nil⟩

/-- A step of a writer that changed no cell of `w` and kept its tip buffer: the handles of the
writer it returns reach the cells the writer's handles reached in `w`. -/
theorem footFrom_same {w w' : World} {s s' : Writer Blob Phase} (hb : Buf.Bufs w (handles s))
    (hc : Buf.CellsOut [] w w') (hbuf : s'.buffer = s.buffer) :
    Buf.FootFrom (Buf.foot w (handles s)) w w' (handles s') := fun c hm => by
  have hh : handles s' = handles s := by unfold handles; rw [hbuf]
  rw [hh, foot_of_cellsOut_nil hb hc] at hm
  exact .inl hm

/-- A step that changed no cell of `w` followed by one whose handles reach new cells only. -/
theorem footFrom_nil_trans {w w₁ w₂ : World} {hs : List Buf.Handle} (h₁ : Buf.CellsOut [] w w₁)
    (h₂ : Buf.FootFrom [] w₁ w₂ hs) : Buf.FootFrom [] w w₂ hs :=
  fun c hm => (h₂ c hm).imp id fun h => Nat.le_trans h₁.1 h

/-- A step that keeps the count cell and the cells of the tip's handles. -/
theorem CountKept.of_cell {s : Writer Blob Phase} {w w' : World}
    (hb : Buf.Bufs w (handles s)) (hk : Keeps (foot w (handles s)) w w')
    (hc : Keeps [s.blob.strong.id] w w') : CountKept s w w' :=
  fun ha ho => ⟨alive_of_keeps ha hc, by rw [Buf.foot_keeps hb hk]; exact ho⟩

/-- A step that keeps every cell of `w` keeps the cells the tip's handles reach. -/
theorem foot_handles_keeps {s : Writer Blob Phase} {w w' : World} (hb : Buf.Bufs w (handles s))
    (hk : Keeps (List.range w.cells.length) w w') : foot w' (handles s) = foot w (handles s) :=
  Buf.foot_keeps hb (Buf.keeps_mono hk fun c hc => List.mem_range.mpr (Buf.foot_lt hb c hc))

/-- A run of buffer calls that changed no cell of `w` and spared the tip's handles. -/
theorem CountKept.of_stays_spared {s : Writer Blob Phase} {w w' : World}
    (hst : Buf.Stays (foot w []) w w') (hb : Buf.Bufs w (handles s))
    (hsp : Buf.Spared (handles s) w w') : CountKept s w w' := fun ha ho => by
  have hc : Buf.CellsOut (foot w (handles s)) w w' :=
    (Buf.CellsOut.of_stays hst).mono (by rw [Buf.foot_nil]; exact fun _ h => nomatch h)
  exact count_out ha ho hc fun c hm => by rw [hsp.foot hb] at hm; exact .inl hm

/-- A step that keeps the cells of `w` outside `fp`, a part of the tip's footprint, after
which the tip's handles reach cells of that footprint or new cells. -/
theorem CountKept.of_cellsOut {s : Writer Blob Phase} {w w' : World} {fp : List Nat}
    (hc : Buf.CellsOut fp w w') (hfp : ∀ c ∈ fp, c ∈ foot w (handles s))
    (hff : Buf.FootFrom (foot w (handles s)) w w' (handles s)) : CountKept s w w' := by
  intro ha ho
  obtain ⟨n, l, hh, h1⟩ := ha
  have hh' : w.cells[s.blob.strong.id]? = some ⟨Cell.enc n, l⟩ := hh
  exact ⟨⟨n, l, hc.slot (fun hm => ho (hfp _ hm)) hh', h1⟩, hff.not_mem ho (lt_of_holds hh)⟩

/-- A step that keeps the cells of `w` outside `fp`, a part of the tip's footprint, and the
cells of the tip's handles. -/
theorem CountKept.of_keeps {s : Writer Blob Phase} {w w' : World} {fp : List Nat}
    (hc : Buf.CellsOut fp w w') (hfp : ∀ c ∈ fp, c ∈ foot w (handles s))
    (hb : Buf.Bufs w (handles s)) (hk : Keeps (foot w (handles s)) w w') : CountKept s w w' :=
  CountKept.of_cellsOut hc hfp fun c hc' => by rw [Buf.foot_keeps hb hk] at hc'; exact .inl hc'

/-- A step that changes no cell. -/
theorem CountKept.of_cells {s : Writer Blob Phase} {w w' : World} (h : w'.cells = w.cells) :
    CountKept s w w' :=
  CountKept.of_cellsOut (fp := []) (Buf.CellsOut.of_cells h) (fun _ hm => nomatch hm)
    fun c hc => by rw [Buf.foot_of_cells h] at hc; exact .inl hc

/-- A buffer call that takes no handle and keeps the cells of the tip's handles. -/
theorem CountKept.of_stays_nil {s : Writer Blob Phase} {w w' : World}
    (hst : Buf.Stays (foot w []) w w') (hb : Buf.Bufs w (handles s))
    (hk : Keeps (foot w (handles s)) w w') : CountKept s w w' :=
  CountKept.of_keeps (Buf.CellsOut.of_stays hst)
    (fun c hm => by rw [Buf.foot_nil] at hm; exact nomatch hm) hb hk

/-- The invariant moves to a world where the tip has its shape and shows the same bytes, the
blob and its sync state relate as before, and the count cell is kept. -/
theorem Inv.step {s : Writer Blob Phase} {w w' : World} {g : Ghost} (h : Inv s w g)
    (hs : Shape s w') (ht : tipOf w' s = tipOf w s) (hh : Held s.blob.val.id g.f g.nm w')
    (hrel : SyncRel s.blob.val.id g.f w' s.sync_state) (hcnt : CountKept s w w') :
    Inv s w' g := by
  obtain ⟨ha, ho⟩ := hcnt h.alive h.out
  refine ⟨hh, hrel, hs, ?_, h.K_le, h.snap_eq, h.dur, ?_, h.ds_dirty, h.ds_clean, ha, ho⟩
  · rw [ht]; exact h.vis
  · rw [ht]; exact h.dur_part

/-- An effect that keeps the cells of the tip's handles, the blob's relations and the count
cell keeps the invariant. An awaited request of the storage model is one. -/
theorem Inv.frame {s : Writer Blob Phase} {w w' : World} {g : Ghost} (h : Inv s w g)
    (hk : Keeps (foot w (handles s)) w w') (hh : Held s.blob.val.id g.f g.nm w')
    (hrel : SyncRel s.blob.val.id g.f w' s.sync_state) (hcnt : CountKept s w w') : Inv s w' g :=
  let ⟨hs, ht⟩ := h.shape.frame hk
  h.step hs ht hh hrel hcnt

/-- A step after which the tip's handles are valid and show the same bytes, and the blob's
relations and the count cell hold, keeps the invariant. -/
theorem Inv.move {s : Writer Blob Phase} {w w' : World} {g : Ghost} (h : Inv s w g)
    (hb : Buf.Bufs w' (handles s)) (hu : Buf.Unmoved (handles s) w w')
    (hh : Held s.blob.val.id g.f g.nm w') (hrel : SyncRel s.blob.val.id g.f w' s.sync_state)
    (hcnt : CountKept s w w') : Inv s w' g :=
  let ⟨hs, ht⟩ := h.shape.move hb hu
  h.step hs ht hh hrel hcnt

/-- A step of other tasks that leaves the rest of the world and the count cell keeps the
invariant. -/
theorem Inv.rely {s : Writer Blob Phase} {w w' : World} {g : Ghost} (h : Inv s w g)
    (hr : Rely (handles s) w w') (hrest : Rest w w') (hcnt : CountKept s w w') : Inv s w' g :=
  let ⟨hs, ht⟩ := h.shape.rely hr
  h.step hs ht (held_rest h.held hrest) (syncRel_rest h.rel hrest) hcnt

/-- A step that changes no cell keeps the invariant with the blob's relations. -/
theorem Inv.of_cells {s : Writer Blob Phase} {w w' : World} {g : Ghost} (h : Inv s w g)
    (hc : w'.cells = w.cells) (hh : Held s.blob.val.id g.f g.nm w')
    (hrel : SyncRel s.blob.val.id g.f w' s.sync_state) : Inv s w' g :=
  h.frame (Buf.keeps_of_cells hc) hh hrel (CountKept.of_cells hc)

end step

/-! ## The ghost of a `Clean` state -/

theorem cleanB_eq {st : SyncState} (h : cleanB st = true) : st = .Clean := by
  cases st <;> simp [cleanB] at h ⊢

/-- The size of a page that lies inside the file. -/
theorem pageAt_size (ps : Nat) (c : Bytes) (i : Nat) (h : (i + 1) * (ps + 12) ≤ c.size) :
    (pageAt ps c i).size = ps + 12 := by
  simp only [pageAt, Array.size_extract]
  rw [Nat.min_eq_left h, Nat.add_mul]
  omega

section clean

variable {Phase : Type}

/-- The ghost of a `Clean` state: the visible file. -/
def cleanGhost (s : Writer Blob Phase) (f : File) (nm : BlobName) : Ghost where
  f := f
  nm := nm
  K := cpOf s
  snap := f.visible
  dpage := s.partial_page_state.map fun a => (pageAt (psOf s) f.visible (cpOf s), a)

/--
In a `Clean` state the invariant holds for the ghost made of the visible file, whatever
`durable_page_state` holds: a crash loses nothing, so the visible pages are the durable ones.
This is where the ghost catches up after a sync, also one that completed behind a
`start_sync` handle.
-/
theorem Inv.of_clean {s : Writer Blob Phase} {w : World} {f : File} {nm : BlobName}
    (hh : Held s.blob.val.id f nm w) (hrel : SyncRel s.blob.val.id f w s.sync_state)
    (hc : cleanB s.sync_state = true) (hs : Shape s w) (hv : Vis s (tipOf w s) f.visible)
    (ha : s.blob.Alive w) (ho : s.blob.strong.id ∉ Buf.foot w (handles s)) :
    Inv s w (cleanGhost s f nm) := by
  have hrel' := hrel
  rw [cleanB_eq hc] at hrel'
  have hpart : ∀ d0 a, (cleanGhost s f nm).dpage = some (d0, a) →
      s.partial_page_state = some a ∧ d0 = pageAt (psOf s) f.visible (cpOf s) := by
    intro d0 a hd
    cases hp : s.partial_page_state with
    | none => simp [cleanGhost, hp] at hd
    | some a' =>
      simp only [cleanGhost, hp, Option.map_some, Option.some.injEq, Prod.mk.injEq] at hd
      exact ⟨by rw [hd.2], hd.1.symm⟩
  have hsz : ∀ a, s.partial_page_state = some a →
      f.visible.size = (cpOf s + 1) * (psOf s + 12) := by
    intro a hp
    have := hv.size
    simpa [hp] using this
  refine ⟨hh, hrel, hs, hv, Nat.le_refl _, fun _ _ => rfl, fun c hc' => ?_,
    fun d0 a hd => ?_, fun h => (by rw [hc] at h; cases h), fun _ => ⟨rfl, rfl, rfl⟩, ha, ho⟩
  · rw [hrel'.cuts_clean hc']
    refine ⟨?_, fun _ _ => rfl, fun d0 a hd => ?_⟩
    · rw [hv.size]
      exact Nat.mul_le_mul_right _ (Nat.le_add_right _ _)
    · obtain ⟨hp, rfl⟩ := hpart d0 a hd
      exact ⟨Nat.le_of_eq (hsz a hp).symm, TornRewrite.refl _ _ _⟩
  · obtain ⟨hp, rfl⟩ := hpart d0 a hd
    obtain ⟨h1, h2, h3, _, h5⟩ := hv.part a hp
    refine ⟨pageAt_size _ _ _ (Nat.le_of_eq (hsz a hp).symm), h1, h2, h3, fun _ => ⟨h5, ?_⟩⟩
    intro p hp'
    rw [hp] at hp'
    cases hp'
    exact Nat.le_refl _

end clean

/-! ## Dropping the writer -/

/--
The total form of `Runtime.crashSafePost`: wherever the computation stops the world is crash
safe for `I`, it does not panic, and it ends.
-/
def safePost {α : Type} (I : Disk → Prop) (ok : α → World → Prop) : Post α where
  ok a w := CrashSafe I w ∧ ok a w
  panic := False
  crash w := CrashSafe I w
  div := False

/--
What the proofs assume of the destructor of the blob handle, which extracted code takes as an
instance: on an idle, fresh, well formed world it adds no crash state, never panics, ends
and leaves the cells as they are. A writer is dropped on every error path, and the drop of
its `Arc<B>` is this destructor. `Blob.close`, the drop of the last handle of an open,
meets it (`blobDropSafe_close`): it issues a close, which takes effect at once.
-/
def BlobDropSafe [core.marker.Destruct Blob] : Prop :=
  ∀ (b : Blob) (w : World) (I : Disk → Prop), w.pending = [] → w.Fresh → w.disk.WellFormed →
    CrashSafe I w → wp (core.mem.drop_glue b) (safePost I fun _ w' => w'.cells = w.cells) w

/-- `Blob.close` meets `BlobDropSafe`: the drop of the last handle of an open. -/
theorem blobDropSafe_close : @BlobDropSafe ⟨Blob.close⟩ := by
  intro b w I hi hf hwf hs
  show wp (Blob.close b) _ w
  rw [wp_close hi hf]
  refine ⟨fun d hd => CrashSafe.after_of_cut hi
    (completionWithin_of_wellFormed hwf _ (by cases World.fateOf (w.tape w.pos) <;> rfl))
    (CrashSafe.cutAt hs hi rfl) d ((World.crashStates_closed w b.id d).mp hd), rfl⟩

/-- The destructor of a writer: the drop of the counted `Arc` of its blob handle, then the drop
of its tip buffer (`PagedTip.Laws.within_drop`, `PagedTip.Laws.wp_drop`), one stack entry each:
when the first panics, the tip buffer still drops. The cache reference drops nothing
(`PathEnv.drop_cache`). -/
theorem drop_writer_eq {Phase : Type} [core.marker.Destruct Blob] (x : Writer Blob Phase) :
    core.mem.drop_glue x =
      M.dropParts [core.mem.drop_glue x.blob, core.mem.drop_glue x.buffer] := rfl

/-- The destructor of a writer as a step, where the drop of the blob handle does not panic: that
drop, then the drop of the tip buffer.
Premise: the drop of the blob handle ends normally in a world where the drop of the tip buffer
meets `Q`, or crashes or diverges as `Q` allows. It never panics. -/
theorem wp_drop_writer_seq {Phase : Type} [core.marker.Destruct Blob] (x : Writer Blob Phase)
    {Q : Post Unit} {w : World}
    (h : wp (core.mem.drop_glue x.blob)
      { ok := fun _ w' => wp (core.mem.drop_glue x.buffer) Q w', panic := False,
        crash := Q.crash, div := Q.div } w) :
    wp (core.mem.drop_glue x) Q w := by
  rw [drop_writer_eq]
  refine M.wp_dropParts_cons (wp_mono h (fun _ w' h' => ?_) id (fun _ h' => h') id)
  show wp (M.dropParts [core.mem.drop_glue x.buffer]) Q w'
  rw [M.dropParts_single, wp_erase]
  exact h'

/-- A step of buffer calls keeps the disk and the requests, so every crash state. -/
theorem crashSafe_of_stays {I : Disk → Prop} {fp : List Nat} {w w' : World} (h : CrashSafe I w)
    (hs : Buf.Stays fp w w') : CrashSafe I w' := by
  obtain ⟨hd, hp, -⟩ := hs
  intro d hd'
  apply h d
  unfold crashStates inflight at hd' ⊢
  rw [hd, hp] at hd'
  exact hd'

/-- A step that changes, of the cells of `w₁`, only cells of handles that reach cells new
since `w` changes no cell of `w`. -/
theorem cellsOut_new {fp : List Nat} {w w₁ w₂ : World} {hs : List Buf.Handle}
    (h₁ : Buf.CellsOut fp w w₁) (hff : Buf.FootFrom [] w w₁ hs)
    (h₂ : Buf.CellsOut (Buf.foot w₁ hs) w₁ w₂) : Buf.CellsOut fp w w₂ :=
  h₁.trans h₂ fun c hc hm => by
    rcases hff c hm with h | h
    · cases h
    · omega

/-- A step that changed, of the cells of `w`, only `fp`, then the drop of handles `hs` that
reach cells of `fp` or new ones, and one more cell `c`: of the cells of `w` only `c` and `fp`
changed. -/
theorem cellsOut_drop {fp : List Nat} {c : Nat} {hs : List Buf.Handle} {w w₁ w₂ : World}
    (h₁ : Buf.CellsOut fp w w₁) (hff : Buf.FootFrom fp w w₁ hs)
    (h₂ : Buf.CellsOut (c :: Buf.foot w₁ hs) w₁ w₂) : Buf.CellsOut (c :: fp) w w₂ :=
  (h₁.mono fun _ h => List.mem_cons_of_mem _ h).trans h₂ fun x hx hm => by
    rcases List.mem_cons.mp hm with h | h
    · exact h ▸ List.mem_cons_self
    · rcases hff x h with h' | h'
      · exact List.mem_cons_of_mem _ h'
      · omega

/-- Handles that reach the cells they reached before reach new cells as before. -/
theorem footFrom_of_foot {fp : List Nat} {w w₁ w₂ : World} {hs : List Buf.Handle}
    (h : Buf.FootFrom fp w w₁ hs) (he : Buf.foot w₂ hs = Buf.foot w₁ hs) :
    Buf.FootFrom fp w w₂ hs := fun c hc => h c (he ▸ hc)

/-- Buffer calls keep an idle fresh world idle and fresh, on the same disk. -/
theorem idle_of_stays {fp : List Nat} {w w' : World} (h : Buf.Stays fp w w')
    (hi : w.pending = []) (hf : w.Fresh) : w'.pending = [] ∧ w'.Fresh ∧ w'.disk = w.disk :=
  ⟨by rw [h.2.1]; exact hi,
    ⟨by rw [h.2.2.1, h.2.2.2.1]; exact hf.done, by rw [h.2.1, h.2.2.2.1]; exact hf.pending⟩, h.1⟩

/--
The drop of a writer next to other handles `hs` the caller holds: one reference less on the
counted `Arc` of the blob handle, whose release from 1 runs the destructor of the blob handle,
then the drop of the tip buffer. The cache reference drops nothing (`PathEnv.drop_cache`). On
an idle, fresh, well formed world it adds no crash state and does not panic. Of the cells of
`w` only the count cell and the cells the tip buffer reaches change, and `hs` stay valid,
spared and showing their bytes.
Hypotheses: `BlobDropSafe` for the destructor instance of the blob, the count cell of the
writer's `Arc` holds a reference in `w` (`Std.Arc.Alive`), the handles of the tip and `hs`
are valid together and do not reach the count cell (`Inv.out` for the tip).
-/
theorem wp_drop_writer_with {Phase : Type} [core.marker.Destruct Blob] (hdrop : BlobDropSafe)
    (x : Writer Blob Phase) {w : World} {I : Disk → Prop} {hs : List Buf.Handle}
    (hi : w.pending = []) (hf : w.Fresh) (hwf : w.disk.WellFormed) (hs₀ : CrashSafe I w)
    (ha : x.blob.Alive w) (hb : Buf.Bufs w (handles x ++ hs))
    (hout : x.blob.strong.id ∉ Buf.foot w (handles x ++ hs)) (Q : Post Unit)
    (hok : ∀ w', CrashSafe I w' →
      Buf.CellsOut (x.blob.strong.id :: Buf.foot w (handles x)) w w' → Buf.Bufs w' hs →
      Buf.Spared hs w w' → Buf.Unmoved hs w w' → Q.ok () w')
    (hcrash : ∀ w', CrashSafe I w' → Q.crash w') :
    wp (core.mem.drop_glue x) Q w := by
  refine wp_drop_writer_seq x ?_
  rw [Std.Arc.drop_glue_eq]
  have hset : ∀ s : CellSlot, Buf.CellsOut [x.blob.strong.id] w (w.setCell x.blob.strong.id s) :=
    fun s => ⟨by simp [World.setCell], fun _ _ hj =>
      List.getElem?_set_ne fun h => hj (List.mem_singleton.mpr h.symm)⟩
  -- The tip is dropped in a world that differs from `w` in the count cell only.
  have htip : ∀ w₁, CrashSafe I w₁ → Buf.CellsOut [x.blob.strong.id] w w₁ →
      wp (core.mem.drop_glue x.buffer) Q w₁ := by
    intro w₁ hs₁ hc₁
    have hk : Buf.Keeps (Buf.foot w (handles x ++ hs)) w w₁ :=
      ⟨hc₁.1, fun c hc => hc₁.2 c (Buf.foot_lt hb c hc) fun hm => by
        rw [List.mem_singleton] at hm; exact hout (hm ▸ hc)⟩
    obtain ⟨hb₁, hu₁⟩ := Buf.frame hb hk
    have hsub : ∀ y ∈ handles x, y ∈ handles x ++ hs := fun y hy => List.mem_append_left _ hy
    have hfe : Buf.foot w₁ (handles x) = Buf.foot w (handles x) :=
      Buf.foot_keeps (PagedTip.Laws.bufs_sub hb (List.sublist_append_left _ _))
        (Buf.keeps_mono hk (Buf.foot_mono hsub))
    refine wp_mono (PagedTip.Laws.wp_drop (hs := hs) hb₁) (fun _ w₂ h => ?_) False.elim
      (fun _ => False.elim) False.elim
    obtain ⟨hb₂, hsp₂, hu₂, hst₂⟩ := h
    have hst : Buf.Stays (Buf.foot w (handles x)) w₁ w₂ := by rw [← hfe]; exact hst₂
    have hrs : ∀ y ∈ hs, y ∈ handles x ++ hs := fun y hy => List.mem_append_right _ hy
    exact hok w₂ (crashSafe_of_stays hs₁ hst) ((hc₁.mono fun c hc => by
      simp at hc; simp [hc]).trans (Buf.CellsOut.of_stays hst) fun c _ hc =>
        List.mem_cons_of_mem _ hc) hb₂
      ((Buf.spared_of_keeps (Buf.keeps_mono hk (Buf.foot_mono hrs))).trans hsp₂)
      (fun y hy => (hu₂ y hy).trans (hu₁ y (hrs y hy)))
  refine Std.Arc.wp_drop_alive x.blob ha _ (fun n l _ _ => ?_) (fun n l _ _ => ?_)
  · exact wp_mono (hdrop x.blob.val _ I (by simpa using hi) (ArcBlob.fresh_setCell hf _ _)
      (by simpa using hwf) (ArcBlob.crashSafe_setCell hs₀ _ _))
      (fun _ w' h => htip w' h.1 (by rw [Buf.CellsOut, h.2]; exact hset _)) False.elim
      (fun w' h => hcrash w' h) False.elim
  · exact htip _ (ArcBlob.crashSafe_setCell hs₀ _ _) (hset _)

/--
The drop of a writer on an error path, the caller holding no other handle: `wp_drop_writer_with`
for no `hs`. Of the cells of `w` only the count cell and the cells the tip buffer reaches
change.
Hypotheses: `BlobDropSafe` for the destructor instance of the blob, the count cell of the
writer's `Arc` holds a reference in `w` (`Std.Arc.Alive`), the handles of the tip are valid
and do not reach the count cell (`Inv.out`).
-/
theorem wp_drop_writer {Phase : Type} [core.marker.Destruct Blob] (hdrop : BlobDropSafe)
    (x : Writer Blob Phase) {w : World} {I : Disk → Prop} (hi : w.pending = []) (hf : w.Fresh)
    (hwf : w.disk.WellFormed) (hs : CrashSafe I w) (ha : x.blob.Alive w)
    (hb : Buf.Bufs w (handles x)) (hout : x.blob.strong.id ∉ Buf.foot w (handles x))
    (Q : Post Unit)
    (hok : ∀ w', CrashSafe I w' →
      Buf.CellsOut (x.blob.strong.id :: Buf.foot w (handles x)) w w' → Q.ok () w')
    (hcrash : ∀ w', CrashSafe I w' → Q.crash w') :
    wp (core.mem.drop_glue x) Q w :=
  wp_drop_writer_with (hs := []) hdrop x hi hf hwf hs ha (by simpa using hb)
    (by simpa using hout) Q (fun w' h hc _ _ _ => hok w' h hc) hcrash

/-! ## What the writer holds -/

section content

variable {Phase : Type}

/-- Every buffered byte reached the blob: the tip is empty or the flushed partial page
covers all of it. The field `len` of the tip counts the buffered bytes. `Writer::sync` leaves
this. -/
def Flushed (s : Writer Blob Phase) : Prop :=
  un s.buffer.len ≠ 0 → ∃ a, s.partial_page_state = some a ∧ a.len.toNat = un s.buffer.len

/-- The logical length of the writer: full pages on the blob plus the buffered bytes, which
the field `len` of the tip counts. `Writer::size` returns it. -/
def sizeOf (s : Writer Blob Phase) : Nat := cpOf s * psOf s + un s.buffer.len

/-- The length is that of the full pages and the buffered bytes in `w`. -/
theorem Shape.sizeOf_eq {s : Writer Blob Phase} {w : World} (h : Shape s w) :
    sizeOf s = cpOf s * psOf s + (tipOf w s).size := by
  rw [sizeOf, h.tip_size]

/-- A flushed writer: a nonempty tip is covered exactly by the flushed partial page. -/
theorem Shape.flushed_tip {s : Writer Blob Phase} {w : World} (h : Shape s w) (hf : Flushed s) :
    (tipOf w s).size ≠ 0 →
      ∃ a, s.partial_page_state = some a ∧ a.len.toNat = (tipOf w s).size := by
  rw [h.tip_size]
  exact hf

/--
An empty tip as `Buffer::from(0, &[], capacity, ps)` makes it: from every world in which the
handles `hs` are valid, for a page size that is not zero and a capacity of whole pages, the
call returns a tip that satisfies `Inv` with `hs` and holds no byte, at offset 0 with that
capacity and page size. Only cells and the oracle position change (`Stays`), the bytes of `hs`
are kept, and the prefix and the tail reach new cells only (`FootFrom`). Examples build their
writers from this run.

Premises: `Bufs w hs`, `0 < ps`, `capacity` a multiple of `ps` of at least one page.
Outcomes: the run returns (`PagedTip.Laws.from_spec`): no panic, UB, crash or divergence.
-/
theorem tip_empty_runs (w : World) {hs : List Buf.Handle} (hb : Buf.Bufs w hs)
    (capacity ps : Usize) (hps : 0 < un ps) (hcap : un capacity % un ps = 0)
    (hpc : un ps ≤ un capacity) :
    ∃ r : tip.Buffer × World, (tip.Buffer.«from» 0 #[] capacity ps).result w = .ok r.1 r.2
      ∧ PagedTip.Laws.Inv r.2 hs r.1 ∧ PagedTip.Laws.content r.2 r.1 = #[]
      ∧ r.1.offset = 0 ∧ r.1.capacity = capacity ∧ r.1.page_size = ps ∧ un r.1.len = 0
      ∧ Buf.Unmoved hs w r.2 ∧ Buf.Stays (Buf.foot w []) w r.2
      ∧ Buf.FootFrom (Buf.foot w []) w r.2 [.bufs r.1.«prefix», .mut r.1.tail] := by
  have h := PagedTip.Laws.from_spec 0 #[] capacity ps hb (by decide) hpc
  unfold wp at h
  cases hr : (tip.Buffer.«from» 0 #[] capacity ps).result w with
  | ok b w' =>
    rw [hr] at h
    obtain ⟨hi, hc, ho, hca, hp, hl, -, hu, -, hs', hff⟩ := h
    exact ⟨(b, w'), rfl, hi, hc, ho, hca, hp, hl, hu, hs', hff⟩
  | panic =>
    rw [hr] at h
    have hseed : PagedTip.SeedOk #[] ps := by
      unfold PagedTip.SeedOk
      exact ⟨by simpa using hps, Or.inl rfl⟩
    exact absurd ⟨hps, hcap, hseed⟩ h
  | _ => rw [hr] at h; exact h.elim

end content


/-! ## The contract of `Writer::sync`

The statement is a definition so that the proofs of `shrink` and `truncate`, which call
`sync`, can take it as a named hypothesis and compose with its proof later.
-/

section contract

variable {Phase : Type}

/-- The logical bytes of the first `n` pages of a physical file: `ps` bytes of each page. -/
def payload (ps : Nat) (v : Bytes) (n : Nat) : Bytes :=
  (List.range n).foldl (fun acc i => acc ++ (pageAt ps v i).extract 0 ps) #[]

/-- The logical bytes a writer holds in `w`: the full pages a read of the blob sees, then the
buffered bytes. `Writer::size` is its length (`sizeOf`). -/
def dataOf (w : World) (s : Writer Blob Phase) (f : File) : Bytes :=
  payload (psOf s) f.visible (cpOf s) ++ tipOf w s

/-- The number of logical bytes the last completed sync made durable: `K` full pages and
the bytes the checksum of the durable partial page covers. A method that returns Ok never
lowers it, except `truncate`. -/
def syncedLen (ps : Nat) (g : Ghost) : Nat :=
  g.K * ps + match g.dpage with
    | some (_, a) => a.len.toNat
    | none => 0

/-- Less than one page is buffered, so a flush writes no full page. -/
def SmallTip (s : Writer Blob Phase) : Prop := un s.buffer.len < psOf s

/-- The blob stays inside the file limit of the storage model after a flush of the tip. -/
def Fits (s : Writer Blob Phase) : Prop :=
  (cpOf s + un s.buffer.len / psOf s + 1) * (psOf s + 12) + dataOffset ≤ fileMax

/-- The length is the length of the logical bytes, in every world where the tip has its
shape. -/
theorem Shape.dataOf_size {s : Writer Blob Phase} {w : World} {f : File} (h : Shape s w)
    (hp : (payload (psOf s) f.visible (cpOf s)).size = cpOf s * psOf s) :
    (dataOf w s f).size = sizeOf s := by
  rw [dataOf, Array.size_append, hp, h.sizeOf_eq]

/--
Wherever a method stops, every crash state satisfies `Dur` of the ghost the method started
with, or `Dur` of the visible file it started with (`cleanGhost`). The second case is a
started sync that completed while the method waited for it: the flushed checksum is then
the durable one, the rewrite keeps its slot, and the slot of the older checksum is free.
Both ghosts back the bytes that were durable at the start (`syncedLen`).
-/
def crashOk (s : Writer Blob Phase) (g : Ghost) (w' : World) : Prop :=
  CrashSafe (FileIn s.blob.val.id g.nm fun c =>
    Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c) w'

/--
The postcondition of `Writer::sync` started in a state with ghost `g`. Ok: the invariant
holds again on the same blob and cache, the state is `Clean`, every buffered byte reached
the blob, the writer holds the same logical bytes, and the durable length did not drop
(with `Clean` and `Flushed` it is the whole length), valid pages stay valid (`AllFull`),
and the pages below the starting `current_page` are unchanged. Error or crash: `crashOk`.
No panic, no divergence.
-/
def syncPost (w : World) (s : Writer Blob Phase) (g : Ghost) :
    Post (RRes (Writer Blob Phase)) where
  ok r w' :=
    match r with
    | .Ok s' =>
      (∃ g', Inv s' w' g' ∧ g'.nm = g.nm ∧ dataOf w' s' g'.f = dataOf w s g.f ∧
        syncedLen (psOf s) g ≤ syncedLen (psOf s') g' ∧
        (AllFull s g.f.visible → AllFull s' g'.f.visible) ∧
        ∀ i, i < cpOf s → pageAt (psOf s) g'.f.visible i = pageAt (psOf s) g.f.visible i) ∧
        cleanB s'.sync_state = true ∧ Flushed s' ∧ s'.blob = s.blob ∧
        s'.cache_ref = s.cache_ref ∧ sizeOf s' = sizeOf s
    | .Err _ => crashOk s g w'
  panic := False
  crash w' := crashOk s g w'
  div := False

/-- The contract of `Writer::sync` for the states that satisfy `Pre`. -/
def SyncSpec [core.marker.Destruct Blob] (Pre : Writer Blob Phase → Prop) : Prop :=
  ∀ (s : Writer Blob Phase) (w : World) (g : Ghost), Inv s w g → Fits s → Pre s →
    wp (Writer.sync.closure_0 s) (syncPost w s g) w

end contract

end Commonware.Proofs.PagedInv

/-! ## Equations of the operations of the recovery path -/

namespace Commonware.Proofs.PagedOpen

open Commonware Commonware.Sync
open commonware_runtime.utils.buffer.paged
open commonware_runtime.iobuf.buf (IoBuf)
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedTip (un uz nextMul)

/-- Empty class kept only until `FixedJournal*` drops `[OpenEnv]`. -/
class OpenEnv : Prop

instance : OpenEnv := ⟨⟩

/-- `Option::unwrap_or_default` of `None` is the call `IoBuf::default()` (iobuf/buf.rs:334),
whose law is `Buf.default_buf`: a valid handle that shows no byte. -/
theorem OpenEnv.unwrap_none :
    core.option.Option.unwrap_or_default (none : Option IoBuf) =
      core.default.Default.default (Self := IoBuf) := by
  rw [core.option.Option.unwrap_or_default_eq]

/-! ### Equations of the operations that have a body

One equation per operation, proved from the generated code or the model in `Std`. -/

/-- `Arc::new` is the value: shared ownership is erased. No I/O, no panic. -/
theorem OpenEnv.arc_new {T : Type} (x : T) : alloc.rcs.arc.Arc_Global.new x = pure x :=
  alloc.rcs.arc.Arc_Global.new_eq x

/-- The id counter of a cache: its field `next_id`, an atomic of the weak memory. -/
def OpenEnv.counter (cr : cache.CacheRef) : Atomic U64 := cr.next_id

/-- `CacheRef::next_id` (cache.rs:685) is `self.next_id.fetch_add(1, Ordering::Relaxed)`, a
Relaxed RMW of the weak memory. It is not pure: it returns the value the counter holds and
stores the successor, wrapping. -/
theorem OpenEnv.next_id (cr : cache.CacheRef) :
    cache.CacheRef.next_id' cr =
      Commonware.Sync.Weak.fetch_add (OpenEnv.counter cr) 1 Commonware.Weak.Ord.rlx := rfl

/-- `Option::unwrap_or_default` of `Some` is the value. -/
theorem OpenEnv.unwrap_some (x : IoBuf) :
    core.option.Option.unwrap_or_default (some x) = pure x := by
  rw [core.option.Option.unwrap_or_default_eq]

/-- `<[u8]>::to_vec` copies the bytes. A `Vec<u8>` is an `Array U8`. -/
theorem OpenEnv.to_vec (a : Array U8) : alloc.slice.Slice.to_vec a = pure a :=
  alloc.slice.Slice.to_vec_eq (fun _ => rfl) a

/-- `usize::next_multiple_of` for a nonzero `rhs` when the result fits. Rust panics when
`rhs` is zero, and on overflow in a build with overflow checks. -/
theorem OpenEnv.next_multiple_of (a b : Usize) (hb : un b ≠ 0)
    (h : nextMul (un a) (un b) < 2 ^ 64) :
    core.num.Usize.next_multiple_of a b = pure (uz (nextMul (un a) (un b))) := by
  have hb' : ¬b.val = 0 := fun hc => hb (by show b.val.toNat = 0; rw [hc]; rfl)
  have h' : (if a.val.toNat % b.val.toNat = 0 then a.val.toNat
      else a.val.toNat + (b.val.toNat - a.val.toNat % b.val.toNat)) < 2 ^ 64 := h
  rw [core.num.Usize.next_multiple_of_eq]
  simp only [hb', ite_false, h', ite_true]
  rfl

/-- `Option::and_then` runs the closure on `Some` and keeps `None`. -/
theorem OpenEnv.and_then {T U : Type} (o : Option T) (f : T → M (Option U)) :
    core.option.Option.and_then o f =
      match o with
      | some x => f x
      | none => pure none :=
  core.option.Option.and_then_eq o f

/--
The law `next_id' cr = pure (nextIdOf cr)` is false of the Rust: `fetch_add` is no pure
computation, whatever value it is said to return. Right after `Atomic::new(0)` made the counter,
`fetch_add` takes an oracle answer and leaves 1 in the weak memory, and a pure computation
leaves the world as it is.
-/
theorem fetch_add_ne_pure (a : Atomic U64) (x : U64) :
    Commonware.Sync.Weak.fetch_add a 1 Commonware.Weak.Ord.rlx ≠ pure x := by
  intro h
  -- A world with `a.id` slots of the weak memory: the creation makes location `a.id`.
  let w0 : World := { World.init with weak := ⟨List.replicate a.id none, [], 0⟩ }
  have hlen : w0.weak.locs.length = a.id := List.length_replicate ..
  have hw := Commonware.Sync.Weak.wp_new_weakCounter (w := w0) (0 : U64)
    (Q := ⟨fun _ _ => False, False, fun _ => False, False⟩) fun w1 hc _ => by
      rw [hlen] at hc
      -- The increment advances the oracle, the pure computation does not.
      have h2 := Commonware.Sync.Weak.wp_fetch_add_weakCounter (a := a) hc (1 : U64)
        (o := Commonware.Weak.Ord.rlx) (by decide)
        (Q := ⟨fun _ w' => w' ≠ w1, False, fun _ => False, False⟩) fun w' _ hst => by
          obtain ⟨⟨m, vs, rfl⟩, -, -⟩ := hst
          intro he
          have := congrArg World.pos he
          simp at this
      rw [h, wp_pure] at h2
      exact h2 rfl
  revert hw
  unfold wp
  generalize M.result _ _ = o
  cases o <;> simp [Post.holds]

/-- `CacheRef::next_id` is no pure computation: the old law contradicts the generated code. -/
theorem OpenEnv.next_id_ne_pure (cr : cache.CacheRef) (x : U64) :
    cache.CacheRef.next_id' cr ≠ pure x := by
  rw [OpenEnv.next_id]; exact fetch_add_ne_pure _ x

end Commonware.Proofs.PagedOpen
