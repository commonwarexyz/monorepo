import Commonware.LawProof.PromoteFoot

/-!
# `Clone for IoBuf` over the generated code, for every owner word

The clone of a descriptor `IoBuf` promotes it (`Promote.lean`): a record with count 2 takes
over the block, and the owner cell of `b` and the new owner cell hold its word. The proof reads
the count 2 as the reference of `b` and the token of the clone.

```text
 world                 count   ghost of task i                 lemma
 w                     -       b (descriptor)
 promU w 1             1       b (record word)                 live_desc_record
 promU w 2 = promW     2       b, token of the record          live_count_up
 + owner cell |w|+2    2       b, the clone                    live_new_owner
```

The owner cell of `b` is in the footprint of no other handle (`owner_not_mem_foot`), so its
new word spares them. The record and the empty word are `CloneLaw.lean`.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- `clone_spared` when the cell of `b` holds a descriptor. -/
theorem clone_spared_desc {w : World} {b : IoBuf} {hs : List Handle} {i : Nat} {g : Ghost}
    (hb : BufsAt w (.buf b :: hs) i g) {slot : CellSlot} {d a bb s o : Nat} {x : Alloc}
    (hp : b.ptr = .into a bb s o) (hd : d % 2 = 1) (hd64 : d < 2 ^ 64)
    (hx : allocOf w a = some x) (hl : x.live = true)
    (hoe : o + b.len.val.toNat + (unpack64 d).tail = (unpack64 d).size)
    (hv : (Layout.mk (unpack64 d).size (unpack64 d).align).valid = true)
    (hsl : w.cells[b.owner._0.id]? = some slot)
    (hdec : (Cell.dec slot.value : Option Ptr) = some (.addr d)) (hcs : Canons hs := by canons) :
    wp (core.clone.Clone.clone b) (clonePost w b hs) w := by
  have hxh : (i, (Handle.buf b).h) ∈ g.held := held_of_bufsAt hb (List.mem_cons_self ..)
  have hbufs : Bufs w (.buf b :: hs) := ⟨⟨i, g, hb⟩, by canons⟩
  have hlt : b.owner._0.id < w.cells.length := (List.getElem?_eq_some_iff.mp hsl).1
  rw [wp_clone_desc hp hd hd64 hx hl hoe hv hsl hdec, promW_eq, ← refsP_one_two]
  obtain ⟨hlive, ho, rest, hperm⟩ := hb
  -- The reference of `b`: the record with count 1.
  have hl1 := live_desc_record (base := .into a bb s 0)
    (lay := ⟨(unpack64 d).size, (unpack64 d).align⟩) hlive hxh hp hd hsl hdec rfl rfl
  generalize hg1 : (⟨g.held, g.over.filter (keepOver D (cellsOf w) (cellsOf (refsW w 1
    (.into a bb s 0) ⟨(unpack64 d).size, (unpack64 d).align⟩)))⟩ : Ghost) = g1 at hl1
  have hg1h : g1.held = g.held := by rw [← hg1]
  have hg1o : ∀ e ∈ g1.over, e ∈ g.over := by
    rw [← hg1]
    exact fun e he => (List.mem_filter.mp he).1
  -- The token of the clone: the count step to 2.
  have hlt1 : b.owner._0.id <
      (refsW w 1 (.into a bb s 0) ⟨(unpack64 d).size, (unpack64 d).align⟩).cells.length := by
    rw [refsW_length]; omega
  have hk : (promU w 1 b.owner._0.id slot (.into a bb s 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩).cells[w.cells.length]? =
      some ⟨Cell.enc (1 : Usize), .free⟩ := by
    unfold promU World.setCell
    rw [List.getElem?_set_ne (by omega), refsW_count]
  have hup := countUp_fetch_add hk (by decide)
  have hrec1 : Rep.recordAt D (promU w 1 b.owner._0.id slot (.into a bb s 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩) (refsP w 1) =
      some (w.cells.length + 1, ⟨⟨w.cells.length⟩,
        .native (.into a bb s 0) ⟨(unpack64 d).size, (unpack64 d).align⟩⟩) := by
    rw [recordAt_shape (setWord_promU 1 _ _ hsl hdec).alloc]
    exact recordAt_refsW w 1 _ _
  have hxw1 : wordOf (promU w 1 b.owner._0.id slot (.into a bb s 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩) (Handle.buf b).h = some (refsP w 1) := by
    show Rep.cellAs (promU w 1 b.owner._0.id slot _ _) b.owner._0.id = some (refsP w 1)
    unfold Rep.cellAs promU World.setCell
    rw [List.getElem?_set_self hlt1, Option.bind_some, Cell.dec_enc]
  have hl2 := live_count_up hl1 (by rw [hg1h]; exact hxh) hxw1 (fun _ _ _ _ e => nomatch e) hrec1
    hup (by decide)
  change Live D (upAt (promU w 1 b.owner._0.id slot (.into a bb s 0)
    ⟨(unpack64 d).size, (unpack64 d).align⟩) w.cells.length 1 .free,
    upGhost g1 i (refsP w 1)) at hl2
  -- The new owner cell turns the token into the clone.
  have hcw2 : Rep.cellAs (T := Ptr) (upAt (promU w 1 b.owner._0.id slot (.into a bb s 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩) w.cells.length 1 .free) b.owner._0.id =
      some (refsP w 1) := by
    unfold upAt
    rw [ptr_count hk]
    exact hxw1
  have hlen2 : (upAt (promU w 1 b.owner._0.id slot (.into a bb s 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩) w.cells.length 1 .free).cells.length =
      w.cells.length + 2 := by
    rw [upAt_length]
    simp [promU, World.setCell, refsW_length]
  have hl3 := live_new_owner (g' := ⟨g1.held ++ [(i, .buf b.ptr b.len.val.toNat
      ⟨w.cells.length + 2⟩)], g1.over⟩) (held := g1.held) (lk := .free) hl2 rfl
    (by rw [hlen2]) rfl (List.mem_map.mpr ⟨_, by rw [hg1h]; exact hxh, rfl⟩) hcw2
    (by rw [refsP_into]; rfl) (fun _ h => h) rfl
  rw [← promU_two w slot _ _ hlt] at hl3
  -- What the clone leaves of the world.
  have hU1 := (keeps_unmoved_ext hbufs ⟨_, show ((w.cells ++ [_]) ++ [_]) = w.cells ++ _ by
    rw [List.append_assoc]⟩ : Keeps _ w (refsW w 2 (.into a bb s 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩) ∧ _).2
  have hU2 : Unmoved (.buf b :: hs) (refsW w 2 (.into a bb s 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩)
      (promU w 2 b.owner._0.id slot (.into a bb s 0) ⟨(unpack64 d).size, (unpack64 d).align⟩) :=
    unmoved_of_alloc (setWord_promU 2 _ _ hsl hdec).alloc
  have hU3 : Unmoved (.buf b :: hs) (promU w 2 b.owner._0.id slot (.into a bb s 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩)
      ((promU w 2 b.owner._0.id slot (.into a bb s 0)
        ⟨(unpack64 d).size, (unpack64 d).align⟩).addCell ⟨Cell.enc (refsP w 1), .free⟩) :=
    unmoved_of_alloc (grows_addCell _ _ _).alloc
  have hU : Unmoved (.buf b :: hs) w ((promU w 2 b.owner._0.id slot (.into a bb s 0)
      ⟨(unpack64 d).size, (unpack64 d).align⟩).addCell ⟨Cell.enc (refsP w 1), .free⟩) :=
    fun h hh => (hU3 h hh).trans ((hU2 h hh).trans (hU1 h hh))
  have hst := stays_cloneDesc (fp := [b.owner._0.id]) (w := w) slot (.into a bb s 0)
    ⟨(unpack64 d).size, (unpack64 d).align⟩ ⟨Cell.enc (refsP w 1), .free⟩
    (List.mem_singleton_self _)
  have hfl := foot_lt (forget hbufs)
  have hown := owner_not_mem_foot hbufs
  refine ⟨⟨⟨i, _, hl3, fun ⟨y, hy⟩ => ho ⟨y, hg1o _ hy⟩, rest, ?_⟩, by canons⟩, ?_, ?_, hU⟩
  · rw [← hg1h] at hperm
    exact clone_perm hperm
  · exact hU (.buf b) (List.mem_cons_self ..)
  · refine ⟨hst.2.2.2.2.2.2.2.2.2.1, fun c hc => .inl ?_⟩
    apply hst.2.2.2.2.2.2.2.2.2.2 c (hfl c hc)
    intro hm
    rw [List.mem_singleton] at hm
    exact hown (hm ▸ hc)

/--
`clone_spared` of `Std/BufferLawsOps.lean` over the generated `IoBuf::clone`: a second handle
of the same bytes, the others spared.
Premise: `Bufs w (.buf b :: hs)`.
Outcomes: ok with `Bufs w' (.buf c :: .buf b :: hs)`, the view of `c` that of `b`, `hs`
spared and every view unmoved, for every owner word (empty, descriptor, record); a crash, the
abort after the increment of a record count above `MAX_REFCOUNT`, in a world that `Stays`
outside the cells of `b`. No panic, no undefined behaviour, no divergence.
-/
theorem clone_spared {w : World} {b : IoBuf} {hs : List Handle} (hb : Bufs w (.buf b :: hs)) :
    wp (core.clone.Clone.clone b)
      { ok := fun c w' => Bufs w' (.buf c :: .buf b :: hs) ∧ view w' (.buf c) = view w (.buf b)
          ∧ Spared hs w w' ∧ Unmoved (.buf b :: hs) w w'
        crash := fun w' => Stays (foot w [.buf b]) w w' } w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  obtain ⟨word, hcw, h0 |
    ⟨d, a, bb, s, o, x, slot, rfl, hp, hd, hd64, hx, hl, hoe, hv, hsl, hdec⟩ |
    ⟨r, rv, u, lk, hrec, hk⟩⟩ := clone_word_cases hbg
  · subst h0
    exact clone_spared_null hbg hcw
  · exact clone_spared_desc hbg hp hd hd64 hx hl hoe hv hsl hdec
  · exact clone_spared_record hbg hcw hrec

end Commonware.LawProof
