import Commonware.LawProof.Promote
import Commonware.LawProof.AlwaysCalc

/-!
# `clone_always` over the generated clone

The clone writes cells whose numbers it reads from memory: the owner cell of `b` on a promotion,
the count cell of the record on a record word. A static walk cannot name them, so the run is cut
where the word or the record is read (`always_bind_of_wp`), and each piece is walked with the
cells it writes known.

```text
 word        reads              then writes                 walked as
 empty       owner cell         a new owner cell            BufIn []
 descriptor  owner cell, block  count, draw, record (new)   BufIn [], then the
                                compare-exchange of cell c  BufIn [c]
 record      owner cell, record fetch_add of the count      BufIn [count cell]
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-- The post that holds at one result. -/
def atPost {α : Type} (a : α) (w1 : World) : Post α where
  ok a' w' := a' = a ∧ w' = w1
  panic := True
  crash _ := True
  div := True

theorem always_bind_eq {α β : Type} {m : M α} {f : α → M β} {V : World → Prop} {w w1 : World}
    {a : α} (hm : m.Always V w) (hw : ∀ Q : Post α, wp m Q w = Q.ok a w1)
    (hf : (f a).Always V w1) : (m >>= f).Always V w :=
  M.always_bind_of_wp (Q := atPost a w1) hm (by rw [hw]; exact ⟨rfl, rfl⟩)
    (fun _ _ h => by obtain ⟨rfl, rfl⟩ := h; exact hf)

/-- `always_bind_eq` for a first statement under a scope of cleanups: one ok outcome is no
panic, so the cleanups never run (`always_unwinding`). -/
theorem always_unwinding_bind_eq {α β : Type} {cs : List (M Unit)} {m : M α} {f : α → M β}
    {V : World → Prop} {w w1 : World} {a : α} (hm : m.Always V w)
    (hw : ∀ Q : Post α, wp m Q w = Q.ok a w1) (hf : (f a).Always V w1) :
    (M.unwinding cs m >>= f).Always V w :=
  always_bind_eq (always_unwinding (result_ne_panic_of_ok hw) hm) (wp_unwinding_of_ok hw) hf

theorem stays_refsW (fp : List Nat) (w : World) (u : Usize) (base : Ptr) (l : Layout) :
    Stays fp w (refsW w u base l) := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_, ?_⟩
  · simp [refsW, World.addCell, World.draw]
  · simp [refsW, World.addCell, World.draw]
  · intro i hi _
    simp only [refsW, World.addCell, World.draw]
    rw [List.getElem?_append_left (by
          simp only [List.length_append, List.length_cons, List.length_nil]
          omega),
      List.getElem?_append_left hi]

theorem stays_promW {fp : List Nat} {w : World} {c : Nat} (slot : CellSlot) (base : Ptr)
    (l : Layout) (hc : c ∈ fp) : Stays fp w (promW w c slot base l) :=
  (stays_refsW fp w 2 base l).trans (stays_setCell _ hc)

theorem bufIn_nil {fp : List Nat} {e : Eff} (h : BufIn [] e) : BufIn fp e :=
  bufIn_mono (fp := []) (fun _ hc => by simp at hc) h

theorem bufIn_one {fp : List Nat} {c : Nat} (hc : c ∈ fp) {e : Eff} (h : BufIn [c] e) :
    BufIn fp e :=
  bufIn_mono (fun x hx => by rw [List.mem_singleton.mp hx]; exact hc) h

theorem load_within (cc : OwnerCell) : (OwnerCell.load cc).Within (BufIn []) := by
  within_walk

theorem new_within (o : Owner) (p : Ptr) (n : Usize) :
    (OwnerCell.new o >>= fun t6 => pure (IoBuf.mk p n t6)).Within (BufIn []) := by
  within_walk

theorem into_record_within (d : Descriptor) (p : Ptr) (e u : Usize) :
    (Descriptor.into_record_inline d p e u).Within (BufIn []) := by
  within_walk

theorem cas_within (c : Atomic Ptr) (cur new : Ptr) (s f : AtomicOrdering) :
    (ptrCompareExchange c cur new s f).Within (BufIn [c.id]) := by
  within_walk

/-- The generated promotion passes only through worlds that keep every cell of `w` but the owner
cell, which `fp` holds. -/
theorem promote_always {w : World} {fp : List Nat} {cc : OwnerCell} {slot : CellSlot}
    {d a bb s o : Nat} {e : Usize} {x : Alloc} (hd64 : d < 2 ^ 64) (hx : allocOf w a = some x)
    (hl : x.live = true) (hoe : o + e.val.toNat + (unpack64 d).tail = (unpack64 d).size)
    (hv : (Layout.mk (unpack64 d).size (unpack64 d).align).valid = true)
    (hs : w.cells[cc._0.id]? = some slot)
    (hdec : (Cell.dec slot.value : Option Ptr) = some (.addr d)) (hcf : cc._0.id ∈ fp) :
    (OwnerCell.promote cc ⟨addrOf (.addr d)⟩ (.into a bb s o) e).Always (Stays fp w) w := by
  unfold OwnerCell.promote
  refine always_bind_eq (always_stays_read (into_record_within _ _ _ _) _ _)
    (fun Q => wp_into_record_desc hd64 hx hl hoe hv Q) ?_
  dsimp only
  rw [from_desc_eq hd64, pure_bind]
  refine always_bind_eq
    (always_stays_of_within (M.Within.mono (fun _ => bufIn_one hcf) (cas_within _ _ _ _ _))
      (stays_refsW _ w 2 _ _))
    (fun Q => wp_cas_desc (refsW_cell 2 _ _ hs) hdec _ _ rfl Q) ?_
  exact M.always_pure.mpr (stays_promW _ _ _ hcf)

/-- The generated `clone_shared` of a record word writes only the record's count cell. -/
theorem clone_shared_always {w : World} {fp : List Nat} {word : Ptr} {r : Nat} {rv : RecordV}
    (hrec : recordAt D w word = some (r, rv)) (hkf : rv.refs.id ∈ fp) :
    (Owner.clone_shared ⟨word⟩).Always (Stays fp w) w := by
  obtain ⟨b, x, val, rg, rfl, hx, hl, hb, hh, hy, hc, hd, hrefs, -⟩ := record_val hrec
  have gf : ∀ Q' : Post (core.sync.atomic.Atomic Usize),
      wp (Ref.get (Ref.field (Ref.ofPtr (R := Record) RECORD_TAG (.into r b 40 0))
        fun v => v.refs)) Q' w = Q'.ok rg.refs w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have hkf' : rg.refs.id ∈ fp := by rw [hrefs]; exact hkf
  unfold Owner.clone_shared Owner.refs Owner.record
  simp only [is_empty_record hrec, pure_bind, Bool.false_eq_true, ite_false]
  refine always_bind_eq (always_stays_read (by within_walk) _ _) gf ?_
  exact always_stays_of_within (M.Within.mono (fun _ => bufIn_one hkf') (by within_walk))
    (stays_refl _ w)

/-- The generated `IoBuf::retain` passes only through worlds that keep every cell of `w`
outside the foot of `b`. Premise: `b` is held in a `Bufs` world. -/
theorem retain_always {w : World} {hs : List Handle} {i : Nat} {g : Ghost} (b : IoBuf)
    (hbg : BufsAt w (.buf b :: hs) i g) :
    (IoBuf.retain b).Always (Stays (foot w [.buf b]) w) w := by
  have hcf := owner_mem_foot w b
  obtain ⟨word, hcw, h0 | ⟨d, a, bb, s, o, x, slot, rfl, hp, hd, hd64, hx, hl, hoe, hv, hsl, hdec⟩ |
    ⟨r, rv, u, lk, hrec, hk⟩⟩ := clone_word_cases hbg
  · subst h0
    unfold IoBuf.retain
    refine always_bind_eq (always_stays_read (load_within _) _ _)
      (fun Q => wp_owner_load _ hcw Q) ?_
    dsimp only
    rw [descriptor_eq]
    simp only [Ptr.address, pure_bind, clone_shared_null, Nat.zero_mod, Nat.zero_ne_one,
      ite_false]
    exact M.always_pure.mpr (stays_refl _ _)
  · unfold IoBuf.retain
    refine always_bind_eq (always_stays_read (load_within _) _ _)
      (fun Q => wp_owner_load _ hcw Q) ?_
    dsimp only
    rw [descriptor_eq]
    simp only [Ptr.address, hd, ite_true, pure_bind]
    unfold IoBuf.promote
    simp only [bind_pure]
    rw [hp]
    exact promote_always hd64 hx hl hoe hv hsl hdec hcf
  · unfold IoBuf.retain
    refine always_bind_eq (always_stays_read (load_within _) _ _)
      (fun Q => wp_owner_load _ hcw Q) ?_
    dsimp only
    rw [descriptor_record hrec]
    simp only [pure_bind]
    refine M.always_bind_of_wp (Q := atPost () (upAt w rv.refs.id u lk))
      (clone_shared_always hrec (refs_mem_foot hcw hrec)) ?_ ?_
    · rw [wp_clone_shared_record hrec hk]
      split
      · trivial
      · exact ⟨rfl, rfl⟩
    · intro _ _ h
      obtain ⟨rfl, rfl⟩ := h
      exact M.always_pure.mpr (stays_count _ (refs_mem_foot hcw hrec))

/--
`clone_always` of `Std/BufferLawsAlways.lean` over the generated code: every world the clone
passes through differs from the start only in the cells of `b`'s foot, new cells and the oracle
position.
Premise: `Bufs w (.buf b :: hs)`.
Outcomes: all (the abort after a count above `MAX_REFCOUNT` passes only through such worlds).
-/
theorem clone_always {w : World} {hs : List Handle} (b : IoBuf) (hb : Bufs w (.buf b :: hs)) :
    (core.clone.Clone.clone b).Always (Stays (foot w [.buf b]) w) w := by
  have hnew : ∀ (o : Owner) w1, Stays (foot w [.buf b]) w w1 →
      (OwnerCell.new o >>= fun t6 => pure (IoBuf.mk b.ptr b.len t6)).Always
        (Stays (foot w [.buf b]) w) w1 := fun o _ h1 =>
    always_stays_of_within (M.Within.mono (fun _ => bufIn_nil) (new_within o b.ptr b.len)) h1
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hm := retain_always b hbg
  show (IoBuf.Clone.clone b).Always _ w
  unfold IoBuf.Clone.clone
  obtain ⟨word, hcw, h0 | ⟨d, a, bb, s, o, x, slot, rfl, hp, hd, hd64, hx, hl, hoe, hv, hsl, hdec⟩ |
    ⟨r, rv, u, lk, hrec, hk⟩⟩ := clone_word_cases hbg
  · subst h0
    exact always_bind_eq hm (fun Q => wp_retain_null hcw Q) (hnew _ _ (stays_refl _ w))
  · exact always_bind_eq hm (fun Q => wp_retain_desc hp hd hd64 hx hl hoe hv hsl hdec Q)
      (hnew _ _ (stays_promW _ _ _ (owner_mem_foot w b)))
  · refine M.always_bind_of_wp (Q := atPost ⟨word⟩ (upAt w rv.refs.id u lk)) hm ?_ ?_
    · rw [wp_retain_record hcw hrec hk]
      split
      · trivial
      · exact ⟨rfl, rfl⟩
    · intro _ _ h
      obtain ⟨rfl, rfl⟩ := h
      exact hnew _ _ (stays_count _ (refs_mem_foot hcw hrec))

end Commonware.LawProof
