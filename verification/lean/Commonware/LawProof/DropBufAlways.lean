import Commonware.LawProof.DropMutAlways
import Commonware.LawProof.DropBuf

/-!
# `drop_buf_always` over the generated `IoBuf::drop`

The drop writes cells whose numbers it reads from memory: the owner word from the owner cell,
the count and the storage from the record, and, on the last reference of an external record,
the cells of the `Bytes` it keeps. So the run is cut at each such read (`always_bind_eq` with
the read's `wp` equation, which `DropBuf.lean` proves), and each piece is walked with the
cells it writes known. Every piece writes cells of the handle's foot only.

```text
 word / count          after the owner word is read           cells written
 null                  nothing                                none
 descriptor            release of the block                   the block
 native record, 1      release_unique: block, then record     block, record
 any record, u >= 2    fetch_sub of the count                 the count
 external record, 1    record emptied, its Bytes dropped,     record, the Bytes' cells
                       record freed
 Bytes drop            fetch_sub of its count, at 1 the        count, heap block, or the
                       block or the owner's view is released  owner's view cells
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## Glue -/

/-- A run followed by a plain return passes through the run's worlds only. -/
theorem always_bind_pure_of {α β : Type} {m : M α} {g : α → β} {V : World → Prop} {w : World}
    (h : m.Always V w) : (m >>= fun a => pure (g a)).Always V w :=
  M.always_bind.mpr ⟨h, fun _ _ hr => M.always_pure.mpr (h.result_ok hr)⟩

/-- A `wp` equation for every postcondition pins the result. -/
theorem result_of_wp_eq {α : Type} {m : M α} {w w' : World} {a : α}
    (h : ∀ Q : Post α, wp m Q w = Q.ok a w') : m.result w = .ok a w' := by
  have h1 : wp m ⟨fun a' w'' => a' = a ∧ w'' = w', False, fun _ => False, False⟩ w := by
    rw [h]; exact ⟨rfl, rfl⟩
  unfold wp at h1
  cases hr : m.result w <;> rw [hr] at h1 <;> simp only [Post.holds] at h1
  rw [h1.1, h1.2]

/-- `dealloc` writes only the cell of its pointer's allocation. -/
theorem dealloc_in_any (p : Ptr) (l : Layout) :
    (Raw.dealloc p l).Within (BufIn (allocId p).toList) := by
  cases p with
  | into a b s o => exact dealloc_in a b s o l
  | addr d => unfold Raw.dealloc; exact M.within_ub

/-- `Count::release` writes only its count. -/
theorem count_release_in (c : Atomic Usize) :
    (Commonware.Std.Count.release c).Within (BufIn [c.id]) := by
  unfold Commonware.Std.Count.release
  within_walk

/-! ## The release of a view -/

section Generic

variable [OD : OwnerDrops]

/-- The generated `drop_unless_unique` of a record word writes only the record's count. -/
theorem drop_unless_unique_always {w : World} {fp : List Nat} {word : Ptr} {r : Nat}
    {rv : RecordV} {u : Usize} {lk : LockState} (hrec : recordAt D w word = some (r, rv))
    (hk : w.cells[rv.refs.id]? = some ⟨Cell.enc u, lk⟩) (hkf : rv.refs.id ∈ fp) :
    (Owner.drop_unless_unique ⟨word⟩).Always (Stays fp w) w := by
  obtain ⟨b, x, val, rg, rfl, hx, hl, hb, hh, hy, hc, hd, hrefs, -⟩ := record_val hrec
  have gf : ∀ Q' : Post (core.sync.atomic.Atomic Usize),
      wp (Ref.get (Ref.field (Ref.ofPtr (R := Record) RECORD_TAG (.into r b 40 0))
        fun v => v.refs)) Q' w = Q'.ok rg.refs w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  rw [← hrefs] at hk hkf
  have hu : cellAs (T := Usize) w rg.refs.id = some u := by
    unfold cellAs; rw [hk]; simp [Cell.dec_enc]
  unfold Owner.drop_unless_unique Owner.refs Owner.record
  simp only [is_empty_record hrec, pure_bind, Bool.false_eq_true, ite_false]
  refine always_bind_eq (always_stays_read (by within_walk) _ _) gf ?_
  refine always_bind_eq (always_stays_read (by within_walk) _ _)
    (fun Q => wp_load_usize _ hu _ rfl Q) ?_
  by_cases h1 : u = 1
  · subst h1
    simp only [beq_self_eq_true, ite_true]
    exact M.always_pure.mpr (stays_refl _ w)
  · have hf : (u == 1) = false := by simpa using h1
    simp only [hf, Bool.false_eq_true, ite_false]
    refine always_bind_eq (always_stays_read (by within_walk) _ _) gf ?_
    refine always_bind_eq (always_stays_of_within
      (M.Within.mono (fun _ => bufIn_one hkf) (by within_walk)) (stays_refl _ w))
      (fun Q => by
        rw [core.sync.atomic.Atomic_Usize.fetch_sub_eq, Atomic.wp_fetch_sub_of_holds hk]) ?_
    simp only [hf, Bool.false_eq_true, ite_false]
    exact M.always_pure.mpr (stays_count _ hkf)

/-- The generated `release_view` of a view whose cells hold what `ViewFacts` asks passes only
through worlds that keep every cell but the view's block and the cells of the record its word
names. -/
theorem release_view_facts_always {v : World} {word p : Ptr} {e : Usize}
    (h : ViewFacts v word p e.val.toNat) :
    (Owner.release_view ⟨word⟩ p e).Always
      (Stays ((allocId p).toList ++ (recordId (some word)).toList.flatMap (recordCells D v)) v)
      v := by
  rcases h with rfl | ⟨d, a, bb, s, o, x, bl, rfl, rfl, hd, hd64, hx, hl, hh, hb, hy, hs, hoe, hz,
    hv, hc⟩ | ⟨r, refs, a, bb, l, xa, u, bl, hrec, hu, hxa, hla, hha, hba, hya, hza, hne, hca⟩
  · unfold Owner.release_view
    simp only [drop_view_null, pure_bind, Bool.false_eq_true, ite_false]
    exact M.always_pure.mpr (stays_refl _ v)
  · unfold Owner.release_view
    simp only [drop_view_desc hd, pure_bind, ite_true]
    refine always_bind_pure_of (always_stays_of_within
      (M.Within.mono (fun _ => bufIn_mono ?_) (release_desc_in hd hd64)) (stays_refl _ v))
    intro c hc'
    simp only [List.mem_singleton] at hc'
    subst hc'
    simp [allocId]
  · obtain ⟨b, x, val, rg, rfl, hx, hl, hb, hh, hy, hc, hd, hrefs, hst⟩ := record_val hrec
    obtain ⟨b1, s1, x1, hw1, -, -, -, -, -, -, -, hb0, hev⟩ := recordAt_alloc hrec
    cases hw1
    obtain ⟨lk, hlk⟩ := usize_holds hu
    have hrg : rg.storage = .Native (.into a xa.base l.size 0) l := by
      rw [hba]
      cases hs : rg.storage with
      | Native b' l' => rw [hs] at hst; cases hst; rfl
      | External _ => rw [hs] at hst; cases hst
    have hcells : recordCells D v r = r :: refs.id :: [a] := by
      unfold recordCells; rw [(recordAt_spec hrec).2.1]; rfl
    have hF : ∀ c, c = a ∨ c = r ∨ c = refs.id →
        c ∈ (allocId p).toList ++ (recordId (some (Ptr.into r b 40 0))).toList.flatMap
          (recordCells D v) := by
      intro c hc'
      simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
        List.append_nil, hcells]
      rcases hc' with rfl | rfl | rfl <;> simp
    unfold Owner.release_view
    simp only [drop_view_record hrec]
    by_cases h1 : u = 1
    · subst h1
      have hcnt : cellAs (T := Usize) v rg.refs.id = some 1 := by rw [hrefs]; exact hu
      refine always_bind_eq (drop_unless_unique_always hrec hlk (hF _ (.inr (.inr rfl))))
        (fun Q => by rw [wp_drop_unless_unique hrec hlk, if_pos rfl]) ?_
      simp only [ite_true]
      exact always_bind_pure_of (release_native_always hx hl hb hc hd hev hb0 hrg hcnt
        (hF _ (.inl rfl)) (hF _ (.inr (.inl rfl))))
    · refine always_bind_eq (drop_unless_unique_always hrec hlk (hF _ (.inr (.inr rfl))))
        (fun Q => by rw [wp_drop_unless_unique hrec hlk, if_neg h1]) ?_
      simp only [Bool.false_eq_true, ite_false]
      exact M.always_pure.mpr (stays_count _ (hF _ (.inr (.inr rfl))))

end Generic

/-! ## The drop of a `Bytes` -/

/-- The drop of a heap `Bytes` writes only its count and its block. -/
theorem heap_drop_in (base : Ptr) (l : Layout) (c : Atomic Usize) :
    (do if ← Commonware.Std.Count.release c then Raw.dealloc base l else pure ()).Within
      (BufIn (c.id :: (allocId base).toList)) := by
  refine M.Within.bind (M.Within.mono (fun _ => bufIn_mono ?_) (count_release_in c)) fun t => ?_
  · intro x hx
    simp only [List.mem_singleton] at hx
    simp [hx]
  · split
    · exact M.Within.mono (fun _ => bufIn_mono fun x hx => List.mem_cons_of_mem _ hx)
        (dealloc_in_any base l)
    · exact M.within_pure _

/--
The generated drop of a `Bytes` that `Rep` accepts in a world whose counts are lowered (`v0`)
passes, from the raw world `v`, only through worlds that keep every cell but the `Bytes`'s
cells.
Premises: `repBytes` of `bs` in `v0`, and `v` has the allocations of `v0` and counts at least
as high.
Outcomes: all (the drop returns, as `bytes_drop` shows).
-/
theorem bytes_drop_always_raised {v0 v : World} {bs : Bytes} (hr : repBytes D v0 bs = true)
    (hR : RaisedTo v0 v) :
    (core.mem.drop_glue bs).Always (Stays (bytesCells D v bs) v) v := by
  obtain ⟨ptr, len, kind⟩ := bs
  unfold repBytes at hr
  simp only [Bool.and_eq_true] at hr
  obtain ⟨-, hr⟩ := hr
  rw [drop_glue_bytes]
  unfold Bytes.drop
  cases kind with
  | static => exact M.always_pure.mpr (stays_refl _ v)
  | heap base l c =>
    refine always_stays_of_within (M.Within.mono (fun _ => bufIn_mono ?_)
      (heap_drop_in base l c)) (stays_refl _ v)
    intro x hx
    simp only [bytesCells]
    simp only [List.mem_cons] at hx
    rcases hx with rfl | hx
    · simp
    · simp [hx]
  | owner tag val c =>
    simp only [Bool.and_eq_true] at hr
    obtain ⟨hco, hr⟩ := hr
    obtain ⟨u, lk, hk, hu⟩ := raised_count hR hco
    have hcu : cellAs (T := Usize) v c.id = some u := by
      unfold cellAs; rw [hk]; simp [Cell.dec_enc]
    have htag : tag = ownerTag := by
      by_cases ht : tag = ownerTag
      · exact ht
      · have hn : D.owner tag val = none := by simp [D, ht]
        rw [hn] at hr
        cases hr
    subst htag
    cases hdec : (Cell.dec val : Option BytesOwner) with
    | none =>
      have hn : D.owner ownerTag val = none := by simp [D, hdec]
      rw [hn] at hr
      cases hr
    | some bo =>
      have ho : D.owner ownerTag val = some ⟨bo.owner._0, bo.ptr, bo.len.val.toNat⟩ := by
        simp [D, hdec]
      rw [ho] at hr
      simp only [Bool.and_eq_true] at hr
      obtain ⟨⟨hcore, -⟩, -⟩ := hr
      have hvf := ((repBufCore_facts hcore).raise hR).count (u' := Atomic.wrapSub u ⟨1⟩)
        (lk := lk) hcu
      have hcells : ∀ x, x ∈ c.id :: ((allocId bo.ptr).toList ++
          (recordId (some bo.owner._0)).toList.flatMap
            (recordCells D (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩))) →
          x ∈ bytesCells D v ⟨ptr, len, .owner ownerTag val c⟩ := by
        intro x hx
        rw [recordCells_congr (allocOf_count hk)] at hx
        unfold bytesCells
        simp only [ho]
        exact List.mem_append_right _ hx
      have hc0 := hcells c.id (List.mem_cons_self ..)
      have hS1 : Stays (bytesCells D v ⟨ptr, len, .owner ownerTag val c⟩) v
          (v.setCell c.id ⟨Cell.enc (Atomic.wrapSub u ⟨1⟩), lk⟩) := stays_count _ hc0
      refine always_bind_eq (always_stays_of_within
        (M.Within.mono (fun _ => bufIn_one hc0) (count_release_in c)) (stays_refl _ v))
        (fun Q => wp_count_release hk hu Q) ?_
      by_cases h1 : u.val.toNat = 1
      · simp only [h1, decide_true, ite_true]
        rw [ownerDrops_owner]
        simp only [hdec, drop_glue_owner]
        unfold BytesOwner.Drop.drop
        simp only [bind_assoc, pure_bind]
        have ha := release_view_facts_always (OD := Commonware.RawBytes.callerOwners)
          (e := bo.len) hvf
        exact always_bind_pure_of (ha.mono fun _ h' =>
          hS1.trans (h'.mono fun x hx => hcells x (List.mem_cons_of_mem _ hx)))
      · simp only [h1, decide_false, Bool.false_eq_true, ite_false]
        exact M.always_pure.mpr hS1

/-! ## The release of an external record -/

/-- With a record word whose raw count is 1 and whose record keeps a `Bytes`, the generated
`release_unique` passes only through worlds that keep every cell outside `fp`, when `fp` holds
the record and the drop of the `Bytes` from the emptied record stays outside `fp`. -/
theorem release_external_always {w w2 : World} {fp : List Nat} {r b : Nat} {x : Alloc}
    {val : Val} {rg : Record} {bs : Bytes} {slot : CellSlot} {p : Ptr} {e : Usize}
    (hx : allocOf w r = some x) (hl : x.live = true) (hb : x.base = b)
    (hwr : x.writable = true)
    (hc : x.content = .typed recordTag (some val)) (hd : (Cell.dec val : Option Record) = some rg)
    (hev : b % 2 = 0) (hb0 : 0 < b) (hst : rg.storage = .External bs)
    (hcnt : cellAs (T := Usize) w rg.refs.id = some 1)
    (hsl : w.cells[r]? = some slot) (hdx : (Cell.dec slot.value : Option Alloc) = some x)
    (hin : ∀ Q, wp (core.mem.drop_glue bs) Q
      (w.setCell r { slot with value := Cell.enc { x with content := .typed recordTag none } }) =
        Q.ok () w2)
    (hina : (core.mem.drop_glue bs).Always (Stays fp w)
      (w.setCell r { slot with value := Cell.enc { x with content := .typed recordTag none } }))
    (hrf : r ∈ fp) :
    (Owner.release_unique ⟨.into r b 40 0⟩ p e).Always (Stays fp w) w := by
  have gf : ∀ Q' : Post (core.sync.atomic.Atomic Usize),
      wp (Ref.get (Ref.field (Ref.ofPtr (R := Record) RECORD_TAG (.into r b 40 0))
        fun v => v.refs)) Q' w = Q'.ok rg.refs w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have gr : ∀ Q' : Post Record,
      wp (Ref.get (Ref.ofPtr (R := Record) RECORD_TAG (.into r b 40 0))) Q' w =
        Q'.ok rg w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have htag : recordTag = RECORD_TAG := rfl
  have hread : ∀ Q : Post (Nat × Alloc × Record),
      wp (readTyped (T := Record) RECORD_TAG (.into r b 40 0)) Q w =
        Q.ok (r, x, rg) w := by
    intro Q
    unfold readTyped load
    simp only [wp_bind, wp_readCell, hsl, Option.bind_some, hdx, Post.bind_ok, hl, hb, hc,
      beq_self_eq_true, ite_true, hd, wp_pure, htag]
  have hstore : ∀ Q : Post Unit,
      wp (store r { x with content := .typed RECORD_TAG none }) Q w =
        Q.ok () (w.setCell r
          { slot with value := Cell.enc { x with content := .typed recordTag none } }) := by
    intro Q
    unfold store
    simp only [wp_bind, wp_swapCell, hsl, hdx, Post.bind_ok, wp_pure]
    rfl
  have hdg : core.mem.drop_glue rg = core.mem.drop_glue bs := by
    obtain ⟨refs, st⟩ := rg
    simp only at hst
    subst hst
    rfl
  have hodd : ¬ (b + 0) % 2 = 1 := by omega
  have hnn : (b + 0 == 0) = false := by simp only [beq_eq_false_iff_ne]; omega
  have hle : Usize.le 1 1 = true := by decide
  unfold Owner.release_unique
  simp only [descriptor_eq, Ptr.address, hodd, ite_false, pure_bind, bind_pure]
  unfold Owner.release_record
  simp only [Ptr.nonNull?, Ptr.isNull, Ptr.address, hnn, Bool.false_eq_true, ite_false,
    pure_bind]
  refine always_bind_eq (always_stays_read (by within_walk) _ _) gf ?_
  refine always_bind_eq (always_stays_read (by within_walk) _ _)
    (fun Q => wp_load_usize _ hcnt _ rfl Q) ?_
  simp only [hle, ite_true]
  refine always_bind_eq (always_stays_read (by within_walk) _ _) gr ?_
  simp only [hst]
  unfold dropInPlace
  simp only [bind_assoc]
  refine always_bind_eq (always_stays_read (by within_walk) _ _) hread ?_
  dsimp only
  rw [if_pos hwr]
  simp only [bind_assoc]
  refine always_bind_eq (always_stays_of_within
    (M.Within.mono (fun _ => bufIn_one hrf) (by within_walk)) (stays_refl _ w)) hstore ?_
  rw [hdg]
  have h2 : Stays fp w w2 := hina.result_ok (result_of_wp_eq hin)
  refine always_bind_eq hina hin ?_
  exact always_stays_of_within (M.Within.mono (fun _ => bufIn_one hrf) (by within_walk)) h2

/-! ## The drop of an `IoBuf` -/

/-- The generated destructor of an `IoBuf` reads the owner word, then releases the view under
it. -/
theorem drop_glue_buf_eq (b : IoBuf) :
    core.marker.Destruct.drop_glue b =
      (readCell (T := Ptr) b.owner._0.id >>= fun word =>
        Owner.release_view ⟨word⟩ b.ptr b.len) := by
  show (do let (_, _) ← IoBuf.Drop.drop b; pure ()) = _
  unfold IoBuf.Drop.drop OwnerCell.get Atomic.get_mut Owner.release_view
  simp only [bind_assoc, pure_bind, List.map_nil, M.unwinding_nil]
  congr 1
  funext x
  congr 1
  funext t
  cases t <;> simp

/-- The drop of an `IoBuf` passes through the worlds of the release of its view under the word
of its owner cell. -/
theorem always_drop_glue_buf_view {w : World} {fp : List Nat} (b : IoBuf) {word : Ptr}
    (hc : cellAs (T := Ptr) w b.owner._0.id = some word)
    (h : (Owner.release_view ⟨word⟩ b.ptr b.len).Always (Stays fp w) w) :
    (core.marker.Destruct.drop_glue b).Always (Stays fp w) w := by
  rw [drop_glue_buf_eq]
  refine always_bind_eq (always_stays_read (by within_walk) _ _) (fun Q => ?_) h
  rw [wp_readCell]
  unfold cellAs at hc
  rw [hc]

/--
`drop_buf_always` of `Std/BufferLawsAlways.lean` over the generated `IoBuf::drop`: every world
the drop passes through differs from the start only in the cells of `b`'s foot (its owner cell,
the view's block, the record with its count and what it keeps), new cells and the oracle
position.
Premise: `Bufs w (.buf b :: hs)`.
Outcomes: all. The drop returns (`drop_buf_law`), and every world before its return is such a
world: for every owner word and raw count, also the external record whose `Bytes` is dropped.
-/
theorem drop_buf_always {w : World} {hs : List Handle} (b : IoBuf)
    (hb : Bufs w (.buf b :: hs)) :
    (core.marker.Destruct.drop_glue b).Always (Stays (foot w [.buf b]) w) w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  have hrep : repH D (lessOf w g) (Handle.buf b).h = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  have hR := raisedTo_lessOf w g
  unfold Handle.h repH at hrep
  obtain ⟨word, hcw0, hrb⟩ := any_some_of hrep
  have hcw : cellAs (T := Ptr) w b.owner._0.id = some word := by
    rw [← cellAs_ptr_cellsLess D w g.over]; exact hcw0
  have hfoot : ∀ c, c ∈ (allocId b.ptr).toList ++
      (recordId (some word)).toList.flatMap (recordFoot D w) →
      c ∈ foot w [.buf b] := by
    intro c hc
    simp only [foot, footOf, List.flatMap_cons, List.flatMap_nil, List.append_nil]
    show c ∈ b.owner._0.id :: (allocId b.ptr).toList ++
      (recordId (cellAs (T := Ptr) w b.owner._0.id)).toList.flatMap (recordFoot D w)
    rw [hcw]
    exact List.mem_cons_of_mem _ hc
  refine always_drop_glue_buf_view b hcw ?_
  unfold repBuf at hrb
  rcases Bool.or_eq_true_iff.mp hrb with hcore | hext
  · refine (release_view_facts_always (e := b.len) ((repBufCore_facts hcore).raise hR)).mono
      fun _ h => h.mono fun c hc => hfoot c ?_
    rcases List.mem_append.mp hc with h | h
    · exact List.mem_append_left _ h
    · obtain ⟨r, hr, hcr⟩ := List.mem_flatMap.mp h
      exact List.mem_append_right _ (List.mem_flatMap.mpr ⟨r, hr, List.mem_append_left _ hcr⟩)
  · cases hrecL : recordAt D (lessOf w g) word with
    | none => rw [hrecL] at hext; cases hext
    | some e =>
      obtain ⟨r, refs, st⟩ := e
      cases st with
      | native _ _ => rw [hrecL] at hext; cases hext
      | external bs =>
        rw [hrecL] at hext
        simp only [Bool.and_eq_true] at hext
        obtain ⟨⟨⟨⟨-, hco⟩, -⟩, hrbs⟩, -⟩ := hext
        have hrec : recordAt D w word = some (r, ⟨refs, .external bs⟩) := by
          rw [recordAt_shape hR.1]; exact hrecL
        obtain ⟨b0, x, val, rg, hword, hx, hl, hb, hh, hy, hc, hd, hrefs, hst⟩ := record_val hrec
        obtain ⟨b1, s1, xr, hw1, hxr, -, -, -, hwr, -, -, hb0, hev⟩ := recordAt_alloc hrec
        subst hword
        cases hw1
        have hxx : xr = x := by rw [hxr] at hx; exact Option.some.inj hx
        rw [hxx] at hwr
        have hrg : rg.storage = .External bs := by
          cases hs' : rg.storage with
          | Native _ _ => rw [hs'] at hst; cases hst
          | External _ => rw [hs'] at hst; cases hst; rfl
        obtain ⟨k, hk, -⟩ := any_some_of hco
        obtain ⟨k', hk', -⟩ := hR.2 refs k hk
        unfold countAt at hk'
        obtain ⟨u, hu, -⟩ := Option.map_eq_some_iff.mp hk'
        obtain ⟨lk, hlk⟩ := usize_holds hu
        have hro := (recordAt_spec hrec).2.1
        have hrf : recordFoot D w r = [r, refs.id] ++ bytesCells D w bs := by
          unfold recordFoot recordCells
          rw [hro]
        have hin_foot : ∀ c, c ∈ recordFoot D w r → c ∈ foot w [.buf b] := by
          intro c hc'
          apply hfoot
          refine List.mem_append_right _ ?_
          simp only [recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
            List.append_nil]
          exact hc'
        have hrF : r ∈ foot w [.buf b] := hin_foot r (by rw [hrf]; simp)
        have hkF : refs.id ∈ foot w [.buf b] := hin_foot _ (by rw [hrf]; simp)
        unfold Owner.release_view
        simp only [drop_view_record hrec]
        by_cases h1 : u = 1
        · subst h1
          obtain ⟨slot, hsl, hdx⟩ := slot_of_alloc hx
          obtain ⟨x1, hx1d⟩ : ∃ x1 : Alloc, x1 = { x with content := .typed recordTag none } :=
            ⟨_, rfl⟩
          obtain ⟨s1, hs1⟩ : ∃ s1 : CellSlot, s1 = { slot with value := Cell.enc x1 } := ⟨_, rfl⟩
          have hlt : r < w.cells.length := allocOf_lt hx
          have hltL : r < (lessOf w g).cells.length := by rw [lessOf_length]; exact hlt
          have hxL : allocOf (lessOf w g) r = some x := by rw [← hR.1]; exact hx
          have hE : Emptied w (w.setCell r s1) r := by
            rw [hs1, hx1d]; exact emptied_store hsl hdx hc
          have hE0 : Emptied (lessOf w g) ((lessOf w g).setCell r s1) r :=
            emptied_setCell hxL hc _ (by rw [hs1, hx1d])
          have hnr : ∀ tag val c o, bs.kind = .owner tag val c → D.owner tag val = some o →
              recordId (some o.word) ≠ some r := by
            intro tag val c o hk ho hid
            obtain ⟨refs', base', lay', hro'⟩ :=
              repBufCore_recordAt (repBytes_owner_core hrbs hk ho) hid
            have := record_unique hro' hrecL
            cases this
          have hrb0 : repBytes D ((lessOf w g).setCell r s1) bs = true := by
            rw [repBytes_emptied hE0 hnr]; exact hrbs
          have hx1 : allocOf (w.setCell r s1) r = some x1 := by
            simp [allocOf, cellAs, World.setCell, List.getElem?_set_self hlt, hs1, Cell.dec_enc]
          have hR1 : RaisedTo ((lessOf w g).setCell r s1) (w.setCell r s1) := by
            refine ⟨fun a => ?_, fun c k hk => ?_⟩
            · by_cases ha : a = r
              · subst ha
                rw [hx1]
                simp [allocOf, cellAs, World.setCell, List.getElem?_set_self hltL, hs1,
                  Cell.dec_enc]
              · rw [allocOf_setCell_ne _ ha, allocOf_setCell_ne _ ha, hR.1]
            · rw [countAt_emptied hE0] at hk
              rw [countAt_emptied hE]
              exact hR.2 c k hk
          obtain ⟨w2, hin, -, -⟩ := bytes_drop hrb0 hR1
          have hina := bytes_drop_always_raised hrb0 hR1
          have hS1 : Stays (foot w [.buf b]) w (w.setCell r s1) := stays_setCell _ hrF
          have hbc : ∀ c ∈ bytesCells D (w.setCell r s1) bs, c ∈ foot w [.buf b] := by
            intro c hc'
            rw [bytesCells_emptied hE hnr] at hc'
            exact hin_foot c (by rw [hrf]; exact List.mem_append_right _ hc')
          have hina' := hina.mono fun _ h => hS1.trans (h.mono hbc)
          rw [hs1, hx1d] at hin hina'
          refine always_bind_eq (drop_unless_unique_always hrec hlk hkF)
            (fun Q => by rw [wp_drop_unless_unique hrec hlk, if_pos rfl]) ?_
          simp only [ite_true]
          exact always_bind_pure_of (release_external_always hx hl hb hwr hc hd hev hb0 hrg
            (by rw [hrefs]; exact hu) hsl hdx hin hina' hrF)
        · refine always_bind_eq (drop_unless_unique_always hrec hlk hkF)
            (fun Q => by rw [wp_drop_unless_unique hrec hlk, if_neg h1]) ?_
          simp only [Bool.false_eq_true, ite_false]
          exact M.always_pure.mpr (stays_count _ hkF)

end Commonware.LawProof
