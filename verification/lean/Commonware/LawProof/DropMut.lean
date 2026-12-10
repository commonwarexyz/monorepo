import Commonware.LawProof.Boxed
import Commonware.LawProof.MutOver
import Commonware.LawProof.Format
import Commonware.LawProof.Drops
import Commonware.LawProof.PutSlice

/-!
# The drop of an `IoBufMut` over the generated `iobuf`

`IoBufMut::drop` calls `Owner::release_unique` over the whole capacity. What it does depends
on the owner word, which `Rep` reads:

```text
 word          generated path                              cells it frees
 null          release_record: NonNull::new is None        none
 descriptor    Descriptor::release: base from the fields,   the block of the view
               dealloc with the descriptor's layout
 record        release_record: count 1 (asserted), the      the native block, then the record
               native block, then the record (Record's
               layout)
```

Every freed cell is the handle's own: the block is in no other handle's footprint (`disjoint`),
and the record counts only this handle, so no other word decodes it. The counting layer of the
other handles stays (`Free.live_free`).
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## The memory operations of a release -/

/-- The world after `dealloc` of the allocation in cell `a`. -/
def freeAt (w : World) (a : Nat) : World :=
  match w.cells[a]? with
  | some slot =>
    match (Cell.dec slot.value : Option Alloc) with
    | some x => w.setCell a { slot with value := Cell.enc (freedOf x) }
    | none => w
  | none => w

theorem slot_of_alloc {w : World} {a : Nat} {x : Alloc} (hx : allocOf w a = some x) :
    ∃ slot, w.cells[a]? = some slot ∧ (Cell.dec slot.value : Option Alloc) = some x := by
  unfold allocOf cellAs at hx
  cases hs : w.cells[a]? with
  | none => rw [hs] at hx; cases hx
  | some slot => rw [hs] at hx; exact ⟨slot, rfl, hx⟩

theorem freed_freeAt {w : World} {a : Nat} {x : Alloc} (hx : allocOf w a = some x) :
    Freed [a] w (freeAt w a) := by
  obtain ⟨slot, hs, hd⟩ := slot_of_alloc hx
  have hlt : a < w.cells.length := (List.getElem?_eq_some_iff.mp hs).1
  unfold freeAt
  rw [hs]
  simp only [hd]
  refine ⟨by simp [World.setCell], fun c hc => ?_, fun c hc => ?_⟩
  · have hne : a ≠ c := fun e => hc (e ▸ List.mem_singleton_self _)
    simp [World.setCell, List.getElem?_set_ne hne]
  · rw [List.mem_singleton] at hc
    subst hc
    exact ⟨slot, x, hs, hd, by simp [World.setCell, hlt]⟩

/-- `dealloc` of a live heap allocation with its own base and layout frees it. -/
theorem wp_dealloc {w : World} {a b s : Nat} {l : Layout} {x : Alloc} (hx : allocOf w a = some x)
    (hl : x.live = true) (hh : x.heap = true) (hb : x.base = b) (hy : x.layout = l)
    (hs : s = l.size) (hz : 0 < l.size) (Q : Post Unit) :
    wp (dealloc (.into a b s 0) l) Q w = Q.ok () (freeAt w a) := by
  obtain ⟨slot, hsl, hd⟩ := slot_of_alloc hx
  unfold dealloc
  simp only [load, store, wp_bind, wp_readCell, hsl, Option.bind_some, hd, Post.bind_ok]
  simp only [hl, hh, hb, hy, hs, beq_self_eq_true, Bool.true_and, decide_eq_true hz, ite_true,
    Bool.and_true]
  rw [wp_bind, wp_swapCell, hsl]
  simp only [hd, Post.bind_ok, wp_pure]
  unfold freeAt
  rw [hsl]
  simp only [hd]
  have hf : freedOf x = ⟨b, l, false, x.writable, true, .bytes []⟩ := by
    obtain ⟨xb, xl, xlv, xw, xh, xc⟩ := x
    simp only at hb hy hh
    subst hb hy hh
    rfl
  rw [hf]

/-- What `Rep` reads of a record word, as the generated code reads it. -/
theorem record_val {w : World} {word : Ptr} {r : Nat} {rv : RecordV}
    (hrec : recordAt D w word = some (r, rv)) :
    ∃ b x val rg, word = .into r b 40 0 ∧ allocOf w r = some x ∧ x.live = true ∧ x.base = b ∧
      x.heap = true ∧ x.layout = ⟨40, 8⟩ ∧ x.content = .typed recordTag (some val) ∧
      (Cell.dec val : Option Record) = some rg ∧ rg.refs = rv.refs ∧
      storageV rg.storage = rv.storage := by
  obtain ⟨b, s, x, rfl, hx, hl, hb, hh, -, hy, hs, -, -⟩ := recordAt_alloc hrec
  have hs' : s = 40 := hs
  subst hs'
  unfold recordAt at hrec
  simp only [hx, hl, hb, hh, Bool.true_and] at hrec
  refine ⟨b, x, ?_⟩
  split at hrec
  · split at hrec
    · rename_i ty val hc
      split at hrec
      · rename_i hty
        simp only [beq_iff_eq] at hty
        simp only [D, Option.map_eq_some_iff] at hrec
        obtain ⟨rg, hd, he⟩ := hrec
        obtain ⟨rg', hd', he'⟩ := hd
        refine ⟨val, rg', rfl, hx, hl, hb, hh, hy, by rw [hc, hty]; rfl, hd', ?_⟩
        cases he; subst he'; exact ⟨rfl, rfl⟩
      · cases hrec
    · cases hrec
  · cases hrec


/-- A use of a reference into a live record reads the record's value. -/
theorem wp_ref_get {w : World} {T : Type} (ref : Ref Record T) {a b s : Nat} {x : Alloc}
    {val : Val} {rg : Record} (hp : ref.ptr = .into a b s 0) (ht : ref.tag = recordTag)
    (hx : allocOf w a = some x) (hl : x.live = true) (hb : x.base = b)
    (hc : x.content = .typed recordTag (some val)) (hd : (Cell.dec val : Option Record) = some rg)
    (Q : Post T) :
    wp (Ref.get ref) Q w = match ref.proj rg with | some t => Q.ok t w | none => False := by
  obtain ⟨slot, hsl, hdx⟩ := slot_of_alloc hx
  obtain ⟨ptr, tag, proj⟩ := ref
  simp only at hp ht
  subst hp ht
  unfold Ref.get derefShared readTyped
  simp only [load, wp_bind, wp_readCell, hsl, Option.bind_some, hdx, Post.bind_ok, hl, hb, hc,
    beq_self_eq_true, ite_true, hd, wp_pure]
  cases proj rg <;> simp

/-- A load of a cell that holds a `usize`, with an ordering that Rust accepts for a load. -/
theorem wp_load_usize {w : World} (c : core.sync.atomic.Atomic Usize) {u : Usize}
    (hu : cellAs (T := Usize) w c.id = some u) (order : core.sync.atomic.Ordering)
    (hv : order.toSync.validLoad = true) (Q : Post Usize) :
    wp (core.sync.atomic.Atomic_Usize.load c order) Q w = Q.ok u w := by
  rw [core.sync.atomic.Atomic_Usize.load_eq, Atomic.wp_load_ord]
  simp only [hv, Bool.true_eq_false, false_implies, and_true, forall_const]
  rw [Atomic.wp_load, wp_readCell]
  unfold cellAs at hu
  rw [hu]

theorem allocOf_freeAt_ne {w : World} {a c : Nat} (hne : c ≠ a) :
    allocOf (freeAt w a) c = allocOf w c := by
  unfold freeAt
  split
  · split
    · simp [allocOf, cellAs, World.setCell, List.getElem?_set_ne (Ne.symm hne)]
    · rfl
  · rfl

theorem cellAs_usize_freeAt {w : World} {a c : Nat} {x : Alloc} (hx : allocOf w a = some x) :
    cellAs (T := Usize) (freeAt w a) c = cellAs (T := Usize) w c :=
  (freed_freeAt hx).usize c

/-! ## The release, by owner word -/

/-- With a null word the generated `release_unique` does nothing. -/
theorem release_unique_null (p : Ptr) (e : Usize) :
    Owner.release_unique ⟨.addr 0⟩ p e = pure () := by
  unfold Owner.release_unique Owner.release_record
  simp [descriptor_eq, Ptr.address, Ptr.nonNull?, Ptr.isNull]


theorem wp_sub_back {w : World} {a b s o : Nat} {x : Alloc} (hx : allocOf w a = some x)
    (hl : x.live = true) (Q : Post Ptr) :
    wp (Raw.sub (.into a b s o) o) Q w = Q.ok (.into a b s 0) w := by
  unfold Raw.sub
  by_cases ho : o = 0
  · subst ho; simp
  · obtain ⟨slot, hsl, hd⟩ := slot_of_alloc hx
    simp only [ho, ite_false, load, wp_bind, wp_readCell, hsl, Option.bind_some, hd,
      Post.bind_ok, hl, Nat.le_refl, decide_true, Bool.and_true, ite_true, wp_pure, Nat.sub_self]

/-- With a descriptor word, the generated `release_unique` of a view at offset `o` whose
extent reaches the end of the block frees the block with the descriptor's layout. -/
theorem wp_release_desc {w : World} {d a bb s o : Nat} {e : Usize} {x : Alloc}
    (hd : d % 2 = 1) (hd64 : d < 2 ^ 64) (htail : (unpack64 d).tail = 0)
    (hx : allocOf w a = some x) (hl : x.live = true) (hh : x.heap = true) (hb : x.base = bb)
    (hy : x.layout = ⟨(unpack64 d).size, (unpack64 d).align⟩) (hs : s = (unpack64 d).size)
    (hoe : o + e.val.toNat = (unpack64 d).size) (hz : 0 < (unpack64 d).size)
    (hv : (Layout.mk (unpack64 d).size (unpack64 d).align).valid = true) (Q : Post Unit) :
    wp (Owner.release_unique ⟨.addr d⟩ (.into a bb s o) e) Q w = Q.ok () (freeAt w a) := by
  have hsz : (unpack64 d).size < 2 ^ 64 := by
    show d / 2 ^ 24 < 2 ^ 64
    omega
  have hal : (unpack64 d).align < 2 ^ 64 := by
    show 2 ^ (d / 2 % 2 ^ 6) < 2 ^ 64
    exact Nat.pow_lt_pow_right (by decide) (by omega)
  have hf : Descriptor.fields ⟨addrOf (.addr d)⟩ = pure (fieldsOf d) := by
    have := fields_eq d.toUInt64
    rwa [show d.toUInt64.toNat = d from UInt64.toNat_ofNat_of_lt' hd64] at this
  have hsz' : (UInt64.ofNat (unpack64 d).size).toNat = (unpack64 d).size :=
    UInt64.toNat_ofNat_of_lt' hsz
  have hal' : (UInt64.ofNat (unpack64 d).align).toNat = (unpack64 d).align :=
    UInt64.toNat_ofNat_of_lt' hal
  have hle : e.val ≤ UInt64.ofNat (unpack64 d).size := by
    rw [UInt64.le_iff_toNat_le, hsz']; omega
  have hoff : (UInt64.ofNat (unpack64 d).size - UInt64.ofNat 0 - e.val).toNat = o := by
    rw [show UInt64.ofNat 0 = 0 from rfl, UInt64.sub_zero, UInt64.toNat_sub_of_le _ _ hle, hsz']
    omega
  unfold Owner.release_unique
  simp only [descriptor_eq, Ptr.address, hd, ite_true, pure_bind, bind_pure]
  unfold Descriptor.release Descriptor.base Descriptor.layout
  simp only [hf, pure_bind, core.num.Usize.wrapping_sub_eq, fieldsOf, htail, bind_assoc]
  rw [wp_bind]
  have hsub := wp_sub_back (b := bb) (s := s) (o := o) hx hl
  simp only [hoff] at hsub ⊢
  rw [hsub]
  simp only [Post.bind_ok, Layout.fromSizeAlignUnchecked, Layout.fromSizeAlign, hsz', hal', hv,
    ite_true, pure_bind]
  rw [wp_bind, wp_dealloc hx hl hh hb hy hs hz]
  simp only [Post.bind_ok, wp_pure]


/-- With a record word whose record counts 1 and keeps a native block, the generated
`release_unique` frees the block, then the record. -/
theorem wp_release_native {w : World} {r b : Nat} {x : Alloc} {val : Val} {rg : Record}
    {lay : Layout} {a : Nat} {xa : Alloc} {p : Ptr} {e : Usize}
    (hx : allocOf w r = some x) (hl : x.live = true) (hb : x.base = b) (hh : x.heap = true)
    (hy : x.layout = ⟨40, 8⟩) (hc : x.content = .typed recordTag (some val))
    (hd : (Cell.dec val : Option Record) = some rg) (hev : b % 2 = 0) (hb0 : 0 < b)
    (hst : rg.storage = .Native (.into a xa.base lay.size 0) lay)
    (hcnt : cellAs (T := Usize) w rg.refs.id = some ⟨1⟩)
    (hxa : allocOf w a = some xa) (hla : xa.live = true) (hha : xa.heap = true)
    (hya : xa.layout = lay) (hza : 0 < lay.size) (hne : a ≠ r) (Q : Post Unit) :
    wp (Owner.release_unique ⟨.into r b 40 0⟩ p e) Q w = Q.ok () (freeAt (freeAt w a) r) := by
  have gf : ∀ Q' : Post (core.sync.atomic.Atomic Usize),
      wp (Ref.get (Ref.field (Ref.ofPtr (R := Record) RECORD_TAG (.into r b 40 0))
        fun v => v.refs)) Q' w = Q'.ok rg.refs w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have gr : ∀ Q' : Post Record,
      wp (Ref.get (Ref.ofPtr (R := Record) RECORD_TAG (.into r b 40 0))) Q' w =
        Q'.ok rg w := fun Q' => by
    rw [wp_ref_get _ rfl rfl hx hl hb hc hd]; rfl
  have hx' : allocOf (freeAt w a) r = some x := by rw [allocOf_freeAt_ne (Ne.symm hne)]; exact hx
  have hodd : ¬ (b + 0) % 2 = 1 := by omega
  have hnn : (b + 0 == 0) = false := by simp only [beq_eq_false_iff_ne]; omega
  unfold Owner.release_unique
  simp only [descriptor_eq, Ptr.address, hodd, ite_false, pure_bind, bind_pure]
  unfold Owner.release_record
  simp only [Ptr.nonNull?, Ptr.isNull, Ptr.address, hnn, Bool.false_eq_true, ite_false,
    pure_bind, bind_pure]
  rw [wp_bind, gf]
  simp only [Post.bind_ok]
  rw [wp_bind, wp_load_usize _ hcnt _ rfl]
  have hle : Usize.le ⟨1⟩ 1 = true := by decide
  simp only [Post.bind_ok, hle, ite_true]
  rw [wp_bind, gr]
  simp only [Post.bind_ok, hst]
  rw [wp_bind, gr]
  simp only [Post.bind_ok, hst]
  rw [wp_bind, gr]
  simp only [Post.bind_ok, hst]
  rw [wp_bind, wp_dealloc hxa hla hha rfl hya rfl hza]
  simp only [Post.bind_ok]
  rw [wp_bind, wp_dealloc hx' hl hh hb hy rfl (by decide)]
  simp only [Post.bind_ok, wp_pure]


/-! ## The parts of the proof that read no program -/

/-- The generated destructor of an `IoBufMut` is `release_unique` over its capacity. -/
theorem wp_drop_glue_mut (b : IoBufMut) (Q : Post Unit) (w : World) :
    wp (core.marker.Destruct.drop_glue b) Q w =
      wp (Owner.release_unique b.owner b.ptr b.cap) (Q.bind fun _ => pure ()) w := by
  show wp (do let (_, _) ← IoBufMut.Drop.drop b; pure ()) Q w = _
  unfold IoBufMut.Drop.drop
  simp only [bind_assoc, pure_bind]
  rw [wp_bind]

/-- A word that names a byte allocation decodes no record. -/
theorem recordAt_bytes_none {D' : Decoders} {w : World} {c : Nat} {x : Alloc}
    {bs : List (Option U8)} (hx : allocOf w c = some x) (hc : x.content = .bytes bs) {word : Ptr}
    (hw : recordId (some word) = some c) : recordAt D' w word = none := by
  match word, hw with
  | .into r b s 0, hw =>
    simp only [recordId, Option.some.injEq] at hw
    subst hw
    unfold recordAt
    simp [hx, hc]

/-- Two words that name one record decode the same record. -/
theorem record_unique {D' : Decoders} {w : World} {w1 w2 : Ptr} {r : Nat} {rec1 rec2 : RecordV}
    (h1 : recordAt D' w w1 = some (r, rec1)) (h2 : recordAt D' w w2 = some (r, rec2)) :
    rec1 = rec2 := by
  obtain ⟨-, hr1, -⟩ := recordAt_spec h1
  obtain ⟨-, hr2, -⟩ := recordAt_spec h2
  rw [hr1] at hr2
  exact Option.some.inj hr2

/-- Frees in sequence. -/
theorem Freed.trans {F G : List Nat} {w w1 w2 : World} (h1 : Freed F w w1) (h2 : Freed G w1 w2)
    (hfg : ∀ c ∈ G, c ∉ F) : Freed (F ++ G) w w2 := by
  obtain ⟨l1, o1, m1⟩ := h1
  obtain ⟨l2, o2, m2⟩ := h2
  refine ⟨by rw [l2, l1], fun c hc => ?_, fun c hc => ?_⟩
  · rw [List.mem_append, not_or] at hc
    rw [o2 c hc.2, o1 c hc.1]
  · rcases List.mem_append.mp hc with hc | hc
    · have hg : c ∉ G := fun hg => hfg c hg hc
      obtain ⟨slot, x, hs, hx, hs'⟩ := m1 c hc
      exact ⟨slot, x, hs, hx, by rw [o2 c hg]; exact hs'⟩
    · obtain ⟨slot, x, hs, hx, hs'⟩ := m2 c hc
      rw [o1 c (hfg c hc)] at hs
      exact ⟨slot, x, hs, hx, hs'⟩

theorem allBytes_sub {D' : Decoders} {v : World} {l : List H} {y : H} (hy : y ∈ l) {b : Bytes}
    (hb : b ∈ allBytes D' v [y]) : b ∈ allBytes D' v l := by
  rw [allBytes_eq] at hb ⊢
  rcases List.mem_append.mp hb with hb | hb
  · obtain ⟨y', hy', hb'⟩ := List.mem_filterMap.mp hb
    rw [List.mem_singleton] at hy'
    subst hy'
    exact List.mem_append_left _ (List.mem_filterMap.mpr ⟨y', hy, hb'⟩)
  · obtain ⟨⟨r, b'⟩, hm, rfl⟩ := List.mem_map.mp hb
    rw [innerBytes_eq, mem_dedup] at hm
    obtain ⟨y', hy', hi⟩ := List.mem_filterMap.mp hm
    rw [List.mem_singleton] at hy'
    subst hy'
    refine List.mem_append_right _ (List.mem_map.mpr ⟨(r, b'), ?_, rfl⟩)
    rw [innerBytes_eq, mem_dedup]
    exact List.mem_filterMap.mpr ⟨y', hy, hi⟩

/-- The words a handle's `Rep` decodes are among those the parts of `Inv` decode. -/
theorem repWords_partWords {D' : Decoders} {v : World} {l : List H} {y : H} (hy : y ∈ l)
    {word : Ptr} (hw : word ∈ repWords D' v y) : word ∈ partWords D' v l := by
  unfold repWords at hw
  unfold partWords
  rcases List.mem_append.mp hw with hw | hw
  · cases hwy : wordOf v y with
    | none => rw [hwy] at hw; cases hw
    | some word' =>
      rw [hwy] at hw
      simp only [Option.toList_some, List.mem_singleton] at hw
      subst hw
      exact List.mem_append_left _ (List.mem_filterMap.mpr ⟨y, hy, hwy⟩)
  · obtain ⟨b, hb, hsw⟩ := List.mem_filterMap.mp hw
    obtain ⟨ptr, len, kind⟩ := b
    cases kind with
    | static => cases hsw
    | heap _ _ _ => cases hsw
    | owner tag val cnt =>
      simp only [shareWord, Option.map_eq_some_iff] at hsw
      obtain ⟨o, ho, rfl⟩ := hsw
      exact List.mem_append_right _ (List.mem_map.mpr
        ⟨(cnt.id, o.word), mem_ownerShares (allBytes_sub hy hb) rfl ho, rfl⟩)

/-- An owned cell is no block that a holder claims and no record a handle names. -/
theorem own_apart {D' : Decoders} {v : World} {l : List H} (hs : Separate D' v l = true) {c : Nat}
    (hc : H.own c ∈ l) :
    c ∉ l.filterMap viewAlloc ∧ c ∉ (records D' v l).map (·.1) := by
  unfold Separate at hs
  simp only [Bool.and_eq_true, List.all_eq_true] at hs
  have h6 := hs.2 c (List.mem_filterMap.mpr ⟨_, hc, rfl⟩)
  have hnot : ∀ {L : List Nat}, (!L.contains c) = true → c ∉ L := fun h hm => by
    rw [List.contains_iff_mem.mpr hm] at h; cases h
  have hn := hnot h6
  exact ⟨fun hm => hn (List.mem_append_right _ (List.mem_append_left _
      (List.mem_append_right _ hm))),
    fun hm => hn (List.mem_append_right _ (List.mem_append_right _ hm))⟩


theorem mem_of_index_ne {l1 l2 : List H} {x y : H} {j : Nat} (hj : (l1 ++ x :: l2)[j]? = some y)
    (hjk : j ≠ l1.length) : y ∈ l1 ++ l2 := by
  by_cases hlt : j < l1.length
  · rw [List.getElem?_append_left hlt] at hj
    exact List.mem_append_left _ (List.mem_of_getElem? hj)
  · rw [List.getElem?_append_right (by omega)] at hj
    obtain ⟨k, hk⟩ : ∃ k, j - l1.length = k + 1 := ⟨j - l1.length - 1, by omega⟩
    rw [hk, List.getElem?_cons_succ] at hj
    exact List.mem_append_right _ (List.mem_of_getElem? hj)

/-- The block an `IoBufMut` with a non-null word holds alone. -/
theorem soleAlloc_mut {D' : Decoders} {v : World} {p : Ptr} {n cap : Nat} {word : Ptr} {a : Nat}
    (h : repMut D' v p n cap word = true) (hw0 : word ≠ .addr 0) (hp : allocId p = some a) :
    soleAlloc v (.bufMut p n cap word) = some a := by
  obtain ⟨-, hshape⟩ := repMut_shape h (.inr hw0) hp
  cases p with
  | addr _ => cases hp
  | into a' _ _ _ =>
    simp only [allocId, Option.some.injEq] at hp
    subst hp
    rcases hshape with ⟨d, rfl, hd⟩ | ⟨rb, refs, base, lay, hrec, -, -⟩
    · simp [soleAlloc, wordOf, hd]
    · obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec
      simp [soleAlloc, wordOf]

/--
What the release of an `IoBufMut` leaves of the other handles, when it frees only cells of the
handle's own: the block of its view, which no other handle reaches, and its record, which
counts only it.
Premises: the handles are valid together, the word is not null, the world after is the world
before with the cells `F` freed, and each cell of `F` is the view's byte block or the record
the word names.
Outcomes: a statement about worlds.
-/
theorem drop_post {w w' : World} {b : IoBufMut} {hs : List Handle} {i : Nat} {g : Ghost}
    {F : List Nat} (hbg : BufsAt w (.mut b :: hs) i g) (hF : Freed F w w')
    (hw0 : b.owner._0 ≠ .addr 0)
    (hA : ∀ c ∈ F, (allocId b.ptr = some c ∧ ∃ x bs, allocOf w c = some x ∧ x.content = .bytes bs)
      ∨ (Boxed w c ∧ recordId (some b.owner._0) = some c)) (hcs : Canons hs := by canons) :
    Bufs w' hs ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' := by
  obtain ⟨rest, hk, hperm, hoth⟩ := held_index hbg
  obtain ⟨hlt, hke⟩ := List.getElem?_eq_some_iff.mp hk
  obtain ⟨H1, H2, hheld, hlen1⟩ : ∃ H1 H2, g.held = H1 ++ (i, (Handle.mut b).h) :: H2 ∧
      H1.length = g.held.idxOf (i, (Handle.mut b).h) := by
    refine ⟨g.held.take (g.held.idxOf (i, (Handle.mut b).h)),
      g.held.drop (g.held.idxOf (i, (Handle.mut b).h) + 1), ?_,
      List.length_take_of_le (Nat.le_of_lt hlt)⟩
    conv => lhs; rw [← List.take_append_drop (g.held.idxOf (i, (Handle.mut b).h)) g.held]
    rw [List.drop_eq_getElem_cons hlt, hke]
  have hlive := hbg.1
  have hhand : g.handles = H1.map (·.2) ++ (Handle.mut b).h :: H2.map (·.2) := by
    unfold Ghost.handles; rw [hheld]; simp
  have hinv : Rep.Inv D (lessOf w g) g.handles = true := hlive.1
  rw [hhand] at hinv
  obtain ⟨hreps, hcounts, hshares, hdisj, hsep⟩ := inv_parts hinv
  have hkb : (H1.map (·.2) ++ (Handle.mut b).h :: H2.map (·.2))[(H1.map (·.2)).length]? =
      some (Handle.mut b).h := by simp
  have hmemb : (Handle.mut b).h ∈ H1.map (·.2) ++ (Handle.mut b).h :: H2.map (·.2) :=
    List.mem_append_right _ (List.mem_cons_self ..)
  have hrepb : repMut D (lessOf w g) b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0 = true :=
    hreps (Handle.mut b).h hmemb
  have hall : ∀ a, allocOf (lessOf w g) a = allocOf w a := allocOf_cellsLess D w g.over
  have hra : recordAt D (lessOf w g) = recordAt D w := recordAt_shape hall
  -- the record the word names counts only this handle
  have hxr : ∀ r, recordId (wordOf (lessOf w g) (Handle.mut b).h) = some r →
      tokens D (lessOf w g) (H1.map (·.2) ++ (Handle.mut b).h :: H2.map (·.2)) r = 1 := by
    intro r hr
    have hr' : recordId (some b.owner._0) = some r := hr
    obtain ⟨rec, hrec⟩ := repMut_recordAt hrepb hr'
    have h1 := (repMut_count hrepb hrec).1
    have h2 := countsOk_word hcounts (List.mem_filterMap.mpr ⟨(Handle.mut b).h, hmemb, rfl⟩) hrec
    rw [h1] at h2
    exact (Option.some.inj h2).symm
  have hxi : innerOf D (lessOf w g) (Handle.mut b).h = none := by
    unfold innerOf
    cases hrec : (wordOf (lessOf w g) (Handle.mut b).h).bind (recordAt D (lessOf w g)) with
    | none => rfl
    | some e =>
      obtain ⟨r, refs, st⟩ := e
      have hrec' : recordAt D (lessOf w g) b.owner._0 = some (r, ⟨refs, st⟩) := hrec
      obtain ⟨base, l, hst, _hv⟩ := (repMut_count hrepb hrec').2
      simp only at hst
      simp [hst]
  -- other handles sit at other positions
  have hpos : ∀ y ∈ H1.map (·.2) ++ H2.map (·.2), ∃ j,
      (H1.map (·.2) ++ (Handle.mut b).h :: H2.map (·.2))[j]? = some y ∧
        j ≠ (H1.map (·.2)).length := by
    intro y hy
    obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hy
    exact ⟨_, getElem?_remove hj, by split <;> omega⟩
  -- the cells freed are not reached by any other handle
  have hsole : ∀ c ∈ F, allocId b.ptr = some c →
      soleAlloc (lessOf w g) (Handle.mut b).h = some c :=
    fun c _ hp => soleAlloc_mut hrepb hw0 hp
  have hnot_named : ∀ c ∈ F, recordId (some b.owner._0) = some c →
      ∀ word ∈ partWords D (lessOf w g) (H1.map (·.2) ++ H2.map (·.2)),
        recordId (some word) ≠ some c := by
    intro c _ hrc word hw
    exact not_names_of_one rfl hxi hrc (hxr c hrc) hw
  have hspares : ∀ word ∈ partWords D (lessOf w g) (H1.map (·.2) ++ H2.map (·.2)),
      Spares D F (lessOf w g) word := by
    intro word hw c hrc hcF
    rcases hA c hcF with ⟨-, x, bs, hx, hc⟩ | ⟨-, hrb⟩
    · exact recordAt_bytes_none (by rw [hall]; exact hx) hc hrc
    · exact absurd hrc (hnot_named c hcF hrb word hw)
  -- the handles of the list without the dropped one
  have hmapl : (H1 ++ H2).map (·.2) = H1.map (·.2) ++ H2.map (·.2) := List.map_append ..
  have hview : ∀ y ∈ H1.map (·.2) ++ H2.map (·.2), ∀ c ∈ F,
      c ∈ viewAllocs D (lessOf w g) y → Boxed (lessOf w g) c := by
    intro y hy c hcF hm
    rcases hA c hcF with ⟨hp, -⟩ | ⟨⟨x, hx, hh, hbx⟩, -⟩
    · obtain ⟨j, hj, hjk⟩ := hpos y hy
      exact absurd hm (disjoint_pair hdisj hkb hj (Ne.symm hjk) (hsole c hcF hp))
    · exact ⟨x, by rw [hall]; exact hx, hh, hbx⟩
  have htok : ∀ y ∈ H1.map (·.2) ++ H2.map (·.2), ∀ word, y = .token word → ∀ c ∈ F,
      c ∈ footH D (lessOf w g) y → Boxed (lessOf w g) c := by
    intro y hy word hyw c hcF hm
    rcases hA c hcF with ⟨hp, -⟩ | ⟨⟨x, hx, hh, hbx⟩, -⟩
    · obtain ⟨j, hj, hjk⟩ := hpos y hy
      subst hyw
      exact absurd hm (sole_not_mem_foot hinv hkb hj (Ne.symm hjk) (.inr hw0) hp
        fun c hc => footH_cases_token (List.mem_of_getElem? hj)
          (hreps _ (List.mem_of_getElem? hj)) hc)
    · exact ⟨x, by rw [hall]; exact hx, hh, hbx⟩
  have hown : ∀ c, H.own c ∈ H1.map (·.2) ++ H2.map (·.2) → c ∉ F := by
    intro c hc hcF
    obtain ⟨h1, h2⟩ := own_apart hsep (mem_remove (x := (Handle.mut b).h) hc)
    rcases hA c hcF with ⟨hp, -⟩ | ⟨-, hrb⟩
    · apply h1
      refine List.mem_filterMap.mpr ⟨(Handle.mut b).h, hmemb, ?_⟩
      exact viewAlloc_of_allocId (x := .mut b) hp
    · apply h2
      obtain ⟨rec, hrec⟩ := repMut_recordAt hrepb hrb
      exact List.mem_map.mpr ⟨(c, rec), mem_records (List.mem_append_left _
        (List.mem_filterMap.mpr ⟨(Handle.mut b).h, hmemb, rfl⟩)) hrec, rfl⟩
  -- references past the limit name the same count cells
  have hap := (Bool.and_eq_true _ _).mp hlive.2.1
  have hover : ∀ o ∈ g.over, overCell D (cellsOf w') o.2 = overCell D (cellsOf w) o.2 := by
    intro o ho
    obtain ⟨j, y⟩ := o
    cases y with
    | token word =>
      simp only [overCell]
      rw [hF.toCells.recordAt (D' := D) ?_]
      intro c hrc hcF
      rcases hA c hcF with ⟨-, x, bs, hx, hc⟩ | ⟨-, hrb⟩
      · exact recordAt_bytes_none hx hc hrc
      · cases hro : recordAt D (cellsOf w) word with
        | none => rfl
        | some e =>
          exfalso
          obtain ⟨c', rec'⟩ := e
          obtain ⟨⟨b1, s1, hw1⟩, -, -⟩ := recordAt_spec hro
          subst hw1
          simp only [recordId, Option.some.injEq] at hrc
          subst hrc
          obtain ⟨rec, hrec⟩ := repMut_recordAt hrepb hrb
          have hrec0 : recordAt D (cellsOf w) b.owner._0 = some (c', rec) := by
            rw [← hrec, hra]; rfl
          have he := record_unique hro hrec0
          subst he
          have h2 := (overApart_mem hap.2 ho).2.1
          simp only [overCell, hro, Option.map_some, Option.all_some, Bool.not_eq_true'] at h2
          have hmc : rec'.refs.id ∈ mutCounts D (cellsOf w) g.handles := by
            rw [hhand]
            exact List.mem_filterMap.mpr ⟨(Handle.mut b).h, hmemb, by
              show (recordAt D (cellsOf w) b.owner._0).map (·.2.refs.id) = _
              rw [hrec0]; rfl⟩
          rw [List.contains_iff_mem.mpr hmc] at h2
          cases h2
    | buf _ _ _ => rfl
    | bufMut _ _ _ _ => rfl
    | bytes _ => rfl
    | own _ => rfl
    | arc _ => rfl
    | weak _ => rfl
  -- the counting layer after the release
  have hlive' : Live D (w', ⟨H1 ++ H2, g.over⟩) := by
    refine live_free hlive hheld hF.toCells hover rfl rfl hxi (by rw [hhand]; exact hxr) ?_ ?_ ?_
      ?_
    · rw [hmapl]; exact fun y hy _ => hview y hy
    · rw [hmapl]
      intro y hy word hw
      exact hspares word (repWords_partWords hy hw)
    · rw [hmapl]; exact hown
    · rw [hmapl]; exact htok
  -- the named handles sit at other positions
  have hidx : ∀ h ∈ hs, ∀ e ∈ h.parts,
      ∃ j, (H1.map (·.2) ++ (Handle.mut b).h :: H2.map (·.2))[j]? = some e ∧
      j ≠ (H1.map (·.2)).length := by
    intro h hh e he
    obtain ⟨j, hj, hjk⟩ := hoth h hh e he
    refine ⟨j, ?_, ?_⟩
    · rw [← hhand]; unfold Ghost.handles; rw [List.getElem?_map, hj]; rfl
    · rw [List.length_map, hlen1]; exact hjk
  have hin : ∀ h ∈ hs, ∀ e ∈ h.parts, e ∈ H1.map (·.2) ++ H2.map (·.2) := by
    intro h hh e he
    obtain ⟨j, hj, hjk⟩ := hidx h hh e he
    exact mem_of_index_ne hj hjk
  refine ⟨⟨⟨i, ⟨H1 ++ H2, g.over⟩, hlive', hbg.2.1, rest, ?_⟩, by canons⟩, ⟨?_, fun c hc => ?_⟩, ?_⟩
  · have hp := hperm
    rw [hheld] at hp
    exact (hp.trans List.perm_middle).cons_inv
  · exact Nat.le_of_eq hF.1.symm
  · apply hF.2.1 c
    intro hcF
    obtain ⟨h, hh, e, he, hc⟩ := mem_foot.mp hc
    obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
    rw [← footH_lessOf w g] at hc
    obtain ⟨j, hj, hjk⟩ := hidx h hh _ he
    rcases hA c hcF with ⟨hp, -⟩ | ⟨⟨x, hx, hh', hb'⟩, hrb⟩
    · exact sole_not_mem_footH hinv hkb hj (Ne.symm hjk) (.inr hw0) hp hy hc
    · obtain ⟨word, hw, hwc⟩ := boxed_footH ⟨x, by rw [hall]; exact hx, hh', hb'⟩
        (hreps y.h (List.mem_of_getElem? hj)) hc hy
      exact hnot_named c hcF hrb word (repWords_partWords (hin h hh _ he) hw) hwc
  · intro h hh
    refine view_congr fun e he => ?_
    obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
    obtain ⟨j, hj, hjk⟩ := hidx h hh _ he
    have hout : ∀ {p : Ptr}, (∀ a, allocId p = some a → viewAlloc y.h = some a) →
        Outside F w p := by
      intro p hpa a ha haF
      rcases hA a haF with ⟨hp, -⟩ | ⟨hbx, -⟩
      · exact absurd (mem_viewAllocs_own (hpa a ha))
          (disjoint_pair hdisj hkb hj (Ne.symm hjk) (hsole a haF hp))
      · exact hbx
    cases y with
    | bufs _ => exact hy.elim
    | muts _ => exact hy.elim
    | «mut» b' =>
      simp only [Handle.h, viewBytes]
      rw [hF.bytesAt (.inr (hout fun a ha => viewAlloc_of_allocId (x := .mut b') ha))]
    | buf b' =>
      simp only [Handle.h, viewBytes]
      rw [hF.bytesAt (.inr (hout fun a ha => viewAlloc_of_allocId (x := .buf b') ha))]
    | bytes b' =>
      simp only [Handle.h, viewBytes]
      rw [hF.bytesAt (.inr (hout fun a ha => viewAlloc_of_allocId (x := .bytes b') ha))]


/-! ## What the generated drop does -/

/-- `w'` differs from `w` in its cells at most. -/
def CellsOnly (w w' : World) : Prop :=
  w'.disk = w.disk ∧ w'.pending = w.pending ∧ w'.done = w.done ∧ w'.next = w.next ∧
    w'.tape = w.tape ∧ w'.trace = w.trace ∧ w'.weak = w.weak ∧ w'.views = w.views ∧
    w'.pos = w.pos

theorem cellsOnly_freeAt (w : World) (a : Nat) : CellsOnly w (freeAt w a) := by
  unfold freeAt
  split
  · split
    · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
    · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

theorem CellsOnly.trans {w w1 w2 : World} (h1 : CellsOnly w w1) (h2 : CellsOnly w1 w2) :
    CellsOnly w w2 := by
  obtain ⟨a1, b1, c1, d1, e1, f1, x1, y1, g1⟩ := h1
  obtain ⟨a2, b2, c2, d2, e2, f2, x2, y2, g2⟩ := h2
  exact ⟨a2.trans a1, b2.trans b1, c2.trans c1, d2.trans d1, e2.trans e1, f2.trans f1,
    x2.trans x1, y2.trans y1, g2.trans g1⟩

/--
The generated `IoBufMut::drop` of a valid handle returns, in the world it starts from (null
word) or in that world with cells `F` freed: the view's byte block, and the record when the word
names one. Each freed cell is in the handle's footprint.
Premise: the handle is valid with `hs`.
Outcomes: ok only (the equation holds for every postcondition).
-/
theorem drop_mut_cases {w : World} {b : IoBufMut} {hs : List Handle} {i : Nat} {g : Ghost}
    (hbg : BufsAt w (.mut b :: hs) i g) :
    (∀ Q, wp (core.marker.Destruct.drop_glue b) Q w = Q.ok () w) ∨
      ∃ F w', (∀ Q, wp (core.marker.Destruct.drop_glue b) Q w = Q.ok () w') ∧ Freed F w w' ∧
        CellsOnly w w' ∧ b.owner._0 ≠ .addr 0 ∧ (∀ c ∈ F, c ∈ footH D w (Handle.mut b).h) ∧
        ∀ c ∈ F, (allocId b.ptr = some c ∧ ∃ x bs, allocOf w c = some x ∧ x.content = .bytes bs)
          ∨ (Boxed w c ∧ recordId (some b.owner._0) = some c) := by
  have hrep : repMut D (lessOf w g) b.ptr b.len.val.toNat b.cap.val.toNat b.owner._0 = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  have hall : ∀ a, allocOf (lessOf w g) a = allocOf w a := allocOf_cellsLess D w g.over
  have hmem : (Handle.mut b).h ∈ g.handles :=
    List.mem_map.mpr ⟨_, held_of_bufsAt hbg (List.mem_cons_self ..), rfl⟩
  obtain ⟨ptr, len, cap, ⟨word⟩⟩ := b
  match word, hrep, hbg, hmem with
  | .addr 0, _, hbg, _ =>
    refine .inl fun Q => ?_
    rw [wp_drop_glue_mut, release_unique_null]
    simp only [wp_pure, Post.bind_ok]
  | .addr (d + 1), hrep, hbg, _ =>
    unfold repMut at hrep
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hrep
    obtain ⟨-, hrep⟩ := hrep
    match ptr, hrep with
    | .into a bb s o, hrep =>
      simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hrep
      obtain ⟨⟨⟨⟨⟨⟨hd, hd64⟩, htail⟩, hb⟩, hs⟩, hoe⟩, -⟩ := hrep
      obtain ⟨x, bl, hx, hl, hh, -, hbase, hy, hz, hv, hc, -, -⟩ := heapBlock_spec hb
      rw [hall] at hx
      refine .inr ⟨[a], freeAt w a, fun Q => ?_, freed_freeAt hx, cellsOnly_freeAt w a, by simp,
        fun c hcF => ?_, fun c hcF => ?_⟩
      · rw [wp_drop_glue_mut, wp_release_desc hd hd64 htail hx hl hh hbase hy hs hoe hz hv]
        simp only [Post.bind_ok, wp_pure]
      · simp only [List.mem_singleton] at hcF
        subst hcF
        simp [Handle.h, footH, allocId]
      · simp only [List.mem_singleton] at hcF
        subst hcF
        exact .inl ⟨rfl, x, bl, hx, hc⟩
    | .addr _, hrep => simp at hrep
  | .into r rb rs ro, hrep, hbg, hmem =>
    unfold repMut at hrep
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hrep
    obtain ⟨-, hrep⟩ := hrep
    split at hrep
    · rename_i r' refs base l hrec
      simp only [Bool.and_eq_true, beq_iff_eq] at hrep
      obtain ⟨hcnt, hnv⟩ := hrep
      have hrecw : recordAt D w (.into r rb rs ro) = some (r', ⟨refs, .native base l⟩) := by
        rw [← hrec, recordAt_shape hall]
      obtain ⟨b0, s0, x0, hwe, -, -, -, -, -, -, -, hb0, hev⟩ := recordAt_alloc hrecw
      obtain ⟨b1, x, val, rg, hwe', hx, hl, hb, hh, hy, hc, hd, hrefs, hst⟩ := record_val hrecw
      simp only [Ptr.into.injEq] at hwe hwe'
      obtain ⟨rfl, rfl, rfl, rfl⟩ := hwe'
      obtain ⟨-, rfl, -, -⟩ := hwe
      match base, ptr, hnv with
      | .into a bb sz 0, .into a' bb' sz' o, hnv =>
        unfold nativeView at hnv
        simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hnv
        obtain ⟨⟨⟨⟨⟨⟨⟨hblk, hsz⟩, ha⟩, hbb⟩, hss⟩, -⟩, -⟩, -⟩ := hnv
        subst ha hbb hss hsz
        obtain ⟨xa, bl, hxa, hla, hha, -, hbasea, hya, hza, -, hca, -, -⟩ := heapBlock_spec hblk
        rw [hall] at hxa
        have hraw : countAt w refs = some 1 := by
          have h1 := raw_count_mut hbg.1 hmem hrecw
          simp only at h1
          rw [h1]
          exact hcnt
        have hcnt' : cellAs (T := Usize) w rg.refs.id = some ⟨1⟩ := by
          rw [hrefs]
          unfold countAt at hraw
          cases hu : cellAs (T := Usize) w refs.id with
          | none => rw [hu] at hraw; cases hraw
          | some u =>
            rw [hu] at hraw
            simp only [Option.map_some, Option.some.injEq] at hraw
            rw [usize_ext (x := u) (y := ⟨1⟩) (by rw [hraw]; rfl)]
        have hst' : rg.storage = .Native (.into a' xa.base l.size 0) l := by
          rw [hbasea]
          cases hrs : rg.storage with
          | Native p' l' =>
            rw [hrs] at hst
            simp only [storageV, StorageV.native.injEq] at hst
            rw [hst.1, hst.2]
          | External _ => rw [hrs] at hst; simp [storageV] at hst
        have hne : a' ≠ r := by
          intro e
          subst e
          rw [hx] at hxa
          cases hxa
          rw [hca] at hc
          cases hc
        have hev' : rb % 2 = 0 := hev
        have hx1 : allocOf (freeAt w a') r = some x := by
          rw [allocOf_freeAt_ne (Ne.symm hne)]; exact hx
        refine .inr ⟨[a'] ++ [r], freeAt (freeAt w a') r, fun Q => ?_,
          Freed.trans (freed_freeAt hxa) (freed_freeAt hx1) ?_,
          (cellsOnly_freeAt w a').trans (cellsOnly_freeAt _ r), by simp, fun c hcF => ?_,
          fun c hcF => ?_⟩
        · rw [wp_drop_glue_mut,
            wp_release_native hx hl hb hh hy hc hd hev' hb0 hst' hcnt' hxa hla hha hya hza hne]
          simp only [Post.bind_ok, wp_pure]
        · intro c hc' hca'
          simp only [List.mem_singleton] at hc' hca'
          exact hne (hca'.symm.trans hc')
        · obtain ⟨-, hro, -⟩ := recordAt_spec hrecw
          simp only [List.mem_append, List.mem_singleton] at hcF
          rcases hcF with rfl | rfl
          · simp [Handle.h, footH, allocId]
          · simp only [Handle.h, footH, recordId, Option.toList_some, List.flatMap_cons,
              List.flatMap_nil, List.append_nil, List.mem_append]
            refine .inr (mem_recordFoot_of_cells ?_)
            unfold recordCells
            rw [hro]
            exact List.mem_cons_self ..
        · simp only [List.mem_append, List.mem_singleton] at hcF
          rcases hcF with rfl | rfl
          · exact .inl ⟨rfl, xa, bl, hxa, hca⟩
          · refine .inr ⟨⟨x, hx, hh, fun bs e => ?_⟩, rfl⟩
            rw [hc] at e
            cases e
      | .into _ _ _ (_ + 1), _, hnv => unfold nativeView at hnv; simp at hnv
      | .addr _, _, hnv => unfold nativeView at hnv; simp at hnv
      | .into _ _ _ 0, .addr _, hnv => unfold nativeView at hnv; simp at hnv
    · cases hrep


/-! ## The law -/

/--
`drop_mut` of `Std/BufferLawsOps.lean` over the generated `IoBufMut::drop`: the other handles
stay valid together, keep every cell they reach and show the same bytes.
Premise: the handle is valid with `hs`.
Outcomes: ok. No panic: every read decodes, and a record's count is 1, which the assertion of
`release_record` asks. No UB: the block and the record are live heap allocations freed with the
layouts they were made with. No crash and no divergence.
-/
theorem drop_mut {w : World} {b : IoBufMut} {hs : List Handle} (hb : Bufs w (.mut b :: hs)) :
    wp (core.marker.Destruct.drop_glue b)
      { ok := fun _ w' => Bufs w' hs ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' } w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  rcases drop_mut_cases hbg with h | ⟨F, w', h, hF, -, hw0, -, hA⟩
  · rw [h]
    exact ⟨forget ⟨⟨i, g, hbg⟩, by canons⟩, ⟨Nat.le_refl _, fun _ _ => rfl⟩, fun _ _ => rfl⟩
  · rw [h]
    exact drop_post hbg hF hw0 hA

/--
`drop_mut_stays` of `Std/BufferLawsGuar.lean` over the generated `IoBufMut::drop`: a return
leaves every cell outside the handle's footprint and everything but cells.
Premise: the handle is valid with `hs`.
Outcomes: ok (the only outcome, as `drop_mut` shows); the post allows the others.
-/
theorem drop_mut_stays (b : IoBufMut) (w : World) {hs : List Handle}
    (hb : Bufs w (.mut b :: hs)) :
    wp (core.marker.Destruct.drop_glue b) (staysPost (foot w [.mut b]) w) w := by
  obtain ⟨⟨i, g, hbg⟩, hcn⟩ := hb
  rcases drop_mut_cases hbg with h | ⟨F, w', h, hF, hc, -, hfoot, -⟩
  · rw [h]
    exact stays_refl _ w
  · rw [h]
    obtain ⟨h1, h2, h3, h4, h5, h6, hw1, hw2, h7⟩ := hc
    refine ⟨h1, h2, h3, h4, h5, h6, hw1, hw2, Nat.le_of_eq h7.symm, Nat.le_of_eq hF.1.symm,
      fun c _ hc => hF.2.1 c fun hcF => hc ?_⟩
    simp only [foot, footOf, List.flatMap_cons, List.flatMap_nil, List.append_nil]
    exact hfoot c hcF

end Commonware.LawProof
