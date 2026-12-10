import Commonware.LawProof.DropBufDesc
import Commonware.LawProof.Grow

/-!
# `drop_buf` at a native record whose raw count is 1

An `IoBuf` under a record word owns no block alone (`soleAlloc` is none): the record holds
the block, and every token of the record reaches it. When the dropped handle is the record's only
token, the record's claim on its block is the only claim, and every other view lies in another
block. So the drop, which frees the block and the record, leaves the other handles valid, keeps
every cell they reach and moves no view: the case `DropBufNativeOne` of `drop_buf`.

```text
 a view in block a, by the Rep that accepts it      the claim on a       contradiction
 IoBuf or IoBufMut under a descriptor               descHandle j         two holders
 IoBuf or IoBufMut under a native record r'         record r'            r' = r: a second token
 a heap share of Bytes                              share c              two holders
 a from_owner share, its owner under a descriptor   descShare c          two holders
 a from_owner share, its owner under record r'      record r'            r' = r: a second token
 an empty view, or a 'static region                 none: a is heap      no provenance or not heap
```
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes
open commonware_runtime.iobuf.buf commonware_runtime.iobuf.owner

/-! ## Where a view in a heap block comes from -/

/-- A view that `repBufCore` accepts and that lies in heap block `a` is under a descriptor
word, or under a native record whose block is `a`. -/
theorem core_view_in {v : World} {p : Ptr} {n : Nat} {word : Ptr} {a : Nat}
    (hr : repBufCore D v p n word = true) (hp : allocId p = some a)
    (hheap : ∃ xa, allocOf v a = some xa ∧ xa.heap = true) :
    isDesc (some word) = true ∨ ∃ r' refs base lay,
      recordAt D v word = some (r', ⟨refs, .native base lay⟩) ∧ allocId base = some a := by
  obtain ⟨xa, hxa, hh⟩ := hheap
  cases p with
  | addr _ => cases hp
  | into a0 b0 s0 o0 =>
    simp only [allocId, Option.some.injEq] at hp
    subst hp
    unfold repBufCore at hr
    simp only [Bool.and_eq_true] at hr
    obtain ⟨-, hr⟩ := hr
    split at hr
    · simp [noProv, staticView, hxa, hh] at hr
    · left
      simp only [Bool.and_eq_true, beq_iff_eq] at hr
      simp [isDesc, hr.1.1.1.1.1]
    · right
      split at hr
      · rename_i r' refs base lay hrec
        refine ⟨r', refs, base, lay, hrec, ?_⟩
        simp only [Bool.and_eq_true] at hr
        obtain ⟨-, hv⟩ := hr
        unfold nativeView at hv
        split at hv
        · rename_i he2
          cases he2
          simp only [Bool.and_eq_true, beq_iff_eq] at hv
          simp only [allocId, Option.some.injEq]
          obtain ⟨⟨⟨⟨⟨⟨⟨-, -⟩, h⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := hv
          exact h.symm
        · cases hv
      · cases hr

/-- A `Bytes` view that lies in heap block `a` is a heap share whose block is `a`, or a
`from_owner` share whose owner's view lies in `a`. -/
theorem bytes_view_in {v : World} {bb : Bytes} {a : Nat} (hr : repBytes D v bb = true)
    (hp : allocId bb.ptr = some a) (hheap : ∃ xa, allocOf v a = some xa ∧ xa.heap = true) :
    (∃ base lay cnt, bb.kind = .heap base lay cnt ∧ allocId base = some a) ∨
      ∃ tag val cnt o, bb.kind = .owner tag val cnt ∧ D.owner tag val = some o ∧
        repBufCore D v o.ptr o.len o.word = true ∧ allocId o.ptr = some a := by
  obtain ⟨xa, hxa, hh⟩ := hheap
  obtain ⟨ptr, len, kind⟩ := bb
  cases ptr with
  | addr _ => cases hp
  | into a0 b0 s0 o0 =>
    simp only [allocId, Option.some.injEq] at hp
    subst hp
    unfold repBytes at hr
    simp only [Bool.and_eq_true] at hr
    obtain ⟨-, hr⟩ := hr
    cases kind with
    | static => simp [noProv, staticView, hxa, hh] at hr
    | heap base lay cnt =>
      left
      refine ⟨base, lay, cnt, rfl, ?_⟩
      simp only [Bool.and_eq_true] at hr
      obtain ⟨-, hv⟩ := hr
      unfold nativeView at hv
      split at hv
      · rename_i he2
        cases he2
        simp only [Bool.and_eq_true, beq_iff_eq] at hv
        simp only [allocId, Option.some.injEq]
        obtain ⟨⟨⟨⟨⟨⟨⟨-, -⟩, h⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := hv
        exact h.symm
      · cases hv
    | owner tag val cnt =>
      right
      simp only [Bool.and_eq_true] at hr
      obtain ⟨-, hr⟩ := hr
      cases ho : D.owner tag val with
      | none => rw [ho] at hr; cases hr
      | some o =>
        rw [ho] at hr
        simp only [Bool.and_eq_true] at hr
        obtain ⟨⟨hc, hw⟩, -⟩ := hr
        refine ⟨tag, val, cnt, o, rfl, ho, hc, ?_⟩
        cases hq : o.ptr with
        | addr _ => rw [hq] at hw; simp [within, noProv] at hw
        | into a1 b1 s1 o1 =>
          rw [hq] at hw
          simp only [within, Bool.and_eq_true, beq_iff_eq] at hw
          simp [allocId, hw.1.1.1.1]


/-- An inner view without provenance has an outer view without provenance, so an inner view in
allocation `a` has its outer view in `a`. -/
theorem within_alloc {q p : Ptr} {m n a : Nat} (h : within q m p n = true)
    (hp : allocId p = some a) : allocId q = some a := by
  cases p with
  | addr _ => cases hp
  | into a2 b2 s2 o2 =>
    cases q with
    | addr _ => simp [within, noProv] at h
    | into a1 b1 s1 o1 =>
      simp only [within, Bool.and_eq_true, beq_iff_eq] at h
      simp only [allocId, Option.some.injEq] at hp ⊢
      obtain ⟨⟨⟨⟨h1, -⟩, -⟩, -⟩, -⟩ := h
      omega

section One

variable {v : World} {l : List H} {r a : Nat}

/-- A `from_owner` share whose owner holds a descriptor claims the block of its owner's view. -/
theorem mem_claims_descShare {b : Bytes} (hb : b ∈ allBytes D v l) {tag : Nat} {val : Val}
    {cnt : Atomic Usize} (hk : b.kind = .owner tag val cnt) {o : OwnerV}
    (ho : D.owner tag val = some o) (hd : isDesc (some o.word) = true) {c : Nat}
    (hc : allocId o.ptr = some c) : (Holder.descShare cnt.id, c) ∈ claims D v l := by
  unfold claims
  refine List.mem_append_left _ (List.mem_append_left _ (List.mem_append_right _
    (List.mem_filterMap.mpr ⟨(cnt.id, o), ?_, by simp [hd, hc]⟩)))
  unfold ownerViews
  rw [mem_dedup, List.mem_filterMap]
  refine ⟨b, hb, ?_⟩
  obtain ⟨ptr, len, kind⟩ := b
  simp only at hk
  subst hk
  simp [ho]

/-- The only claim on a block that record `r` claims is the record's. -/
theorem claim_eq (hnd : ((claims D v l).map (·.2)).Nodup)
    (hcl : (Holder.record r, a) ∈ claims D v l) {hb : Holder} (h : (hb, a) ∈ claims D v l) :
    hb = .record r := by
  have he := nodup_map_inj hnd h hcl rfl
  simp only [Prod.mk.injEq] at he
  exact he.1

/-- The owner of a `from_owner` share has no view in block `a` of record `r` when no share
names `r`. -/
theorem owner_not_in (hnd : ((claims D v l).map (·.2)).Nodup)
    (hcl : (Holder.record r, a) ∈ claims D v l)
    (hheap : ∃ xa, allocOf v a = some xa ∧ xa.heap = true)
    (hshr : ∀ s ∈ ownerShares D v l, recordId (some s.2) ≠ some r)
    {b : Bytes} (hb : b ∈ allBytes D v l) {tag : Nat} {val : Val} {cnt : Atomic Usize}
    (hk : b.kind = .owner tag val cnt) {o : OwnerV} (ho : D.owner tag val = some o)
    (hr : repBufCore D v o.ptr o.len o.word = true) (hp : allocId o.ptr = some a) : False := by
  rcases core_view_in hr hp hheap with hd | ⟨r', refs, base, lay, hrec, hbase⟩
  · cases claim_eq hnd hcl (mem_claims_descShare hb hk ho hd hp)
  · have hs := mem_ownerShares hb hk ho
    have hmr := mem_records (List.mem_append_right _ (List.mem_map.mpr ⟨_, hs, rfl⟩)) hrec
    have he := claim_eq hnd hcl (mem_claims_record hmr rfl hbase)
    cases he
    obtain ⟨⟨b0, s0, hw⟩, -, -⟩ := recordAt_spec hrec
    exact hshr _ hs (by simp [hw, recordId])

/-- A `Bytes` that the handles reach has no view in block `a` of record `r` when no share names
`r`. -/
theorem bytes_not_in (hnd : ((claims D v l).map (·.2)).Nodup)
    (hcl : (Holder.record r, a) ∈ claims D v l)
    (hheap : ∃ xa, allocOf v a = some xa ∧ xa.heap = true)
    (hshr : ∀ s ∈ ownerShares D v l, recordId (some s.2) ≠ some r)
    {b : Bytes} (hb : b ∈ allBytes D v l) (hr : repBytes D v b = true)
    (hp : allocId b.ptr = some a) : False := by
  rcases bytes_view_in hr hp hheap with ⟨base, lay, cnt, hk, hbase⟩ |
      ⟨tag, val, cnt, o, hk, ho, hc, hpo⟩
  · cases claim_eq hnd hcl (mem_claims_share hb hk hbase)
  · exact owner_not_in hnd hcl hheap hshr hb hk ho hc hpo

/-- (S) A handle that does not name record `r` reaches no view in the block that `r` claims, when
no share names `r`: the record's claim is the only claim on its block. -/
theorem view_not_in (hnd : ((claims D v l).map (·.2)).Nodup)
    (hcl : (Holder.record r, a) ∈ claims D v l)
    (hheap : ∃ xa, allocOf v a = some xa ∧ xa.heap = true)
    (hshr : ∀ s ∈ ownerShares D v l, recordId (some s.2) ≠ some r)
    (hreps : ∀ y ∈ l, repH D v y = true) {y : H} {j : Nat} (hj : l[j]? = some y)
    (hny : recordId (wordOf v y) ≠ some r) : a ∉ viewAllocs D v y := by
  have hy : y ∈ l := List.mem_of_getElem? hj
  intro hm
  unfold viewAllocs at hm
  rcases List.mem_append.mp hm with hm | hm
  · have hva : viewAlloc y = some a := by simpa using hm
    have hrepy := hreps y hy
    cases y with
    | buf p n c =>
      have hp : allocId p = some a := by
        cases p with
        | addr _ => simp [viewAlloc] at hva
        | into a' _ _ _ => simpa [viewAlloc, allocId] using hva
      simp only [repH] at hrepy
      obtain ⟨wy, hcw, hrb⟩ := any_some_of hrepy
      unfold repBuf at hrb
      rcases Bool.or_eq_true_iff.mp hrb with hcore | hext
      · rcases core_view_in hcore hp hheap with hd | ⟨r', refs, base, lay, hrec, hbase⟩
        · cases claim_eq hnd hcl (mem_claims_desc hj (by simpa [wordOf, hcw] using hd) hva)
        · have hmr :=
            mem_records (List.mem_append_left _ (List.mem_filterMap.mpr ⟨_, hy, hcw⟩)) hrec
          cases claim_eq hnd hcl (mem_claims_record hmr rfl hbase)
          obtain ⟨⟨b0, s0, hw⟩, -, -⟩ := recordAt_spec hrec
          exact hny (by simp [wordOf, hcw, hw, recordId])
      · cases hra : recordAt D v wy with
        | none => rw [hra] at hext; cases hext
        | some e =>
          obtain ⟨r', refs, st⟩ := e
          cases st with
          | native _ _ => rw [hra] at hext; cases hext
          | external bb =>
            rw [hra] at hext
            simp only [Bool.and_eq_true] at hext
            obtain ⟨⟨⟨⟨-, -⟩, hw⟩, hrbb⟩, -⟩ := hext
            have hbb : bb ∈ allBytes D v l :=
              mem_allBytes_inner (r := r') (refs := refs) hy (by simp [wordOf, hcw, hra])
            exact bytes_not_in hnd hcl hheap hshr hbb hrbb (within_alloc hw hp)
    | bufMut p n cap wy =>
      have hp : allocId p = some a := by
        cases p with
        | addr _ => simp [viewAlloc] at hva
        | into a' _ _ _ => simpa [viewAlloc, allocId] using hva
      simp only [repH] at hrepy
      by_cases hz : 0 < cap ∨ wy ≠ .addr 0
      · obtain ⟨-, hshape⟩ := repMut_shape hrepy hz hp
        rcases hshape with ⟨d, rfl, hd⟩ | ⟨rb, refs, base, lay, hrec, -, hbase⟩
        · cases claim_eq hnd hcl (mem_claims_desc hj (by simp [isDesc, wordOf, hd]) hva)
        · have hmr :=
            mem_records (List.mem_append_left _ (List.mem_filterMap.mpr ⟨_, hy, rfl⟩)) hrec
          cases claim_eq hnd hcl (mem_claims_record hmr rfl hbase)
          obtain ⟨⟨b0, s0, hw⟩, -, -⟩ := recordAt_spec hrec
          exact hny (by simp [wordOf, hw, recordId])
      · have hw0 : wy = .addr 0 := Classical.byContradiction fun h => hz (.inr h)
        subst hw0
        rcases p with ⟨_⟩ | ⟨a', b', s', o'⟩
        · cases hp
        · simp [repMut, noProv] at hrepy
    | bytes bb =>
      have hp : allocId bb.ptr = some a := by
        obtain ⟨ptr, len, kind⟩ := bb
        cases ptr with
        | addr _ => simp [viewAlloc] at hva
        | into a' _ _ _ => simpa [viewAlloc, allocId] using hva
      exact bytes_not_in hnd hcl hheap hshr (mem_allBytes_named hy) hrepy hp
    | token _ => simp [viewAlloc] at hva
    | own _ => simp [viewAlloc] at hva
    | arc _ => simp [viewAlloc] at hva
    | weak _ => simp [viewAlloc] at hva
  · obtain ⟨bb, hbb, hm⟩ := List.mem_flatMap.mp hm
    have hbl : bb ∈ allBytes D v l := allBytes_sub hy hbb
    have hrbb : repBytes D v bb = true := repBytes_of_allBytes hreps hbl
    rcases List.mem_append.mp hm with hm | hm
    · exact bytes_not_in hnd hcl hheap hshr hbl hrbb (by simpa using hm)
    · obtain ⟨ptr, len, kind⟩ := bb
      cases kind with
      | owner tag val cnt =>
        cases ho : D.owner tag val with
        | none => simp [ho] at hm
        | some o =>
          have hpo : allocId o.ptr = some a := by simpa [ho] using hm
          unfold repBytes at hrbb
          simp only [Bool.and_eq_true, ho] at hrbb
          obtain ⟨-, -, ⟨hc, -⟩, -⟩ := hrbb
          exact owner_not_in hnd hcl hheap hshr hbl rfl ho hc hpo
      | _ => simp at hm

end One


/-- (S) The block of a native record that the handle at position `k` holds as its only token
lies in the footprint of no handle at another position whose footprint cells are `FootCell`s. -/
theorem native_not_mem_foot {v : World} {l : List H} (hinv : Rep.Inv D v l = true) {k j : Nat}
    {x y : H} {word : Ptr} {r : Nat} {refs : Atomic Usize} {base : Ptr} {lay : Layout} {a : Nat}
    (hk : l[k]? = some x) (hj : l[j]? = some y) (hkj : k ≠ j) (hxw : wordOf v x = some word)
    (hrec : recordAt D v word = some (r, ⟨refs, .native base lay⟩))
    (hbase : allocId base = some a) (hva : viewAlloc x = some a)
    (hblk : ∃ xa bl, allocOf v a = some xa ∧ xa.heap = true ∧ xa.content = .bytes bl)
    (h1 : tokens D v l r = 1) (hcases : ∀ c, c ∈ footH D v y → FootCell v l y c) :
    a ∉ footH D v y := by
  obtain ⟨hreps, -, -, -, hsep⟩ := inv_parts hinv
  obtain ⟨hnd, hatom⟩ := separate_parts hsep
  obtain ⟨xa, bl, hxa, hheap, hca⟩ := hblk
  have hx : x ∈ l := List.mem_of_getElem? hk
  have hwx : word ∈ l.filterMap (wordOf v) := List.mem_filterMap.mpr ⟨x, hx, hxw⟩
  have hcl : (Holder.record r, a) ∈ claims D v l :=
    mem_claims_record (mem_records (List.mem_append_left _ hwx) hrec) rfl hbase
  obtain ⟨⟨b0, s0, hword⟩, -, -⟩ := recordAt_spec hrec
  have hxr : recordId (wordOf v x) = some r := by simp [hxw, hword, recordId]
  have hshr : ∀ s ∈ ownerShares D v l, recordId (some s.2) ≠ some r := fun s hs hsr => by
    have := tokens_share (D' := D) hx hxr hs hsr
    omega
  have hny : recordId (wordOf v y) ≠ some r := fun hyr => by
    have := tokens_two (D' := D) hk hj hkj hxr hyr
    omega
  have hval : a ∈ l.filterMap viewAlloc := List.mem_filterMap.mpr ⟨x, hx, hva⟩
  intro hm
  cases hcases a hm with
  | owner h => exact hatom a (.inl h) hval
  | view h => exact view_not_in hnd hcl ⟨xa, hxa, hheap⟩ hshr hreps hj hny h
  | count h => exact hatom a (.inr h) hval
  | record x' ty val hx' hc' =>
    rw [hxa] at hx'
    cases hx'
    rw [hca] at hc'
    cases hc'
  | native r' rec base' lay' hmem hst hc hprov =>
    cases claim_eq hnd hcl (mem_claims_record hmem hst hc)
    rcases hprov with hprov | ⟨s, hs, hsr⟩
    · exact hny hprov
    · exact hshr s hs hsr
  | share cnt h => cases claim_eq hnd hcl h

/-- (S) `native_not_mem_foot` for a buffer handle at another position. -/
theorem native_not_mem_footH {v : World} {l : List H} (hinv : Rep.Inv D v l = true) {k j : Nat}
    {x : H} {y : Handle} {word : Ptr} {r : Nat} {refs : Atomic Usize} {base : Ptr} {lay : Layout}
    {a : Nat} (hk : l[k]? = some x) (hj : l[j]? = some y.h) (hkj : k ≠ j)
    (hxw : wordOf v x = some word)
    (hrec : recordAt D v word = some (r, ⟨refs, .native base lay⟩))
    (hbase : allocId base = some a) (hva : viewAlloc x = some a)
    (hblk : ∃ xa bl, allocOf v a = some xa ∧ xa.heap = true ∧ xa.content = .bytes bl)
    (h1 : tokens D v l r = 1) (hsy : y.Single := by trivial) : a ∉ footH D v y.h :=
  native_not_mem_foot hinv hk hj hkj hxw hrec hbase hva hblk h1 fun _ hc =>
    footH_cases (List.mem_of_getElem? hj) ((inv_parts hinv).1 _ (List.mem_of_getElem? hj)) hc hsy


/-! ## The drop -/

/-- A view that `repBufCore` accepts under a native record lies in the record's block. -/
theorem core_record_view {v : World} {p : Ptr} {n : Nat} {word : Ptr} {r : Nat}
    {refs : Atomic Usize} {base : Ptr} {lay : Layout} (hr : repBufCore D v p n word = true)
    (hrec : recordAt D v word = some (r, ⟨refs, .native base lay⟩)) :
    ∃ a, allocId base = some a ∧ allocId p = some a := by
  obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec
  unfold repBufCore at hr
  simp only [Bool.and_eq_true, hrec] at hr
  obtain ⟨-, -, hv⟩ := hr
  unfold nativeView at hv
  split at hv
  · next a1 b1 s1 a2 b2 s2 o2 =>
    simp only [Bool.and_eq_true, beq_iff_eq] at hv
    obtain ⟨⟨⟨⟨⟨⟨⟨-, -⟩, h⟩, -⟩, -⟩, -⟩, -⟩, -⟩ := hv
    exact ⟨a1, rfl, by simp [allocId, h]⟩
  · cases hv

/-- With a native record word whose raw count is 1, the generated `IoBuf::drop` frees the block,
then the record. -/
theorem drop_buf_native_one_step (b : IoBuf) {w : World} {word : Ptr} {r : Nat}
    {refs : Atomic Usize} {a bb : Nat} {l : Layout} {xa : Alloc}
    (hc : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, ⟨refs, .native (.into a bb l.size 0) l⟩))
    (hu : cellAs (T := Usize) w refs.id = some 1)
    (hxa : allocOf w a = some xa) (hla : xa.live = true) (hha : xa.heap = true)
    (hba : xa.base = bb) (hya : xa.layout = l) (hza : 0 < l.size) (hne : a ≠ r) (Q : Post Unit) :
    wp (core.marker.Destruct.drop_glue b) Q w = Q.ok () (freeAt (freeAt w a) r) := by
  obtain ⟨b0, x, val, rg, rfl, hx, hl, hb, hh, hy, hc', hd, hrefs, hst⟩ := record_val hrec
  obtain ⟨b1, s1, x1, hw1, -, -, -, -, -, -, -, hb0, hev⟩ := recordAt_alloc hrec
  cases hw1
  obtain ⟨lk, hlk⟩ := usize_holds hu
  have hrg : rg.storage = .Native (.into a xa.base l.size 0) l := by
    rw [hba]
    cases hs : rg.storage with
    | Native b' l' => rw [hs] at hst; cases hst; rfl
    | External _ => rw [hs] at hst; cases hst
  have hcnt : cellAs (T := Usize) w rg.refs.id = some 1 := by rw [hrefs]; exact hu
  rw [wp_drop_glue_buf_view b hc]
  unfold Owner.release_view
  simp only [drop_view_record hrec]
  rw [wp_bind, wp_drop_unless_unique hrec hlk]
  simp only [ite_true, Post.bind_ok]
  rw [wp_bind, wp_release_native' hx hl hb hh hy hc' hd hev hb0 hrg hcnt hxa hla hha hya hza hne]
  simp only [Post.bind_ok, wp_pure]


/--
What the drop of the last token of a native record leaves of the other handles: it frees the
record's block and the record, which no other handle reaches.
Premises: the handles are valid together, the owner cell holds `word`, which names native record
`r` with raw count 1 and block `a` that holds bytes, the view lies in `a`, and the world after
is the world before with `a` and `r` freed.
Outcomes: a statement about worlds.
-/
theorem drop_post_native {w w' : World} {b : IoBuf} {hs : List Handle} {i : Nat} {g : Ghost}
    {word : Ptr} {r a : Nat} {refs : Atomic Usize} {base : Ptr} {lay : Layout}
    (hbg : BufsAt w (.buf b :: hs) i g) (hF : Freed [a, r] w w')
    (hcw : cellAs (T := Ptr) w b.owner._0.id = some word)
    (hrec : recordAt D w word = some (r, ⟨refs, .native base lay⟩))
    (hone : countAt w refs = some 1) (hbase : allocId base = some a)
    (hp : allocId b.ptr = some a)
    (hblk : ∃ xa bl, allocOf w a = some xa ∧ xa.heap = true ∧ xa.content = .bytes bl)
    (hcs : Canons hs := by canons) :
    Bufs w' hs ∧ Keeps (foot w hs) w w' ∧ Unmoved hs w w' := by
  obtain ⟨rest, hk, hperm, hoth⟩ := held_index hbg
  obtain ⟨hlt, hke⟩ := List.getElem?_eq_some_iff.mp hk
  obtain ⟨H1, H2, hheld, hlen1⟩ : ∃ H1 H2, g.held = H1 ++ (i, (Handle.buf b).h) :: H2 ∧
      H1.length = g.held.idxOf (i, (Handle.buf b).h) := by
    refine ⟨g.held.take (g.held.idxOf (i, (Handle.buf b).h)),
      g.held.drop (g.held.idxOf (i, (Handle.buf b).h) + 1), ?_,
      List.length_take_of_le (Nat.le_of_lt hlt)⟩
    conv => lhs; rw [← List.take_append_drop (g.held.idxOf (i, (Handle.buf b).h)) g.held]
    rw [List.drop_eq_getElem_cons hlt, hke]
  have hlive := hbg.1
  have hhand : g.handles = H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2) := by
    unfold Ghost.handles; rw [hheld]; simp
  have hinv : Rep.Inv D (lessOf w g) g.handles = true := hlive.1
  rw [hhand] at hinv
  obtain ⟨hreps, hcounts, -, -, hsep⟩ := inv_parts hinv
  obtain ⟨hnd, -⟩ := separate_parts hsep
  have hkb : (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2))[(H1.map (·.2)).length]? =
      some (Handle.buf b).h := by simp
  have hmemb : (Handle.buf b).h ∈ H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2) :=
    List.mem_append_right _ (List.mem_cons_self ..)
  have hall : ∀ a, allocOf (lessOf w g) a = allocOf w a := allocOf_cellsLess D w g.over
  have hcwL : cellAs (T := Ptr) (lessOf w g) b.owner._0.id = some word := by
    unfold lessOf; rw [cellAs_ptr_cellsLess]; exact hcw
  have hrecL : recordAt D (lessOf w g) word = some (r, ⟨refs, .native base lay⟩) := by
    rw [recordAt_shape hall]; exact hrec
  obtain ⟨⟨b0, s0, hword⟩, -, -⟩ := recordAt_spec hrec
  have hxw : wordOf (lessOf w g) (Handle.buf b).h = some word := hcwL
  have hxr0 : recordId (wordOf (lessOf w g) (Handle.buf b).h) = some r := by
    rw [hxw, hword]; rfl

  -- The handle is the record's only token: raw count 1 = tokens + references past the limit.
  have hwb : word ∈ (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2)).filterMap
      (wordOf (lessOf w g)) := List.mem_filterMap.mpr ⟨_, hmemb, hcwL⟩
  have htokc : countAt (lessOf w g) refs =
      some (tokens D (lessOf w g) (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2)) r) :=
    countsOk_word hcounts hwb hrecL
  have hraw : countAt (lessOf w g) refs = some (1 - overIn D (cellsOf w) g.over refs.id) := by
    unfold lessOf; rw [countAt_cellsLess, hone]; rfl
  have hpos : 1 ≤ tokens D (lessOf w g) (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2)) r := by
    have : 0 < ((H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2)).filter
        fun y => recordId (wordOf (lessOf w g) y) == some r).length :=
      List.length_filter_pos_iff.mpr ⟨_, hmemb, by simp [hxr0]⟩
    unfold tokens; omega
  rw [hraw, Option.some.injEq] at htokc
  have h1 : tokens D (lessOf w g) (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2)) r = 1 := by
    omega
  have hov0 : overIn D (cellsOf w) g.over refs.id = 0 := by omega
  have hxr : ∀ r', recordId (wordOf (lessOf w g) (Handle.buf b).h) = some r' →
      tokens D (lessOf w g) (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2)) r' = 1 := by
    intro r' hr'
    rw [hxr0] at hr'
    cases hr'
    exact h1
  have hxi : innerOf D (lessOf w g) (Handle.buf b).h = none := by
    unfold innerOf
    rw [hxw]
    simp [hrecL]

  -- The record cell is boxed, the block holds bytes and is the record's alone.
  obtain ⟨b1, xr, val, rg, -, hxr', -, -, hhr, -, hcr, -⟩ := record_val hrec
  have hbox : Boxed w r := ⟨xr, hxr', hhr, fun bs h => by rw [hcr] at h; cases h⟩
  have hboxL : Boxed (lessOf w g) r := ⟨xr, by rw [hall]; exact hxr', hhr,
    fun bs h => by rw [hcr] at h; cases h⟩
  obtain ⟨xa, bl, hxa, hha, hca⟩ := hblk
  have hblkL : ∃ xa bl, allocOf (lessOf w g) a = some xa ∧ xa.heap = true ∧
      xa.content = .bytes bl := ⟨xa, bl, by rw [hall]; exact hxa, hha, hca⟩
  have hheapL : ∃ xa, allocOf (lessOf w g) a = some xa ∧ xa.heap = true :=
    ⟨xa, by rw [hall]; exact hxa, hha⟩
  have hva : viewAlloc (Handle.buf b).h = some a := viewAlloc_of_allocId (x := .buf b) hp
  have hcl : (Holder.record r, a) ∈
      claims D (lessOf w g) (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2)) :=
    mem_claims_record (mem_records (List.mem_append_left _ hwb) hrecL) rfl hbase
  have hshr : ∀ s ∈ ownerShares D (lessOf w g) (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2)),
      recordId (some s.2) ≠ some r := fun s hs hsr => by
    have := tokens_share (D' := D) hmemb hxr0 hs hsr
    omega
  have hny : ∀ y j, (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2))[j]? = some y →
      j ≠ (H1.map (·.2)).length → recordId (wordOf (lessOf w g) y) ≠ some r :=
    fun y j hj hjk hyr => by
      have := tokens_two (D' := D) hkb hj (Ne.symm hjk) hxr0 hyr
      omega

  -- The other handles sit at other positions and name no freed record.
  have hpos2 : ∀ y ∈ H1.map (·.2) ++ H2.map (·.2), ∃ j,
      (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2))[j]? = some y ∧
        j ≠ (H1.map (·.2)).length := by
    intro y hy
    obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp hy
    exact ⟨_, getElem?_remove hj, by split <;> omega⟩
  have hnot_named : ∀ word' ∈ partWords D (lessOf w g) (H1.map (·.2) ++ H2.map (·.2)),
      recordId (some word') ≠ some r :=
    fun word' hw => not_names_of_one rfl hxi hxr0 h1 hw
  have hspares : ∀ word' ∈ partWords D (lessOf w g) (H1.map (·.2) ++ H2.map (·.2)),
      Spares D [a, r] (lessOf w g) word' := by
    intro word' hw c hrc hcF
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hcF
    rcases hcF with hc | hc
    · rw [hc] at hrc
      exact recordAt_bytes_none (by rw [hall]; exact hxa) hca hrc
    · rw [hc] at hrc
      exact absurd hrc (hnot_named word' hw)
  have hmapl : (H1 ++ H2).map (·.2) = H1.map (·.2) ++ H2.map (·.2) := List.map_append ..
  have hview : ∀ y ∈ H1.map (·.2) ++ H2.map (·.2), ∀ c ∈ [a, r],
      c ∈ viewAllocs D (lessOf w g) y → Boxed (lessOf w g) c := by
    intro y hy c hcF hm
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hcF
    rcases hcF with hc | hc
    · rw [hc] at hm
      obtain ⟨j, hj, hjk⟩ := hpos2 y hy
      exact absurd hm (view_not_in hnd hcl hheapL hshr hreps hj (hny y j hj hjk))
    · rw [hc]; exact hboxL
  have htok : ∀ y ∈ H1.map (·.2) ++ H2.map (·.2), ∀ word', y = .token word' → ∀ c ∈ [a, r],
      c ∈ footH D (lessOf w g) y → Boxed (lessOf w g) c := by
    intro y hy word' hyw c hcF hm
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hcF
    rcases hcF with hc | hc
    · rw [hc] at hm
      obtain ⟨j, hj, hjk⟩ := hpos2 y hy
      subst hyw
      exact absurd hm (native_not_mem_foot hinv hkb hj (Ne.symm hjk) hxw hrecL hbase hva hblkL h1
        fun c hc => footH_cases_token (List.mem_of_getElem? hj)
          (hreps _ (List.mem_of_getElem? hj)) hc)
    · rw [hc]; exact hboxL
  have hown : ∀ c, H.own c ∈ H1.map (·.2) ++ H2.map (·.2) → c ∉ [a, r] := by
    intro c hc hcF
    obtain ⟨h1', h2'⟩ := own_apart hsep (mem_remove (x := (Handle.buf b).h) hc)
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hcF
    rcases hcF with hc' | hc'
    · rw [hc'] at h1'
      exact h1' (List.mem_filterMap.mpr ⟨(Handle.buf b).h, hmemb, hva⟩)
    · rw [hc'] at h2'
      exact h2' (List.mem_map.mpr ⟨(r, ⟨refs, .native base lay⟩),
        mem_records (List.mem_append_left _ hwb) hrecL, rfl⟩)

  -- References past the limit name the same count cells: none names the freed record's.
  have hover : ∀ o ∈ g.over, overCell D (cellsOf w') o.2 = overCell D (cellsOf w) o.2 := by
    intro o ho
    obtain ⟨j, y⟩ := o
    cases y with
    | token word' =>
      simp only [overCell]
      rw [hF.toCells.recordAt (D' := D) ?_]
      intro c hrc hcF
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hcF
      rcases hcF with hc | hc
      · rw [hc] at hrc
        exact recordAt_bytes_none hxa hca hrc
      · rw [hc] at hrc
        cases hro : recordAt D (cellsOf w) word' with
        | none => rfl
        | some e =>
          exfalso
          obtain ⟨c', rec'⟩ := e
          have hrec0 : recordAt D (cellsOf w) word = some (r, ⟨refs, .native base lay⟩) := by
            rw [← hrec]; rfl
          obtain ⟨⟨b2, s2, hw2⟩, -, -⟩ := recordAt_spec hro
          have hcr : c' = r := by rw [hw2] at hrc; simpa [recordId] using hrc
          have hro' : recordAt D (cellsOf w) word' = some (r, rec') := by rw [hro, hcr]
          have he : rec' = ⟨refs, .native base lay⟩ := recordAt_same hro' hrec0
          have hp' : 0 < overIn D (cellsOf w) g.over refs.id :=
            List.length_filter_pos_iff.mpr ⟨_, ho, by simp [overCell, hro', he]⟩
          omega
    | buf _ _ _ => rfl
    | bufMut _ _ _ _ => rfl
    | bytes _ => rfl
    | own _ => rfl
    | arc _ => rfl
    | weak _ => rfl

  -- The counting layer after the release.
  have hlive' : Live D (w', ⟨H1 ++ H2, g.over⟩) := by
    refine live_free hlive hheld hF.toCells hover rfl rfl hxi (by rw [hhand]; exact hxr) ?_ ?_ ?_
      ?_
    · rw [hmapl]; exact fun y hy _ => hview y hy
    · rw [hmapl]
      intro y hy word' hw
      exact hspares word' (repWords_partWords hy hw)
    · rw [hmapl]; exact hown
    · rw [hmapl]; exact htok

  -- The named handles sit at other positions.
  have hidx : ∀ h ∈ hs, ∀ e ∈ h.parts,
      ∃ j, (H1.map (·.2) ++ (Handle.buf b).h :: H2.map (·.2))[j]? = some e ∧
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
  · have hp' := hperm
    rw [hheld] at hp'
    exact (hp'.trans List.perm_middle).cons_inv
  · exact Nat.le_of_eq hF.1.symm
  · apply hF.2.1 c
    intro hcF
    obtain ⟨h, hh, e, he, hc⟩ := mem_foot.mp hc
    obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
    rw [← footH_lessOf w g] at hc
    obtain ⟨j, hj, hjk⟩ := hidx h hh _ he
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hcF
    rcases hcF with hc' | hc'
    · rw [hc'] at hc
      exact native_not_mem_footH hinv hkb hj (Ne.symm hjk) hxw hrecL hbase hva hblkL h1 hy hc
    · rw [hc'] at hc
      obtain ⟨word', hw', hwc⟩ := boxed_footH hboxL (hreps y.h (List.mem_of_getElem? hj)) hc hy
      exact hnot_named word' (repWords_partWords (hin h hh _ he) hw') hwc
  · intro h hh
    refine view_congr fun e he => ?_
    obtain ⟨y, hy, rfl⟩ := Handle.mem_parts he
    obtain ⟨j, hj, hjk⟩ := hidx h hh _ he
    have hout : ∀ {p : Ptr}, (∀ a, allocId p = some a → viewAlloc y.h = some a) →
        Outside [a, r] w p := by
      intro p hpa a' ha haF
      simp only [List.mem_cons, List.not_mem_nil, or_false] at haF
      rcases haF with h' | h'
      · rw [h'] at ha
        exact absurd (mem_viewAllocs_own (hpa a ha))
          (view_not_in hnd hcl hheapL hshr hreps hj (hny _ j hj hjk))
      · rw [h']; exact hbox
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


/--
The case `DropBufNativeOne` of `drop_buf`: under a native record word whose raw count is 1 the
generated `IoBuf::drop` frees the record's block and the record, and the other handles stay
valid, keep every cell they reach and show the same bytes.
Premises: the handle is valid with `hs`, its owner cell holds `word`, which names a native
record whose raw count is 1.
Outcomes: ok only. No panic: `release_record` asserts the count 1 it reads. No UB: the block and
the record are live heap allocations freed with the layouts they were made with. No crash, no
divergence.
-/
theorem drop_buf_native_one : DropBufNativeOne := by
  intro w b hs i g word r refs base l hbg hcw hrec hone hcs
  have hR := raisedTo_lessOf w g
  have hcwL : cellAs (T := Ptr) (lessOf w g) b.owner._0.id = some word := by
    unfold lessOf; rw [cellAs_ptr_cellsLess]; exact hcw
  have hrecL : recordAt D (lessOf w g) word = some (r, ⟨refs, .native base l⟩) := by
    rw [← recordAt_shape hR.1]; exact hrec
  have hrep : repH D (lessOf w g) (Handle.buf b).h = true :=
    rep_of_bufsAt hbg (List.mem_cons_self ..)
  simp only [Handle.h, repH, hcwL, Option.any_some] at hrep
  unfold repBuf at hrep
  have hcore : repBufCore D (lessOf w g) b.ptr b.len.val.toNat word = true := by
    rw [hrecL] at hrep; simpa using hrep
  obtain ⟨a, hbase, hp⟩ := core_record_view hcore hrecL
  rcases (repBufCore_facts hcore).raise hR with h0 | ⟨d, -, -, -, -, -, -, hw, -⟩ |
      ⟨r', refs', a', bb, l', xa, u, bl, hrec', hu, hxa, hla, hha, hba, hya, hza, hne, hca⟩
  · obtain ⟨⟨b0, s0, hw0⟩, -, -⟩ := recordAt_spec hrec
    rw [hw0] at h0; cases h0
  · obtain ⟨⟨b0, s0, hw0⟩, -, -⟩ := recordAt_spec hrec
    rw [hw0] at hw; cases hw
  · rw [hrec] at hrec'
    simp only [Option.some.injEq, Prod.mk.injEq, RecordV.mk.injEq, StorageV.native.injEq] at hrec'
    obtain ⟨rfl, rfl, rfl, rfl⟩ := hrec'
    have ha : a' = a := by simpa [allocId] using hbase
    subst ha
    have hu1 : cellAs (T := Usize) w refs.id = some 1 := by
      rw [hu]
      have e : u.val.toNat = 1 := by
        unfold countAt at hone; rw [hu] at hone; simpa using hone
      congr 1
      obtain ⟨v⟩ := u
      congr 1
      exact UInt64.toNat_inj.mp e
    rw [drop_buf_native_one_step b hcw hrec hu1 hxa hla hha hba hya hza hne]
    obtain ⟨b1, xr, val, rg, -, hxr, -⟩ := record_val hrec
    have hxr' : allocOf (freeAt w a') r = some xr := by
      rw [allocOf_freeAt_ne (Ne.symm hne)]; exact hxr
    have hF : Freed [a', r] w (freeAt (freeAt w a') r) :=
      (freed_freeAt hxa).trans (freed_freeAt hxr') fun c hc hcF => by
        simp only [List.mem_singleton] at hc hcF
        exact hne (hcF.symm.trans hc)
    obtain ⟨h1, h2, h3⟩ :=
      drop_post_native hbg hF hcw hrec hone hbase hp ⟨xa, bl, hxa, hha, hca⟩
    exact ⟨h1, spared_of_keeps h2, h3⟩

end Commonware.LawProof
