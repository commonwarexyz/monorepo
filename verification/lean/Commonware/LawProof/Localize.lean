import Commonware.LawProof.Local
import Commonware.LawProof.BytesDrop

/-!
# The ghost of named handles localizes to them (L2)

`Bufs w hs` names a ghost in which task `i` holds the parts of `hs`. Other tasks' entries in that
ghost reach cells outside `foot w hs`, so a world that keeps only `foot w hs` may break them.
The localized ghost keeps what the counts of `hs` need and nothing else:

```text
 in a ghost of w with hs ours            in the localized ghost
 the parts of hs                         kept
 the other references to a record of hs  as many tokens of that record (extraTokens)
 the other Bytes on a count of hs        as many copies of a Bytes of hs on that count
                                         (extraCopies)
 a reference past the limit that raises  kept, past the limit (its footprint lies in
 a count of hs                           foot w hs)
 every other entry                       dropped
```

A reference past the limit stays past the limit: a count of `hs` may be above
`MAX_REFCOUNT + 1` by the references past the limit, and as held tokens they would break the
bound `Rep` puts on it. `inv_localize` is the fact about `Inv`, `bufsAt_localize` the fact about
`BufsAt`: every entry of the localized ghost has its footprint in `foot w hs`, so `live_at`
(`Local.lean`) carries it to every world that keeps `foot w hs`.
-/

namespace Commonware.LawProof

open Commonware Commonware.Raw Commonware.Raw.Rep Commonware.Sync Commonware.RawBytes

/-! ## Lists -/

section Lists

variable {α : Type}

theorem length_le_of_nodup_sub [BEq α] [LawfulBEq α] :
    ∀ {A B : List α}, A.Nodup → (∀ a ∈ A, a ∈ B) → A.length ≤ B.length
  | [], _, _, _ => Nat.zero_le _
  | a :: A, B, hA, hs => by
    rw [List.nodup_cons] at hA
    have ha : a ∈ B := hs a (List.mem_cons_self ..)
    have ih := length_le_of_nodup_sub (B := B.erase a) hA.2 (fun x hx => by
      rw [List.mem_erase_of_ne (fun he => hA.1 (by rw [← he]; exact hx))]
      exact hs x (List.mem_cons_of_mem _ hx))
    rw [List.length_erase_of_mem ha] at ih
    have : 0 < B.length := List.length_pos_of_mem ha
    simp only [List.length_cons]
    omega

theorem length_filter_le_of_nodup_sub [BEq α] [LawfulBEq α] {A B : List α} (hA : A.Nodup)
    (hs : ∀ a ∈ A, a ∈ B) (p : α → Bool) : (A.filter p).length ≤ (B.filter p).length :=
  length_le_of_nodup_sub (hA.filter p) fun x hx => by
    rw [List.mem_filter] at hx ⊢; exact ⟨hs x hx.1, hx.2⟩

theorem pairwise_mem {R : α → α → Prop} (hsym : ∀ {a b}, R a b → R b a) :
    ∀ {l : List α}, l.Pairwise R → ∀ {x z : α}, x ∈ l → z ∈ l → x ≠ z → R x z
  | [], _, _, _, hx, _, _ => nomatch hx
  | a :: t, hp, x, z, hx, hz, hxz => by
    rw [List.pairwise_cons] at hp
    rcases List.mem_cons.mp hx with hxa | hxt
    · rcases List.mem_cons.mp hz with hza | hzt
      · exact absurd (hxa.trans hza.symm) hxz
      · subst hxa; exact hp.1 z hzt
    · rcases List.mem_cons.mp hz with hza | hzt
      · subst hza; exact hsym (hp.1 x hxt)
      · exact pairwise_mem hsym hp.2 hxt hzt hxz

end Lists

/-! ## The localized handles -/

section Extras

variable {D' : Decoders} {u : World}

/-- The word of record `r` as `recordAt` reads it: the base of its allocation and the record
size. -/
def recWord (D' : Decoders) (u : World) (r : Nat) : Ptr :=
  match allocOf u r with
  | some x => .into r x.base D'.recordLayout.size 0
  | none => .addr 0

theorem recWord_eq {word : Ptr} {r : Nat} {rec : RecordV}
    (h : recordAt D' u word = some (r, rec)) : recWord D' u r = word := by
  obtain ⟨⟨b, s, rfl⟩, -, -⟩ := recordAt_spec h
  simp only [recordAt] at h
  unfold recWord
  cases hx : allocOf u r with
  | none => rw [hx] at h; cases h
  | some x =>
    rw [hx] at h
    simp only at h
    split at h
    · rename_i hc
      simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hc
      obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨-, hb⟩, -⟩, -⟩, -⟩, hs⟩, -⟩, -⟩, -⟩, -⟩ := hc
      simp only [hb, hs]
    · cases h

/-- The `Bytes` of `l` that count on cell `c`: what `sharesOk` compares with the count. -/
def shareCount (D' : Decoders) (u : World) (l : List H) (c : Nat) : Nat :=
  ((allBytes D' u l).filter fun b' => b'.kind.count?.map (·.id) == some c).length

/-- The count cells of the `Bytes` of `l`, once each. -/
def shareCells (D' : Decoders) (u : World) (l : List H) : List Nat :=
  dedup ((allBytes D' u l).filterMap fun b => b.kind.count?.map (·.id))

/-- A `Bytes` of `l` on count cell `c`. -/
def shareOf (D' : Decoders) (u : World) (l : List H) (c : Nat) : Option Bytes :=
  (allBytes D' u l).find? fun b => b.kind.count?.map (·.id) == some c

/-- The words of the further tokens: for each record of `l`, one per reference to it that `all`
counts beyond `l`. -/
def tokenWords (D' : Decoders) (u : World) (l all : List H) : List Ptr :=
  (records D' u l).flatMap fun q =>
    List.replicate (tokens D' u all q.1 - tokens D' u l q.1) (recWord D' u q.1)

/-- The further tokens. -/
def extraTokens (D' : Decoders) (u : World) (l all : List H) : List H :=
  (tokenWords D' u l all).map .token

/-- The further copies: for each count of a `Bytes` of `l`, one copy of such a `Bytes` per
`Bytes` on that count that `all` counts beyond `l`. -/
def copyBytes (D' : Decoders) (u : World) (l all : List H) : List Bytes :=
  (shareCells D' u l).flatMap fun c =>
    match shareOf D' u l c with
    | some b => List.replicate (shareCount D' u all c - shareCount D' u l c) b
    | none => []

/-- The further copies as handles. -/
def extraCopies (D' : Decoders) (u : World) (l all : List H) : List H :=
  (copyBytes D' u l all).map .bytes

theorem mem_tokenWords {l all : List H} {w0 : Ptr} (hw : w0 ∈ tokenWords D' u l all) :
    ∃ r rec, (r, rec) ∈ records D' u l ∧ w0 = recWord D' u r := by
  unfold tokenWords at hw
  obtain ⟨⟨r, rec⟩, hq, hw⟩ := List.mem_flatMap.mp hw
  exact ⟨r, rec, hq, (List.mem_replicate.mp hw).2⟩

theorem shareOf_spec {l : List H} {c : Nat} {b : Bytes} (hb : shareOf D' u l c = some b) :
    b ∈ allBytes D' u l ∧ b.kind.count?.map (·.id) = some c := by
  unfold shareOf at hb
  have h2 := List.find?_some hb
  simp only [beq_iff_eq] at h2
  exact ⟨List.mem_of_find?_eq_some hb, h2⟩

theorem mem_copyBytes {l all : List H} {b : Bytes} (hb : b ∈ copyBytes D' u l all) :
    b ∈ allBytes D' u l ∧ ∃ c, b.kind.count?.map (·.id) = some c := by
  unfold copyBytes at hb
  obtain ⟨c, -, hb⟩ := List.mem_flatMap.mp hb
  cases hs : shareOf D' u l c with
  | none => rw [hs] at hb; cases hb
  | some b' =>
    rw [hs] at hb
    obtain ⟨-, rfl⟩ := List.mem_replicate.mp hb
    obtain ⟨h1, h2⟩ := shareOf_spec hs
    exact ⟨h1, c, h2⟩

end Extras


/-! ## What valid handles give of their records and shares -/

section Valid

variable {D' : Decoders} {u : World}

/-- The count of a record that a valid handle names is one `Rep` accepts. -/
theorem countOk_of_repH {x : H} {word : Ptr} {r : Nat} {rec : RecordV}
    (hr : repH D' u x = true) (hxw : wordOf u x = some word)
    (hrec : recordAt D' u word = some (r, rec)) : (countAt u rec.refs).any countOk = true := by
  cases x with
  | buf p n c =>
    simp only [wordOf] at hxw
    simp only [repH, hxw, Option.any_some] at hr
    unfold repBuf repBufCore at hr
    obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec
    simp only [hrec] at hr
    obtain ⟨refs, st⟩ := rec
    cases st with
    | native base l =>
      simp only [Bool.or_false, Bool.and_eq_true] at hr
      exact hr.2.1
    | external bs =>
      simp only [Bool.and_false, Bool.false_or, Bool.and_eq_true] at hr
      exact hr.1.1.1.2
  | bufMut p n cap wd =>
    simp only [wordOf, Option.some.injEq] at hxw
    subst hxw
    simp only [repH] at hr
    unfold repMut at hr
    obtain ⟨⟨b0, s0, rfl⟩, -, -⟩ := recordAt_spec hrec
    simp only [hrec] at hr
    obtain ⟨refs, st⟩ := rec
    cases st with
    | native base l =>
      simp only [Bool.and_eq_true, beq_iff_eq] at hr
      simp only [hr.2.1]
      decide
    | external bs => simp at hr
  | token wd =>
    simp only [wordOf, Option.some.injEq] at hxw
    subst hxw
    simp only [repH, hrec, Bool.and_eq_true] at hr
    exact hr.1
  | bytes _ => simp [wordOf] at hxw
  | own _ => simp [wordOf] at hxw
  | arc _ => simp [wordOf] at hxw
  | weak _ => simp [wordOf] at hxw

/-- Every `Bytes` of valid handles is valid: a named one by its `Rep`, an inner one by the
`Rep` of the handle whose record keeps it. -/
theorem repBytes_of_mem {l : List H} (hreps : ∀ y ∈ l, repH D' u y = true) {b : Bytes}
    (hb : b ∈ allBytes D' u l) : repBytes D' u b = true := by
  unfold allBytes at hb
  rcases List.mem_append.mp hb with hb | hb
  · obtain ⟨y, hy, hyb⟩ := List.mem_filterMap.mp hb
    cases y with
    | bytes b' =>
      simp only [Option.some.injEq] at hyb
      subst hyb
      exact hreps _ hy
    | _ => simp at hyb
  · obtain ⟨⟨r, b'⟩, hm, rfl⟩ := List.mem_map.mp hb
    unfold innerBytes at hm
    rw [mem_dedup] at hm
    obtain ⟨y, hy, hyb⟩ := List.mem_filterMap.mp hm
    cases hw : wordOf u y with
    | none => rw [hw] at hyb; simp at hyb
    | some word =>
      rw [hw] at hyb
      simp only [Option.bind_some] at hyb
      cases hwr : recordAt D' u word with
      | none => rw [hwr] at hyb; simp at hyb
      | some q =>
        rw [hwr] at hyb
        obtain ⟨r0, refs, st⟩ := q
        cases st with
        | native _ _ => simp at hyb
        | external b0 =>
          simp only [Option.some.injEq, Prod.mk.injEq] at hyb
          obtain ⟨rfl, rfl⟩ := hyb
          have := storageOk_of_repH (hreps y hy) hw hwr
          rwa [storageOk_external] at this

/-- The record of a share of valid `Bytes` is native, with a count and a block `Rep`
accepts: `from_owner` owners are `IoBuf` views of native records. -/
theorem share_native {l : List H} (hreps : ∀ y ∈ l, repH D' u y = true) {s : Nat × Ptr}
    (hs : s ∈ ownerShares D' u l) {r : Nat} {rec : RecordV}
    (hrec : recordAt D' u s.2 = some (r, rec)) :
    (∃ base lay, rec.storage = .native base lay) ∧ (countAt u rec.refs).any countOk = true ∧
      storageOk D' u rec.storage = true := by
  unfold ownerShares at hs
  rw [mem_dedup] at hs
  obtain ⟨b, hb, hbs⟩ := List.mem_filterMap.mp hs
  have hrb := repBytes_of_mem hreps hb
  obtain ⟨ptr, len, kind⟩ := b
  cases kind with
  | owner tag v cnt =>
    simp only at hbs
    cases ho : D'.owner tag v with
    | none => rw [ho] at hbs; simp at hbs
    | some o =>
      rw [ho] at hbs
      simp only [Option.map_some, Option.some.injEq] at hbs
      subst hbs
      unfold repBytes at hrb
      simp only [ho, Bool.and_eq_true] at hrb
      have hcore := hrb.2.2.1.1
      unfold repBufCore at hcore
      obtain ⟨⟨b0, s0, hword⟩, -, -⟩ := recordAt_spec hrec
      simp only at hword hrec
      rw [hword] at hcore hrec
      simp only [hrec] at hcore
      obtain ⟨refs, st⟩ := rec
      cases st with
      | native base lay =>
        simp only [Bool.and_eq_true] at hcore
        exact ⟨⟨base, lay, rfl⟩, hcore.2.1, storageOk_of_nativeView hcore.2.2⟩
      | external _ => simp at hcore
  | _ => simp at hbs

/-- The count and the storage of every record of valid handles are ones `Rep` accepts. -/
theorem record_ok {l : List H} (hreps : ∀ y ∈ l, repH D' u y = true) {r : Nat} {rec : RecordV}
    (hm : (r, rec) ∈ records D' u l) :
    (countAt u rec.refs).any countOk = true ∧ storageOk D' u rec.storage = true := by
  unfold records at hm
  rw [mem_dedup] at hm
  obtain ⟨word, hw, hr⟩ := List.mem_filterMap.mp hm
  rcases List.mem_append.mp hw with hw | hw
  · obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hw
    exact ⟨countOk_of_repH (hreps y hy) hyw hr, storageOk_of_repH (hreps y hy) hyw hr⟩
  · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hw
    obtain ⟨-, h2, h3⟩ := share_native hreps hs hr
    exact ⟨h2, h3⟩

/-- Every record of the handles is named by some word: a token of its `recWord` is valid. -/
theorem recordAt_recWord {l : List H} {r : Nat} {rec : RecordV}
    (hm : (r, rec) ∈ records D' u l) : recordAt D' u (recWord D' u r) = some (r, rec) := by
  unfold records at hm
  rw [mem_dedup] at hm
  obtain ⟨word, -, hr⟩ := List.mem_filterMap.mp hm
  rw [recWord_eq hr]; exact hr

/-- An external record of valid handles is named by a handle's word, never by a share. -/
theorem external_named {l : List H} (hreps : ∀ y ∈ l, repH D' u y = true) {r : Nat}
    {refs : Atomic Usize} {b : Bytes} (hm : (r, ⟨refs, .external b⟩) ∈ records D' u l) :
    ∃ y ∈ l, ∃ word, wordOf u y = some word ∧
      recordAt D' u word = some (r, ⟨refs, .external b⟩) := by
  unfold records at hm
  rw [mem_dedup] at hm
  obtain ⟨word, hw, hr⟩ := List.mem_filterMap.mp hm
  rcases List.mem_append.mp hw with hw | hw
  · obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hw
    exact ⟨y, hy, word, hyw, hr⟩
  · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hw
    obtain ⟨⟨base, lay, he⟩, -, -⟩ := share_native hreps hs hr
    cases he

end Valid


/-! ## The localized list reads like the handles it starts from -/

section Lz

variable {D' : Decoders} {u : World}

theorem countP_flatMap_single {β γ : Type} {L : List β} {f : β → List γ} {p : γ → Bool}
    {key : β → Nat} {k : Nat} {x0 : β} (hnd : L.Nodup) (hx0 : x0 ∈ L)
    (huniq : ∀ q ∈ L, key q = k → q = x0) (hzero : ∀ q ∈ L, key q ≠ k → (f q).countP p = 0) :
    (L.flatMap f).countP p = (f x0).countP p := by
  induction L with
  | nil => cases hx0
  | cons q L ih =>
    rw [List.flatMap_cons, List.countP_append]
    rw [List.nodup_cons] at hnd
    by_cases hq : q = x0
    · subst hq
      have : (L.flatMap f).countP p = 0 := by
        rw [List.countP_eq_zero]
        intro a ha
        obtain ⟨q', hq', haq⟩ := List.mem_flatMap.mp ha
        have hne : key q' ≠ k := fun he =>
          hnd.1 (by rw [← huniq q' (List.mem_cons_of_mem _ hq') he]; exact hq')
        exact List.countP_eq_zero.mp (hzero q' (List.mem_cons_of_mem _ hq') hne) a haq
      rw [this, Nat.add_zero]
    · have hk : key q ≠ k := fun he => hq (huniq q (List.mem_cons_self ..) he)
      rw [hzero q (List.mem_cons_self ..) hk, Nat.zero_add]
      exact ih hnd.2 ((List.mem_cons.mp hx0).resolve_left (Ne.symm hq))
        (fun q' hq' => huniq q' (List.mem_cons_of_mem _ hq'))
        (fun q' hq' => hzero q' (List.mem_cons_of_mem _ hq'))

theorem recordId_recWord {r : Nat} {rec : RecordV} {l : List H}
    (hm : (r, rec) ∈ records D' u l) : recordId (some (recWord D' u r)) = some r := by
  obtain ⟨⟨b, s, he⟩, -, -⟩ := recordAt_spec (recordAt_recWord hm)
  rw [he]; rfl

theorem recordId_recWord_ne {r k : Nat} (h : r ≠ k) :
    (recordId (some (recWord D' u r)) == some k) = false := by
  unfold recWord
  cases allocOf u r with
  | none => rfl
  | some x => simp [recordId, h]

theorem records_nodup (l : List H) : (records D' u l).Nodup := dedup_nodup _

theorem ownerShares_nodup (l : List H) : (ownerShares D' u l).Nodup := dedup_nodup _

theorem innerBytes_nodup (l : List H) : (innerBytes D' u l).Nodup := dedup_nodup _

theorem shareCells_nodup (l : List H) : (shareCells D' u l).Nodup := dedup_nodup _

variable {P all : List H}

theorem innerBytes_lz (hreps : ∀ y ∈ P, repH D' u y = true) :
    innerBytes D' u (P ++ (extraTokens D' u P all ++ extraCopies D' u P all)) =
      innerBytes D' u P := by
  rw [innerBytes_eq, innerBytes_eq, List.filterMap_append]
  apply dedup_append_sub
  intro e he
  obtain ⟨y, hy, hye⟩ := List.mem_filterMap.mp he
  rcases List.mem_append.mp hy with hy | hy
  · obtain ⟨w0, hw0, rfl⟩ := List.mem_map.mp hy
    obtain ⟨r, rec, hm, rfl⟩ := mem_tokenWords hw0
    have hr := recordAt_recWord hm
    unfold innerOf at hye
    simp only [wordOf, Option.bind_some, hr] at hye
    obtain ⟨refs, st⟩ := rec
    cases st with
    | native _ _ => simp at hye
    | external b =>
      simp only [Option.some.injEq] at hye
      subst hye
      obtain ⟨z, hz, word, hzw, hzr⟩ := external_named hreps hm
      refine List.mem_filterMap.mpr ⟨z, hz, ?_⟩
      unfold innerOf
      rw [hzw]
      simp only [Option.bind_some, hzr]
  · obtain ⟨b, -, rfl⟩ := List.mem_map.mp hy
    simp [innerOf, wordOf] at hye

theorem allBytes_lz (hreps : ∀ y ∈ P, repH D' u y = true) :
    allBytes D' u (P ++ (extraTokens D' u P all ++ extraCopies D' u P all)) =
      P.filterMap namedOf ++ copyBytes D' u P all ++ (innerBytes D' u P).map (·.2) := by
  rw [allBytes_eq, innerBytes_lz hreps, List.filterMap_append, List.filterMap_append]
  have h1 : (extraTokens D' u P all).filterMap namedOf = [] := by
    unfold extraTokens
    rw [List.filterMap_map]
    exact List.filterMap_eq_nil_iff.mpr fun _ _ => rfl
  have h2 : (extraCopies D' u P all).filterMap namedOf = copyBytes D' u P all := by
    unfold extraCopies
    rw [List.filterMap_map]
    exact List.filterMap_some
  rw [h1, h2, List.nil_append]

theorem mem_allBytes_lz (hreps : ∀ y ∈ P, repH D' u y = true) {b : Bytes} :
    b ∈ allBytes D' u (P ++ (extraTokens D' u P all ++ extraCopies D' u P all)) ↔
      b ∈ allBytes D' u P := by
  rw [allBytes_lz hreps, allBytes_eq]
  simp only [List.mem_append]
  constructor
  · rintro ((h | h) | h)
    · exact .inl h
    · have := (mem_copyBytes h).1
      rw [allBytes_eq] at this
      exact List.mem_append.mp this
    · exact .inr h
  · rintro (h | h)
    · exact .inl (.inl h)
    · exact .inr h

theorem mem_ownerShares_lz (hreps : ∀ y ∈ P, repH D' u y = true) {s : Nat × Ptr} :
    s ∈ ownerShares D' u (P ++ (extraTokens D' u P all ++ extraCopies D' u P all)) ↔
      s ∈ ownerShares D' u P := by
  unfold ownerShares
  rw [mem_dedup, mem_dedup, List.mem_filterMap, List.mem_filterMap]
  constructor
  · rintro ⟨b, hb, h⟩; exact ⟨b, (mem_allBytes_lz hreps).mp hb, h⟩
  · rintro ⟨b, hb, h⟩; exact ⟨b, (mem_allBytes_lz hreps).mpr hb, h⟩

theorem mem_records_lz (hreps : ∀ y ∈ P, repH D' u y = true) {q : Nat × RecordV} :
    q ∈ records D' u (P ++ (extraTokens D' u P all ++ extraCopies D' u P all)) ↔
      q ∈ records D' u P := by
  unfold records
  rw [mem_dedup, mem_dedup, List.mem_filterMap, List.mem_filterMap]
  constructor
  · rintro ⟨word, hw, hq⟩
    rw [List.filterMap_append, List.mem_append, List.mem_append] at hw
    rcases hw with (hw | hw) | hw
    · exact ⟨word, List.mem_append_left _ hw, hq⟩
    · rw [List.filterMap_append, List.mem_append] at hw
      rcases hw with hw | hw
      · obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hw
        obtain ⟨w0, hw0, rfl⟩ := List.mem_map.mp hy
        simp only [wordOf, Option.some.injEq] at hyw
        subst hyw
        obtain ⟨r, rec, hm, rfl⟩ := mem_tokenWords hw0
        rw [recordAt_recWord hm] at hq
        cases hq
        unfold records at hm
        rw [mem_dedup, List.mem_filterMap] at hm
        exact hm
      · obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hw
        obtain ⟨b, -, rfl⟩ := List.mem_map.mp hy
        simp [wordOf] at hyw
    · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hw
      exact ⟨s.2, List.mem_append_right _ (List.mem_map_of_mem ((mem_ownerShares_lz hreps).mp hs)),
        hq⟩
  · rintro ⟨word, hw, hq⟩
    refine ⟨word, ?_, hq⟩
    rcases List.mem_append.mp hw with hw | hw
    · obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hw
      exact List.mem_append_left _ (List.mem_filterMap.mpr ⟨y, List.mem_append_left _ hy, hyw⟩)
    · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hw
      exact List.mem_append_right _ (List.mem_map_of_mem ((mem_ownerShares_lz hreps).mpr hs))

theorem mem_countCells_lz (hreps : ∀ y ∈ P, repH D' u y = true) {k : Nat × (Nat ⊕ Kind)} :
    k ∈ countCells D' u (P ++ (extraTokens D' u P all ++ extraCopies D' u P all)) ↔
      k ∈ countCells D' u P := by
  unfold countCells
  simp only [List.mem_append, List.mem_map, List.mem_filterMap]
  constructor
  · rintro (⟨q, hq, rfl⟩ | ⟨b, hb, h⟩)
    · exact .inl ⟨q, (mem_records_lz hreps).mp hq, rfl⟩
    · exact .inr ⟨b, (mem_allBytes_lz hreps).mp hb, h⟩
  · rintro (⟨q, hq, rfl⟩ | ⟨b, hb, h⟩)
    · exact .inl ⟨q, (mem_records_lz hreps).mpr hq, rfl⟩
    · exact .inr ⟨b, (mem_allBytes_lz hreps).mpr hb, h⟩

theorem tokens_lz (hreps : ∀ y ∈ P, repH D' u y = true) (r : Nat) :
    tokens D' u (P ++ (extraTokens D' u P all ++ extraCopies D' u P all)) r =
      tokens D' u P r +
        ((tokenWords D' u P all).filter fun w0 => recordId (some w0) == some r).length := by
  unfold tokens
  have hsh : ((ownerShares D' u (P ++ (extraTokens D' u P all ++ extraCopies D' u P all))).filter
      fun s => recordId (some s.2) == some r).length =
      ((ownerShares D' u P).filter fun s => recordId (some s.2) == some r).length :=
    length_filter_eq_of_mem (dedup_nodup _) (dedup_nodup _)
      (fun s _ => mem_ownerShares_lz hreps)
  rw [hsh, List.filter_append, List.filter_append, List.length_append, List.length_append]
  have h1 : ((extraTokens D' u P all).filter fun h => recordId (wordOf u h) == some r).length =
      ((tokenWords D' u P all).filter fun w0 => recordId (some w0) == some r).length := by
    unfold extraTokens
    rw [List.filter_map, List.length_map]
    rfl
  have h2 : ((extraCopies D' u P all).filter fun h => recordId (wordOf u h) == some r) = [] := by
    unfold extraCopies
    rw [List.filter_map]
    simp [wordOf, recordId]
  rw [h1, h2, List.length_nil]
  omega

theorem tokenWords_count {r : Nat} {rec : RecordV} (hm : (r, rec) ∈ records D' u P) :
    ((tokenWords D' u P all).filter fun w0 => recordId (some w0) == some r).length =
      tokens D' u all r - tokens D' u P r := by
  rw [← List.countP_eq_length_filter]
  unfold tokenWords
  rw [countP_flatMap_single (L := records D' u P) (key := fun q => q.1) (k := r) (x0 := (r, rec))
    (records_nodup P) hm]
  · rw [List.countP_replicate, recordId_recWord hm]
    simp
  · intro q hq hqr
    obtain ⟨r', rec'⟩ := q
    simp only at hqr
    subst hqr
    have := (recordAt_recWord hq).symm.trans (recordAt_recWord hm)
    simp only [Option.some.injEq, Prod.mk.injEq, true_and] at this
    rw [this]
  · intro q _ hqr
    rw [List.countP_replicate, recordId_recWord_ne hqr]
    simp

theorem tokens_le_append {rest : List H} (r : Nat) :
    tokens D' u P r ≤ tokens D' u (P ++ rest) r := by
  unfold tokens
  have h1 : (P.filter fun h => recordId (wordOf u h) == some r).length ≤
      ((P ++ rest).filter fun h => recordId (wordOf u h) == some r).length := by
    rw [List.filter_append, List.length_append]; omega
  have h2 := length_filter_le_of_nodup_sub (A := ownerShares D' u P)
    (B := ownerShares D' u (P ++ rest)) (ownerShares_nodup P)
    (fun s hs => ownerShares_sub (fun b hb => allBytes_sublist (List.sublist_append_left P rest) hb)
      hs) (fun s : Nat × Ptr => recordId (some s.2) == some r)
  omega

theorem shareCount_eq (l : List H) (c : Nat) :
    shareCount D' u l c =
      ((l.filterMap namedOf).filter fun b => b.kind.count?.map (·.id) == some c).length +
        ((innerBytes D' u l).filter fun e => e.2.kind.count?.map (·.id) == some c).length := by
  unfold shareCount
  rw [allBytes_eq, List.filter_append, List.length_append, List.filter_map, List.length_map]
  rfl

theorem shareCount_lz (hreps : ∀ y ∈ P, repH D' u y = true) (c : Nat) :
    shareCount D' u (P ++ (extraTokens D' u P all ++ extraCopies D' u P all)) c =
      shareCount D' u P c +
        ((copyBytes D' u P all).filter fun b => b.kind.count?.map (·.id) == some c).length := by
  have e1 := shareCount_eq (D' := D') (u := u) P c
  unfold shareCount at e1 ⊢
  rw [allBytes_lz hreps, List.filter_append, List.filter_append, List.length_append,
    List.length_append, List.filter_map, List.length_map]
  rw [e1]
  have : ((innerBytes D' u P).filter ((fun b : Bytes => b.kind.count?.map (·.id) == some c) ∘
      (·.2))).length = ((innerBytes D' u P).filter fun e => e.2.kind.count?.map (·.id) ==
      some c).length := rfl
  omega

theorem copyBytes_count {c : Nat} (hc : c ∈ shareCells D' u P) :
    ((copyBytes D' u P all).filter fun b => b.kind.count?.map (·.id) == some c).length =
      shareCount D' u all c - shareCount D' u P c := by
  rw [← List.countP_eq_length_filter]
  unfold copyBytes
  rw [countP_flatMap_single (L := shareCells D' u P) (key := id) (k := c) (x0 := c)
    (shareCells_nodup P) hc (fun q _ h => h)]
  · cases hs : shareOf D' u P c with
    | none =>
      unfold shareCells at hc
      rw [mem_dedup] at hc
      obtain ⟨b, hb, hbc⟩ := List.mem_filterMap.mp hc
      unfold shareOf at hs
      have := List.find?_eq_none.mp hs b hb
      simp [hbc] at this
    | some b =>
      simp only
      rw [List.countP_replicate, (shareOf_spec hs).2]
      simp
  · intro q _ hq
    cases hs : shareOf D' u P q with
    | none => rfl
    | some b =>
      simp only
      rw [List.countP_replicate, (shareOf_spec hs).2]
      simp only [id] at hq
      simp [hq]

theorem shareCount_le_append {rest : List H} (c : Nat) :
    shareCount D' u P c ≤ shareCount D' u (P ++ rest) c := by
  rw [shareCount_eq, shareCount_eq]
  have h1 : ((P.filterMap namedOf).filter fun b => b.kind.count?.map (·.id) == some c).length ≤
      (((P ++ rest).filterMap namedOf).filter fun b =>
        b.kind.count?.map (·.id) == some c).length := by
    rw [List.filterMap_append, List.filter_append, List.length_append]; omega
  have h2 := length_filter_le_of_nodup_sub (A := innerBytes D' u P)
    (B := innerBytes D' u (P ++ rest)) (innerBytes_nodup P) (fun e he => by
      rw [innerBytes_eq, mem_dedup] at he ⊢
      exact ((List.sublist_append_left P rest).filterMap _).subset he)
    (fun e : Nat × Bytes => e.2.kind.count?.map (·.id) == some c)
  omega

end Lz


/-! ## Inv of the localized list: Rep and the counts -/

section InvLz

variable {D' : Decoders} {u : World}

/-- `countsOk` at a record of the handles: its count is its tokens. -/
theorem countAt_of_records {l : List H} (hco : countsOk D' u l = true) {r : Nat} {rec : RecordV}
    (hm : (r, rec) ∈ records D' u l) : countAt u rec.refs = some (tokens D' u l r) := by
  unfold records at hm
  rw [mem_dedup] at hm
  obtain ⟨word, hw, hr⟩ := List.mem_filterMap.mp hm
  unfold countsOk at hco
  rw [List.all_eq_true] at hco
  have h1 := hco word hw
  obtain ⟨⟨b, s, rfl⟩, -, -⟩ := recordAt_spec hr
  simp only [recordId, hr, beq_iff_eq] at h1
  exact h1

/-- `sharesOk` at a `Bytes` of the handles: its count is the `Bytes` on it. -/
theorem countAt_of_bytes {l : List H} (hsh : sharesOk D' u l = true) {b : Bytes}
    (hb : b ∈ allBytes D' u l) {c : Atomic Usize} (hc : b.kind.count? = some c) :
    countAt u c = some (shareCount D' u l c.id) := by
  unfold sharesOk at hsh
  rw [List.all_eq_true] at hsh
  have h1 := hsh b hb
  rw [hc] at h1
  simp only [beq_iff_eq] at h1
  exact h1

variable {P rest : List H}

theorem allBytes_head {b : Bytes} (hb : b ∈ allBytes D' u P) : b ∈ allBytes D' u (P ++ rest) :=
  allBytes_sublist (List.sublist_append_left P rest) hb

theorem records_head {q : Nat × RecordV} (hq : q ∈ records D' u P) :
    q ∈ records D' u (P ++ rest) :=
  records_sub (fun _ hm => ((List.sublist_append_left P rest).filterMap _).subset hm)
    (fun _ hb => allBytes_head hb) hq

theorem ownerShares_head {s : Nat × Ptr} (hs : s ∈ ownerShares D' u P) :
    s ∈ ownerShares D' u (P ++ rest) :=
  ownerShares_sub (fun _ hb => allBytes_head hb) hs

theorem repH_lz (hreps : ∀ y ∈ P ++ rest, repH D' u y = true) :
    ∀ y ∈ P ++ (extraTokens D' u P (P ++ rest) ++ extraCopies D' u P (P ++ rest)),
      repH D' u y = true := by
  have hP : ∀ y ∈ P, repH D' u y = true := fun y hy => hreps y (List.mem_append_left _ hy)
  intro y hy
  rcases List.mem_append.mp hy with hy | hy
  · exact hP y hy
  rcases List.mem_append.mp hy with hy | hy
  · obtain ⟨w0, hw0, rfl⟩ := List.mem_map.mp hy
    obtain ⟨r, rec, hm, rfl⟩ := mem_tokenWords hw0
    obtain ⟨h1, h2⟩ := record_ok hP hm
    simp only [repH, recordAt_recWord hm, h1, h2, Bool.and_self]
  · obtain ⟨b, hb, rfl⟩ := List.mem_map.mp hy
    exact repBytes_of_mem hP (mem_copyBytes hb).1

theorem countsOk_lz (hinv : Inv D' u (P ++ rest) = true) :
    countsOk D' u (P ++ (extraTokens D' u P (P ++ rest) ++ extraCopies D' u P (P ++ rest))) =
      true := by
  obtain ⟨hreps, hco, -, -, -⟩ := inv_parts hinv
  have hP : ∀ y ∈ P, repH D' u y = true := fun y hy => hreps y (List.mem_append_left _ hy)
  unfold countsOk
  rw [List.all_eq_true]
  intro word hm
  have hrec : ∀ r, recordId (some word) = some r →
      ∃ rec, recordAt D' u word = some (r, rec) ∧ (r, rec) ∈ records D' u P := by
    intro r hid
    rcases List.mem_append.mp hm with hm | hm
    · rw [List.filterMap_append, List.mem_append] at hm
      rcases hm with hm | hm
      · have hm' : word ∈ (P ++ rest).filterMap (wordOf u) ++
            (ownerShares D' u (P ++ rest)).map (·.2) :=
          List.mem_append_left _ (((List.sublist_append_left P rest).filterMap _).subset hm)
        obtain ⟨⟨r', rec⟩, hq⟩ := recordAt_of_countsOk hco hm' hid
        obtain ⟨⟨b, s, hw⟩, -, -⟩ := recordAt_spec hq
        have : r' = r := by rw [hw] at hid; simpa [recordId] using hid
        subst this
        exact ⟨rec, hq, mem_records (List.mem_append_left _ hm) hq⟩
      · rw [List.filterMap_append, List.mem_append] at hm
        rcases hm with hm | hm
        · obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hm
          obtain ⟨w0, hw0, rfl⟩ := List.mem_map.mp hy
          simp only [wordOf, Option.some.injEq] at hyw
          subst hyw
          obtain ⟨r', rec, hm', rfl⟩ := mem_tokenWords hw0
          rw [recordId_recWord hm'] at hid
          cases hid
          exact ⟨rec, recordAt_recWord hm', hm'⟩
        · obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hm
          obtain ⟨b, -, rfl⟩ := List.mem_map.mp hy
          simp [wordOf] at hyw
    · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hm
      have hs' := (mem_ownerShares_lz hP).mp hs
      have hm' : s.2 ∈ (P ++ rest).filterMap (wordOf u) ++
          (ownerShares D' u (P ++ rest)).map (·.2) :=
        List.mem_append_right _ (List.mem_map_of_mem (ownerShares_head hs'))
      obtain ⟨⟨r', rec⟩, hq⟩ := recordAt_of_countsOk hco hm' hid
      obtain ⟨⟨b, s0, hw⟩, -, -⟩ := recordAt_spec hq
      have : r' = r := by rw [hw] at hid; simpa [recordId] using hid
      subst this
      exact ⟨rec, hq, mem_records (List.mem_append_right _ (List.mem_map_of_mem hs')) hq⟩
  cases hid : recordId (some word) with
  | none => rfl
  | some r =>
    obtain ⟨rec, hq, hm'⟩ := hrec r hid
    simp only [hq, beq_iff_eq]
    rw [tokens_lz hP, tokenWords_count hm', countAt_of_records hco (records_head hm')]
    have := tokens_le_append (D' := D') (u := u) (P := P) (rest := rest) r
    congr 1
    omega

theorem sharesOk_lz (hinv : Inv D' u (P ++ rest) = true) :
    sharesOk D' u (P ++ (extraTokens D' u P (P ++ rest) ++ extraCopies D' u P (P ++ rest))) =
      true := by
  obtain ⟨hreps, -, hsh, -, -⟩ := inv_parts hinv
  have hP : ∀ y ∈ P, repH D' u y = true := fun y hy => hreps y (List.mem_append_left _ hy)
  unfold sharesOk
  rw [List.all_eq_true]
  intro b hb
  split
  · rename_i c hc
    simp only [beq_iff_eq]
    have hbP := (mem_allBytes_lz hP).mp hb
    have hcs : c.id ∈ shareCells D' u P := by
      unfold shareCells; rw [mem_dedup]; exact List.mem_filterMap.mpr ⟨b, hbP, by rw [hc]; rfl⟩
    have h1 := countAt_of_bytes hsh (allBytes_head hbP) hc
    have h2 := shareCount_lz (all := P ++ rest) hP c.id
    have h3 := copyBytes_count (all := P ++ rest) hcs
    have h4 := shareCount_le_append (D' := D') (u := u) (P := P) (rest := rest) c.id
    unfold shareCount at h1 h2 h3 h4
    rw [h1, h2, h3]
    congr 1
    omega
  · rfl

end InvLz


/-! ## Inv of the localized list: disjoint and Separate -/

section SepLz

variable {D' : Decoders} {u : World}

/-- A handle that is not an owned cell, an `Arc` reference or a `Weak`. -/
def plain : H → Bool
  | .own _ => false
  | .arc _ => false
  | .weak _ => false
  | _ => true

theorem pairwise_of_all {α : Type} {R : α → α → Prop} :
    ∀ {l : List α}, (∀ x ∈ l, ∀ y ∈ l, R x y) → l.Pairwise R
  | [], _ => List.Pairwise.nil
  | a :: _, h => List.pairwise_cons.mpr ⟨fun y hy => h a (List.mem_cons_self ..) y
      (List.mem_cons_of_mem _ hy), pairwise_of_all fun x hx y hy =>
        h x (List.mem_cons_of_mem _ hx) y (List.mem_cons_of_mem _ hy)⟩

theorem disRel_none {x y : H} (h : soleAlloc u x = none) : DisRel D' u x y :=
  fun a ha => by rw [h] at ha; cases ha

/-- A copy of a `Bytes` reaches only views that its holder reaches. -/
theorem viewAllocs_bytes_sub {z : H} {b : Bytes} (hb : b ∈ allBytes D' u [z]) {a : Nat}
    (ha : a ∈ viewAllocs D' u (.bytes b)) : a ∈ viewAllocs D' u z := by
  unfold viewAllocs at ha
  rcases List.mem_append.mp ha with ha | ha
  · obtain ⟨ptr, len, kind⟩ := b
    cases ptr with
    | addr _ => simp [viewAlloc] at ha
    | into a' _ _ _ =>
      simp only [viewAlloc, Option.toList_some, List.mem_singleton] at ha
      subst ha
      exact mem_viewAllocs_bytes hb rfl
  · have hi : innerOf D' u (.bytes b) = none := rfl
    have e : allBytes D' u [.bytes b] = [b] := by
      rw [allBytes_eq, innerBytes_eq]
      simp [namedOf, hi, dedup]
    rw [e, List.flatMap_singleton] at ha
    unfold viewAllocs
    exact List.mem_append_right _ (List.mem_flatMap.mpr ⟨b, hb, ha⟩)

/-- A `Bytes` of valid handles is one of a single handle that owns no block alone. -/
theorem allBytes_holder {l : List H} (hreps : ∀ y ∈ l, repH D' u y = true) {b : Bytes}
    (hb : b ∈ allBytes D' u l) : ∃ z ∈ l, b ∈ allBytes D' u [z] ∧ soleAlloc u z = none := by
  rw [allBytes_eq] at hb
  rcases List.mem_append.mp hb with hb | hb
  · obtain ⟨y, hy, hyb⟩ := List.mem_filterMap.mp hb
    cases y with
    | bytes b' =>
      simp only [namedOf, Option.some.injEq] at hyb
      subst hyb
      exact ⟨.bytes b', hy, mem_allBytes_named (List.mem_singleton_self _), rfl⟩
    | _ => simp [namedOf] at hyb
  · obtain ⟨⟨r, b'⟩, hm, rfl⟩ := List.mem_map.mp hb
    rw [innerBytes_eq, mem_dedup] at hm
    obtain ⟨z, hz, hzb⟩ := List.mem_filterMap.mp hm
    unfold innerOf at hzb
    cases hw : wordOf u z with
    | none => rw [hw] at hzb; simp at hzb
    | some word =>
      rw [hw] at hzb
      simp only [Option.bind_some] at hzb
      cases hr : recordAt D' u word with
      | none => rw [hr] at hzb; simp at hzb
      | some q =>
        rw [hr] at hzb
        obtain ⟨r0, refs, st⟩ := q
        cases st with
        | native _ _ => simp at hzb
        | external b0 =>
          simp only [Option.some.injEq, Prod.mk.injEq] at hzb
          obtain ⟨rfl, rfl⟩ := hzb
          have hbind : (wordOf u z).bind (recordAt D' u) = some (r0, ⟨refs, .external b0⟩) := by
            rw [hw]; exact hr
          refine ⟨z, hz, mem_allBytes_inner (List.mem_singleton_self _) hbind, ?_⟩
          obtain ⟨⟨b1, s1, rfl⟩, -, -⟩ := recordAt_spec hr
          refine soleAlloc_record hw ?_
          intro p n cap wd he
          subst he
          have h := hreps _ hz
          simp only [wordOf, Option.some.injEq] at hw
          subst hw
          simp only [repH] at h
          unfold repMut at h
          simp only [hr] at h
          simp at h

theorem disjoint_lz {P rest : List H} (hinv : Inv D' u (P ++ rest) = true) :
    disjoint D' u (P ++ (extraTokens D' u P (P ++ rest) ++ extraCopies D' u P (P ++ rest))) =
      true := by
  obtain ⟨hreps, -, -, hdis, -⟩ := inv_parts hinv
  have hP : ∀ y ∈ P, repH D' u y = true := fun y hy => hreps y (List.mem_append_left _ hy)
  have hpw := (disjoint_pairwise.mp hdis).sublist (List.sublist_append_left P rest)
  have hsym : ∀ {x y : H}, (DisRel D' u x y ∧ DisRel D' u y x) →
      (DisRel D' u y x ∧ DisRel D' u x y) := fun h => ⟨h.2, h.1⟩
  have hX : ∀ y ∈ extraTokens D' u P (P ++ rest) ++ extraCopies D' u P (P ++ rest),
      soleAlloc u y = none := by
    intro y hy
    rcases List.mem_append.mp hy with hy | hy
    · obtain ⟨w0, -, rfl⟩ := List.mem_map.mp hy; rfl
    · obtain ⟨b, -, rfl⟩ := List.mem_map.mp hy; rfl
  -- a view an extra reaches is reached by a handle of P that owns no block alone
  have hreach : ∀ y ∈ extraTokens D' u P (P ++ rest) ++ extraCopies D' u P (P ++ rest),
      ∀ a ∈ viewAllocs D' u y, ∃ z ∈ P, soleAlloc u z = none ∧ a ∈ viewAllocs D' u z := by
    intro y hy a ha
    rcases List.mem_append.mp hy with hy | hy
    · obtain ⟨w0, hw0, rfl⟩ := List.mem_map.mp hy
      obtain ⟨r, rec, hm, rfl⟩ := mem_tokenWords hw0
      have hr := recordAt_recWord hm
      obtain ⟨refs, st⟩ := rec
      cases st with
      | native base lay =>
        exfalso
        have e : allBytes D' u [.token (recWord D' u r)] = [] := by
          rw [allBytes_eq, innerBytes_eq]
          simp [namedOf, innerOf, wordOf, hr, dedup]
        unfold viewAllocs at ha
        rw [e] at ha
        simp [viewAlloc] at ha
      | external b0 =>
        obtain ⟨z, hz, word, hzw, hzr⟩ := external_named hP hm
        rw [recWord_eq hzr] at ha
        have hzb : ∀ b, z ≠ .bytes b := fun b he => by rw [he] at hzw; simp [wordOf] at hzw
        obtain ⟨z', hz', -, hsz⟩ := allBytes_holder hP (mem_allBytes_inner hz
          (by rw [hzw]; exact hzr : (wordOf u z).bind (recordAt D' u) = _))
        refine ⟨z, hz, ?_, viewAllocs_token hzw hzb ha⟩
        obtain ⟨⟨b1, s1, rfl⟩, -, -⟩ := recordAt_spec hzr
        refine soleAlloc_record hzw ?_
        intro p n cap wd he
        subst he
        have h := hP _ hz
        simp only [wordOf, Option.some.injEq] at hzw
        subst hzw
        simp only [repH] at h
        unfold repMut at h
        simp only [hzr] at h
        simp at h
    · obtain ⟨b, hb, rfl⟩ := List.mem_map.mp hy
      obtain ⟨z, hz, hbz, hsz⟩ := allBytes_holder hP (mem_copyBytes hb).1
      exact ⟨z, hz, hsz, viewAllocs_bytes_sub hbz ha⟩
  apply disjoint_pairwise.mpr
  rw [List.pairwise_append]
  refine ⟨hpw, pairwise_of_all fun x hx y hy => ?_, fun x hx y hy => ?_⟩
  · exact ⟨disRel_none (hX x hx), disRel_none (hX y hy)⟩
  · refine ⟨fun a ha hay => ?_, disRel_none (hX y hy)⟩
    obtain ⟨z, hz, hsz, haz⟩ := hreach y hy a hay
    have hxz : x ≠ z := fun he => by rw [he, hsz] at ha; cases ha
    exact (pairwise_mem hsym hpw hx hz hxz).1 a ha haz


theorem alloc_not_ptr {c : Nat} {x : Alloc} (ha : allocOf u c = some x) :
    cellAs (T := Ptr) u c = none := by
  unfold allocOf cellAs at *
  cases hc : u.cells[c]? with
  | none => rfl
  | some s =>
    rw [hc] at ha
    simp only [Option.bind_some] at ha ⊢
    exact ptr_dec_none_of_alloc ha

theorem alloc_not_usize {c : Nat} {x : Alloc} (ha : allocOf u c = some x) :
    cellAs (T := Usize) u c = none := by
  unfold allocOf cellAs at *
  cases hc : u.cells[c]? with
  | none => rfl
  | some s =>
    rw [hc] at ha
    simp only [Option.bind_some] at ha ⊢
    exact usize_dec_none_of_alloc ha

/-- Every count cell of valid handles holds a count. -/
theorem countCell_usize {l : List H} (hco : countsOk D' u l = true)
    (hsh : sharesOk D' u l = true) {k : Nat × (Nat ⊕ Kind)} (hk : k ∈ countCells D' u l) :
    ∃ n, cellAs (T := Usize) u k.1 = some n := by
  unfold countCells at hk
  rcases List.mem_append.mp hk with hk | hk
  · obtain ⟨⟨r, rec⟩, hm, rfl⟩ := List.mem_map.mp hk
    have h := countAt_of_records hco hm
    unfold countAt at h
    cases hc : cellAs (T := Usize) u rec.refs.id with
    | none => rw [hc] at h; cases h
    | some n => exact ⟨n, rfl⟩
  · obtain ⟨b, hb, hbk⟩ := List.mem_filterMap.mp hk
    cases hc : b.kind.count? with
    | none => rw [hc] at hbk; cases hbk
    | some c =>
      rw [hc] at hbk
      simp only [Option.map_some, Option.some.injEq] at hbk
      subst hbk
      have h := countAt_of_bytes hsh hb hc
      unfold countAt at h
      cases hc' : cellAs (T := Usize) u c.id with
      | none => rw [hc'] at h; cases h
      | some n => exact ⟨n, rfl⟩

theorem sepOwned_plain {l : List H} (h : ∀ y ∈ l, plain y = true) : sepOwned l = [] := by
  apply List.filterMap_eq_nil_iff.mpr
  intro z hz
  have := h z hz
  cases z <;> first | rfl | cases this

theorem arcCells_plain {l : List H} (h : ∀ y ∈ l, plain y = true) : arcCells l = [] := by
  apply List.filterMap_eq_nil_iff.mpr
  intro z hz
  have := h z hz
  cases z <;> first | rfl | cases this

theorem extras_plain {P all : List H} :
    ∀ y ∈ extraTokens D' u P all ++ extraCopies D' u P all, plain y = true := by
  intro y hy
  rcases List.mem_append.mp hy with hy | hy
  · obtain ⟨w0, -, rfl⟩ := List.mem_map.mp hy; rfl
  · obtain ⟨b, -, rfl⟩ := List.mem_map.mp hy; rfl

theorem separate_lz {P rest : List H} (hinv : Inv D' u (P ++ rest) = true)
    (hplain : ∀ y ∈ P, plain y = true) :
    Separate D' u (P ++ (extraTokens D' u P (P ++ rest) ++ extraCopies D' u P (P ++ rest))) =
      true := by
  obtain ⟨hreps, hco, hsh, -, hsep⟩ := inv_parts hinv
  have hP : ∀ y ∈ P, repH D' u y = true := fun y hy => hreps y (List.mem_append_left _ hy)
  have hbig : (P ++ rest.filter plain).Sublist (P ++ rest) :=
    (List.Sublist.refl P).append List.filter_sublist
  have hPbig : P.Sublist (P ++ rest.filter plain) := List.sublist_append_left _ _
  have hsb := separate_sublist hbig hsep
  have hbigplain : ∀ y ∈ P ++ rest.filter plain, plain y = true := by
    intro y hy
    rcases List.mem_append.mp hy with hy | hy
    · exact hplain y hy
    · exact (List.mem_filter.mp hy).2
  have hl' : ∀ y ∈ P ++ (extraTokens D' u P (P ++ rest) ++ extraCopies D' u P (P ++ rest)),
      plain y = true := by
    intro y hy
    rcases List.mem_append.mp hy with hy | hy
    · exact hplain y hy
    · exact extras_plain y hy
  -- the parts of Separate of the big list
  have hsb' := hsb
  rw [separate_eq] at hsb'
  obtain ⟨h15, -⟩ := (Bool.and_eq_true _ _).mp hsb'
  obtain ⟨h14, -⟩ := (Bool.and_eq_true _ _).mp h15
  obtain ⟨h13, -⟩ := (Bool.and_eq_true _ _).mp h14
  obtain ⟨h12, h3⟩ := (Bool.and_eq_true _ _).mp h13
  obtain ⟨h1, -⟩ := (Bool.and_eq_true _ _).mp h12
  have hat := allDistinct_nodup h3
  unfold sepAtomics at hat
  have hown_nd : (ownerCells (P ++ rest.filter plain)).Nodup :=
    (hat.sublist (List.sublist_append_left _ _)).sublist (List.sublist_append_left _ _)
  -- the localized list reads as P does
  have hab : ∀ b ∈ allBytes D' u (P ++ (extraTokens D' u P (P ++ rest) ++
      extraCopies D' u P (P ++ rest))), b ∈ allBytes D' u (P ++ rest.filter plain) :=
    fun b hb => allBytes_sublist hPbig ((mem_allBytes_lz hP).mp hb)
  have hwP : ∀ word ∈ P.filterMap (wordOf u),
      word ∈ (P ++ rest.filter plain).filterMap (wordOf u) :=
    fun word hm => (hPbig.filterMap _).subset hm
  have habP : ∀ b ∈ allBytes D' u P, b ∈ allBytes D' u (P ++ rest.filter plain) :=
    fun b hb => allBytes_sublist hPbig hb
  have hrec : ∀ e ∈ records D' u (P ++ (extraTokens D' u P (P ++ rest) ++
      extraCopies D' u P (P ++ rest))), e ∈ records D' u (P ++ rest.filter plain) :=
    fun e he => records_sub hwP habP ((mem_records_lz hP).mp he)
  have hX : ∀ y ∈ extraTokens D' u P (P ++ rest) ++ extraCopies D' u P (P ++ rest),
      (∃ w0, y = .token w0) ∨ (∃ b ∈ copyBytes D' u P (P ++ rest), y = .bytes b) := by
    intro y hy
    rcases List.mem_append.mp hy with hy | hy
    · obtain ⟨w0, -, rfl⟩ := List.mem_map.mp hy; exact .inl ⟨w0, rfl⟩
    · obtain ⟨b, hb, rfl⟩ := List.mem_map.mp hy; exact .inr ⟨b, hb, rfl⟩
  have hdescX : (extraTokens D' u P (P ++ rest) ++ extraCopies D' u P (P ++ rest)).filterMap
      (descBlock u) = [] := by
    apply List.filterMap_eq_nil_iff.mpr
    intro y hy
    rcases hX y hy with ⟨w0, rfl⟩ | ⟨b, -, rfl⟩
    · simp [descBlock, viewAlloc]
    · simp [descBlock, wordOf, isDesc]
  have hownX : ownerCells (extraTokens D' u P (P ++ rest) ++ extraCopies D' u P (P ++ rest)) =
      [] := by
    apply List.filterMap_eq_nil_iff.mpr
    intro y hy
    rcases hX y hy with ⟨w0, rfl⟩ | ⟨b, -, rfl⟩ <;> rfl
  have hown : ownerCells (P ++ (extraTokens D' u P (P ++ rest) ++
      extraCopies D' u P (P ++ rest))) = ownerCells P := by
    unfold ownerCells at hownX ⊢
    rw [List.filterMap_append, hownX, List.append_nil]
  obtain ⟨hbn, hbl⟩ := blocks_sub (D' := D') (v := u) (v' := u) (l := P ++ rest.filter plain)
    (l' := P ++ (extraTokens D' u P (P ++ rest) ++ extraCopies D' u P (P ++ rest)))
    (by rw [List.filterMap_append, hdescX, List.append_nil]; exact hPbig.filterMap _)
    (fun e he => ownerViews_sub hab he) hrec hab (allDistinct_nodup h1)
  refine separate_of_sub hsb hbn hbl ?_ ?_ ?_ ?_ hrec ?_ ?_ ?_
  · intro k hk
    exact countCells_sub hwP habP ((mem_countCells_lz hP).mp hk)
  · rw [hown]; exact hown_nd.sublist (by unfold ownerCells; exact hPbig.filterMap _)
  · intro c hc; rw [hown] at hc; unfold ownerCells at hc ⊢; exact (hPbig.filterMap _).subset hc
  · intro c hc
    rw [arcCells_plain hl'] at hc
    cases hc
  · intro c hc
    obtain ⟨y, hy, hyc⟩ := List.mem_filterMap.mp hc
    rcases List.mem_append.mp hy with hy | hy
    · left
      unfold sepAllocs
      exact List.mem_append_left _ (List.mem_append_right _
        (List.mem_filterMap.mpr ⟨y, hPbig.subset hy, hyc⟩))
    · right
      rcases hX y hy with ⟨w0, rfl⟩ | ⟨b, hb, rfl⟩
      · simp [viewAlloc] at hyc
      · -- the view of a copy is an allocation, so no owner or count cell
        have hrb := repBytes_of_mem hP (mem_copyBytes hb).1
        obtain ⟨ptr, len, kind⟩ := b
        cases ptr with
        | addr _ => simp [viewAlloc] at hyc
        | into a' b' s' o' =>
          simp only [viewAlloc, Option.some.injEq] at hyc
          subst hyc
          have hprov : provOk u (.into a' b' s' o') = true := by
            unfold repBytes at hrb
            simp only [Bool.and_eq_true] at hrb
            exact hrb.1
          simp only [provOk] at hprov
          obtain ⟨x, hx⟩ : ∃ x, allocOf u a' = some x := by
            cases hx : allocOf u a' with
            | none => rw [hx] at hprov; cases hprov
            | some x => exact ⟨x, rfl⟩
          refine ⟨?_, by rw [sepOwned_plain hbigplain]; exact List.not_mem_nil⟩
          intro hm
          unfold sepAtomics at hm
          rcases List.mem_append.mp hm with hm | hm
          · rcases List.mem_append.mp hm with hm | hm
            · obtain ⟨z, hz, hzc⟩ := List.mem_filterMap.mp hm
              cases z with
              | buf p n cc =>
                simp only [Option.some.injEq] at hzc
                have hr := hreps _ (hbig.subset hz)
                simp only [repH] at hr
                rw [hzc, alloc_not_ptr hx] at hr
                cases hr
              | _ => simp at hzc
            · rw [mem_dedup] at hm
              obtain ⟨k, hk, hkc⟩ := List.mem_map.mp hm
              have hk' := countCells_sub (fun word hm => (hbig.filterMap _).subset hm)
                (fun b hb => allBytes_sublist hbig hb) hk
              obtain ⟨n, hn⟩ := countCell_usize hco hsh hk'
              rw [hkc, alloc_not_usize hx] at hn
              cases hn
          · rw [arcCells_plain hbigplain] at hm
            cases hm
  · rw [sepOwned_plain hl']; exact List.nodup_nil
  · intro c hc
    rw [sepOwned_plain hl'] at hc
    cases hc

/-- (L2, Inv) `Inv` of plain handles `P` among others, with the further tokens and copies:
`Inv` of `P ++ rest` gives `Inv` of `P` with one token per further reference to a record of
`P` and one copy of a `Bytes` of `P` per further `Bytes` on its count. -/
theorem inv_localize {P rest : List H} (hinv : Inv D' u (P ++ rest) = true)
    (hplain : ∀ y ∈ P, plain y = true) :
    Inv D' u (P ++ (extraTokens D' u P (P ++ rest) ++ extraCopies D' u P (P ++ rest))) =
      true := by
  obtain ⟨hreps, -, -, -, -⟩ := inv_parts hinv
  unfold Rep.Inv
  simp only [Bool.and_eq_true, List.all_eq_true]
  exact ⟨⟨⟨⟨repH_lz hreps, countsOk_lz hinv⟩, sharesOk_lz hinv⟩, disjoint_lz hinv⟩,
    separate_lz hinv hplain⟩

end SepLz


/-! ## The references past the limit that a localized ghost keeps -/

section Over

variable {D' : Decoders}

theorem allBytes_subset {v : World} {l l' : List H} (h : ∀ y ∈ l', y ∈ l) {b : Bytes}
    (hb : b ∈ allBytes D' v l') : b ∈ allBytes D' v l := by
  rw [allBytes_eq] at hb ⊢
  rcases List.mem_append.mp hb with hb | hb
  · obtain ⟨y, hy, hyb⟩ := List.mem_filterMap.mp hb
    exact List.mem_append_left _ (List.mem_filterMap.mpr ⟨y, h y hy, hyb⟩)
  · obtain ⟨e, he, rfl⟩ := List.mem_map.mp hb
    rw [innerBytes_eq, mem_dedup] at he
    obtain ⟨y, hy, hye⟩ := List.mem_filterMap.mp he
    refine List.mem_append_right _ (List.mem_map.mpr ⟨e, ?_, rfl⟩)
    rw [innerBytes_eq, mem_dedup]
    exact List.mem_filterMap.mpr ⟨y, h y hy, hye⟩

theorem countCells_subset {v : World} {l l' : List H} (h : ∀ y ∈ l', y ∈ l)
    {k : Nat × (Nat ⊕ Kind)} (hk : k ∈ countCells D' v l') : k ∈ countCells D' v l :=
  countCells_sub (fun word hm => by
      obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hm
      exact List.mem_filterMap.mpr ⟨y, h y hy, hyw⟩)
    (fun _ hb => allBytes_subset h hb) hk

/-- The cells of a record of valid handles lie in the footprint of one of them. -/
theorem recordFoot_records {u : World} {P : List H} (hreps : ∀ y ∈ P, repH D' u y = true)
    {r : Nat} {rec : RecordV} (hm : (r, rec) ∈ records D' u P) :
    ∃ y ∈ P, ∀ c ∈ recordFoot D' u r, c ∈ footH D' u y := by
  have hm' := hm
  unfold records at hm'
  rw [mem_dedup] at hm'
  obtain ⟨word, hw, hr⟩ := List.mem_filterMap.mp hm'
  rcases List.mem_append.mp hw with hw | hw
  · obtain ⟨y, hy, hyw⟩ := List.mem_filterMap.mp hw
    exact ⟨y, hy, fun c hc => recordFoot_in_foot hyw hr hc⟩
  · obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hw
    obtain ⟨⟨base, lay, hst⟩, -, -⟩ := share_native hreps hs hr
    obtain ⟨y, hy, hsub⟩ := shareCells_in_foot hs hr
    refine ⟨y, hy, fun c hc => hsub c ?_⟩
    obtain ⟨-, hro, -⟩ := recordAt_spec hr
    unfold recordFoot at hc
    rw [hro] at hc
    obtain ⟨refs, st⟩ := rec
    simp only at hst
    subst hst
    simpa using hc

theorem bytesCells_tail {v : World} {b b' : Bytes} (hk : b'.kind = b.kind) {c : Nat}
    (hc : c ∈ bytesCells D' v b') (hnot : c ∉ (allocId b'.ptr).toList) :
    c ∈ bytesCells D' v b := by
  unfold bytesCells at hc ⊢
  rcases List.mem_append.mp hc with h | h
  · exact absurd h hnot
  · rw [hk] at h; exact List.mem_append_right _ h

/-- The view of a `Bytes` that `viewKept` accepts lies in the cells its count keeps. -/
theorem viewKept_cells {v : World} {b b0 : Bytes} (hv : viewKept D' b = true)
    (hk : b.kind = b0.kind) {a : Nat} (ha : allocId b.ptr = some a) : a ∈ bytesCells D' v b0 := by
  unfold viewKept at hv
  unfold bytesCells
  apply List.mem_append_right
  rw [hk] at hv
  cases hk0 : b0.kind with
  | static => rw [hk0] at hv; cases hv
  | heap base lay cnt =>
    rw [hk0] at hv
    simp only [beq_iff_eq] at hv
    rw [ha] at hv
    simp [← hv]
  | owner tag val cnt =>
    rw [hk0] at hv
    rw [ha] at hv
    simp only [Option.all_some] at hv
    cases ho : D'.owner tag val with
    | none => rw [ho] at hv; cases hv
    | some o =>
      rw [ho] at hv
      simp only [Option.any_some, beq_iff_eq] at hv
      simp [ho, hv]

/-- The owner record of a valid `Bytes` is one of its cells. -/
theorem ownerRecord_mem_bytesCells {v : World} {b : Bytes} (h : repBytes D' v b = true) {r : Nat}
    (hr : ownerRecord D' b = some r) : r ∈ bytesCells D' v b := by
  have hs := repBytes_ownerRec h r (by rw [ownerRec_eq, hr]; simp)
  cases hro : recordOf D' v r with
  | none => rw [hro] at hs; cases hs
  | some rec =>
    have hrc := (recordCells_self hro).1
    obtain ⟨ptr, len, kind⟩ := b
    cases kind with
    | static => simp [ownerRecord] at hr
    | heap base l c => simp [ownerRecord] at hr
    | owner tag val c =>
      unfold ownerRecord at hr
      dsimp only at hr
      cases ho : D'.owner tag val with
      | none => rw [ho] at hr; cases hr
      | some o =>
        rw [ho, Option.bind_some] at hr
        simp [bytesCells, ho, hr, hrc]

/-- The records that a record of valid handles looks up are its cells. -/
theorem recordLooks_foot {v : World} {P : List H} (hreps : ∀ y ∈ P, repH D' v y = true)
    {r : Nat} {rec : RecordV} (hm : (r, rec) ∈ records D' v P) :
    ∀ r' ∈ recordLooks D' v r, r' ∈ recordFoot D' v r := by
  have hro := (recordAt_spec (recordAt_recWord hm)).2.1
  have hst := (record_ok hreps hm).2
  intro r' hr'
  unfold recordLooks at hr'
  rw [hro] at hr'
  rcases List.mem_cons.mp hr' with rfl | hr'
  · exact recordFoot_cells (recordCells_self hro).1
  · obtain ⟨refs, st⟩ := rec
    cases st with
    | native base l => cases hr'
    | external b =>
      cases hob : ownerRecord D' b with
      | none => simp [hob] at hr'
      | some r1 =>
        simp [hob] at hr'
        rw [hr']
        exact recordFoot_bytes hro (ownerRecord_mem_bytesCells hst hob)

/-- The records that a valid handle, no owned cell, looks up are cells of its footprint. -/
theorem looksH_footH {v : World} {l : List H} (hinv : Inv D' v l = true) {y : H} (hy : y ∈ l)
    (hown : ∀ c, y ≠ .own c) : ∀ r ∈ looksH D' v y, r ∈ footH D' v y := by
  obtain ⟨hreps, hco, -, -, -⟩ := inv_parts hinv
  have hword : ∀ word, wordOf v y = some word →
      ∀ r ∈ (recordId (some word)).toList.flatMap (recordLooks D' v), r ∈ footH D' v y := by
    intro word hw r hr
    cases hid : recordId (some word) with
    | none => rw [hid] at hr; cases hr
    | some r0 =>
      rw [hid] at hr
      simp only [Option.toList_some, List.flatMap_cons, List.flatMap_nil, List.append_nil] at hr
      have hmw : word ∈ l.filterMap (wordOf v) ++ (ownerShares D' v l).map (·.2) :=
        List.mem_append_left _ (List.mem_filterMap.mpr ⟨y, hy, hw⟩)
      obtain ⟨⟨r1, rec⟩, hq⟩ := recordAt_of_countsOk hco hmw hid
      obtain ⟨⟨b, s, hwd⟩, -, -⟩ := recordAt_spec hq
      subst hwd
      simp only [recordId, Option.some.injEq] at hid
      subst hid
      exact recordFoot_in_foot hw hq (recordLooks_foot hreps (mem_records hmw hq) r hr)
  cases y with
  | buf p n c =>
    intro r hr
    cases hc : cellAs (T := Ptr) v c.id with
    | none => simp [looksH, hc, recordId] at hr
    | some word =>
      simp only [looksH, hc] at hr
      exact hword word hc r hr
  | bufMut p n cap word => exact hword word rfl
  | token word => exact hword word rfl
  | bytes b =>
    intro r hr
    simp only [looksH] at hr
    cases hob : ownerRecord D' b with
    | none => simp [hob] at hr
    | some r1 =>
      simp [hob] at hr
      rw [hr]
      exact ownerRecord_mem_bytesCells (hreps _ hy) hob
  | own c => exact absurd rfl (hown c)
  | arc c => simp [looksH]
  | weak c => simp [looksH]

theorem looksH_congr {v v' : World} (ha : ∀ a, allocOf v' a = allocOf v a)
    (hp : ∀ c, cellAs (T := Ptr) v' c = cellAs (T := Ptr) v c) (y : H) :
    looksH D' v' y = looksH D' v y := by
  have hl : recordLooks D' v' = recordLooks D' v := funext fun r =>
    recordLooks_congr (recordOf_congr ha r)
  cases y <;> simp only [looksH, hl, hp]

/-- A reference past the limit that lowers a count of the handles `P` reaches only cells of `F`
and looks up only records in `F`, when `F` holds the records and `Bytes` of `P` and what they
look up: the claims keep apart, so it raises the count of a record or a share of `P`, and its
view lies in what that count keeps. -/
theorem over_local {v : World} {g : Ghost} (hap : overApart D' v g = true) {P : List H}
    {F : List Nat} (hcnt : ∀ k ∈ countCells D' v P, k ∈ countCells D' v g.handles)
    (hrec : ∀ r rec, (r, rec) ∈ records D' v P → ∀ c ∈ recordFoot D' v r, c ∈ F)
    (hbytes : ∀ b ∈ allBytes D' v P, ∀ c ∈ bytesCells D' v b, c ∈ F)
    (hlk : ∀ r rec, (r, rec) ∈ records D' v P → ∀ r' ∈ recordLooks D' v r, r' ∈ F)
    (hblk : ∀ b ∈ allBytes D' v P, ∀ r', ownerRecord D' b = some r' → r' ∈ F)
    {e : Nat × H} (he : e ∈ g.over) {k : Nat × (Nat ⊕ Kind)} (hk : k ∈ countCells D' v P)
    (hc : overCell D' v e.2 = some k.1) :
    (∀ c ∈ footH D' v e.2, c ∈ F) ∧ ∀ r ∈ looksH D' v e.2, r ∈ F := by
  obtain ⟨t, hs⟩ := overSort_of_overCell hc
  have hx : (k.1, Claim.count t) ∈ overClaimsOf D' v g.over :=
    mem_overClaimsOf.mpr ⟨e, he, count_mem_overClaims hs⟩
  have ht : t = k.2 := by
    rcases count_mem_heldClaims (hcnt k hk) with hy | hy
    · have := (overApart_iff.mp hap).1 _ hx _ (List.mem_append_left _ hy) rfl
      simp only [Claim.Shares, beq_iff_eq] at this
      exact this
    · exact absurd rfl (overFree_of_own hap hy _ hx)
  subst ht
  have hkept := (overApart_iff.mp hap).2 e he
  obtain ⟨j, y⟩ := e
  unfold countCells at hk
  rcases List.mem_append.mp hk with hk | hk
  · obtain ⟨⟨r, rec⟩, hm, rfl⟩ := List.mem_map.mp hk
    cases y with
    | token word =>
      simp only [overSort] at hs
      cases hq : recordAt D' v word with
      | none => rw [hq] at hs; cases hs
      | some q =>
        obtain ⟨r', rec'⟩ := q
        rw [hq] at hs
        simp only [Option.map_some, Option.some.injEq, Prod.mk.injEq, Sum.inl.injEq] at hs
        obtain ⟨-, rfl⟩ := hs
        obtain ⟨⟨b, s, rfl⟩, -, -⟩ := recordAt_spec hq
        refine ⟨fun c hc => ?_, fun r' hr' => ?_⟩
        · simp only [footH, recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
            List.append_nil] at hc
          exact hrec _ rec hm c hc
        · simp only [looksH, recordId, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
            List.append_nil] at hr'
          exact hlk _ rec hm r' hr'
    | bytes b =>
      simp only [overSort] at hs
      cases hb : b.kind.count? with
      | none => rw [hb] at hs; cases hs
      | some cc => rw [hb] at hs; simp at hs
    | buf _ _ _ => simp [overSort] at hs
    | bufMut _ _ _ _ => simp [overSort] at hs
    | own _ => simp [overSort] at hs
    | arc _ => simp [overSort] at hs
    | weak _ => simp [overSort] at hs
  · obtain ⟨b, hb, hbk⟩ := List.mem_filterMap.mp hk
    cases hcb : b.kind.count? with
    | none => rw [hcb] at hbk; cases hbk
    | some cnt =>
      rw [hcb] at hbk
      simp only [Option.map_some, Option.some.injEq] at hbk
      subst hbk
      cases y with
      | token word =>
        simp only [overSort] at hs
        cases hq : recordAt D' v word with
        | none => rw [hq] at hs; cases hs
        | some q => rw [hq] at hs; simp at hs
      | bytes be =>
        simp only [overSort] at hs
        cases hbe : be.kind.count? with
        | none => rw [hbe] at hs; cases hs
        | some ce =>
          rw [hbe] at hs
          simp only [Option.map_some, Option.some.injEq, Prod.mk.injEq, Sum.inr.injEq] at hs
          obtain ⟨-, hkind⟩ := hs
          have hvk : viewKept D' be = true := by
            simp only [overKept, Bool.and_eq_true] at hkept
            exact hkept.1.1
          refine ⟨fun c hc => ?_, fun r' hr' => ?_⟩
          · simp only [footH] at hc
            by_cases hca : c ∈ (allocId be.ptr).toList
            · cases ha : allocId be.ptr with
              | none => rw [ha] at hca; cases hca
              | some a =>
                rw [ha, Option.toList_some, List.mem_singleton] at hca
                subst hca
                exact hbytes b hb _ (viewKept_cells hvk hkind ha)
            · exact hbytes b hb c (bytesCells_tail hkind hc hca)
          · have hob : ownerRecord D' be = ownerRecord D' b := by
              unfold ownerRecord; rw [hkind]
            simp only [looksH, hob] at hr'
            cases hob' : ownerRecord D' b with
            | none => simp [hob'] at hr'
            | some r1 =>
              simp [hob'] at hr'
              rw [hr']
              exact hblk b hb r1 hob'
      | buf _ _ _ => simp [overSort] at hs
      | bufMut _ _ _ _ => simp [overSort] at hs
      | own _ => simp [overSort] at hs
      | arc _ => simp [overSort] at hs
      | weak _ => simp [overSort] at hs

/-- Dropping references past the limit that lower no count at cell `c` leaves cell `c` of the world
`Inv` reads as it was. -/
theorem cellsLess_filter_at {w0 : World} {over : List (Nat × H)} {p : Nat × H → Bool} {c : Nat}
    (h : ∀ e ∈ over, overCell D' w0 e.2 = some c → p e = true) :
    (cellsLess D' w0 (over.filter p)).cells[c]? = (cellsLess D' w0 over).cells[c]? := by
  unfold cellsLess
  suffices hs : ∀ (l : List (Nat × H)), (∀ e ∈ l, overCell D' w0 e.2 = some c → p e = true) →
      ∀ v v' : World, v'.cells[c]? = v.cells[c]? →
      ((l.filter p).foldl (fun v e => match overCell D' w0 e.2 with
          | some c => lowerCount v c | none => v) v').cells[c]? =
        (l.foldl (fun v e => match overCell D' w0 e.2 with
          | some c => lowerCount v c | none => v) v).cells[c]? from hs over h w0 w0 rfl
  intro l
  induction l with
  | nil => intro _ v v' hv; exact hv
  | cons e es ih =>
    intro hl v v' hv
    have ih' := ih (fun e' he' => hl e' (List.mem_cons_of_mem _ he'))
    by_cases hp : p e = true
    · rw [List.filter_cons_of_pos hp]
      simp only [List.foldl_cons]
      apply ih'
      cases hoc : overCell D' w0 e.2 with
      | none => exact hv
      | some c0 =>
        by_cases hcc : c = c0
        · subst hcc; exact lowerCount_same hv
        · rw [lowerCount_ne hcc, lowerCount_ne hcc]; exact hv
    · rw [List.filter_cons_of_neg hp]
      simp only [List.foldl_cons]
      apply ih'
      cases hoc : overCell D' w0 e.2 with
      | none => exact hv
      | some c0 =>
        have hcc : c ≠ c0 := fun he => hp (hl e (List.mem_cons_self ..) (by rw [hoc, he]))
        rw [lowerCount_ne hcc]; exact hv

end Over


/-! ## The localized ghost -/

section Ghost

/-- A reference past the limit that the localized ghost keeps: it lowers a count, and its
footprint and the records it looks up lie in `F`. -/
def keepPast (w : World) (F : List Nat) (e : Nat × H) : Bool :=
  (overCell D (cellsOf w) e.2).isSome && (footH D w e.2).all (fun c => F.contains c)
    && (looksH D w e.2).all fun c => F.contains c

theorem parts_plain {hs : List Handle} {i : Nat} : ∀ e ∈ entries i hs, plain e.2 = true := by
  intro e he
  obtain ⟨-, h, -, hp⟩ := of_mem_entries he
  obtain ⟨y, hy, he2⟩ := Handle.mem_parts hp
  rw [he2]
  cases y with
  | bufs _ => exact hy.elim
  | muts _ => exact hy.elim
  | _ => rfl

theorem footH_parts {w : World} {hs : List Handle} {i : Nat} :
    ∀ e ∈ entries i hs, ∀ c ∈ footH D w e.2, c ∈ foot w hs := by
  intro e he c hc
  obtain ⟨-, h, hh, hp⟩ := of_mem_entries he
  exact mem_foot.mpr ⟨h, hh, e.2, hp, hc⟩

/-- (L2) A ghost in which task `i` holds `hs` localizes to `hs`: another ghost in which `i` holds
`hs`, with the footprint of every entry, held or past the limit, and every record it looks up in
`foot w hs`. Its entries: the parts of `hs`, one token per further
reference to a record of `hs`, one copy of a `Bytes` of `hs` per further `Bytes` on its count,
and the references past the limit that raise a count of `hs`. -/
theorem bufsAt_localize {w : World} {hs : List Handle} {i : Nat} {g : Ghost}
    (hb : BufsAt w hs i g) :
    ∃ g', BufsAt w hs i g' ∧
      (∀ e ∈ g'.held ++ g'.over, ∀ c ∈ footH D w e.2, c ∈ foot w hs) ∧
      (∀ e ∈ g'.held ++ g'.over, ∀ r ∈ looksH D w e.2, r ∈ foot w hs) := by
  obtain ⟨⟨hinv, harc, hok⟩, hnover, rest, hperm⟩ := hb
  let u := cellsLess D (cellsOf w) g.over
  let P := (entries i hs).map (·.2)
  let R := rest.map (·.2)
  let X := extraTokens D u P (P ++ R) ++ extraCopies D u P (P ++ R)
  let F := foot w hs
  let O := g.over.filter (keepPast w F)
  have hgh : g.handles.Perm (P ++ R) := by
    unfold Ghost.handles
    rw [← List.map_append]
    exact (hperm.map _).symm
  have hinvPR : Inv D u (P ++ R) = true := by rw [← inv_perm hgh]; exact hinv
  have hplainP : ∀ y ∈ P, plain y = true := by
    intro y hy
    obtain ⟨e, he, rfl⟩ := List.mem_map.mp hy
    exact parts_plain e he
  have hinvX : Inv D u (P ++ X) = true := inv_localize hinvPR hplainP
  obtain ⟨hreps, -, -, -, -⟩ := inv_parts hinvPR
  have hrepsP : ∀ y ∈ P, repH D u y = true := fun y hy => hreps y (List.mem_append_left _ hy)
  have hPg : ∀ y ∈ P, y ∈ g.handles := fun y hy => hgh.mem_iff.mpr (List.mem_append_left _ hy)

  -- the world Inv reads agrees with the world on allocations, pointers and footprints
  have ha : ∀ a, allocOf u a = allocOf (cellsOf w) a := fun a => allocOf_cellsLess D w g.over a
  have hwo : ∀ y, wordOf u y = wordOf (cellsOf w) y := fun y => wordOf_cellsLess D w g.over y
  have hfu : ∀ y, footH D u y = footH D w y :=
    footH_congr (allocOf_cellsLess D w g.over) (cellAs_ptr_cellsLess D w g.over)
  have hPF : ∀ y ∈ P, ∀ c ∈ footH D w y, c ∈ F := by
    intro y hy c hc
    obtain ⟨e, he, rfl⟩ := List.mem_map.mp hy
    exact footH_parts e he c hc
  have hrecF : ∀ r rec, (r, rec) ∈ records D u P → ∀ c ∈ recordFoot D w r, c ∈ F := by
    intro r rec hm c hc
    obtain ⟨y, hy, hsub⟩ := recordFoot_records hrepsP hm
    rw [← recordFoot_congr (allocOf_cellsLess D w g.over)] at hc
    exact hPF y hy c (by rw [← hfu]; exact hsub c hc)
  have hbytesF : ∀ b ∈ allBytes D u P, ∀ c ∈ bytesCells D w b, c ∈ F := by
    intro b hb c hc
    obtain ⟨y, hy, hsub⟩ := bytesCells_in_foot hb
    rw [← bytesCells_congr (allocOf_cellsLess D w g.over)] at hc
    exact hPF y hy c (by rw [← hfu]; exact hsub c hc)
  have hlkF : ∀ r rec, (r, rec) ∈ records D u P → ∀ r' ∈ recordLooks D w r, r' ∈ F := by
    intro r rec hm r' hr'
    have hr'' : r' ∈ recordLooks D u r := by
      rw [recordLooks_congr (recordOf_congr ha r)]; exact hr'
    exact hrecF r rec hm r' (by
      rw [← recordFoot_congr (allocOf_cellsLess D w g.over)]
      exact recordLooks_foot hrepsP hm r' hr'')
  have hblkF : ∀ b ∈ allBytes D u P, ∀ r', ownerRecord D b = some r' → r' ∈ F := by
    intro b hb r' hr'
    have h1 := ownerRecord_mem_bytesCells (repBytes_of_mem hrepsP hb) hr'
    exact hbytesF b hb r' (by rw [← bytesCells_congr (allocOf_cellsLess D w g.over)]; exact h1)
  have hrecs : records D u P = records D (cellsOf w) P := records_shape ha (fun y _ => hwo y)
  have hbys : allBytes D u P = allBytes D (cellsOf w) P := allBytes_shape ha (fun y _ => hwo y)
  have hccs : ∀ l : List H, countCells D u l = countCells D (cellsOf w) l :=
    fun l => countCells_shape ha (fun y _ => hwo y)
  have hap : overApart D (cellsOf w) g = true := ((Bool.and_eq_true _ _).mp harc).2

  -- the kept references past the limit lower every count of the localized handles
  have hkeep : ∀ c ∈ (countCells D u (P ++ X)).map (·.1), ∀ e ∈ g.over,
      overCell D (cellsOf w) e.2 = some c → keepPast w F e = true := by
    intro c hc e he hoc
    obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hc
    have hkP : k ∈ countCells D (cellsOf w) P := by
      rw [← hccs]; exact (mem_countCells_lz hrepsP).mp hk
    have hloc := over_local (v := cellsOf w) hap (fun k hk => countCells_subset hPg hk)
      (fun r rec hm => hrecF r rec (by rw [hrecs]; exact hm))
      (fun b hb => hbytesF b (by rw [hbys]; exact hb))
      (fun r rec hm => hlkF r rec (by rw [hrecs]; exact hm))
      (fun b hb => hblkF b (by rw [hbys]; exact hb)) he hkP hoc
    unfold keepPast
    rw [Bool.and_eq_true, Bool.and_eq_true]
    refine ⟨⟨by rw [hoc]; rfl, List.all_eq_true.mpr fun c hc => ?_⟩,
      List.all_eq_true.mpr fun c hc => ?_⟩
    · exact List.contains_iff_mem.mpr (hloc.1 c hc)
    · exact List.contains_iff_mem.mpr (hloc.2 c hc)

  -- Inv in the world of the kept references
  have hinvO : Inv D (cellsLess D (cellsOf w) O) (P ++ X) = true := by
    refine inv_at hinvX (F := (P ++ X).flatMap (footH D u))
      (K := (countCells D u (P ++ X)).map (·.1)) ⟨?_, ?_, ?_, ?_⟩
      (fun y hy c hc => List.mem_flatMap.mpr ⟨y, hy, hc⟩) (fun c hc => hc)
    · intro c _; rw [allocOf_cellsLess, allocOf_cellsLess]
    · intro c _; rw [cellAs_ptr_cellsLess, cellAs_ptr_cellsLess]
    · intro c hc
      unfold cellAs
      rw [cellsLess_filter_at (hkeep c hc)]
    · rw [cellsLess_length, cellsLess_length]; exact Nat.le_refl _

  -- every entry of the localized ghost is plain
  have hplainX : ∀ y ∈ X, plain y = true := extras_plain
  have hheld : (entries i hs ++ X.map (i, ·)).map (·.2) = P ++ X := by
    rw [List.map_append, List.map_map]
    simp [Function.comp_def, P]
  have hplainO : ∀ e ∈ O, plain e.2 = true := by
    intro e he
    have hk := (List.mem_filter.mp he).2
    unfold keepPast at hk
    rw [Bool.and_eq_true] at hk
    rcases e with ⟨j, y⟩
    cases y <;> first | rfl | (simp [overCell] at hk)

  -- arcsOk of the localized ghost
  have harc' : arcsOk D (cellsOf w) ⟨entries i hs ++ X.map (i, ·), O⟩ = true := by
    unfold arcsOk
    rw [Bool.and_eq_true]
    refine ⟨?_, ?_⟩
    · rw [List.all_eq_true]
      intro e he
      have hp : plain e.2 = true := by
        rcases List.mem_append.mp he with he | he
        · rcases List.mem_append.mp he with he | he
          · exact parts_plain e he
          · obtain ⟨y, hy, rfl⟩ := List.mem_map.mp he
            exact hplainX y hy
        · exact hplainO e he
      rcases e with ⟨j, y⟩
      cases y <;> first | rfl | cases hp
    · apply overApart_mono_shares hap (fun e he => (List.mem_filter.mp he).1)
        (fun e he => overStays_same ((overApart_iff.mp hap).2 e (List.mem_filter.mp he).1))
        (Nat.le_refl _)
      intro y hy
      have hh : Ghost.handles ⟨entries i hs ++ X.map (i, ·), O⟩ = P ++ X := hheld
      rw [hh] at hy
      have hcu : ∀ z, claimsH D u z = claimsH D (cellsOf w) z := claimsH_shape ha hwo

      -- each claim of a localized handle is a claim of a handle of P, or lies on a cell that a
      -- handle of P holds alone
      have hin : ∃ z ∈ P, y ∈ claimsH D u z ∨ (y.1, Claim.own) ∈ claimsH D u z := by
        obtain ⟨x, hx, hyx⟩ := mem_heldClaims.mp hy
        rw [← hcu] at hyx
        rcases List.mem_append.mp hx with hx | hx
        · exact ⟨x, hx, .inl hyx⟩
        · rcases List.mem_append.mp hx with hx | hx
          · obtain ⟨w0, hw0, rfl⟩ := List.mem_map.mp hx
            obtain ⟨r, rec, hm, rfl⟩ := mem_tokenWords hw0
            rw [claimsH_token (recordAt_recWord hm)] at hyx
            have hm' := hm
            unfold records at hm'
            rw [mem_dedup] at hm'
            obtain ⟨word, hw, hr⟩ := List.mem_filterMap.mp hm'
            rcases List.mem_append.mp hw with hw | hw
            · obtain ⟨z, hz, hzw⟩ := List.mem_filterMap.mp hw
              exact ⟨z, hz, recordClaims_in hzw hr y hyx⟩
            · obtain ⟨s', hs', rfl⟩ := List.mem_map.mp hw
              obtain ⟨z, hz, hcl⟩ := shareClaims_in hs' hr
              obtain ⟨⟨base, lay, hst⟩, -⟩ := share_native hrepsP hs' hr
              have hro := (recordAt_spec hr).2.1
              have hrc : recordClaims D u r = recordCellClaims D u r := by
                unfold recordClaims
                rw [hro]
                obtain ⟨refs, st⟩ := rec
                simp only at hst
                subst hst
                simp
              rw [hrc] at hyx
              exact ⟨z, hz, hcl y hyx⟩
          · obtain ⟨b, hb, rfl⟩ := List.mem_map.mp hx
            obtain ⟨z, hz, hcl⟩ := bytesClaims_in (mem_copyBytes hb).1
            exact ⟨z, hz, hcl y hyx⟩
      obtain ⟨z, hz, h | h⟩ := hin
      · rw [hcu] at h
        exact .inl (mem_heldClaims.mpr ⟨z, hPg z hz, h⟩)
      · rw [hcu] at h
        exact .inr fun x hx hxy =>
          absurd hxy.symm (overFree_of_own hap (mem_heldClaims.mpr ⟨z, hPg z hz, h⟩) x hx)

  have hfootF : ∀ e ∈ (entries i hs ++ X.map (i, ·)) ++ O, ∀ c ∈ footH D w e.2, c ∈ F := by
    intro e he c hc
    rcases List.mem_append.mp he with he | he
    · rcases List.mem_append.mp he with he | he
      · exact footH_parts e he c hc
      · obtain ⟨y, hy, rfl⟩ := List.mem_map.mp he
        rcases List.mem_append.mp hy with hy | hy
        · obtain ⟨w0, hw0, rfl⟩ := List.mem_map.mp hy
          obtain ⟨r, rec, hm, rfl⟩ := mem_tokenWords hw0
          have hid := recordId_recWord hm
          simp only [footH, hid, Option.toList_some, List.flatMap_cons, List.flatMap_nil,
            List.append_nil] at hc
          exact hrecF r rec hm c hc
        · obtain ⟨b, hb, rfl⟩ := List.mem_map.mp hy
          exact hbytesF b (mem_copyBytes hb).1 c hc
    · have hk := (List.mem_filter.mp he).2
      unfold keepPast at hk
      simp only [Bool.and_eq_true, List.all_eq_true] at hk
      exact List.contains_iff_mem.mp (hk.1.2 c hc)
  refine ⟨⟨entries i hs ++ X.map (i, ·), O⟩, ⟨⟨?_, harc', ?_, ?_⟩, ?_, X.map (i, ·),
    List.Perm.refl _⟩, hfootF, ?_⟩
  · show Inv D (cellsLess D (cellsOf w) O) (Ghost.handles ⟨entries i hs ++ X.map (i, ·), O⟩) =
      true
    have hh : Ghost.handles ⟨entries i hs ++ X.map (i, ·), O⟩ = P ++ X := hheld
    rw [hh]; exact hinvO
  · exact hok.1.sublist ((List.filter_sublist).map _)
  · exact fun e he => hok.2 e (List.mem_filter.mp he).1
  · rintro ⟨h, hh⟩
    exact hnover ⟨h, (List.mem_filter.mp hh).1⟩
  · intro e he r hr
    rcases List.mem_append.mp he with he | he
    · -- a held entry is valid and plain: what it looks up lies in its footprint
      have hp' : plain e.2 = true := by
        rcases List.mem_append.mp he with he | he
        · exact parts_plain e he
        · obtain ⟨y, hy, rfl⟩ := List.mem_map.mp he
          exact hplainX y hy
      have hy : e.2 ∈ P ++ X := by
        have := List.mem_map_of_mem (f := (·.2)) he
        rw [hheld] at this
        exact this
      have hpw : ∀ c, cellAs (T := Ptr) u c = cellAs (T := Ptr) (cellsOf w) c :=
        cellAs_ptr_cellsLess D w g.over
      have hr' : r ∈ looksH D u e.2 := by rw [looksH_congr ha hpw]; exact hr
      have hfo := looksH_footH hinvX hy (fun c h => by rw [h] at hp'; cases hp') r hr'
      rw [hfu] at hfo
      exact hfootF e (List.mem_append_left _ he) r hfo
    · have hk := (List.mem_filter.mp he).2
      unfold keepPast at hk
      simp only [Bool.and_eq_true, List.all_eq_true] at hk
      exact List.contains_iff_mem.mp (hk.2 r hr)

end Ghost

end Commonware.LawProof
