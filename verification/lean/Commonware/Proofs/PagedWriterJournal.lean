import Commonware.Proofs.PagedWriterInv

/-!
# What a crash state of the paged writer holds, in the terms of the fixed journal

Recovery reads a blob page by page with `Checksum::validate_page` (`pageResult`) and keeps
the first `len` bytes of a page, where `len` is the length of the checksum it returns. The
journal needs the bytes the last completed sync made durable to come back that way from every
crash state.

```text
 logical bytes L        | ps bytes | ps bytes | ... | L.size % ps bytes |
 physical file c        | page 0   | page 1   | ... | page L.size / ps  | anything
                          full, valid, first ps     validates to x with
                          bytes are L's            x.len >= L.size % ps, starts with the rest of L
```

`ValidPrefix ps c n` is the validity part (what a recovery that only counts bytes needs),
`PrefixHeld ps c L` adds that the bytes are `L`. `synced ps g` is what the ghost `g` of the
invariant `Inv` made durable. The theorems show that every crash state holds it, that it is a
prefix of what the writer holds, and that it only grows.
-/

namespace Commonware.Proofs.PagedJournal

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv

/-! ## Definitions -/

/-- The first `n` logical bytes of the physical file `c` are recoverable: every page they fill
is a full valid page inside `c`, and the page holding the rest validates to a checksum that
covers at least that rest. -/
def ValidPrefix (ps : Nat) (c : Bytes) (n : Nat) : Prop :=
  (∀ i, i < n / ps → (i + 1) * (ps + 12) ≤ c.size ∧ FullPage ps (pageAt ps c i)) ∧
    (n % ps ≠ 0 → (n / ps + 1) * (ps + 12) ≤ c.size ∧
      ∃ x, pageResult (pageAt ps c (n / ps)) = some x ∧ n % ps ≤ x.len.toNat)

/-- The physical file `c` holds the logical bytes `L` as a recoverable prefix: `ValidPrefix`
of its length, and the first bytes of each page are the matching bytes of `L`. -/
def PrefixHeld (ps : Nat) (c L : Bytes) : Prop :=
  ValidPrefix ps c L.size ∧
    (∀ i, i < L.size / ps → (pageAt ps c i).extract 0 ps = L.extract (i * ps) ((i + 1) * ps)) ∧
    (pageAt ps c (L.size / ps)).extract 0 (L.size % ps) = L.extract (L.size / ps * ps) L.size

/-- The logical bytes the ghost `g` made durable: `K` full pages of the snapshot, then the
bytes the checksum of the durable partial page covers. -/
def synced (ps : Nat) (g : Ghost) : Bytes :=
  payload ps g.snap g.K ++ match g.dpage with
    | some (d0, a) => d0.extract 0 a.len.toNat
    | none => #[]

/-! ## Pages -/

theorem pageAt_size_le (ps : Nat) (c : Bytes) (i : Nat) : (pageAt ps c i).size ≤ ps + 12 := by
  simp only [pageAt, Array.size_extract, Nat.succ_mul]
  omega

theorem pageAt_get (ps : Nat) (c : Bytes) (i k : Nat) (hk : k < ps + 12) :
    (pageAt ps c i)[k]? = c[i * (ps + 12) + k]? := by
  simp only [pageAt, Array.getElem?_extract, Nat.succ_mul]
  split
  · rfl
  · rw [Array.getElem?_eq_none]
    omega

/-- A checksum `validate_page` returns covers a nonempty part of the logical page. -/
theorem pageResult_len {p : Bytes} {x : ActiveChecksum} (h : pageResult p = some x) :
    0 < x.len.toNat ∧ x.len.toNat ≤ p.size - 12 := by
  obtain ⟨⟨_, h1, h2, _⟩, h3⟩ := pageResult_sound p x h
  rw [h3] at h1 h2
  exact ⟨h1, h2⟩

/-- A full page lies inside the file. -/
theorem FullPage.inside {ps : Nat} {c : Bytes} {i : Nat} (h : FullPage ps (pageAt ps c i)) :
    (i + 1) * (ps + 12) ≤ c.size := by
  obtain ⟨x, hx, hl⟩ := h
  have ⟨h0, h1⟩ := pageResult_len hx
  simp only [pageAt, Array.size_extract, Nat.succ_mul] at h1 ⊢
  omega

/-! ## Page indices -/

theorem mul_succ_le_of_lt_div {ps i n : Nat} (h : i < n / ps) : (i + 1) * ps ≤ n := by
  have h1 : (i + 1) * ps ≤ n / ps * ps := Nat.mul_le_mul_right (k := ps) h
  have h2 := Nat.div_add_mod' n ps
  omega

/-- Byte `k` of page `i` lies in a full page of `n` logical bytes or in the partial one. -/
theorem idx_cases {ps i k n : Nat} (hk : k < ps) (h : i * ps + k < n) :
    i < n / ps ∨ (i = n / ps ∧ k < n % ps) := by
  have h2 := Nat.div_add_mod' n ps
  have h5 := Nat.mod_lt n (show ps > 0 by omega)
  rcases Nat.lt_or_ge i (n / ps) with hi | hi
  · exact Or.inl hi
  · right
    have h3 : n / ps * ps ≤ i * ps := Nat.mul_le_mul_right (k := ps) hi
    rcases Nat.lt_or_ge (n / ps) i with hi' | hi'
    · have h4 : (n / ps + 1) * ps ≤ i * ps := Nat.mul_le_mul_right (k := ps) hi'
      rw [Nat.succ_mul] at h4
      omega
    · have he : i = n / ps := Nat.le_antisymm hi' hi
      subst he
      omega

theorem get_extract (a : Bytes) (lo hi k : Nat) (h1 : lo + k < hi) (h2 : lo + k < a.size) :
    (a.extract lo hi)[k]? = a[lo + k]? := by
  rw [Array.getElem?_extract]
  split
  · rfl
  · omega

theorem page_get_logical {ps : Nat} {c : Bytes} {i k : Nat}
    (hin : (i + 1) * (ps + 12) ≤ c.size) (hk : k < ps) :
    ((pageAt ps c i).extract 0 ps)[k]? = c[i * (ps + 12) + k]? := by
  rw [get_extract _ 0 ps k (by omega) (by rw [pageAt_size ps c i hin]; omega), Nat.zero_add,
    pageAt_get ps c i k (by omega)]

/-! ## Basic laws -/

/-- A shorter prefix of a recoverable prefix is recoverable. -/
theorem ValidPrefix.mono {ps : Nat} {c : Bytes} {m n : Nat} (h : ValidPrefix ps c n)
    (hmn : m ≤ n) : ValidPrefix ps c m := by
  have hq : m / ps ≤ n / ps := Nat.div_le_div_right hmn
  refine ⟨fun i hi => h.1 i (by omega), fun hm => ?_⟩
  rcases Nat.lt_or_ge (m / ps) (n / ps) with hlt | hge
  · obtain ⟨h1, x, hx, hl⟩ := h.1 _ hlt
    have hps : 0 < ps := by
      rcases Nat.eq_zero_or_pos ps with h0 | h0
      · subst h0; simp at hlt
      · exact h0
    exact ⟨h1, x, hx, by rw [hl]; exact Nat.le_of_lt (Nat.mod_lt _ hps)⟩
  · have heq : m / ps = n / ps := Nat.le_antisymm hq hge
    have h1 := Nat.div_add_mod' m ps
    have h2 := Nat.div_add_mod' n ps
    have hmod : m % ps ≤ n % ps := by rw [heq] at h1; omega
    obtain ⟨h3, x, hx, hl⟩ := h.2 (by omega)
    rw [heq]
    exact ⟨h3, x, hx, by omega⟩

/-- The bytes of `L` are the logical bytes of `c`, page by page. -/
def Agree (ps : Nat) (c L : Bytes) : Prop :=
  ∀ i k, k < ps → i * ps + k < L.size → c[i * (ps + 12) + k]? = L[i * ps + k]?

/-- `PrefixHeld` byte by byte: `ValidPrefix` of the length and `Agree`. -/
theorem prefixHeld_iff {ps : Nat} {c L : Bytes} (hps : 0 < ps) :
    PrefixHeld ps c L ↔ ValidPrefix ps c L.size ∧ Agree ps c L := by
  have hdm := Nat.div_add_mod' L.size ps
  have hml := Nat.mod_lt L.size hps
  constructor
  · rintro ⟨hv, hf, hp⟩
    refine ⟨hv, fun i k hk hj => ?_⟩
    rcases idx_cases hk hj with hi | ⟨rfl, hk'⟩
    · have hin := (hv.1 i hi).1
      have hle := mul_succ_le_of_lt_div hi
      rw [Nat.succ_mul] at hle
      have := congrArg (·[k]?) (hf i hi)
      rw [page_get_logical hin hk,
        get_extract L (i * ps) ((i + 1) * ps) k (by rw [Nat.succ_mul]; omega) (by omega)] at this
      exact this
    · have hin := (hv.2 (by omega)).1
      have := congrArg (·[k]?) hp
      rw [get_extract _ 0 _ k (by omega) (by rw [pageAt_size _ _ _ hin]; omega), Nat.zero_add,
        pageAt_get ps c _ k (by omega),
        get_extract L (L.size / ps * ps) L.size k (by omega) (by omega)] at this
      exact this
  · rintro ⟨hv, ha⟩
    refine ⟨hv, fun i hi => ?_, ?_⟩
    · have hin := (hv.1 i hi).1
      have hle := mul_succ_le_of_lt_div hi
      rw [Nat.succ_mul] at hle
      apply Array.ext_getElem?
      intro k
      by_cases hk : k < ps
      · rw [page_get_logical hin hk,
          get_extract L (i * ps) ((i + 1) * ps) k (by rw [Nat.succ_mul]; omega) (by omega)]
        exact ha i k hk (by omega)
      · rw [Array.getElem?_eq_none (by simp only [Array.size_extract]; omega),
          Array.getElem?_eq_none (by simp only [Array.size_extract, Nat.succ_mul]; omega)]
    · apply Array.ext_getElem?
      intro k
      by_cases hk : k < L.size % ps
      · have hin := (hv.2 (by omega)).1
        rw [get_extract _ 0 _ k (by omega) (by rw [pageAt_size _ _ _ hin]; omega), Nat.zero_add,
          pageAt_get ps c _ k (by omega),
          get_extract L (L.size / ps * ps) L.size k (by omega) (by omega)]
        exact ha _ k (by omega) (by omega)
      · rw [Array.getElem?_eq_none (by simp only [Array.size_extract]; omega),
          Array.getElem?_eq_none (by simp only [Array.size_extract]; omega)]

/-- A held prefix is recoverable. -/
theorem PrefixHeld.valid {ps : Nat} {c L : Bytes} (h : PrefixHeld ps c L) :
    ValidPrefix ps c L.size := h.1

/-- `a` is a prefix of `b`. -/
def IsPre (a b : Bytes) : Prop := a.size ≤ b.size ∧ ∀ j, j < a.size → a[j]? = b[j]?

theorem IsPre.refl (a : Bytes) : IsPre a a := ⟨Nat.le_refl _, fun _ _ => rfl⟩

theorem IsPre.trans {a b c : Bytes} (h1 : IsPre a b) (h2 : IsPre b c) : IsPre a c :=
  ⟨Nat.le_trans h1.1 h2.1, fun j hj => (h1.2 j hj).trans (h2.2 j (by have := h1.1; omega))⟩

/-- A prefix of held logical bytes is held. The partial last page of the shorter
prefix lies inside a full page or inside the partial page of the longer one. -/
theorem PrefixHeld.pre {ps : Nat} {c L L' : Bytes} (h : PrefixHeld ps c L) (hp : IsPre L' L) :
    PrefixHeld ps c L' := by
  rcases Nat.eq_zero_or_pos ps with h0 | hps
  · -- With an empty logical page no byte is recoverable, so both are empty.
    subst h0
    have hL : L.size = 0 := by
      apply Classical.byContradiction
      intro hne
      obtain ⟨_, x, hx, hl⟩ := h.1.2 (by rw [Nat.mod_zero]; exact hne)
      have h1 := pageResult_len hx
      have h2 := pageAt_size_le 0 c (L.size / 0)
      rw [Nat.mod_zero] at hl
      omega
    have hL' : L'.size = 0 := by have := hp.1; omega
    refine ⟨⟨fun i hi => by simp at hi, fun hm => by simp [hL'] at hm⟩, fun i hi => by simp at hi,
      ?_⟩
    apply Array.ext_getElem?
    intro k
    rw [Array.getElem?_eq_none (by simp [hL']), Array.getElem?_eq_none (by simp [hL'])]
  · obtain ⟨hv, ha⟩ := (prefixHeld_iff hps).mp h
    refine (prefixHeld_iff hps).mpr ⟨hv.mono hp.1, fun i k hk hj => ?_⟩
    rw [hp.2 _ hj]
    exact ha i k hk (by have := hp.1; omega)

/-! ## A kept page -/

/-- The slot `authoritative` picks has the largest length. -/
theorem authSlot_len_ge (r : Checksum) (s : Slot) :
    (slotOf r s).1.toNat ≤ (slotOf r (authSlot r)).1.toNat := by
  unfold authSlot
  cases s <;> split <;> simp only [slotOf] <;> omega

/--
A torn rewrite `m` of a page `d0` that keeps the checksum `a` of `d0` (its slot and
the bytes it covers) still validates, to a checksum that covers at least as many bytes, and
the bytes `a` covers are those of `d0`. When recovery picks the other slot, that slot is the
authoritative one, so its length is at least `a`'s.

Does not cover: which bytes beyond `a.len` the returned checksum covers. They can be bytes a
later rewrite wrote and are not claimed to equal anything.
-/
theorem kept_result {d0 m : Bytes} {a : ActiveChecksum} (hk : Kept d0 a m)
    (hd : pageResult d0 = some a) :
    ∃ x, pageResult m = some x ∧ a.len.toNat ≤ x.len.toNat ∧
      m.extract 0 a.len.toNat = d0.extract 0 a.len.toNat := by
  obtain ⟨h12, hcheck⟩ := checkSlot_torn d0 m a hd hk
  have hsa := (checkSlot_some_iff _ _ _ _ _).mp hcheck
  have hal : a.len = (slotOf (footer m) a.slot).1 := congrArg (·.len) hsa.1
  have hlen := pageResult_len hd
  have hbytes : m.extract 0 a.len.toNat = d0.extract 0 a.len.toNat := by
    apply extract_congr m d0 0 _ hk.1
    intro i _ hi
    apply Classical.byContradiction
    intro hne
    rcases hk.2 i hne with h | h
    · omega
    · cases a.slot <;> simp [InSlot, slotIndex, otherSlot] at h <;> omega
  unfold pageResult
  simp only [show ¬ m.size < 12 by omega, ite_false]
  split
  · rename_i c' hc'
    have hsc := (checkSlot_some_iff _ _ _ _ _).mp hc'
    have hcl : c'.len = (slotOf (footer m) (authSlot (footer m))).1 := congrArg (·.len) hsc.1
    refine ⟨c', rfl, ?_, hbytes⟩
    rw [hal, hcl]
    exact authSlot_len_ge _ _
  · rename_i hnone
    rcases slot_cases (authSlot (footer m)) a.slot with ha | ha
    · rw [← ha, hcheck] at hnone
      cases hnone
    · rw [← ha, hcheck]
      exact ⟨a, rfl, Nat.le_refl _, hbytes⟩

/-! ## Payload bytes -/

theorem payload_zero (ps : Nat) (v : Bytes) : payload ps v 0 = #[] := rfl

theorem payload_succ (ps : Nat) (v : Bytes) (n : Nat) :
    payload ps v (n + 1) = payload ps v n ++ (pageAt ps v n).extract 0 ps := by
  simp only [payload, List.range_succ, List.foldl_append, List.foldl_cons, List.foldl_nil]

theorem lt_mul_of_lt {ps i k n : Nat} (hk : k < ps) (hi : i < n) : i * ps + k < n * ps := by
  have := Nat.mul_le_mul_right (k := ps) (show i + 1 ≤ n by omega)
  rw [Nat.succ_mul] at this
  omega

/-- `payload` has `ps` bytes per page when the pages lie inside the file. -/
theorem payload_size {ps : Nat} {v : Bytes} {n : Nat} (h : n * (ps + 12) ≤ v.size) :
    (payload ps v n).size = n * ps := by
  induction n with
  | zero => simp [payload_zero]
  | succ n ih =>
    rw [Nat.succ_mul] at h
    rw [payload_succ, Array.size_append, ih (by omega), Array.size_extract,
      pageAt_size ps v n (by rw [Nat.succ_mul]; omega), Nat.succ_mul]
    omega

/-- Byte `k` of page `i` of `payload` is byte `k` of page `i` of the file. -/
theorem payload_get {ps : Nat} {v : Bytes} {n i k : Nat} (h : n * (ps + 12) ≤ v.size)
    (hi : i < n) (hk : k < ps) : (payload ps v n)[i * ps + k]? = v[i * (ps + 12) + k]? := by
  induction n with
  | zero => omega
  | succ n ih =>
    have h' : n * (ps + 12) ≤ v.size := by rw [Nat.succ_mul] at h; omega
    rw [payload_succ, Array.getElem?_append, payload_size h']
    by_cases hin : i < n
    · simp only [lt_mul_of_lt hk hin, ↓reduceIte]
      exact ih h' hin
    · have hie : i = n := by omega
      subst hie
      simp only [show ¬ i * ps + k < i * ps by omega, ↓reduceIte,
        show i * ps + k - i * ps = k by omega]
      exact page_get_logical h hk

theorem payload_congr {ps : Nat} {v v' : Bytes} {n : Nat}
    (h : ∀ i, i < n → pageAt ps v i = pageAt ps v' i) : payload ps v n = payload ps v' n := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [payload_succ, payload_succ, ih (fun i hi => h i (by omega)), h n (by omega)]

/-- Every index is a byte of a page. -/
theorem decomp {ps : Nat} (hps : 0 < ps) (j : Nat) : ∃ i k, k < ps ∧ j = i * ps + k :=
  ⟨j / ps, j % ps, Nat.mod_lt _ hps, (Nat.div_add_mod' j ps).symm⟩

theorem idx_cases2 {ps i k K r : Nat} (hr : r ≤ ps) (h : i * ps + k < K * ps + r) :
    i < K ∨ (i = K ∧ k < r) := by
  rcases Nat.lt_or_ge i K with hi | hi
  · exact Or.inl hi
  · rcases Nat.lt_or_ge K i with hi' | hi'
    · have := Nat.mul_le_mul_right (k := ps) (show K + 1 ≤ i by omega)
      rw [Nat.succ_mul] at this
      omega
    · have he : i = K := by omega
      subst he
      omega

/-! ## The synced bytes against what the writer holds -/

/-- What the byte proofs need of a ghost `g` against the visible file `v` with `cp` full
pages and the tip bytes `t`: the snapshot pages are visible pages, and the bytes the durable
checksum covers are on visible page `K`, or start the tip while `K = cp`. -/
structure Covers (ps : Nat) (v : Bytes) (cp : Nat) (t : Bytes) (g : Ghost) : Prop where
  ps_pos : 0 < ps
  K_le : g.K ≤ cp
  vis_size : cp * (ps + 12) ≤ v.size
  snap : ∀ i, i < g.K → pageAt ps v i = pageAt ps g.snap i
  part : ∀ d0 a, g.dpage = some (d0, a) → a.len.toNat < ps ∧ a.len.toNat ≤ d0.size ∧
    (g.K < cp → ∀ k, k < a.len.toNat → (pageAt ps v g.K)[k]? = d0[k]?) ∧
    (g.K = cp → ∀ k, k < a.len.toNat → t[k]? = d0[k]?)

/-- A page of full size lies inside the file. -/
theorem inside_of_size {ps : Nat} {c : Bytes} {i : Nat} (h : (pageAt ps c i).size = ps + 12) :
    (i + 1) * (ps + 12) ≤ c.size := by
  simp only [pageAt, Array.size_extract, Nat.succ_mul] at h ⊢
  omega

theorem Covers.snap_size {ps cp : Nat} {v t : Bytes} {g : Ghost} (h : Covers ps v cp t g) :
    g.K * (ps + 12) ≤ g.snap.size := by
  rcases Nat.eq_zero_or_pos g.K with h0 | h0
  · rw [h0, Nat.zero_mul]; exact Nat.zero_le _
  · have hK := Nat.mul_le_mul_right (k := ps + 12) h.K_le
    have hin : (g.K - 1 + 1) * (ps + 12) ≤ v.size := by
      have := h.vis_size
      rw [Nat.sub_add_cancel h0]; omega
    have := pageAt_size ps v (g.K - 1) hin
    rw [h.snap _ (by omega)] at this
    have := inside_of_size this
    rwa [Nat.sub_add_cancel h0] at this

/-- Snapshot bytes are the bytes of the visible pages. -/
theorem Covers.snap_byte {ps cp : Nat} {v t : Bytes} {g : Ghost} (h : Covers ps v cp t g)
    {i k : Nat} (hi : i < g.K) (hk : k < ps) (e : Bytes) :
    (payload ps v cp ++ t)[i * ps + k]? = (payload ps g.snap g.K ++ e)[i * ps + k]? := by
  rw [Array.getElem?_append, Array.getElem?_append, payload_size h.vis_size,
    payload_size h.snap_size]
  simp only [lt_mul_of_lt hk hi, lt_mul_of_lt hk (Nat.lt_of_lt_of_le hi h.K_le), ↓reduceIte]
  rw [payload_get h.vis_size (Nat.lt_of_lt_of_le hi h.K_le) hk, payload_get h.snap_size hi hk,
    ← pageAt_get ps v i k (by omega), ← pageAt_get ps g.snap i k (by omega), h.snap i hi]

theorem Covers.synced_size {ps cp : Nat} {v t : Bytes} {g : Ghost} (h : Covers ps v cp t g) :
    (synced ps g).size = syncedLen ps g := by
  cases hd : g.dpage with
  | none => simp only [synced, syncedLen, hd, Array.size_append, payload_size h.snap_size]; rfl
  | some p =>
    obtain ⟨d0, a⟩ := p
    have := (h.part d0 a hd).2.1
    simp only [synced, syncedLen, hd, Array.size_append, payload_size h.snap_size,
      Array.size_extract]
    omega

theorem lt_of_mul_add_lt {ps i k K : Nat} (h : i * ps + k < K * ps) : i < K := by
  apply Classical.byContradiction
  intro hn
  have := Nat.mul_le_mul_right (k := ps) (show K ≤ i by omega)
  omega

/-- What a ghost made durable is the start of what the writer holds, and no longer. -/
theorem Covers.extract {ps cp : Nat} {v t : Bytes} {g : Ghost} (h : Covers ps v cp t g) :
    (payload ps v cp ++ t).extract 0 (syncedLen ps g) = synced ps g ∧
      syncedLen ps g ≤ cp * ps + t.size := by
  have hps := h.ps_pos
  have hvs := payload_size h.vis_size
  have hss := payload_size h.snap_size
  have hKc := Nat.mul_le_mul_right (k := ps) h.K_le
  have hbound : syncedLen ps g ≤ cp * ps + t.size := by
    cases hd : g.dpage with
    | none => simp only [syncedLen, hd]; omega
    | some p =>
      obtain ⟨d0, a⟩ := p
      obtain ⟨hlt, hle, _, ht⟩ := h.part d0 a hd
      simp only [syncedLen, hd]
      rcases Nat.lt_or_ge g.K cp with hK | hK
      · have := Nat.mul_le_mul_right (k := ps) (show g.K + 1 ≤ cp by omega)
        rw [Nat.succ_mul] at this
        omega
      · have hKe : g.K = cp := by have := h.K_le; omega
        have : a.len.toNat ≤ t.size := by
          apply Classical.byContradiction
          intro hn
          have h1 := ht hKe t.size (by omega)
          rw [Array.getElem?_eq_none (Nat.le_refl _)] at h1
          have h2 : d0[t.size]? ≠ none := by
            rw [Ne, Array.getElem?_eq_none_iff]; omega
          exact h2 h1.symm
        rw [hKe]; omega
  refine ⟨?_, hbound⟩
  have hsz := h.synced_size
  apply Array.ext_getElem?
  intro j
  obtain ⟨i, k, hk, rfl⟩ := decomp hps j
  by_cases hj : i * ps + k < syncedLen ps g
  · rw [get_extract _ 0 _ _ (by omega) (by rw [Array.size_append, hvs]; omega), Nat.zero_add]
    cases hd : g.dpage with
    | none =>
      simp only [syncedLen, hd, Nat.add_zero] at hj
      rw [show synced ps g = payload ps g.snap g.K ++ #[] by simp only [synced, hd]]
      exact h.snap_byte (lt_of_mul_add_lt hj) hk _
    | some p =>
      obtain ⟨d0, a⟩ := p
      obtain ⟨hlt, hle, hv, ht⟩ := h.part d0 a hd
      simp only [syncedLen, hd] at hj
      rw [show synced ps g = payload ps g.snap g.K ++ d0.extract 0 a.len.toNat by
        simp only [synced, hd]]
      rcases idx_cases2 (Nat.le_of_lt hlt) hj with hi | ⟨rfl, hk'⟩
      · exact h.snap_byte hi hk _
      · rw [Array.getElem?_append (xs := payload ps g.snap g.K), hss]
        simp only [show ¬ g.K * ps + k < g.K * ps by omega, ↓reduceIte,
          show g.K * ps + k - g.K * ps = k by omega]
        rw [get_extract d0 0 _ k (by omega) (by omega), Nat.zero_add]
        rcases Nat.lt_or_ge g.K cp with hK | hK
        · rw [Array.getElem?_append, hvs]
          simp only [lt_mul_of_lt hk hK, ↓reduceIte]
          rw [payload_get h.vis_size hK hk, ← pageAt_get ps v g.K k (by omega)]
          exact hv hK k hk'
        · have hKe : g.K = cp := by have := h.K_le; omega
          rw [Array.getElem?_append, hvs, ← hKe]
          simp only [show ¬ g.K * ps + k < g.K * ps by omega, ↓reduceIte,
            show g.K * ps + k - g.K * ps = k by omega]
          exact ht hKe k hk'
  · rw [Array.getElem?_eq_none (by simp only [Array.size_extract]; omega),
      Array.getElem?_eq_none (by omega)]

/-! ## Every crash content holds the synced bytes -/

/-- What `Dur` needs of a ghost to say something about logical bytes: the snapshot pages are
full valid pages, and the durable partial page validates to its checksum, which is partial. -/
structure GhostOk (ps : Nat) (g : Ghost) : Prop where
  ps_pos : 0 < ps
  full : ∀ i, i < g.K → FullPage ps (pageAt ps g.snap i)
  part : ∀ d0 a, g.dpage = some (d0, a) → pageResult d0 = some a ∧ a.len.toNat < ps

theorem GhostOk.snap_size {ps : Nat} {g : Ghost} (h : GhostOk ps g) :
    g.K * (ps + 12) ≤ g.snap.size := by
  rcases Nat.eq_zero_or_pos g.K with h0 | h0
  · rw [h0, Nat.zero_mul]; exact Nat.zero_le _
  · have := FullPage.inside (h.full (g.K - 1) (by omega))
    rwa [Nat.sub_add_cancel h0] at this

/-- The length of the synced bytes. -/
theorem GhostOk.synced_size {ps : Nat} {g : Ghost} (h : GhostOk ps g) :
    (synced ps g).size = syncedLen ps g := by
  cases hd : g.dpage with
  | none => simp only [synced, syncedLen, hd, Array.size_append, payload_size h.snap_size]; rfl
  | some p =>
    obtain ⟨d0, a⟩ := p
    have := pageResult_len (h.part d0 a hd).1
    simp only [synced, syncedLen, hd, Array.size_append, payload_size h.snap_size,
      Array.size_extract]
    omega

theorem div_mod_page {ps K r : Nat} (hps : 0 < ps) (hr : r < ps) :
    (K * ps + r) / ps = K ∧ (K * ps + r) % ps = r := by
  rw [Nat.add_comm, Nat.add_mul_div_right _ _ hps, Nat.add_mul_mod_self_right,
    Nat.div_eq_of_lt hr, Nat.mod_eq_of_lt hr, Nat.zero_add]
  exact ⟨rfl, rfl⟩

/--
A crash content `c` that satisfies `Dur` of a ghost `g` holds the synced
bytes of `g` as a recoverable prefix: `validate_page` accepts every snapshot page as full with
the snapshot's bytes, and accepts page `K` with a checksum that covers at least the durable
partial bytes, which are those of `d0`.

Hypothesis `hg` (`GhostOk`): facts about the ghost alone, which `Inv` and `AllFull` of the
visible file give (`Inv.ghostOk`).
Does not cover: bytes after the synced ones, which may be anything a later write left.
-/
theorem dur_prefixHeld {ps : Nat} {g : Ghost} {c : Bytes} (hg : GhostOk ps g)
    (hd : Dur ps g c) : PrefixHeld ps c (synced ps g) := by
  have hps := hg.ps_pos
  have hss := payload_size hg.snap_size
  obtain ⟨hKc, hpages, hpart⟩ := hd
  have hsz := hg.synced_size
  have hsnap : ∀ i k, i < g.K → k < ps →
      c[i * (ps + 12) + k]? = (synced ps g)[i * ps + k]? := by
    intro i k hi hk
    rw [synced, Array.getElem?_append, hss]
    simp only [lt_mul_of_lt hk hi, ↓reduceIte]
    rw [payload_get hg.snap_size hi hk, ← pageAt_get ps c i k (by omega),
      ← pageAt_get ps g.snap i k (by omega), hpages i hi]
  have hfull : ∀ i, i < g.K → (i + 1) * (ps + 12) ≤ c.size ∧ FullPage ps (pageAt ps c i) := by
    intro i hi
    refine ⟨Nat.le_trans (Nat.mul_le_mul_right (k := ps + 12) (show i + 1 ≤ g.K by omega)) hKc,
      ?_⟩
    rw [hpages i hi]; exact hg.full i hi
  apply (prefixHeld_iff hps).mpr
  cases hdp : g.dpage with
  | none =>
    have hL : (synced ps g).size = g.K * ps + 0 := by rw [hsz]; simp only [syncedLen, hdp]
    obtain ⟨hdiv, hmod⟩ := div_mod_page (K := g.K) hps hps
    refine ⟨?_, fun i k hk hj => ?_⟩
    · rw [hL]; unfold ValidPrefix; rw [hdiv, hmod]
      exact ⟨hfull, fun hm => absurd rfl hm⟩
    · rw [hL] at hj
      exact hsnap i k (lt_of_mul_add_lt (by omega)) hk
  | some p =>
    obtain ⟨d0, a⟩ := p
    obtain ⟨hres, hlt⟩ := hg.part d0 a hdp
    obtain ⟨hK1, hkept⟩ := hpart d0 a hdp
    obtain ⟨x, hx, hax, hbytes⟩ := kept_result hkept hres
    have hlen := pageResult_len hres
    have hL : (synced ps g).size = g.K * ps + a.len.toNat := by
      rw [hsz]; simp only [syncedLen, hdp]
    obtain ⟨hdiv, hmod⟩ := div_mod_page (K := g.K) hps hlt
    refine ⟨?_, fun i k hk hj => ?_⟩
    · rw [hL]; unfold ValidPrefix; rw [hdiv, hmod]
      exact ⟨hfull, fun _ => ⟨hK1, x, hx, hax⟩⟩
    · rw [hL] at hj
      rcases idx_cases2 (Nat.le_of_lt hlt) hj with hi | ⟨rfl, hk'⟩
      · exact hsnap i k hi hk
      · have h1 := congrArg (·[k]?) hbytes
        rw [get_extract _ 0 _ k (by omega) (by rw [pageAt_size _ _ _ hK1]; omega),
          get_extract d0 0 _ k (by omega) (by omega), Nat.zero_add,
          pageAt_get ps c g.K k (by omega)] at h1
        rw [h1, show synced ps g = payload ps g.snap g.K ++ d0.extract 0 a.len.toNat by
          simp only [synced, hdp], Array.getElem?_append, hss]
        simp only [show ¬ g.K * ps + k < g.K * ps by omega, ↓reduceIte,
          show g.K * ps + k - g.K * ps = k by omega]
        rw [get_extract d0 0 _ k (by omega) (by omega), Nat.zero_add]

/-! ## The ghosts of a writer -/

section inv

open Commonware.Proofs.PagedSync

variable {Phase : Type}

/-- The facts `dur_prefixHeld` needs hold for the ghost of the invariant when the visible
pages below `current_page` are valid full pages (`hfull`). `Inv` does not say that: open
validates only the last page. -/
theorem Inv.ghostOk {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    (hfull : AllFull s g.f.visible) : GhostOk (psOf s) g where
  ps_pos := h.shape.ps_pos
  full i hi := by
    rw [← h.snap_eq i hi]
    exact hfull i (Nat.lt_of_lt_of_le hi h.K_le)
  part d0 a hd := by
    obtain ⟨_, h2, h3, _⟩ := h.dur_part d0 a hd
    exact ⟨h2, h3⟩

/-- The ghost of a `Clean` state built from the visible file also meets `GhostOk`. -/
theorem Inv.cleanGhostOk {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    (hfull : AllFull s g.f.visible) : GhostOk (psOf s) (cleanGhost s g.f g.nm) where
  ps_pos := h.shape.ps_pos
  full i hi := hfull i hi
  part d0 a hd := by
    cases hp : s.partial_page_state with
    | none => simp [cleanGhost, hp] at hd
    | some p =>
      simp only [cleanGhost, hp, Option.map_some, Option.some.injEq, Prod.mk.injEq] at hd
      obtain ⟨rfl, rfl⟩ := hd
      obtain ⟨h1, h2, _⟩ := h.vis.part p hp
      exact ⟨h1, h2⟩

theorem Inv.vis_size {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g) :
    cpOf s * (psOf s + 12) ≤ g.f.visible.size := by
  rw [h.vis.size, Nat.add_mul]
  exact Nat.le_add_right _ _

/-- The bytes the durable checksum covers are on visible page `K`: the visible file is a crash
content, so its page `K` is a kept rewrite of `d0`. -/
theorem Inv.vis_kept {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    {d0 : Bytes} {a : ActiveChecksum} (hd : g.dpage = some (d0, a)) :
    ∀ k, k < a.len.toNat → (pageAt (psOf s) g.f.visible g.K)[k]? = d0[k]? := by
  intro k hk
  obtain ⟨_, _, hpart⟩ := h.dur _ (Cuts.visible g.f)
  obtain ⟨hK1, hkept⟩ := hpart d0 a hd
  obtain ⟨_, h2, _⟩ := h.dur_part d0 a hd
  obtain ⟨_, _, _, hbytes⟩ := kept_result hkept h2
  have hlen := pageResult_len h2
  have h1 := congrArg (·[k]?) hbytes
  rwa [get_extract _ 0 _ k (by omega) (by rw [pageAt_size _ _ _ hK1]; omega),
    get_extract d0 0 _ k (by omega) (by omega), Nat.zero_add] at h1

theorem Inv.covers {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g) :
    Covers (psOf s) g.f.visible (cpOf s) (tipOf w s) g where
  ps_pos := h.shape.ps_pos
  K_le := h.K_le
  vis_size := Inv.vis_size h
  snap := h.snap_eq
  part d0 a hd := by
    obtain ⟨h1, h2, h3, _, h5⟩ := h.dur_part d0 a hd
    exact ⟨h3, by omega, fun _ => Inv.vis_kept h hd, fun hK => (h5 hK).1⟩

theorem Inv.cleanCovers {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g) :
    Covers (psOf s) g.f.visible (cpOf s) (tipOf w s) (cleanGhost s g.f g.nm) where
  ps_pos := h.shape.ps_pos
  K_le := Nat.le_refl _
  vis_size := Inv.vis_size h
  snap _ _ := rfl
  part d0 a hd := by
    cases hp : s.partial_page_state with
    | none => simp [cleanGhost, hp] at hd
    | some p =>
      simp only [cleanGhost, hp, Option.map_some, Option.some.injEq, Prod.mk.injEq] at hd
      obtain ⟨rfl, rfl⟩ := hd
      obtain ⟨_, h2, _, _, h5⟩ := h.vis.part p hp
      have hsz : (cpOf s + 1) * (psOf s + 12) ≤ g.f.visible.size := by
        have := h.vis.size; simp [hp] at this; omega
      refine ⟨h2, by rw [pageAt_size _ _ _ hsz]; omega, fun hK => absurd hK (Nat.lt_irrefl _),
        fun _ k hk => h5 k hk⟩

end inv

theorem extract_self (A : Bytes) : A.extract 0 A.size = A := by
  apply Array.ext_getElem?
  intro j
  by_cases hj : j < A.size
  · rw [get_extract A 0 A.size j (by omega) (by omega), Nat.zero_add]
  · rw [Array.getElem?_eq_none (by simp only [Array.size_extract]; omega),
      Array.getElem?_eq_none (by omega)]

/-- Prefixes of prefixes. -/
theorem IsPre.extract {A B : Bytes} {m n : Nat} (hp : IsPre A B) (hm : m ≤ A.size) (hmn : m ≤ n)
    (hn : n ≤ B.size) : IsPre (A.extract 0 m) (B.extract 0 n) := by
  refine ⟨by simp only [Array.size_extract]; omega, fun j hj => ?_⟩
  simp only [Array.size_extract] at hj
  rw [get_extract A 0 m j (by omega) (by omega), get_extract B 0 n j (by omega) (by omega)]
  exact hp.2 _ (by omega)

section inv2

open Commonware.Proofs.PagedSync

variable {Phase : Type}

theorem dataOf_size {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g) :
    (dataOf w s g.f).size = PagedInv.sizeOf s := by
  rw [dataOf, Array.size_append, payload_size (Inv.vis_size h), h.shape.sizeOf_eq]

/--
The bytes the last completed sync made durable are the first `syncedLen` logical
bytes the writer holds (full pages a read sees, then the tip buffer), and there are no more of
them than `Writer::size`.

Hypothesis: `Inv s w g`. Does not cover: that the writer holds the bytes a caller appended
(that is the business of the append and flush specs).
-/
theorem Inv.synced_prefix {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g) :
    (dataOf w s g.f).extract 0 (syncedLen (psOf s) g) = synced (psOf s) g ∧
      syncedLen (psOf s) g ≤ PagedInv.sizeOf s := by
  rw [h.shape.sizeOf_eq]
  exact (Inv.covers h).extract

/-- The ghost rebuilt from the visible file never holds fewer durable bytes. -/
theorem Inv.syncedLen_le_clean {s : Writer Blob Phase} {w : World} {g : Ghost}
    (h : Inv s w g) : syncedLen (psOf s) g ≤ syncedLen (psOf s) (cleanGhost s g.f g.nm) := by
  have hcl : syncedLen (psOf s) (cleanGhost s g.f g.nm) = cpOf s * psOf s +
      match s.partial_page_state with
      | some a => a.len.toNat
      | none => 0 := by
    cases hp : s.partial_page_state <;> simp [syncedLen, cleanGhost, hp]
  rw [hcl]
  have hKc := Nat.mul_le_mul_right (k := psOf s) h.K_le
  cases hd : g.dpage with
  | none => simp only [syncedLen, hd]; split <;> omega
  | some p =>
    obtain ⟨d0, a⟩ := p
    obtain ⟨_, _, hlt, _, h5⟩ := h.dur_part d0 a hd
    simp only [syncedLen, hd]
    rcases Nat.lt_or_ge g.K (cpOf s) with hK | hK
    · have := Nat.mul_le_mul_right (k := psOf s) (show g.K + 1 ≤ cpOf s by omega)
      rw [Nat.succ_mul] at this
      split <;> omega
    · have hKe : g.K = cpOf s := by have := h.K_le; omega
      have hps : s.partial_page_state ≠ none := by
        intro hn
        cases hc : cleanB s.sync_state
        · have := h.ds_dirty hc
          simp [hKe, hd, h.shape.ds_none hn] at this
        · have := (h.ds_clean hc).2.2
          rw [hd, hn] at this
          cases this
      obtain ⟨p, hp⟩ := Option.ne_none_iff_exists'.mp hps
      have := (h5 hKe).2 p hp
      simp only [hp, hKe]
      omega

end inv2

section inv3

open Commonware.Proofs.PagedSync

variable {Phase : Type}

/-- In a `Clean` state with every buffered byte flushed, all logical bytes are durable. -/
theorem Inv.syncedLen_clean {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    (hc : cleanB s.sync_state = true) (hf : Flushed s) :
    syncedLen (psOf s) g = PagedInv.sizeOf s := by
  obtain ⟨hK, _, hdp⟩ := h.ds_clean hc
  rw [Flushed, ← h.shape.tip_size] at hf
  rw [h.shape.sizeOf_eq]
  cases hp : s.partial_page_state with
  | none =>
    have : (tipOf w s).size = 0 := by
      apply Classical.byContradiction
      intro hn
      obtain ⟨a, ha, _⟩ := hf hn
      rw [hp] at ha; cases ha
    simp only [syncedLen, hdp, hp, hK, Option.map_none, this]
  | some p =>
    obtain ⟨h1, _, _, h4, _⟩ := h.vis.part p hp
    have hlen := pageResult_len h1
    have hne : (tipOf w s).size ≠ 0 := by omega
    obtain ⟨a, ha, hal⟩ := hf hne
    rw [hp] at ha
    cases ha
    simp only [syncedLen, hdp, hp, hK, Option.map_some, hal]

/-- In a `Clean` and `Flushed` state the synced bytes are all the logical bytes. -/
theorem Inv.synced_clean {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    (hc : cleanB s.sync_state = true) (hf : Flushed s) :
    synced (psOf s) g = dataOf w s g.f := by
  rw [← (Inv.synced_prefix h).1, Inv.syncedLen_clean h hc hf, ← dataOf_size h, extract_self]

/-- What the ghost made durable is a prefix of what the ghost of the visible file holds. -/
theorem Inv.synced_pre_clean {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g) :
    IsPre (synced (psOf s) g) (synced (psOf s) (cleanGhost s g.f g.nm)) := by
  have h1 := Inv.synced_prefix h
  have h2 := (Inv.cleanCovers h).extract
  rw [← h1.1, ← h2.1]
  have hd := dataOf_size h
  exact (IsPre.refl _).extract (by omega) (Inv.syncedLen_le_clean h)
    (by rw [dataOf, Array.size_append, payload_size (Inv.vis_size h)]; exact h2.2)

/--
Under the invariant, every crash content `c` the invariant allows, that is `Dur` of
the ghost, or `Dur` of the ghost of the visible file (what a sync that completed behind the
writer's back made durable), holds the synced bytes as a recoverable prefix.

Hypotheses: `Inv s w g`, and `hfull`: the visible pages below `current_page` are valid full
pages (established by open or by truncate after a scan, kept by every method). Does not
cover: anything after the synced bytes.
-/
theorem Inv.prefixHeld {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    (hfull : AllFull s g.f.visible) {c : Bytes}
    (hc : Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c) :
    PrefixHeld (psOf s) c (synced (psOf s) g) := by
  rcases hc with hc | hc
  · exact dur_prefixHeld (Inv.ghostOk h hfull) hc
  · exact (dur_prefixHeld (Inv.cleanGhostOk h hfull) hc).pre (Inv.synced_pre_clean h)

/-- `ValidPrefix` of every length up to `syncedLen` follows. -/
theorem Inv.validPrefix {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    (hfull : AllFull s g.f.visible) {c : Bytes}
    (hc : Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c)
    {n : Nat} (hn : n ≤ syncedLen (psOf s) g) : ValidPrefix (psOf s) c n := by
  have := (Inv.prefixHeld h hfull hc).valid
  rw [(Inv.covers h).synced_size] at this
  exact this.mono hn

end inv3

/-! ## In the terms of the journal -/

section journal

open Commonware.Proofs.PagedSync

variable {Phase : Type}

/-- `D` logical bytes of the writer `s` are durable: the invariant holds for a ghost of the
blob named `nm` that made at least `D` bytes durable, and the visible pages below
`current_page` are valid full pages. -/
def DurableLen (s : Writer Blob Phase) (w : World) (nm : BlobName) (D : Nat) : Prop :=
  ∃ g, Inv s w g ∧ AllFull s g.f.visible ∧ g.nm = nm ∧ D ≤ syncedLen (psOf s) g

/-- Every crash state of `w'` holds the bytes the ghost `g` made durable, as content and as
valid prefixes of every shorter length. -/
def DurableOk (s : Writer Blob Phase) (g : Ghost) (w' : World) : Prop :=
  CrashSafe (FileIn s.blob.val.id g.nm (PrefixHeld (psOf s) · (synced (psOf s) g))) w' ∧
    ∀ n, n ≤ syncedLen (psOf s) g →
      CrashSafe (FileIn s.blob.val.id g.nm (ValidPrefix (psOf s) · n)) w'

/-- From `crashOk`, the invariant of the starting state and the validity of its pages. -/
theorem durableOk_of_crashOk {s : Writer Blob Phase} {w w' : World} {g : Ghost}
    (h : Inv s w g) (hfull : AllFull s g.f.visible) (hk : crashOk s g w') : DurableOk s g w' :=
  ⟨CrashSafe.file_mono (fun _ hc => Inv.prefixHeld h hfull hc) hk,
    fun _ hn => CrashSafe.file_mono (fun _ hc => Inv.validPrefix h hfull hc hn) hk⟩

/--
While the invariant holds, every crash state links the blob under its name, and
its bytes hold the synced bytes and a valid prefix of every length up to `syncedLen`.

Hypotheses: `Inv s w g` and `hfull` (`AllFull` of the visible file). Does not cover: bytes
after `syncedLen`.
-/
theorem Inv.durableOk {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    (hfull : AllFull s g.f.visible) : DurableOk s g w :=
  durableOk_of_crashOk h hfull (CrashSafe.file_mono (fun _ hc => Or.inl hc) h.crashSafe)

/-- The form the journal uses: a durable length is a valid prefix of every
crash state. -/
theorem DurableLen.crashSafe {s : Writer Blob Phase} {w : World} {nm : BlobName} {D : Nat}
    (h : DurableLen s w nm D) :
    CrashSafe (FileIn s.blob.val.id nm (ValidPrefix (psOf s) · D)) w := by
  obtain ⟨g, hi, hf, rfl, hD⟩ := h
  exact (Inv.durableOk hi hf).2 D hD

/--
Wherever a method stops with `crashOk` (error or crash), every crash state
holds the bytes the starting ghost made durable, and their valid prefixes.

Hypotheses: `Inv s w g` and `hfull` (`AllFull`) of the starting state, and `crashOk s g w'`
from the method's spec.
-/
theorem crashOk_durable {s : Writer Blob Phase} {w w' : World} {g : Ghost} (h : Inv s w g)
    (hfull : AllFull s g.f.visible) (hk : crashOk s g w') :
    ∀ n, n ≤ syncedLen (psOf s) g →
      CrashSafe (FileIn s.blob.val.id g.nm (ValidPrefix (psOf s) · n)) w' :=
  (durableOk_of_crashOk h hfull hk).2

/--
If the writer `s'` holds what `s` held and more, and made at least as much
durable, then what `s` made durable is a prefix of what `s'` made durable, so every crash
state of `w'` still holds it.

Hypotheses: both invariants, `hfull'` (`AllFull` of the later state, which an Ok method
gives from `AllFull` of the earlier one), the same page size, the logical bytes of `s` a
prefix of those of `s'`, and the durable length not lower (what an Ok method promises).
-/
theorem Inv.growth {Phase' : Type} {s : Writer Blob Phase} {s' : Writer Blob Phase'}
    {w w' : World} {g g' : Ghost} (h : Inv s w g) (h' : Inv s' w' g')
    (hfull' : AllFull s' g'.f.visible)
    (hps : psOf s' = psOf s) (hpre : IsPre (dataOf w s g.f) (dataOf w' s' g'.f))
    (hlen : syncedLen (psOf s) g ≤ syncedLen (psOf s') g') :
    IsPre (synced (psOf s) g) (synced (psOf s') g') ∧
      CrashSafe (FileIn s'.blob.val.id g'.nm (PrefixHeld (psOf s) · (synced (psOf s) g))) w' := by
  have h1 := Inv.synced_prefix h
  have h2 := Inv.synced_prefix h'
  have hp : IsPre (synced (psOf s) g) (synced (psOf s') g') := by
    rw [← h1.1, ← h2.1]
    exact hpre.extract (by rw [dataOf_size h]; exact h1.2) hlen
      (by rw [dataOf_size h']; exact h2.2)
  refine ⟨hp, CrashSafe.file_mono (fun c hc => ?_) (Inv.durableOk h' hfull').1⟩
  have := hc.pre hp
  rwa [hps] at this

/-- Dropping a writer on an idle world adds no crash state: one reference less on the counted
`Arc` of the blob handle, whose count `Inv` keeps live, at the last one the destructor of the
blob handle under `BlobDropSafe`, then the drop of the tip buffer (`wp_drop_writer_with`). -/
theorem Inv.drop [core.marker.Destruct Blob] (hdrop : BlobDropSafe) {s : Writer Blob Phase}
    {w : World} {g : Ghost} (h : Inv s w g) (hi : w.pending = []) :
    wp (core.mem.drop_glue s) (safePost (FileIn s.blob.val.id g.nm (Dur (psOf s) g))
      fun _ _ => True) w :=
  wp_drop_writer_with (hs := []) hdrop s hi h.held.fresh h.held.wf h.crashSafe h.alive
    (by rw [List.append_nil]; exact h.shape.tip.bufs) (by rw [List.append_nil]; exact h.out) _
    (fun _ hc _ _ _ _ => ⟨hc, trivial⟩) fun _ hc => hc

end journal

section syncj

open Commonware.Proofs.PagedSync

variable {Phase : Type}

/-- The postcondition of `Writer::sync` in the terms of the journal. Ok: every logical byte of
the writer is durable (`DurableLen` of `size`), the size and blob are unchanged, and every
crash state holds all logical bytes the writer held before the call, as content and as a valid
prefix of `size`. Error or crash: `DurableOk` of the starting ghost. No panic. -/
def journalSyncPost (w : World) (s : Writer Blob Phase) (g : Ghost) :
    Post (RRes (Writer Blob Phase)) where
  ok r w' :=
    match r with
    | .Ok s' =>
      DurableLen s' w' g.nm (PagedInv.sizeOf s') ∧ PagedInv.sizeOf s' = PagedInv.sizeOf s ∧
        s'.blob = s.blob ∧ psOf s' = psOf s ∧
        CrashSafe (FileIn s.blob.val.id g.nm fun c =>
          PrefixHeld (psOf s) c (dataOf w s g.f) ∧ ValidPrefix (psOf s) c (PagedInv.sizeOf s)) w'
    | .Err _ => DurableOk s g w'
  panic := False
  crash w' := DurableOk s g w'
  div := False

/--
`Writer::sync` (the body `Writer.sync.closure_0`) in the terms of the journal:
after Ok every logical byte is durable and recoverable from every crash state, after an error
or a crash the bytes the last completed sync made durable still are.

Premises: `Inv s w g`, `hfull` (`AllFull` of the visible file) and `hsync`: this run of
`sync` meets `syncPost`, which `PagedInv.sync_spec` proves for a tip of less than one page.
This lemma only restates the postcondition.
-/
theorem sync_journal [core.marker.Destruct Blob] {s : Writer Blob Phase} {w : World}
    {g : Ghost} (h : Inv s w g) (hfull : AllFull s g.f.visible)
    (hsync : wp (Writer.sync.closure_0 s) (syncPost w s g) w) :
    wp (Writer.sync.closure_0 s) (journalSyncPost w s g) w := by
  apply wp_mono hsync
  · intro r w' hr
    cases r with
    | Ok s' =>
      obtain ⟨⟨g', hi', hnm, hdata, _, hkeep, _⟩, hc, hf, hblob, hcache, hsize⟩ := hr
      have hfull' := hkeep hfull
      have hps : psOf s' = psOf s := by unfold psOf; rw [hcache]
      have hsl := Inv.syncedLen_clean hi' hc hf
      have hsy := Inv.synced_clean hi' hc hf
      refine ⟨⟨g', hi', hfull', hnm, Nat.le_of_eq hsl.symm⟩, hsize, hblob, hps, ?_⟩
      have hcs := (Inv.durableOk hi' hfull').1
      rw [hsy, hdata, hblob, hnm, hps] at hcs
      refine CrashSafe.file_mono (fun c hc' => ⟨hc', ?_⟩) hcs
      have := hc'.valid
      rwa [dataOf_size h] at this
    | Err e => exact durableOk_of_crashOk h hfull hr
  · exact id
  · intro w' hc
    exact durableOk_of_crashOk h hfull hc
  · intro _
    trivial

end syncj

/-! ## The hypotheses are satisfiable -/

section sat

open Commonware.Proofs.PagedSync

/-- `GhostOk` holds for a ghost with nothing durable. -/
theorem ghostOk_empty (f : File) (nm : BlobName) : GhostOk 1 ⟨f, nm, 0, #[], none⟩ where
  ps_pos := Nat.one_pos
  full _ hi := absurd hi (Nat.not_lt_zero _)
  part _ _ hd := by cases hd

variable {Phase : Type}

/-- The hypotheses of `Inv.growth` besides the invariants hold for a writer against itself. -/
theorem growth_sat {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    (hfull : AllFull s g.f.visible) :
    IsPre (synced (psOf s) g) (synced (psOf s) g) ∧
      CrashSafe (FileIn s.blob.val.id g.nm (PrefixHeld (psOf s) · (synced (psOf s) g))) w :=
  Inv.growth h h hfull rfl (IsPre.refl _) (Nat.le_refl _)

/-- A durable length exists whenever the invariant and `AllFull` hold. -/
theorem durableLen_sat {s : Writer Blob Phase} {w : World} {g : Ghost} (h : Inv s w g)
    (hfull : AllFull s g.f.visible) : DurableLen s w g.nm (syncedLen (psOf s) g) :=
  ⟨g, h, hfull, rfl, Nat.le_refl _⟩

/-- `AllFull` is satisfiable: it holds for any bytes when no full page is on the blob. -/
theorem allFull_of_cp_zero {s : Writer Blob Phase} (h0 : cpOf s = 0) (v : Bytes) :
    AllFull s v :=
  fun i hi => absurd hi (by rw [h0]; exact Nat.not_lt_zero i)

end sat

end Commonware.Proofs.PagedJournal
