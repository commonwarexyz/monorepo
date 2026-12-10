import Commonware.Proofs.PagedWriterScanJournal
import Commonware.Proofs.PagedWriterOpenAgain

/-!
# The recoverable bytes of a paged blob, as a function of its physical bytes

Recovery of a paged blob (`Recovery::open`, then the forward scan, then `truncate`) keeps
the longest prefix of valid pages. This file defines that prefix on the physical bytes alone
and proves the laws the composed statement of `PagedWriterSession.lean` needs.

```text
 physical c     | page 0 | ... | page q-1 | page q            | anything
                  full, valid               invalid, missing, or valid with len < ps
 validLen c     q * ps (+ len of page q if it is valid)       the forward scan over all pages
 validData c    the first validLen logical bytes of c         ps bytes of each full page
 Keeps c c'     every valid page of c is valid in c', its checksum covers at least as many
                bytes and the covered bytes are the same
```

The invariant on disk contents is `PrefixHeld ps c D` (the bytes `D` are a recoverable prefix
of `c`). It is kept by `Keeps`, every content `OpenSafe` allows keeps the content it
came from, and a held prefix is a prefix of `validData`. No statement here assumes anything
about the checksum function.
-/

namespace Commonware.Proofs.PagedSession

open Commonware Commonware.Runtime
open commonware_runtime.utils.buffer.paged
open Commonware.Proofs.Paged Commonware.Proofs.PagedInv Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedJournal (ValidPrefix PrefixHeld Agree IsPre prefixHeld_iff
  pageResult_len pageAt_get get_extract idx_cases lt_mul_of_lt decomp payload_get kept_result)
open Commonware.Proofs.PagedScan (fwdLen fwdLen_stop fwdLen_validPrefix fwdLen_bounds
  validPrefix_page valid_lt_kept)
open Commonware.Proofs.PagedOpen (OpenSafe TailCut openImage keptPages partScan reopen_kept
  openImage_safe keptPages_mul_le open_retains partScan_some trimmed trimmed_size slotOff
  slotOff_bounds size_writeMasked_inside)

/-! ## The longest valid prefix -/

/-- The length of the longest recoverable prefix of the physical bytes `c`: what the forward
scan of `recoverable_prefix_len` computes when it reads every whole page of `c`. -/
def validLen (ps : Nat) (c : Bytes) : Nat := fwdLen ps c (c.size / (ps + 12)) 0

/-- The first `n` logical bytes of the physical bytes `c`: `ps` bytes of each page, then
the first `n % ps` bytes of the next page. -/
def logical (ps : Nat) (c : Bytes) (n : Nat) : Bytes :=
  payload ps c (n / ps) ++ (pageAt ps c (n / ps)).extract 0 (n % ps)

/-- The logical bytes of the longest recoverable prefix of `c`. -/
def validData (ps : Nat) (c : Bytes) : Bytes := logical ps c (validLen ps c)

/-- The scanned length is a recoverable length. -/
theorem validLen_valid {ps : Nat} (hps : 0 < ps) (c : Bytes) :
    ValidPrefix ps c (validLen ps c) :=
  fwdLen_validPrefix hps (fun j hj => absurd hj (Nat.not_lt_zero _))
    (by rw [Nat.zero_add]; exact Nat.div_mul_le_self _ _)

/-- No longer length is recoverable: `validLen` is the longest valid prefix. -/
theorem validLen_max {ps : Nat} (hps : 0 < ps) {c : Bytes} {m : Nat}
    (h : ValidPrefix ps c m) : m ≤ validLen ps c := by
  rcases Nat.lt_or_ge (validLen ps c) m with hlt | hge
  · exfalso
    unfold validLen at hlt
    obtain ⟨q, -, h2, -, h4⟩ := fwdLen_stop ps c (c.size / (ps + 12)) 0
    rw [Nat.zero_add] at h2 h4
    rcases h4 with ⟨h5, h6⟩ | ⟨a, -, h6, h7, h8⟩
    · obtain ⟨hin, x, hx, -⟩ := validPrefix_page (q := q) hps h (by omega)
      rcases h6 with h6 | h6
      · have := (Nat.le_div_iff_mul_le (show 0 < ps + 12 by omega)).mpr hin
        omega
      · rw [h6] at hx
        cases hx
    · obtain ⟨-, x, hx, hl⟩ := validPrefix_page (q := q) hps h (by omega)
      rw [h6] at hx
      cases hx
      omega
  · exact hge

/-- The scanned length is at most the logical capacity of the whole pages of `c`. -/
theorem validLen_le (ps : Nat) (c : Bytes) : validLen ps c ≤ c.size / (ps + 12) * ps := by
  have := (fwdLen_bounds ps c (c.size / (ps + 12)) 0).2
  rw [Nat.zero_add] at this
  exact this

/-! ## The logical bytes of a valid prefix -/

/-- The pages a valid prefix fills lie inside the file. -/
theorem valid_pages_inside {ps : Nat} {c : Bytes} {n : Nat} (h : ValidPrefix ps c n) :
    n / ps * (ps + 12) ≤ c.size := by
  rcases Nat.eq_zero_or_pos (n / ps) with h0 | hpos
  · rw [h0, Nat.zero_mul]
    exact Nat.zero_le _
  · have := (h.1 (n / ps - 1) (by omega)).1
    rw [Nat.sub_add_cancel hpos] at this
    exact this

/-- The logical bytes of a valid prefix of length `n` are `n` bytes. -/
theorem logical_size {ps : Nat} (hps : 0 < ps) {c : Bytes} {n : Nat} (h : ValidPrefix ps c n) :
    (logical ps c n).size = n := by
  have hpay := valid_pages_inside h
  have hdm := Nat.div_add_mod' n ps
  unfold logical
  rw [Array.size_append, Commonware.Proofs.PagedJournal.payload_size hpay, Array.size_extract]
  by_cases hr : n % ps = 0
  · omega
  · have hin := (h.2 hr).1
    rw [pageAt_size ps c _ hin]
    have := Nat.mod_lt n hps
    omega

/-- The logical bytes of a valid prefix are the bytes of `c`, page by page. -/
theorem logical_agree {ps : Nat} (hps : 0 < ps) {c : Bytes} {n : Nat}
    (h : ValidPrefix ps c n) : Agree ps c (logical ps c n) := by
  intro i k hk hj
  rw [logical_size hps h] at hj
  have hpay := valid_pages_inside h
  have hsz := Commonware.Proofs.PagedJournal.payload_size hpay
  unfold logical
  rcases idx_cases hk hj with hi | ⟨rfl, hk'⟩
  · rw [Array.getElem?_append_left (by rw [hsz]; exact lt_mul_of_lt hk hi)]
    exact (payload_get hpay hi hk).symm
  · have hin := (h.2 (by omega)).1
    rw [Array.getElem?_append_right (by rw [hsz]; omega), hsz, Nat.add_sub_cancel_left,
      get_extract _ 0 _ k (by omega) (by rw [pageAt_size _ _ _ hin]; omega), Nat.zero_add,
      pageAt_get ps c _ k (by omega)]

/-- A valid prefix is held, with its logical bytes. -/
theorem logical_held {ps : Nat} (hps : 0 < ps) {c : Bytes} {n : Nat} (h : ValidPrefix ps c n) :
    PrefixHeld ps c (logical ps c n) :=
  (prefixHeld_iff hps).mpr ⟨by rw [logical_size hps h]; exact h, logical_agree hps h⟩

theorem validData_size {ps : Nat} (hps : 0 < ps) (c : Bytes) :
    (validData ps c).size = validLen ps c :=
  logical_size hps (validLen_valid hps c)

/-- Every content holds its own valid data as a recoverable prefix. -/
theorem validData_held {ps : Nat} (hps : 0 < ps) (c : Bytes) :
    PrefixHeld ps c (validData ps c) :=
  logical_held hps (validLen_valid hps c)

/-- A prefix of the same length is the same bytes. -/
theorem isPre_eq {a b : Bytes} (h : IsPre a b) (hs : b.size ≤ a.size) : a = b := by
  apply Array.ext_getElem?
  intro j
  by_cases hj : j < a.size
  · exact h.2 j hj
  · rw [Array.getElem?_eq_none (by omega), Array.getElem?_eq_none (by have := h.1; omega)]

/--
Monotonicity. Bytes that a content holds as a recoverable prefix are a prefix of its valid
data: recovery returns them and possibly more. Premise: the page size is not zero.
-/
theorem held_pre {ps : Nat} (hps : 0 < ps) {c D : Bytes} (h : PrefixHeld ps c D) :
    IsPre D (validData ps c) := by
  obtain ⟨hv, ha⟩ := (prefixHeld_iff hps).mp h
  have hle := validLen_max hps hv
  have ha' := logical_agree hps (validLen_valid hps c)
  have hsz := validData_size hps c
  refine ⟨by rw [hsz]; exact hle, fun j hj => ?_⟩
  obtain ⟨i, k, hk, rfl⟩ := decomp hps j
  rw [← ha i k hk hj]
  exact ha' i k hk (by rw [logical_size hps (validLen_valid hps c)]; omega)

/-- A held prefix as long as the valid prefix is the valid data. -/
theorem held_exact {ps : Nat} (hps : 0 < ps) {c D : Bytes} (h : PrefixHeld ps c D)
    (hs : validLen ps c ≤ D.size) : D = validData ps c :=
  isPre_eq (held_pre hps h) (by rw [validData_size hps]; exact hs)

/-! ## Contents that keep the valid pages of another -/

/-- Every valid page of `c` is a valid page of `c'`, its checksum covers at least as many
bytes, and the covered bytes are the same. Recovery of `c'` returns what recovery of `c`
returns, and possibly more. -/
def Keeps (ps : Nat) (c c' : Bytes) : Prop :=
  ∀ i x, (i + 1) * (ps + 12) ≤ c.size → pageResult (pageAt ps c i) = some x →
    (i + 1) * (ps + 12) ≤ c'.size ∧ ∃ x', pageResult (pageAt ps c' i) = some x' ∧
      x.len.toNat ≤ x'.len.toNat ∧
      ∀ k, k < x.len.toNat → (pageAt ps c' i)[k]? = (pageAt ps c i)[k]?

theorem Keeps.refl (ps : Nat) (c : Bytes) : Keeps ps c c :=
  fun _ x hin hx => ⟨hin, x, hx, Nat.le_refl _, fun _ _ => rfl⟩

theorem Keeps.trans {ps : Nat} {a b c : Bytes} (h1 : Keeps ps a b) (h2 : Keeps ps b c) :
    Keeps ps a c := by
  intro i x hin hx
  obtain ⟨hin1, x1, hx1, hl1, hb1⟩ := h1 i x hin hx
  obtain ⟨hin2, x2, hx2, hl2, hb2⟩ := h2 i x1 hin1 hx1
  exact ⟨hin2, x2, hx2, Nat.le_trans hl1 hl2,
    fun k hk => (hb2 k (Nat.lt_of_lt_of_le hk hl1)).trans (hb1 k hk)⟩

/--
The invariant is closed under `Keeps`: bytes that `c` holds as a recoverable prefix are held
by every content that keeps the valid pages of `c`. Premise: the page size is not zero.
-/
theorem Keeps.held {ps : Nat} (hps : 0 < ps) {c c' D : Bytes} (hk : Keeps ps c c')
    (h : PrefixHeld ps c D) : PrefixHeld ps c' D := by
  obtain ⟨hv, ha⟩ := (prefixHeld_iff hps).mp h
  refine (prefixHeld_iff hps).mpr ⟨⟨fun i hi => ?_, fun hr => ?_⟩, fun i k hk' hj => ?_⟩
  · obtain ⟨hin, x, hx, hl⟩ := hv.1 i hi
    obtain ⟨hin', x', hx', hle, -⟩ := hk i x hin hx
    have := (pageResult_len hx').2
    rw [pageAt_size ps c' i hin'] at this
    exact ⟨hin', x', hx', by omega⟩
  · obtain ⟨hin, x, hx, hl⟩ := hv.2 hr
    obtain ⟨hin', x', hx', hle, -⟩ := hk _ x hin hx
    exact ⟨hin', x', hx', by omega⟩
  · have hcov : ∃ x, (i + 1) * (ps + 12) ≤ c.size ∧ pageResult (pageAt ps c i) = some x ∧
        k < x.len.toNat := by
      rcases idx_cases hk' hj with hi | ⟨rfl, hk2⟩
      · obtain ⟨hin, x, hx, hl⟩ := hv.1 i hi
        exact ⟨x, hin, hx, by omega⟩
      · obtain ⟨hin, x, hx, hl⟩ := hv.2 (by omega)
        exact ⟨x, hin, hx, by omega⟩
    obtain ⟨x, hin, hx, hkx⟩ := hcov
    obtain ⟨hin', x', hx', -, hb⟩ := hk i x hin hx
    rw [← ha i k hk' hj, ← pageAt_get ps c' i k (by omega), ← pageAt_get ps c i k (by omega)]
    exact hb k hkx

/-- Contents that keep each other's valid pages have the same valid data. -/
theorem validData_keeps {ps : Nat} (hps : 0 < ps) {c c' : Bytes} (h1 : Keeps ps c c')
    (h2 : Keeps ps c' c) : validData ps c' = validData ps c := by
  have a := held_pre hps (h1.held hps (validData_held hps c))
  have b := held_pre hps (h2.held hps (validData_held hps c'))
  exact isPre_eq b a.1

/-- What a content that keeps `c` recovers to starts with what `c` recovers to. -/
theorem Keeps.pre {ps : Nat} (hps : 0 < ps) {c c' : Bytes} (h : Keeps ps c c') :
    IsPre (validData ps c) (validData ps c') :=
  held_pre hps (h.held hps (validData_held hps c))

/-- A content that holds the valid data of `c` holds every recoverable prefix of `c`. -/
theorem held_of_valid {ps : Nat} (hps : 0 < ps) {c c' D : Bytes}
    (h : PrefixHeld ps c' (validData ps c)) (hD : PrefixHeld ps c D) : PrefixHeld ps c' D :=
  h.pre (held_pre hps hD)

/-! ## What `open` keeps -/

/--
Every content `OpenSafe` allows keeps the valid pages of the content `open` started from.
The pages below the last kept page are the same bytes. The last kept page keeps its checksum
slot and the bytes that checksum covers, so it validates to a checksum that covers at least
as much (`kept_result`). No premise on the checksum function: a torn zeroing write that
makes the other slot verify can only add bytes.
-/
theorem keeps_of_openSafe {ps : Nat} {c0 c : Bytes} (h : OpenSafe ps c0 c) : Keeps ps c0 c := by
  obtain ⟨hk, hbelow, hlast, -⟩ := reopen_kept h
  intro i x hin hx
  have hi : i < keptPages ps c0 := valid_lt_kept hin hx
  have hin' : (i + 1) * (ps + 12) ≤ c.size :=
    Nat.le_trans (Nat.mul_le_mul_right _ (by rw [hk]; exact hi)) (keptPages_mul_le ps c)
  refine ⟨hin', ?_⟩
  rcases Nat.lt_or_ge (i + 1) (keptPages ps c0) with hlt | hge
  · rw [hbelow i hlt]
    exact ⟨x, hx, Nat.le_refl _, fun _ _ => rfl⟩
  · have hie : i = keptPages ps c0 - 1 := by omega
    subst hie
    obtain ⟨x', hx', hle, hext⟩ := kept_result (hlast x (by omega) hx) hx
    refine ⟨x', hx', hle, fun k hk' => ?_⟩
    have hlen := (pageResult_len hx).2
    have hs0 := pageAt_size ps c0 _ hin
    have hs1 := pageAt_size ps c _ hin'
    have := congrArg (·[k]?) hext
    rw [get_extract _ 0 _ k (by omega) (by omega), get_extract _ 0 _ k (by omega) (by omega),
      Nat.zero_add] at this
    exact this

/-- The content `open` started from keeps the valid pages of the image `open` leaves: the
image differs only inside the checksum slot that `open` zeroes. -/
theorem keeps_openImage_back (ps : Nat) (c0 : Bytes) : Keeps ps (openImage ps c0) c0 := by
  obtain ⟨hsz, hbelow, hfull, hpart⟩ := open_retains ps c0
  intro i x hin hx
  have hi : i < keptPages ps c0 := by
    rw [hsz] at hin
    exact Nat.lt_of_succ_le (Nat.le_of_mul_le_mul_right hin (by omega))
  have hin0 : (i + 1) * (ps + 12) ≤ c0.size :=
    Nat.le_trans (Nat.mul_le_mul_right _ hi) (keptPages_mul_le ps c0)
  refine ⟨hin0, ?_⟩
  rcases Nat.lt_or_ge (i + 1) (keptPages ps c0) with hlt | hge
  · rw [hbelow i hlt] at hx
    rw [hbelow i hlt]
    exact ⟨x, hx, Nat.le_refl _, fun _ _ => rfl⟩
  · have hie : i = keptPages ps c0 - 1 := by omega
    subst hie
    cases hp : partScan ps c0 with
    | none =>
      rw [(hfull hp (by omega)).1] at hx
      rw [(hfull hp (by omega)).1]
      exact ⟨x, hx, Nat.le_refl _, fun _ _ => rfl⟩
    | some y =>
      obtain ⟨honly, hres, -⟩ := hpart y hp
      rw [hres] at hx
      cases hx
      obtain ⟨-, hy, hlt, -⟩ := partScan_some hp
      refine ⟨y.2.1, hy, Nat.le_refl _, fun k hk' => (honly.2 k ?_).symm⟩
      rw [pageAt_size ps c0 _ hin0]
      intro hs
      unfold InSlot at hs
      omega

/-- The image `open` leaves has the valid data of the content `open` started from. -/
theorem validData_openImage {ps : Nat} (hps : 0 < ps) (c0 : Bytes) :
    validData ps (openImage ps c0) = validData ps c0 :=
  validData_keeps hps (keeps_of_openSafe (openImage_safe ps c0)) (keeps_openImage_back ps c0)

/-- No content `OpenSafe` allows is longer than the content `open` started from. -/
theorem openSafe_size_le {ps : Nat} {c0 c : Bytes} (h : OpenSafe ps c0 c) :
    c.size ≤ c0.size := by
  rcases h with ⟨r, -, h2, rfl⟩ | ⟨buf, a, keep, tail, hpart, rfl⟩
  · rw [size_applyResize]
    exact h2
  · have hn := (partScan_some hpart).1
    have hb := (slotOff_bounds ps (keptPages ps c0) a hn).2.2
    rw [size_writeMasked_inside _ _ _ _ _ (by rw [trimmed_size, slotBytes_size]; exact hb),
      trimmed_size]
    exact keptPages_mul_le ps c0

/-! ## The valid data of the file of a writer -/

section writer

open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.PagedJournal (synced)
open Commonware.Proofs.PagedScan (scanOf scanOf_max scanOf_of_allFull scanOf_validPrefix
  scanOf_premises scanOf_le_size fullBelow_zero)
open Commonware.Proofs.PagedShrink (truncCut_durable_below)

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}

/--
Exactness. In a `Clean` state with every buffered byte flushed and valid pages below
`current_page`, the valid data of the visible file is exactly what the writer holds: the
forward scan of that file accepts all of it and nothing more. No premise on the checksum.
-/
theorem validData_of_clean (hinv : Inv s w g) (hfull : AllFull s g.f.visible)
    (hcl : cleanB s.sync_state = true) (hfl : Flushed s) :
    validData (psOf s) g.f.visible = dataOf w s g.f := by
  have hps := hinv.shape.ps_pos
  have hheld : PrefixHeld (psOf s) g.f.visible (synced (psOf s) g) :=
    Commonware.Proofs.PagedJournal.Inv.prefixHeld hinv hfull
      (Or.inl (hinv.dur _ (Cuts.visible g.f)))
  rw [Commonware.Proofs.PagedJournal.Inv.synced_clean hinv hcl hfl] at hheld
  refine (held_exact hps hheld ?_).symm
  rw [Commonware.Proofs.PagedJournal.dataOf_size hinv]
  rcases Nat.lt_or_ge (PagedInv.sizeOf s) (validLen (psOf s) g.f.visible) with hlt | hge
  · exfalso
    have h1 := scanOf_of_allFull hinv hfull hfl 0 (validLen (psOf s) g.f.visible)
    rw [Nat.min_eq_left (Nat.le_of_lt hlt)] at h1
    exact scanOf_max hinv (by rw [h1]; exact hlt) (Nat.le_refl _) (validLen_valid hps _)
  · exact hge

/-- The scan from the start with a limit that does not cut returns the valid length of the
visible bytes. -/
theorem scanOf_eq_validLen (hinv : Inv s w g) {M : Nat}
    (hM : validLen (psOf s) g.f.visible ≤ M) :
    scanOf s g.f.visible 0 M = validLen (psOf s) g.f.visible := by
  have hps := hinv.shape.ps_pos
  have h1 : scanOf s g.f.visible 0 M ≤ validLen (psOf s) g.f.visible :=
    validLen_max hps (scanOf_validPrefix hinv (fullBelow_zero _ _) M)
  rcases Nat.lt_or_ge (scanOf s g.f.visible 0 M) (validLen (psOf s) g.f.visible) with hlt | hge
  · exact absurd (validLen_valid hps _) (scanOf_max hinv hlt hM)
  · omega

end writer

section recovering

open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.PagedJournal (synced)
open Commonware.Proofs.PagedScan (scanOf scanOf_premises scanOf_le_size fullBelow_zero)
open Commonware.Proofs.PagedShrink (truncCut_durable_below)

variable {s : Writer Blob Recovering} {w : World} {g : Ghost}

/--
A recovery writer whose every byte is durable (the state `open` leaves). Every content that
satisfies `Dur` of its ghost holds the first scanned bytes of the writer as a recoverable
prefix, and those bytes are the valid data of the visible file. The pages below
`current_page` are not assumed valid: the scanned length stops at the first invalid one.
-/
theorem dur_holds_scanned (hinv : Inv s w g)
    (hsl : syncedLen (psOf s) g = PagedInv.sizeOf s) {M : Nat}
    (hM : validLen (psOf s) g.f.visible ≤ M) :
    (synced (psOf s) g).extract 0 (min (scanOf s g.f.visible 0 M) (syncedLen (psOf s) g)) =
        validData (psOf s) g.f.visible ∧
      ∀ c, Dur (psOf s) g c → PrefixHeld (psOf s) c (validData (psOf s) g.f.visible) := by
  have hps := hinv.shape.ps_pos
  have hn := scanOf_eq_validLen hinv hM
  have hle := scanOf_le_size hinv 0 M
  obtain ⟨hfb, hlc⟩ := scanOf_premises hinv (fullBelow_zero _ _) (Nat.le_refl _)
  have key : ∀ c, Dur (psOf s) g c → PrefixHeld (psOf s) c ((synced (psOf s) g).extract 0
      (min (scanOf s g.f.visible 0 M) (syncedLen (psOf s) g))) :=
    fun c hc => truncCut_durable_below hinv hle hfb hlc (Or.inl (Or.inl hc))
  have hsz : (synced (psOf s) g).size = PagedInv.sizeOf s := by
    rw [(Commonware.Proofs.PagedJournal.Inv.covers hinv).synced_size, hsl]
  have heq := held_exact hps (key _ (hinv.dur _ (Cuts.visible g.f)))
    (by rw [Array.size_extract, hsz, hsl, ← hn]; omega)
  exact ⟨heq, fun c hc => by rw [← heq]; exact key c hc⟩

end recovering

end Commonware.Proofs.PagedSession
