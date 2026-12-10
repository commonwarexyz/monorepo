import Commonware.Proofs.PagedWriterPathShrinkTail
import Commonware.Proofs.PagedWriterPathSync

/-!
# `Recovery::shrink` on the model blob

The rule for `shrink` of `runtime/src/utils/buffer/paged/writer.rs` on the storage model,
for a target below the logical length of the writer.

```text
 stage                       what every crash content holds
 sync (sync_spec)           Dur of the ghost of before, or Dur of the visible file of before
 resize, read, three writes  the first q pages of the file of before, byte for byte, the
                             first target logical bytes, and a page q that validates far
                             enough if it did before                           (TruncHeld)
                             recoverable (PrefixHeld) when the old pages below the target
                             were valid                             (FullBelow, LastCovers)
 Ok                          the invariant and the first target logical bytes

No page below current_page is assumed valid: open validates only the last page.
```
-/

set_option linter.unusedSimpArgs false

namespace Commonware.Proofs.PagedShrink

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer (SyncState)
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedInv
open Commonware.Proofs.PagedOpen (OpenEnv)
open Commonware.Proofs.PagedTip (un uz)
open Commonware.Proofs.PagedJournal (synced PrefixHeld ValidPrefix IsPre)

/-! ## From the file after the resize to the crash predicate -/

/-- Crash contents that keep the pages the resize keeps are `Trunc`. -/
theorem trunc_of_keeps {ps : Nat} {v c : Bytes} {q r : Nat}
    (hk : (q + if r = 0 then 0 else 1) * (ps + 12) ≤ c.size ∧
      ∀ i, i < q + (if r = 0 then 0 else 1) → pageAt ps c i = pageAt ps v i) :
    Trunc ps v q r c := by
  refine ⟨fun i hi => hk.2 i (by omega), fun hr => ?_⟩
  simp only [hr, ite_false] at hk
  have hpq := hk.2 q (by omega)
  exact ⟨hk.1, by rw [hpq]; exact KeepsPrefix.refl _ _⟩

/-- A resize of a synced file to `n` of its pages keeps those pages wherever the length
stopped: the resize is not atomic at a crash. -/
theorem resized_keeps {f : File} {v c : Bytes} {ps n : Nat} (hcl : ∀ c1, Cuts f c1 → c1 = v)
    (hvis : f.visible = v) (hle : n * (ps + 12) ≤ v.size) (h : Resized f (n * (ps + 12)) c) :
    n * (ps + 12) ≤ c.size ∧ ∀ i, i < n → pageAt ps c i = pageAt ps v i := by
  obtain ⟨c1, r', hc1, rfl, hlo, _⟩ := h
  rw [hcl c1 hc1, hvis] at hlo
  rw [hcl c1 hc1]
  have hr' : n * (ps + 12) ≤ r' := by omega
  refine ⟨by rw [size_applyResize]; exact hr', fun i hi => ?_⟩
  have hi' : (i + 1) * (ps + 12) ≤ n * (ps + 12) := Nat.mul_le_mul_right _ hi
  exact pageAt_applyResize ps v r' i (by omega) (by omega)

/-! ## What a crash content holds after the first sync -/

open Commonware.Proofs.PagedJournal (Agree)

/-- Named premise: the pages of `V` below the page that holds logical byte `n` are valid full
pages. A forward scan of the blob up to `n` establishes it. -/
def FullBelow (ps : Nat) (V : Bytes) (n : Nat) : Prop :=
  ∀ i, i < n / ps → FullPage ps (pageAt ps V i)

/-- Named premise: when `n` ends inside a page below `cp`, that page of `V` validates to a
checksum that covers the rest of `n`. For the page `cp` itself nothing is asked: the writer
knows its tip page. -/
def LastCovers (ps : Nat) (V : Bytes) (cp n : Nat) : Prop :=
  n % ps ≠ 0 → n / ps < cp →
    ∃ c0, pageResult (pageAt ps V (n / ps)) = some c0 ∧ n % ps ≤ c0.len.toNat

/--
What every crash content `c` holds once the first sync of `truncate` to `T` logical bytes
completed, in terms of the state before: `V` the visible file, `D` the logical bytes, `cp`
the value of `current_page`. Unconditional: no page of `V` is assumed valid.

- `pages`: the pages below `T / ps` are those of `V`, byte for byte.
- `agree`: the first `T` logical bytes of `c` are the first `T` bytes of `D`.
- `last`: when `T` ends inside a page, that page lies inside `c`, and it validates to a
  checksum that covers the rest of `T` if it did in `V` (or if it is the tip page).
-/
structure TruncHeld (ps : Nat) (V D : Bytes) (cp T : Nat) (c : Bytes) : Prop where
  pages : ∀ i, i < T / ps → pageAt ps c i = pageAt ps V i
  agree : Agree ps c (D.extract 0 T)
  last : T % ps ≠ 0 → (T / ps + 1) * (ps + 12) ≤ c.size ∧
    (LastCovers ps V cp T → ∃ x, pageResult (pageAt ps c (T / ps)) = some x ∧
      T % ps ≤ x.len.toNat)

section held

open Commonware.Proofs.PagedJournal (prefixHeld_iff pageAt_get idx_cases FullPage.inside
  dataOf_size)

/--
The recoverable form of `TruncHeld`, under the two named premises on the file of before:
`FullBelow` (the pages below the target were valid full pages) and `LastCovers` (a target
that ends inside a page below `current_page` ends inside a page that validated far enough).
Then the first `T` logical bytes are a recoverable prefix of the crash content.
-/
theorem TruncHeld.prefixHeld {ps : Nat} {V D c : Bytes} {cp T : Nat}
    (h : TruncHeld ps V D cp T c) (hps : 0 < ps) (hT : T ≤ D.size) (hfull : FullBelow ps V T)
    (hlast : LastCovers ps V cp T) : PrefixHeld ps c (D.extract 0 T) := by
  have hLs : (D.extract 0 T).size = T := by rw [Array.size_extract]; omega
  refine (prefixHeld_iff hps).mpr ⟨?_, h.agree⟩
  rw [hLs]
  refine ⟨fun i hi => ?_, fun hr => ?_⟩
  · have hfp : FullPage ps (pageAt ps c i) := by rw [h.pages i hi]; exact hfull i hi
    exact ⟨FullPage.inside hfp, hfp⟩
  · obtain ⟨hin, hv⟩ := h.last hr
    exact ⟨hin, hv hlast⟩

/-- `TruncHeld` of a target gives `TruncHeld` of its whole pages. -/
theorem TruncHeld.pagesOnly {ps : Nat} {V D c : Bytes} {cp T : Nat}
    (h : TruncHeld ps V D cp T c) (hps : 0 < ps) (hT : T ≤ D.size) :
    TruncHeld ps V D cp (T / ps * ps) c := by
  have hdm := Nat.div_add_mod' T ps
  have hq : T / ps * ps / ps = T / ps := Nat.mul_div_cancel _ hps
  have hm : T / ps * ps % ps = 0 := Nat.mul_mod_left _ _
  refine ⟨by rw [hq]; exact h.pages, fun i k hk hj => ?_, fun hr => absurd hm hr⟩
  have hLs : (D.extract 0 (T / ps * ps)).size = T / ps * ps := by
    rw [Array.size_extract]; omega
  rw [hLs] at hj
  have := h.agree i k hk (by rw [Array.size_extract]; omega)
  rw [extract_get_lt _ _ _ (by omega)] at this
  rw [this, extract_get_lt _ _ _ hj]

/-- With `FullBelow` alone the whole pages below the target are a recoverable prefix. -/
theorem TruncHeld.prefixHeld_pages {ps : Nat} {V D c : Bytes} {cp T : Nat}
    (h : TruncHeld ps V D cp T c) (hps : 0 < ps) (hT : T ≤ D.size) (hfull : FullBelow ps V T) :
    PrefixHeld ps c (D.extract 0 (T / ps * ps)) := by
  have hdm := Nat.div_add_mod' T ps
  have hq : T / ps * ps / ps = T / ps := Nat.mul_div_cancel _ hps
  have hm : T / ps * ps % ps = 0 := Nat.mul_mod_left _ _
  exact (h.pagesOnly hps hT).prefixHeld hps (by omega)
    (fun i hi => hfull i (by rw [hq] at hi; exact hi)) (fun hr => absurd hm hr)

variable {w1 : World} {g1 : Ghost} {s1 : Writer Blob Recovering}

/--
From the synced file to the file of before. A crash content that is `Trunc` of the file the
first sync left is `TruncHeld` of the file `V` of before, given that the sync kept the pages
below `current_page` (`hpV`, a clause of the contract of `Writer::sync`).
-/
theorem truncHeld_of_trunc (hI1 : Inv s1 w1 g1) (hfl1 : Flushed s1) {T : Nat}
    (hlt : T < PagedInv.sizeOf s1) (hq : T / psOf s1 ≤ cpOf s1) {V : Bytes}
    (hpV : ∀ i, i < cpOf s1 → pageAt (psOf s1) g1.f.visible i = pageAt (psOf s1) V i)
    {c : Bytes} (hc : Trunc (psOf s1) g1.f.visible (T / psOf s1) (T % psOf s1) c) :
    TruncHeld (psOf s1) V (dataOf w1 s1 g1.f) (cpOf s1) T c := by
  have hps := hI1.shape.ps_pos
  have ha := agree_of_flushed hI1 hfl1
  have hD := dataOf_size hI1
  have hml := Nat.mod_lt T hps
  refine ⟨fun i hi => (hc.1 i hi).trans (hpV i (by omega)), fun i k hk hj => ?_, fun hr => ?_⟩
  · have hLs : ((dataOf w1 s1 g1.f).extract 0 T).size = T := by
      rw [Array.size_extract, hD]; omega
    rw [hLs] at hj
    rw [extract_get_lt _ _ _ hj, ← ha i k hk (by rw [hD]; omega)]
    rcases idx_cases hk hj with hi | ⟨rfl, hk'⟩
    · rw [← pageAt_get _ c i k (by omega), hc.1 i hi, pageAt_get _ _ i k (by omega)]
    · have hr : T % psOf s1 ≠ 0 := by omega
      obtain ⟨_, hkeep, _⟩ := hc.2 hr
      rw [← pageAt_get _ c _ k (by omega), ← extract_get_lt _ (T % psOf s1) k hk', hkeep,
        extract_get_lt _ _ _ hk', pageAt_get _ _ _ k (by omega)]
  · obtain ⟨hin, _, hval⟩ := hc.2 hr
    refine ⟨hin, fun hlc => hval ?_⟩
    rcases Nat.lt_or_ge (T / psOf s1) (cpOf s1) with h | h
    · obtain ⟨c0, h1, h2⟩ := hlc hr h
      exact ⟨c0, by rw [hpV _ h]; exact h1, h2⟩
    · have hqe : T / psOf s1 = cpOf s1 := by omega
      obtain ⟨c0, h1, h2⟩ := tip_page_valid hI1 hfl1 hlt hqe
      exact ⟨c0, by rw [hqe]; exact h1, by omega⟩

end held

/-! ## The state `shrink` returns -/

section post


/-- The largest file a flush of the tip can leave fits the file limit of the model. -/
theorem fits_cp {s : Writer Blob Recovering} (hfits : Fits s) :
    (cpOf s + 1) * (psOf s + 12) + dataOffset ≤ fileMax := by
  have h1 : (cpOf s + 1) * (psOf s + 12) ≤
      (cpOf s + un s.buffer.len / psOf s + 1) * (psOf s + 12) :=
    Nat.mul_le_mul_right _ (Nat.add_le_add_right (Nat.le_add_right _ _) 1)
  unfold Fits at hfits
  omega

/--
What `shrink` returns for a target `T` below the length. `D` are the logical bytes and `V`
the visible file the statement is relative to, `P` what a crash content is known to hold.
The invariant holds on the same blob and cache. The writer holds `T` logical bytes, the first
`T` bytes of `D`, with less than one page buffered inside the file limit (so the sync that
`truncate` runs next is covered by its contract). `current_page` is `T / ps`, the pages below
it are those of `V` byte for byte (so their validity carries over), and every crash content
the ghost allows satisfies `P`.
-/
def ShrunkTo (s : Writer Blob Recovering) (D V : Bytes) (nm : BlobName) (T : Nat)
    (P : Bytes → Prop) (s' : Writer Blob Recovering) (w' : World) : Prop :=
  ∃ g', Inv s' w' g' ∧ g'.nm = nm ∧ s'.blob = s.blob ∧ s'.cache_ref = s.cache_ref ∧
    PagedInv.sizeOf s' = T ∧ dataOf w' s' g'.f = D.extract 0 T ∧ SmallTip s' ∧ Fits s' ∧
    cpOf s' = T / psOf s ∧
    (∀ i, i < T / psOf s → pageAt (psOf s) g'.f.visible i = pageAt (psOf s) V i) ∧
    ∀ c, Dur (psOf s') g' c ∨ Dur (psOf s') (cleanGhost s' g'.f g'.nm) c → P c

end post

section shrunk

open Commonware.Proofs.PagedJournal (dataOf_size)

variable {w : World} {g : Ghost} {s : Writer Blob Recovering}

/-- The writer the last step returns holds the first `T` logical bytes of the synced writer:
`ShrunkTo`, from what `wp_shrinkFinish` says of it. Content only. -/
theorem shrunkTo_of (hinv : Inv s w g) (hfl : Flushed s) {T : Nat}
    (hlt : T < PagedInv.sizeOf s)
    (hT : TailFacts (psOf s) g.f.visible (T / psOf s) (T % psOf s))
    {s' : Writer Blob Recovering} {w' : World} {g' : Ghost} (hI : Inv s' w' g')
    (hnm : g'.nm = g.nm) (hb : s'.blob = s.blob) (hc : s'.cache_ref = s.cache_ref)
    (hcp : cpOf s' = T / psOf s)
    (hcont : tipOf w' s' =
      (pageAt (psOf s) g.f.visible (T / psOf s)).extract 0 (T % psOf s))
    (hpages : ∀ i, i < T / psOf s →
      pageAt (psOf s) g'.f.visible i = pageAt (psOf s) g.f.visible i)
    {P : Bytes → Prop}
    (hcr : ∀ c, Dur (psOf s') g' c ∨ Dur (psOf s') (cleanGhost s' g'.f g'.nm) c → P c) :
    ShrunkTo s (dataOf w s g.f) g.f.visible g.nm T P s' w' := by
  have hps : psOf s' = psOf s := by unfold psOf; rw [hc]
  have hps0 := hT.ps_pos
  have hdm := Nat.div_add_mod' T (psOf s)
  have hD := dataOf_size hinv
  have hext := extract_of_agree hps0 (agree_of_flushed hinv hfl) hT.r_lt (by omega) hT.size
    hT.page
  rw [hdm] at hext
  have hcs : (tipOf w' s').size = T % psOf s := by
    rw [hcont]
    by_cases h0 : T % psOf s = 0
    · rw [h0]; simp
    · rw [Array.size_extract, pageAt_size _ _ _ (hT.page h0)]
      have := hT.r_lt
      omega
  have hls : un s'.buffer.len = T % psOf s := by rw [← hI.shape.tip_size, hcs]
  refine ⟨g', hI, hnm, hb, hc, ?_, ?_, ?_, ?_, hcp, hpages, hcr⟩
  · unfold PagedInv.sizeOf
    rw [hcp, hps, hls]
    exact hdm
  · show payload (psOf s') g'.f.visible (cpOf s') ++ tipOf w' s' = _
    rw [hps, hcp, hcont, hext, Commonware.Proofs.PagedJournal.payload_congr hpages]
  · unfold SmallTip
    rw [hls, hps]
    exact hT.r_lt
  · unfold Fits
    rw [hcp, hps, hls, Nat.div_eq_of_lt hT.r_lt, Nat.add_zero]
    exact hT.fit

end shrunk

/-! ## The checked sizes of `shrink` -/

section sizes

variable {w : World} {g : Ghost} {s : Writer Blob Recovering}

theorem cadd_toNat {a b v : U64} (h : cadd a b = some v) : v.toNat = a.toNat + b.toNat := by
  unfold cadd at h
  split at h
  · cases h
    rw [UInt64.toNat_add]
    exact Nat.mod_eq_of_lt ‹_›
  · cases h

/-- Inside the file limit of the model no size that `shrink` computes overflows: the page
count, the new physical size, the tail offset and the current physical size. The current
physical size is the size of the visible file. -/
theorem shrink_sizes (hinv : Inv s w g) (hfits : Fits s) (target psU ppsU : U64)
    (hps : psU.toNat = psOf s) (hpps : ppsU.toNat = psOf s + 12)
    (hq : target.toNat / psOf s ≤ cpOf s) :
    ∃ pages newSize tail cur,
      cadd (target / psU) (if U64.gt (target % psU) 0 = true then 1 else 0) = some pages ∧
      cmul pages ppsU = some newSize ∧ cmul (target / psU) psU = some tail ∧
      curSize s ppsU = some cur ∧
      newSize.toNat = (target.toNat / psOf s + if target.toNat % psOf s = 0 then 0 else 1) *
        (psOf s + 12) ∧
      tail.toNat = target.toNat / psOf s * psOf s ∧ cur.toNat = g.f.visible.size := by
  have hfit := fits_cp hfits
  unfold fileMax dataOffset at hfit
  have hqn : (target / psU).toNat = target.toNat / psOf s := by rw [UInt64.toNat_div, hps]
  have hrn : (target % psU).toNat = target.toNat % psOf s := by rw [UInt64.toNat_mod, hps]
  have hcp : s.current_page.toNat = cpOf s := rfl
  have hb : (if U64.gt (target % psU) 0 = true then (1 : U64) else 0).toNat =
      if target.toNat % psOf s = 0 then 0 else 1 := by
    have h0 : (0 : U64).toNat = 0 := rfl
    rw [u64_gt, hrn, h0]
    by_cases h : target.toNat % psOf s = 0
    · rw [h]; rfl
    · rw [ite_eq_right h, ite_eq_left (decide_eq_true (Nat.pos_of_ne_zero h))]; rfl
  have hble : (if target.toNat % psOf s = 0 then 0 else 1) ≤ 1 := by split <;> omega
  have h1 : (target.toNat / psOf s + 1) * (psOf s + 12) ≤ (cpOf s + 1) * (psOf s + 12) :=
    Nat.mul_le_mul_right _ (by omega)
  have h2 : (target.toNat / psOf s + if target.toNat % psOf s = 0 then 0 else 1) *
      (psOf s + 12) ≤ (target.toNat / psOf s + 1) * (psOf s + 12) :=
    Nat.mul_le_mul_right _ (by omega)
  have h3 : target.toNat / psOf s * psOf s ≤ (target.toNat / psOf s + 1) * (psOf s + 12) :=
    Nat.mul_le_mul (by omega) (by omega)
  have h4 : cpOf s * (psOf s + 12) ≤ (cpOf s + 1) * (psOf s + 12) :=
    Nat.mul_le_mul_right _ (by omega)
  have h5 : cpOf s + 1 ≤ (cpOf s + 1) * (psOf s + 12) := Nat.le_mul_of_pos_right _ (by omega)
  obtain ⟨pages, hpe, hpn⟩ := cadd_some (a := target / psU)
    (b := if U64.gt (target % psU) 0 = true then 1 else 0) (by rw [hqn, hb]; omega)
  rw [hqn, hb] at hpn
  obtain ⟨newSize, hne, hnn⟩ := cmul_some (a := pages) (b := ppsU) (by rw [hpn, hpps]; omega)
  obtain ⟨tail, hte, htn⟩ := cmul_some (a := target / psU) (b := psU) (by rw [hqn, hps]; omega)
  have hcur : ∃ cur, curSize s ppsU = some cur ∧ cur.toNat = g.f.visible.size := by
    unfold curSize
    rw [hinv.vis.size]
    cases hp : s.partial_page_state.isSome
    · obtain ⟨cur, hce, hcn⟩ := cmul_some (a := s.current_page) (b := ppsU)
        (by rw [hcp, hpps]; omega)
      exact ⟨cur, by simpa using hce, by rw [hcn, hcp, hpps]; rfl⟩
    · have h1n : (1 : U64).toNat = 1 := rfl
      obtain ⟨p, hpe', hpn'⟩ := cadd_some (a := s.current_page) (b := 1)
        (by rw [hcp, h1n]; omega)
      rw [hcp, h1n] at hpn'
      obtain ⟨cur, hce, hcn⟩ := cmul_some (a := p) (b := ppsU) (by rw [hpn', hpps]; omega)
      exact ⟨cur, by simp [hpe', hce], by rw [hcn, hpn', hpps]; rfl⟩
  obtain ⟨cur, hce, hcn⟩ := hcur
  exact ⟨pages, newSize, tail, cur, hpe, hne, hte, hce, by rw [hnn, hpn, hpps],
    by rw [htn, hqn, hps], hcn⟩

end sizes

/-! ## `shrink` after its sync -/

section syncedRule

variable [core.marker.Destruct Blob] {w : World} {g : Ghost}
  {s : Writer Blob Recovering}

/--
`shrink` after its sync (writer.rs:334-376) on the model blob, for a writer that is `Clean`
and `Flushed` and a target below its length.

- Crash or error (the writer is dropped, also when the target page does not validate far
  enough): every crash state is `Trunc` of the synced file. Of the cells of the start only
  the count cell of the blob's `Arc` and the cells of the tip buffer changed.
- Ok: `ShrunkTo`: the invariant, `target` logical bytes that are the first of before, and
  every crash content the ghost allows is `Trunc` of the synced file. Of the cells of the
  start only those of the old tip buffer changed, and the new tip reaches new cells only.

No page of the synced file is assumed valid.

It never panics: the page size is not zero and no size overflows inside the file limit.
Hypotheses: `BlobDropSafe`, `Inv`, `Clean`, `Flushed`, `Fits`, `hlt`, and `hps`, `hpps` (the
two page sizes `shrink` computed before its sync).
-/
theorem wp_shrinkSynced (hdrop : BlobDropSafe) (target psU ppsU : U64) (hinv : Inv s w g)
    (hcl : cleanB s.sync_state = true) (hfl : Flushed s) (hfits : Fits s)
    (hlt : target.toNat < PagedInv.sizeOf s) (hps : psU.toNat = psOf s)
    (hpps : ppsU.toNat = psOf s + 12)
    (Q : Post (core.result.Result (Writer Blob Recovering) RErr))
    (hcrash : ∀ w', CrashSafe (FileIn s.blob.val.id g.nm (Trunc (psOf s) g.f.visible
      (target.toNat / psOf s) (target.toNat % psOf s))) w' → Q.crash w')
    (herr : ∀ e w', CrashSafe (FileIn s.blob.val.id g.nm (Trunc (psOf s) g.f.visible
      (target.toNat / psOf s) (target.toNat % psOf s))) w' →
      Buf.CellsOut (s.blob.strong.id :: Buf.foot w (handles s)) w w' → Q.ok (.Err e) w')
    (hok : ∀ s' w', ShrunkTo s (dataOf w s g.f) g.f.visible g.nm target.toNat
      (Trunc (psOf s) g.f.visible (target.toNat / psOf s) (target.toNat % psOf s)) s' w' →
      Buf.CellsOut (Buf.foot w (handles s)) w w' → Buf.FootFrom [] w w' (handles s') →
      Q.ok (.Ok s') w') :
    wp (shrinkSynced s target psU ppsU) Q w := by
  obtain ⟨hT, hq⟩ := tailFacts_of_inv hinv hfl hfits hlt
  have hst := cleanB_eq hcl
  have hcuts : ∀ c1, Cuts g.f c1 → c1 = g.f.visible := fun c1 h1 =>
    (hst ▸ hinv.rel : SyncRel _ _ _ .Clean).cuts_clean h1
  obtain ⟨pages, newSize, tail, cur, hpe, hne, hte, hce, hnn, htn, hcn⟩ :=
    shrink_sizes hinv hfits target psU ppsU hps hpps hq
  have hqn : (target / psU).toNat = target.toNat / psOf s := by rw [UInt64.toNat_div, hps]
  have hrn : (target % psU).toNat = target.toNat % psOf s := by rw [UInt64.toNat_mod, hps]
  have hz : (psU == 0) = false := by
    have : psU ≠ 0 := fun h => by
      rw [h] at hps
      exact absurd hps.symm (Nat.ne_of_gt hinv.shape.ps_pos)
    simp [this]
  have hT' : TailFacts psU.toNat g.f.visible (target / psU).toNat (target % psU).toNat := by
    rw [hps, hqn, hrn]; exact hT
  have hnle : (target.toNat / psOf s + if target.toNat % psOf s = 0 then 0 else 1) *
      (psOf s + 12) ≤ g.f.visible.size := by
    by_cases h0 : target.toNat % psOf s = 0
    · simp only [h0, ite_true, Nat.add_zero]
      exact hT.size
    · simp only [h0, ite_false]
      exact hT.page h0
  have hok' : ∀ {v : World}, v.cells = w.cells →
      ∀ s' w' g', Inv s' w' g' → g'.nm = g.nm → s'.blob = s.blob →
      s'.cache_ref = s.cache_ref → cpOf s' = (target / psU).toNat →
      tipOf w' s' =
        (pageAt psU.toNat g.f.visible (target / psU).toNat).extract 0 (target % psU).toNat →
      (∀ i, i < (target / psU).toNat →
        pageAt psU.toNat g'.f.visible i = pageAt psU.toNat g.f.visible i) →
      (∀ c, Dur (psOf s') g' c ∨ Dur (psOf s') (cleanGhost s' g'.f g'.nm) c →
        Trunc psU.toNat g.f.visible (target / psU).toNat (target % psU).toNat c) →
      Buf.CellsOut (Buf.foot v (handles s)) v w' → Buf.FootFrom [] v w' (handles s') →
      Q.ok (.Ok s') w' := by
    rw [hps, hqn, hrn]
    intro v hv s' w' g' hI hnm hb hc hcp hcont hpages hcr hcw hff
    rw [Buf.foot_of_cells hv] at hcw
    exact hok s' w' (shrunkTo_of hinv hfl hlt hT hI hnm hb hc hcp hcont hpages hcr)
      ((Buf.CellsOut.of_cells hv).trans hcw fun _ _ h => h)
      fun c hm => by have := hff c hm; rwa [hv] at this
  have hcrash' : ∀ w', CrashSafe (FileIn s.blob.val.id g.nm (Trunc psU.toNat g.f.visible
      (target / psU).toNat (target % psU).toNat)) w' → Q.crash w' := by
    rw [hps, hqn, hrn]; exact hcrash
  have herr' : ∀ {v : World}, v.cells = w.cells → ∀ e w', CrashSafe (FileIn s.blob.val.id g.nm
      (Trunc psU.toNat g.f.visible (target / psU).toNat (target % psU).toNat)) w' →
      Buf.CellsOut (s.blob.strong.id :: Buf.foot v (handles s)) v w' → Q.ok (.Err e) w' := by
    rw [hps, hqn, hrn]
    intro v hv e w' h hcw
    rw [Buf.foot_of_cells hv] at hcw
    exact herr e w' h ((Buf.CellsOut.of_cells hv).trans hcw fun _ _ h => h)
  have hres : ∀ c, Resized g.f newSize.toNat c →
      Trunc psU.toNat g.f.visible (target / psU).toNat (target % psU).toNat c := by
    intro c hc
    rw [hps, hqn, hrn]
    rw [hnn] at hc
    exact trunc_of_keeps (resized_keeps hcuts rfl hnle hc)
  have htail : tail.toNat = (target / psU).toNat * psU.toNat := by rw [htn, hqn, hps]
  have htps : un s.buffer.page_size = psU.toNat := by rw [hinv.shape.tip_ps, hps]
  unfold shrinkSynced
  simp only [hz, Bool.false_eq_true, ite_false, hpe, hne, hte, hce]
  unfold shrinkResize
  by_cases hneq : newSize = cur
  · have hb : (newSize != cur) = false := by simp [hneq]
    simp only [hb, Bool.false_eq_true, ite_false]
    refine wp_shrinkFinish hdrop (target / psU) (target % psU) psU tail hps htail hT'
      ⟨?_, fun c hc => ?_⟩ hinv.held hinv.rel (by rw [hst]; intro c h; cases h)
      hinv.shape.tip htps hinv.alive hinv.out Q hcrash' (herr' rfl) (hok' rfl)
    · rw [hqn, hrn, hps, ← hnn, hneq, hcn]
    · rw [hcuts c hc, hqn, hrn, hps]
      exact ⟨hnle, fun _ _ => rfl⟩
  · have hb : (newSize != cur) = true := by simp [hneq]
    have h2 : (target.toNat / psOf s + if target.toNat % psOf s = 0 then 0 else 1) *
        (psOf s + 12) ≤ (target.toNat / psOf s + 1) * (psOf s + 12) :=
      Nat.mul_le_mul_right _ (by split <;> omega)
    have hfit := hT.fit
    simp only [hb, ite_true]
    rw [wp_bind]
    refine M.UnwLe.wp_of (resizeSt_unwLe _ _ _ _)
      (resizeSt_noPanic hinv.held hinv.rel newSize (by rw [hnn]; omega)) ?_
    apply wp_wf hinv.held.wf
    refine PagedFoot.wp_cells (PagedFoot.within_resizeSt_io (PagedFoot.tkOk_of_rel hinv.rel) _)
      (wp_resizeSt hinv.held hinv.rel newSize (by rw [hnn]; omega) _ (fun w' h _ _ => ?_)
      (fun e st' w' hi' hf' h hc' hwf' => ?_) (fun w2 f2 hh2 hrel2 hv2 hc2 hcl _ => ?_))
    · simp only [Post.bind_crash]
      exact hcrash' w' (CrashSafe.file_mono hres h)
    · simp only [Post.bind_ok]
      rw [wp_bind]
      refine wp_drop_writer hdrop _ hi' hf' hwf' (CrashSafe.file_mono hres h)
        (alive_of_cells hinv.alive hc') (Buf.frame hinv.shape.tip.bufs (Buf.keeps_of_cells hc')).1
        (by rw [Buf.foot_of_cells hc']; exact hinv.out) _
        (fun w'' h'' hc'' => ?_) (fun w'' h'' => ?_)
      · rw [Post.bind_ok, wp_pure]
        exact herr' hc' e w'' h'' hc''
      · simp only [Post.bind_crash]
        exact hcrash' w'' h''
    · simp only [Post.bind_ok]
      refine wp_shrinkFinish hdrop (s := { s with sync_state := .Dirty }) (target / psU)
        (target % psU) psU tail hps htail hT' ⟨?_, fun c hc => ?_⟩ hh2 hrel2
        (by intro c h; cases h) (hinv.shape.of_cells hcl).1.tip htps
        (alive_of_cells hinv.alive hcl) (by rw [Buf.foot_of_cells hcl]; exact hinv.out) Q hcrash'
        (herr' hcl) (hok' hcl)
      · rw [hv2, size_applyResize, hnn, hqn, hrn, hps]
      · have := resized_keeps hcuts rfl hnle (by rw [← hnn]; exact hc2 c hc)
        rw [hqn, hrn, hps]
        exact this

end syncedRule

/-! ## `shrink` with its sync -/

section crashPred


/--
What a crash content holds when `truncate` to `T` logical bytes stops before it returns.
Unconditional: no page below `current_page` is assumed valid.

- Before the first sync completed: `Dur` of the ghost of before, or `Dur` of the visible file
  of before (the two cases of `crashOk`).
- After it: `TruncHeld`. The pages below the target are those of the file of before, the first
  `T` logical bytes are those the writer held, and a last partial page validates far enough
  if it did before. `TruncHeld.prefixHeld` gives the recoverable form under `FullBelow` and
  `LastCovers`.
-/
def TruncCut (w : World) (s : Writer Blob Recovering) (g : Ghost) (T : Nat) (c : Bytes) :
    Prop :=
  (Dur (psOf s) g c ∨ Dur (psOf s) (cleanGhost s g.f g.nm) c) ∨
    TruncHeld (psOf s) g.f.visible (dataOf w s g.f) (cpOf s) T c

/-- A sync that keeps the length of a writer with less than one page buffered keeps
`current_page` and the number of buffered bytes. -/
theorem sync_keeps_cp {s s1 : Writer Blob Recovering} (hc : s1.cache_ref = s.cache_ref)
    (hsz : PagedInv.sizeOf s1 = PagedInv.sizeOf s) (hsmall : SmallTip s) (hsmall1 : SmallTip s1) :
    cpOf s1 = cpOf s ∧ un s1.buffer.len = un s.buffer.len := by
  have hps : psOf s1 = psOf s := by unfold psOf; rw [hc]
  unfold PagedInv.sizeOf at hsz
  unfold SmallTip at hsmall hsmall1
  rw [hps] at hsz hsmall1
  have hcp : cpOf s1 = cpOf s := by
    rcases Nat.lt_trichotomy (cpOf s1) (cpOf s) with h | h | h
    · have := Nat.mul_le_mul_right (psOf s) (show cpOf s1 + 1 ≤ cpOf s from h)
      rw [Nat.succ_mul] at this
      omega
    · exact h
    · have := Nat.mul_le_mul_right (psOf s) (show cpOf s + 1 ≤ cpOf s1 from h)
      rw [Nat.succ_mul] at this
      omega
  refine ⟨hcp, ?_⟩
  rw [hcp] at hsz
  omega

/-- So the writer the sync returns still fits the file limit. -/
theorem fits_of_sync {s s1 : Writer Blob Recovering} (hc : s1.cache_ref = s.cache_ref)
    (hsz : PagedInv.sizeOf s1 = PagedInv.sizeOf s) (hsmall : SmallTip s) (hsmall1 : SmallTip s1)
    (hfits : Fits s) : Fits s1 := by
  have hps : psOf s1 = psOf s := by unfold psOf; rw [hc]
  obtain ⟨hcp, ht⟩ := sync_keeps_cp hc hsz hsmall hsmall1
  unfold Fits at hfits ⊢
  rw [hps, hcp, ht]
  exact hfits

end crashPred

section shrinkRule

variable [core.marker.Destruct Blob] {w : World} {g : Ghost}
  {s : Writer Blob Recovering}

/--
`shrink` (writer.rs:325-377) on the model blob, as a rule with the three outcomes, for a
target below the logical length. No page below `current_page` is assumed valid.

- Crash or error: every crash state is `TruncCut`: `Dur` of a ghost of before, or (once the
  first sync completed) `TruncHeld`. A target page that is invalid or too short is such an
  error (`InvalidChecksum`).
- Ok: `ShrunkTo` relative to the file and the logical bytes of before, with `TruncHeld` for
  every crash content the returned ghost allows.

It never panics. Hypotheses: `BlobDropSafe` (the destructor of the blob), `hsync` (the
contract of `Writer::sync`, which includes that it keeps the pages below `current_page`),
`Inv`, `SmallTip`, `Fits`, `hlt`.
-/
theorem wp_shrinkM (hdrop : BlobDropSafe)
    (target : U64) (hinv : Inv s w g) (hsmall : SmallTip s) (hfits : Fits s)
    (hlt : target.toNat < PagedInv.sizeOf s)
    (Q : Post (core.result.Result (Writer Blob Recovering) RErr))
    (hcrash : ∀ w', CrashSafe (FileIn s.blob.val.id g.nm (TruncCut w s g target.toNat)) w' →
      Q.crash w')
    (herr : ∀ e w', CrashSafe (FileIn s.blob.val.id g.nm (TruncCut w s g target.toNat)) w' →
      Buf.CellsOut (s.blob.strong.id :: Buf.foot w (handles s)) w w' → Q.ok (.Err e) w')
    (hok : ∀ s' w', ShrunkTo s (dataOf w s g.f) g.f.visible g.nm target.toNat
      (TruncHeld (psOf s) g.f.visible (dataOf w s g.f) (cpOf s) target.toNat) s' w' →
      Buf.CellsOut (Buf.foot w (handles s)) w w' → Buf.FootFrom [] w w' (handles s') →
      Q.ok (.Ok s') w') :
    wp (shrinkM s target) Q w := by
  have hps : ((WriterEnv.pageSizeOf s.cache_ref).val.toUInt64).toNat = psOf s :=
    UInt16.toNat_toUInt64 _
  have h16 := (WriterEnv.pageSizeOf s.cache_ref).val.toNat_lt
  have h12 : (12 : U64).toNat = 12 := rfl
  obtain ⟨ppsU, hpe, hpn⟩ := cadd_some (a := (WriterEnv.pageSizeOf s.cache_ref).val.toUInt64)
    (b := 12) (by rw [hps, h12]; unfold psOf; omega)
  rw [hps, h12] at hpn
  unfold shrinkM
  rw [wp_onDrop]
  simp only [hpe]
  rw [wp_bind, wp_withDrops]
  refine wp_mono (sync_cells_spec hdrop s w g hinv hfits hsmall) (fun r w1 h => ?_) False.elim
    (fun w' h => ?_) False.elim
  · cases r with
    | Err e =>
      simp only [Post.bind_ok, wp_pure]
      exact herr e w1 (CrashSafe.file_mono (fun c hc => Or.inl hc) h.1) h.2
    | Ok s1 =>
      obtain ⟨⟨⟨g1, hI1, hnm1, hdata1, _, _, hpg1⟩, hcl1, hfl1, hb1, hc1, hsz1⟩, hcw1, hbuf1⟩ := h
      -- The synced writer holds the tip of `s`, which reaches the cells it reached in `w`.
      have hfe1 : Buf.foot w1 (handles s1) = Buf.foot w (handles s) := by
        rw [show handles s1 = handles s by unfold handles; rw [hbuf1]]
        exact foot_of_cellsOut_nil hinv.shape.tip.bufs hcw1
      have hcw0 : Buf.CellsOut (Buf.foot w (handles s)) w w1 :=
        hcw1.mono fun _ h => absurd h List.not_mem_nil
      have hps1 : psOf s1 = psOf s := by unfold psOf; rw [hc1]
      have ht1 : SmallTip s1 := by
        unfold SmallTip; rw [← hI1.shape.tip_size]; exact flushed_tip_lt hI1 hfl1
      obtain ⟨hcp1, _⟩ := sync_keeps_cp hc1 hsz1 hsmall ht1
      have hlt1 : target.toNat < PagedInv.sizeOf s1 := by rw [hsz1]; exact hlt
      have hfits1 := fits_of_sync hc1 hsz1 hsmall ht1 hfits
      obtain ⟨_, hq1⟩ := tailFacts_of_inv hI1 hfl1 hfits1 hlt1
      have hpV : ∀ i, i < cpOf s1 →
          pageAt (psOf s1) g1.f.visible i = pageAt (psOf s1) g.f.visible i := by
        intro i hi
        rw [hps1]
        exact hpg1 i (by rw [← hcp1]; exact hi)
      have hconv : ∀ c, Trunc (psOf s1) g1.f.visible (target.toNat / psOf s1)
          (target.toNat % psOf s1) c →
          TruncHeld (psOf s) g.f.visible (dataOf w s g.f) (cpOf s) target.toNat c := by
        intro c hc
        have := truncHeld_of_trunc hI1 hfl1 hlt1 hq1 hpV hc
        rw [hdata1, hps1, hcp1] at this
        exact this
      simp only [Post.bind_ok]
      rw [← hb1, ← hnm1] at hcrash herr
      refine wp_shrinkSynced hdrop target _ ppsU hI1 hcl1 hfl1 hfits1 hlt1
        (by rw [hps, hps1]) (by rw [hpn, hps1]) Q
        (fun w' h => hcrash w' (CrashSafe.file_mono (fun c hc => Or.inr (hconv c hc)) h))
        (fun e w' h hcw => herr e w' (CrashSafe.file_mono (fun c hc => Or.inr (hconv c hc)) h)
          ((hcw1.mono fun _ h => absurd h List.not_mem_nil).trans (by rw [hfe1] at hcw; exact hcw)
            fun _ _ h => h))
        (fun s' w' h hcw hff => ?_)
      obtain ⟨g', hI, hnm, hb, hc, hsz, hd, hsm, hft, hcp, hpages, hcr⟩ := h
      rw [hps1] at hq1 hcp hpages
      refine hok s' w' ⟨g', hI, hnm.trans hnm1, hb.trans hb1, hc.trans hc1, hsz,
        by rw [hd, hdata1], hsm, hft, hcp, fun i hi => ?_, fun c hc => hconv c (hcr c hc)⟩
        (hcw0.trans (by rw [hfe1] at hcw; exact hcw) fun _ _ h => h)
        (fun c hm => (hff c hm).imp id fun h => Nat.le_trans hcw1.1 h)
      exact (hpages i hi).trans (hpg1 i (by rw [← hcp1]; omega))
  · simp only [Post.bind_crash]
    exact hcrash w' (CrashSafe.file_mono (fun c hc => Or.inl hc) h)

end shrinkRule

/-! ## The extracted `shrink` -/

section headline

variable [core.marker.Destruct Blob]

/-- The postcondition of `shrink` to `T` logical bytes, started with ghost `g`. Ok:
`ShrunkTo`. Error or crash: every crash state is `TruncCut`. No panic. -/
def shrinkPost (w : World) (s : Writer Blob Recovering) (g : Ghost) (T : Nat) :
    Post (core.result.Result (Writer Blob Recovering) RErr) where
  ok r w' :=
    match r with
    | .Ok s' => ShrunkTo s (dataOf w s g.f) g.f.visible g.nm T
        (TruncHeld (psOf s) g.f.visible (dataOf w s g.f) (cpOf s) T) s' w'
    | .Err _ => CrashSafe (FileIn s.blob.val.id g.nm (TruncCut w s g T)) w'
  panic := False
  crash w' := CrashSafe (FileIn s.blob.val.id g.nm (TruncCut w s g T)) w'
  div := False

/--
The extracted `Recovery::shrink` (writer.rs:325-377) keeps the invariant and loses nothing
below the target, on the model blob, for a target below the logical length. No page below
`current_page` is assumed valid.

- Ok: the invariant holds for the returned writer on the same blob and cache. It holds
  exactly the first `target` logical bytes of before. The pages below the target are those of
  before, byte for byte.
- Error or crash, wherever it stops (the sync, the resize, the page read, each slot write):
  every crash state is `TruncCut`.

It never panics. Hypotheses: `BlobDropSafe`, `Inv`, `SmallTip`, `Fits`,
`hlt`. Not covered: a target at or above the length (`truncate` does not call `shrink`
then), a tip of a page or more, other tasks.
-/
theorem shrink_spec (hdrop : BlobDropSafe)
    {s : Writer Blob Recovering} {w : World} {g : Ghost} (target : U64) (hinv : Inv s w g)
    (hsmall : SmallTip s) (hfits : Fits s) (hlt : target.toNat < PagedInv.sizeOf s) :
    wp (Writer_Recovering.shrink.closure_0 s target) (shrinkPost w s g target.toNat) w := by
  rw [shrink_eq]
  exact wp_shrinkM hdrop target hinv hsmall hfits hlt _ (fun _ h => h) (fun _ _ h _ => h)
    (fun _ _ h _ _ => h)

/-- What `shrink` leaves of the cells of the world `w` it starts in. Ok: of the cells of `w`
only those of the old tip buffer changed, and the new tip reaches new cells only. Err: the
writer was dropped, and of the cells of `w` only the count cell of the blob's `Arc` and the
cells of the tip buffer changed. -/
def shrinkCells (w : World) (s : Writer Blob Recovering)
    (r : core.result.Result (Writer Blob Recovering) RErr) (w' : World) : Prop :=
  match r with
  | .Ok s' => Buf.CellsOut (Buf.foot w (handles s)) w w' ∧ Buf.FootFrom [] w w' (handles s')
  | .Err _ => Buf.CellsOut (s.blob.strong.id :: Buf.foot w (handles s)) w w'

/-- `shrink_spec` with what `shrink` leaves of the cells (`shrinkCells`). Premises and
outcomes as `shrink_spec`. -/
theorem shrink_cells_spec (hdrop : BlobDropSafe)
    {s : Writer Blob Recovering} {w : World} {g : Ghost} (target : U64) (hinv : Inv s w g)
    (hsmall : SmallTip s) (hfits : Fits s) (hlt : target.toNat < PagedInv.sizeOf s) :
    wp (Writer_Recovering.shrink.closure_0 s target)
      { ok := fun r w' => (shrinkPost w s g target.toNat).ok r w' ∧ shrinkCells w s r w'
        panic := False
        crash := (shrinkPost w s g target.toNat).crash
        div := False } w := by
  rw [shrink_eq]
  exact wp_shrinkM hdrop target hinv hsmall hfits hlt _ (fun _ h => h)
    (fun _ _ h hc => ⟨h, hc⟩) (fun _ _ h hc hf => ⟨h, hc, hf⟩)

end headline

end Commonware.Proofs.PagedShrink
