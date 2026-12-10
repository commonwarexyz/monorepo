import Commonware.Proofs.JournalRealPin
import Commonware.Proofs.JournalRealTorn

set_option linter.unusedSimpArgs false

/-!
# The torn tail page of the fixed journal, at the world of the crash

`Inner::sync` and `Inner::commit` rewrite the page the items end in. A crash inside that
write can leave a CRC slot of the page that claims more bytes than the journal holds and whose
CRC-32C verifies by coincidence: a reopen then trusts bytes past the end of the journal. A
crash statement that excuses such a crash state must name the world of the crash. Here: in
every world these calls pass through, a crash state whose tail page validates to a slot that
claims more than the buffered bytes holds that slot torn in that world (`PinJ`): no crash of
that world that lands each pending write and resize entirely or not at all leaves its bytes
(`TornAt`, `Runtime/TornUnit.lean`).

```text
 the tail file in a visited world        what a whole crash leaves in the length of the slot
 a good base: every crash content has     at most the buffered bytes, or zero where the page
 the page whole or absent, its record     ends before it (PageGood)
 claiming at most the buffered bytes
 then landed whole page images            the record of the image: at most the buffered bytes
 then the bytes of a failed write         one byte each, so none lands on the slot unit
 then a resize                            cuts or zero-fills: the length only shrinks
```

A slot that claims more than every whole crash of the world can leave is torn there. The
worlds of the calls have the shape `TailW`: one file of the tail blob with such a log and at
most one request of the tail in flight (`TailW.pinJ`). Its completions and the closes keep the
shape (`tailW_stable`, `TailW.close`). After the sync of the blob the page is the image, whole
in every crash state, so no crash state holds such a slot. The walks of the calls are in
`JournalRealPinPageWalk.lean`.
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open Commonware.Proofs.Paged Commonware.Proofs.PagedSync Commonware.Proofs.PagedInv
open Commonware.Proofs.Metadata.Real (bytesAt)

/-! ## The length a slot claims, read byte by byte -/

/-- The length the two bytes at `p` of `c` encode, big-endian. A byte past the end reads 0, as
the zeros a write past the end fills in. -/
def lenAt (c : Bytes) (p : Nat) : Nat := (c.getD p 0).toNat * 256 + (c.getD (p + 1) 0).toNat

/-- A big-endian value of two bytes. -/
theorem beValue_two {b : Bytes} (h : b.size = 2) :
    Std.beValue b = (b.getD 0 0).toNat * 256 + (b.getD 1 0).toNat := by
  obtain ⟨l⟩ := b
  match l, h with
  | [x, y], _ => simp [Std.beValue, Array.getD]

/-- A byte of an extract is the byte of the array at its place, below the end of the extract. -/
theorem getD_extract' {a : Bytes} {s e k : Nat} (h : s + k < e) :
    (a.extract s e).getD k 0 = a.getD (s + k) 0 := by
  by_cases h1 : s + k < a.size
  · have h2 : k < (a.extract s e).size := by simp; omega
    simp [Array.getD, h1]
    rw [dif_pos (by omega)]
  · have h2 : ¬ k < (a.extract s e).size := by simp; omega
    simp [Array.getD, h1]
    intro h3
    omega

/-- The length that slot `o` of a physical page of `ps` logical bytes claims: the two bytes at
`ps + 6 * slotIndex o`. -/
theorem slotLen_eq {ps : Nat} {p : Bytes} (hp : p.size = ps + 12) (o : Slot) :
    (slotOf (footer p) o).1.toNat = lenAt p (ps + 6 * slotIndex o) := by
  have hsz : p.size - 12 = ps := by omega
  have hr12 : (p.extract (p.size - 12) p.size).size = 12 := by simp; omega
  have hr : ∀ k, k < 12 → (p.extract (p.size - 12) p.size).getD k 0 = p.getD (ps + k) 0 :=
    fun k hk => by rw [getD_extract' (by omega), hsz]
  cases o with
  | First =>
    show (UInt16.ofNat (Std.beValue ((p.extract (p.size - 12) p.size).extract 0 2))).toNat = _
    have h := len_toNat _ hr12 0 (by decide)
    simp only [Nat.mul_zero, Nat.zero_add] at h
    rw [h, beValue_two (by simp; omega), getD_extract' (s := 0) (e := 2) (k := 0) (by omega),
      getD_extract' (s := 0) (e := 2) (k := 1) (by omega), hr (0 + 0) (by omega),
      hr (0 + 1) (by omega)]
    simp [lenAt, slotIndex]
  | Second =>
    show (UInt16.ofNat (Std.beValue ((p.extract (p.size - 12) p.size).extract 6 8))).toNat = _
    have h := len_toNat _ hr12 1 (by decide)
    simp only [Nat.mul_one] at h
    rw [h, beValue_two (by simp; omega), getD_extract' (s := 6) (e := 8) (k := 0) (by omega),
      getD_extract' (s := 6) (e := 8) (k := 1) (by omega), hr (6 + 0) (by omega),
      hr (6 + 1) (by omega)]
    simp [lenAt, slotIndex]

/-- A byte of page `cp` of `c` is the byte of `c` at its place. -/
theorem getD_pageAt {ps cp : Nat} {c : Bytes} {k : Nat} (hk : k < ps + 12) :
    (pageAt ps c cp).getD k 0 = c.getD (cp * (ps + 12) + k) 0 := by
  unfold pageAt
  exact getD_extract' (by rw [Nat.succ_mul]; omega)

/-- The size of a whole page. -/
theorem size_pageAt {ps cp : Nat} {c : Bytes} (hc : (cp + 1) * (ps + 12) ≤ c.size) :
    (pageAt ps c cp).size = ps + 12 := by
  unfold pageAt
  rw [Array.size_extract, Nat.min_eq_left hc, Nat.succ_mul]
  omega

/-- The length slot `o` of a whole page `cp` claims, read in the bytes of the blob. -/
theorem slotLen_pageAt {ps cp : Nat} {c : Bytes} (hc : (cp + 1) * (ps + 12) ≤ c.size)
    (o : Slot) :
    (slotOf (footer (pageAt ps c cp)) o).1.toNat =
      lenAt c (cp * (ps + 12) + ps + 6 * slotIndex o) := by
  rw [slotLen_eq (size_pageAt hc)]
  have hj : slotIndex o < 2 := slotIndex_lt o
  unfold lenAt
  rw [getD_pageAt (by omega), getD_pageAt (by omega)]
  simp only [Nat.add_assoc]

/-! ## The bytes of the tail page and what may land on it -/

section page

variable (ps cp l : Nat)

/-- A page image a flush writes: one physical page whose record claims at most `l` bytes. -/
def ImgOk (img : Bytes) : Prop := img.size = ps + 12 ∧ RecordLe l img

/-- What the tail page may receive after a good base: the write of a page image at page `cp`,
a byte of a failed write, or a resize. None has the SYNC option. -/
inductive TailMut : Mutation → Prop
  | img (img : Bytes) (h : ImgOk ps l img) : TailMut (.write (cp * (ps + 12)) img false)
  | piece (p : Nat) (b : Bytes) (h : b.size = 1) : TailMut (.write p b false)
  | resize (q : Nat) : TailMut (.resize q)

/-- A log of such mutations. -/
def TailLog (L : List Mutation) : Prop := ∀ m ∈ L, TailMut ps cp l m

/-- The length slot `j` of page `cp` claims, absent bytes read as 0, is at most `l`. -/
def SlotLe (j : Nat) (c : Bytes) : Prop := lenAt c (cp * (ps + 12) + ps + 6 * j) ≤ l

variable {ps cp l}

theorem tailLog_append {L₁ L₂ : List Mutation} (h₁ : TailLog ps cp l L₁)
    (h₂ : TailLog ps cp l L₂) : TailLog ps cp l (L₁ ++ L₂) := by
  intro m hm
  rcases List.mem_append.mp hm with hm | hm
  · exact h₁ m hm
  · exact h₂ m hm

/-- The bytes of a failed write of a page image: one-byte writes, then maybe a resize. -/
theorem tailLog_failedWrite (V img : Bytes) (m t : Nat) :
    TailLog ps cp l (failedWrite V (cp * (ps + 12)) img m t) := by
  intro x hx
  unfold failedWrite at hx
  simp only [List.mem_append] at hx
  rcases hx with hx | hx
  · obtain ⟨i, -, rfl⟩ := Metadata.Real.mem_tornWrites hx
    exact .piece _ _ rfl
  · split at hx
    · simp only [List.mem_singleton] at hx
      subst hx
      exact .resize _
    · simp at hx

/-- A good page has a slot length of at most `l`, absent bytes read as 0. -/
theorem slotLe_of_good {c : Bytes} (h : PageGood ps cp l c) {j : Nat} (hj : j < 2) :
    SlotLe ps cp l j c := by
  rcases h.1 with hc | hc
  · unfold SlotLe lenAt
    rw [Bytes.getD_of_le (by omega), Bytes.getD_of_le (by omega)]
    simp
  · have hrec := h.2 (if j = 0 then .First else .Second)
    rw [slotLen_pageAt hc] at hrec
    unfold SlotLe
    have hjs : slotIndex (if j = 0 then Slot.First else Slot.Second) = j := by
      split <;> simp [slotIndex] <;> omega
    rw [hjs] at hrec
    exact hrec

/-- A landed page image at page `cp` sets the slot lengths to those of the image. -/
theorem slotLe_img {c img : Bytes} (h : ImgOk ps l img) {j : Nat} (hj : j < 2) :
    SlotLe ps cp l j (applyWrite c (cp * (ps + 12)) img) := by
  have hrec := h.2 (if j = 0 then .First else .Second)
  rw [slotLen_eq h.1] at hrec
  have hjs : slotIndex (if j = 0 then Slot.First else Slot.Second) = j := by
    split <;> simp [slotIndex] <;> omega
  rw [hjs] at hrec
  unfold SlotLe lenAt
  unfold applyWrite
  rw [getD_writeMasked, getD_writeMasked]
  unfold lenAt at hrec
  rw [if_pos ⟨by omega, by rw [h.1]; omega, rfl⟩,
    if_pos ⟨by omega, by rw [h.1]; omega, rfl⟩]
  have e1 : cp * (ps + 12) + ps + 6 * j - cp * (ps + 12) = ps + 6 * j := by omega
  have e2 : cp * (ps + 12) + ps + 6 * j + 1 - cp * (ps + 12) = ps + 6 * j + 1 := by omega
  rw [e1, e2]
  exact hrec

/-- A write that shares no byte with the two bytes of a slot length keeps them, a byte past
the end reading 0 before and after. -/
theorem lenAt_writeMasked_out {c b : Bytes} {p q : Nat} (keep : Nat → Bool) (tail : Nat)
    (h : ¬ (p < q + 2 ∧ q < p + b.size)) :
    lenAt (writeMasked c p b keep tail) q = lenAt c q := by
  unfold lenAt
  rw [getD_writeMasked, getD_writeMasked, if_neg (by omega), if_neg (by omega)]

/-- A resize keeps the length of a slot or cuts its bytes: the length does not grow. -/
theorem lenAt_applyResize_le (c : Bytes) (len q : Nat) :
    lenAt (applyResize c len) q ≤ lenAt c q := by
  unfold lenAt
  rw [getD_applyResize, getD_applyResize]
  split <;> split <;> simp <;> omega

end page

/-! ## What a whole crash leaves in the slot -/

section whole

variable {ps cp l : Nat}

/-- One byte cannot cover a range of six bytes. -/
theorem not_covers_one {p s : Nat} {spans : List (Nat × Nat)} (hs : (s, s + 6) ∈ spans) :
    ¬ Covers p 1 spans := fun h => by
  have := h (s, s + 6) hs (by omega)
  omega

/--
A whole crash of a log of the tail page keeps the length of slot `j` at most `l`: a landed
page image sets it to that of the image, a landed byte of a failed write shares no byte with the
slot (it would have to cover the six bytes of the slot), a resize only cuts it, and a mutation
that does not land leaves it.

Premises: the log is a `TailLog`, every cut keeps a mutation entirely or drops it, every landed
write without the SYNC option that shares a byte with the spans covers them, and the spans hold
the six bytes of slot `j`.
-/
theorem slotLe_crashLog {j : Nat} (hj : j < 2) {spans : List (Nat × Nat)}
    (hs : (cp * (ps + 12) + ps + 6 * j, cp * (ps + 12) + ps + 6 * j + 6) ∈ spans) :
    ∀ (L : List Mutation) (κ : Nat → Cut) (c : Bytes), TailLog ps cp l L →
      (∀ k, (κ k).Whole) →
      (∀ k p b, L[k]? = some (.write p b false) → κ k = Cut.all → Overlaps p b.size spans →
        Covers p b.size spans) →
      SlotLe ps cp l j c → SlotLe ps cp l j (crashLog κ c L) := by
  intro L
  induction L with
  | nil => intro κ c _ _ _ h; exact h
  | cons m rest ih =>
    intro κ c hL hw hcov h
    rw [crashLog_cons]
    refine ih _ _ (fun x hx => hL x (List.mem_cons_of_mem _ hx)) (fun k => hw (k + 1))
      (fun k p b hk hc hov => hcov (k + 1) p b (by simpa using hk) hc hov) ?_
    have hm := hL m (List.mem_cons_self ..)
    rcases hw 0 with h0 | h0
    · rw [h0, Mutation.crash_all]
      cases hm with
      | img img himg => exact slotLe_img himg hj
      | piece p b hb =>
        have hnov : ¬ Overlaps p b.size spans := fun hov =>
          not_covers_one hs (hb ▸ hcov 0 p b rfl h0 hov)
        unfold SlotLe
        show lenAt (applyWrite c p b) _ ≤ l
        unfold applyWrite
        rw [lenAt_writeMasked_out]
        · exact h
        · rintro ⟨h1, h2⟩
          exact hnov ⟨_, hs, by omega, by omega, by omega⟩
      | resize q =>
        unfold SlotLe
        exact Nat.le_trans (lenAt_applyResize_le _ _ _) h
    · have hp : m.pinned = false := by
        cases hm <;> rfl
      rw [h0, Mutation.crash_none c m hp]
      exact h

end whole

/-! ## The shape of the worlds of a sync of the tail -/

section shape

variable (id : Nat) (nm : BlobName) (ps cp l : Nat)

/-- A request of the tail in a world of the shape: the write of a page image at page `cp`, or a
sync, when the bytes the log leaves are good. -/
def TailReq (F : File) (L : List Mutation) (r : Request) : Prop :=
  (∃ img, ImgOk ps l img ∧ r = .write id (cp * (ps + 12)) img false) ∨
    (r = .sync id ∧ PageGood ps cp l (applyLog F.visible L))

/--
World `v` has the shape of a sync of the tail page: file `id` is a good base `F` (linked under
`nm`, every crash content good) with a `TailLog` after its log, and no request or one request of
the tail is in flight.
-/
def TailW (v : World) : Prop :=
  Tame v ∧ ∃ (F : File) (L : List Mutation),
    v.disk.files[id]? = some { F with log := F.log ++ L } ∧ F.name = some nm ∧
    F.link = .settled ∧ F.tentative = false ∧ F.lease ≠ .absent ∧
    (∀ c, Cuts F c → PageGood ps cp l c) ∧ TailLog ps cp l L ∧
    (inflight v = [] ∨ ∃ r mk, inflight v = [(r, mk)] ∧ TailReq id ps cp l F L r ∧
      (r = .sync id → mk = F.base + (F.log ++ L).length))

/-- Disk `d` shows under `nm` a page `cp` that is whole and validates to a slot that claims
more than `l` bytes: more than the journal holds in that page. -/
def BigSlot (d : Disk) : Prop :=
  (cp + 1) * (ps + 12) ≤ (bytesAt d nm).size ∧
    ∃ x, pageResult (pageAt ps (bytesAt d nm) cp) = some x ∧ l < x.len.toNat

/-- The pin of the page exception at world `v`: every crash state of `v` whose tail page
validates to a slot that claims more than `l` bytes holds that slot torn at `v` (`PageTorn`).
-/
def PinJ (v : World) : Prop :=
  ∀ d, crashStates v d → BigSlot nm ps cp l d → PageTorn ps nm.partition (· = nm.name) v d

end shape

section pin

variable {id : Nat} {nm : BlobName} {ps cp l : Nat}

/-- `TailW` reads the disk and the requests in flight only. -/
theorem tailW_congr {v v' : World} (hd : v'.disk = v.disk) (hp : v'.pending = v.pending)
    (h : TailW id nm ps cp l v) : TailW id nm ps cp l v' := by
  obtain ⟨ht, F, L, h1, h2, h3, h4, h5, h6, h7, h8⟩ := h
  refine ⟨ht.congr hd hp, F, L, by rw [hd]; exact h1, h2, h3, h4, h5, h6, h7, ?_⟩
  simpa only [inflight, hp, hd] using h8

theorem tailW_cellBlind : Buf.CellBlind (TailW id nm ps cp l) :=
  fun _ _ hd hp _ _ _ _ h => tailW_congr hd hp h

/-- Two equal extracts of six bytes agree byte by byte. -/
theorem getD_of_extract_eq {a b : Bytes} {s k : Nat} (hk : k < 6) (hb : s + 6 ≤ b.size)
    (h : a.extract s (s + 6) = b.extract s (s + 6)) : a.getD (s + k) 0 = b.getD (s + k) 0 := by
  have hsz : (a.extract s (s + 6)).size = 6 := by rw [h]; simp; omega
  have ha : s + 6 ≤ a.size := by simp at hsz; omega
  have h1 : (a.extract s (s + 6))[k]'(by omega) = (b.extract s (s + 6))[k]'(by simp; omega) := by
    simp only [h]
  simp only [Array.getElem_extract] at h1
  simp only [Array.getD, show s + k < a.size by omega, show s + k < b.size by omega,
    dite_true]
  exact h1

/-- The bytes a whole crash of a world of the shape leaves under `nm`: the crash of a good
content by a `TailLog`, with each mutation whole, and every landed write without the SYNC
option that shares a byte with the unit covering it. -/
theorem TailW.whole {v : World} (h : TailW id nm ps cp l v) {u : CheckedUnit} (hu : u.name = nm)
    {e : Disk} (he : wholeCrashes v u e) :
    ∃ (c0 : Bytes) (κ : Nat → Cut) (L' : List Mutation), PageGood ps cp l c0 ∧
      TailLog ps cp l L' ∧ (∀ k, (κ k).Whole) ∧
      (∀ k p b, L'[k]? = some (.write p b false) → κ k = Cut.all →
        Overlaps p b.size (u.spans e) → Covers p b.size (u.spans e)) ∧
      e.bytesOf nm = crashLog κ c0 L' := by
  obtain ⟨ht, F, L, hF, hname, hlink, htent, hlease, hgood, hlog, hinf⟩ := h
  obtain ⟨order, choices, cuts, pick, bare, parts, hperm, hwhole, rfl, hcov, -⟩ := he
  -- The disk the crash cuts: file `id` with the log and the write in flight, if any landed.
  have hD : ∃ L₂, TailLog ps cp l L₂ ∧
      (Disk.interruptAllWhole order choices v.disk).files[id]? =
        some { F with log := F.log ++ (L ++ L₂) } ∧
      Disk.interruptAllWhole order choices v.disk = Disk.interruptAll order choices v.disk := by
    rcases hinf with hi | ⟨r, mk, hr, hreq, -⟩
    · rw [hi] at hperm
      rw [List.Perm.eq_nil hperm]
      exact ⟨[], (fun _ h => nomatch h), by rw [List.append_nil]; exact hF, rfl⟩
    · rw [hr] at hperm
      rw [List.perm_singleton.mp hperm]
      have hh : v.disk.handle? id = some { F with log := F.log ++ L } := by
        simp [Disk.handle?, hF, hlease]
      rcases hreq with ⟨img, himg, rfl⟩ | ⟨rfl, -⟩
      · simp only [Disk.interruptAllWhole, Disk.interruptAll,
          Disk.interruptWhole, Disk.interrupt, hh]
        have hne : img.size ≠ 0 := by rw [himg.1]; omega
        simp only [hne, if_false]
        split
        · exact ⟨[], (fun _ h => nomatch h), by rw [List.append_nil]; exact hF, trivial⟩
        · refine ⟨[.write (cp * (ps + 12)) img false], ?_, ?_, trivial⟩
          · intro m hm
            rw [List.mem_singleton] at hm
            subst hm
            exact .img img himg
          · rw [Disk.logMuts_file hF, List.append_assoc]
      · simp only [Disk.interruptAllWhole, Disk.interruptAll,
          Disk.interruptWhole, Disk.interrupt]
        exact ⟨[], (fun _ h => nomatch h), by rw [List.append_nil]; exact hF, trivial⟩
  obtain ⟨L₂, hL₂, hDf, hDeq⟩ := hD
  -- The crash state names `nm` by file `id` alone.
  have hcs : crashStates v ((Disk.interruptAllWhole order choices v.disk).crash cuts pick bare
      parts) := ⟨order, choices, cuts, pick, bare, parts, hperm, by rw [hDeq]⟩
  have hnd := Disk.namesDistinct_crashStates ht.disk.names hcs
  have hfe : ((Disk.interruptAllWhole order choices v.disk).crash cuts pick bare parts).files[id]?
      = some (Metadata.Real.crashFile nm (cuts id) { F with log := F.log ++ (L ++ L₂) }) := by
    rw [Disk.crash_getElem?, hDf]
    exact congrArg some (File.crash_resolve_settled _ _ _ _ nm hname hlink htent)
  have hfind := Disk.find_of_named hnd hfe rfl
  have hlk : ((Disk.interruptAllWhole order choices v.disk).crash cuts pick bare parts).lookup
      u.name = some id := by
    rw [hu]
    unfold Disk.find at hfind
    split at hfind
    · rename_i i hi
      simp only [Option.map_eq_some_iff, Prod.mk.injEq] at hfind
      obtain ⟨_, _, rfl, -⟩ := hfind
      exact hi
    · exact nomatch hfind
  have hlogAt : ∀ k, (Disk.interruptAllWhole order choices v.disk).logAt id (F.log.length + k) =
      (L ++ L₂)[k]? := by
    intro k
    simp only [Disk.logAt, hDf, Option.bind_some]
    rw [List.getElem?_append_right (by omega)]
    simp
  refine ⟨crashLog (cuts id) F.durable F.log, fun k => cuts id (k + F.log.length), L ++ L₂,
    hgood _ ⟨cuts id, rfl⟩, tailLog_append hlog hL₂, fun k => hwhole _ _, ?_, ?_⟩
  · intro k p b hk hc hov
    exact hcov id (F.log.length + k) p b hlk (by rw [hlogAt]; exact hk)
      (by rw [Nat.add_comm]; exact hc) hov
  · simp only [Disk.bytesOf, hfind, File.visible, applyLog, Metadata.Real.crashFile,
      List.foldl_nil]
    rw [crashLog_append]

/-- The pin of the page exception holds in every world of the shape: a slot that claims more
than `l` bytes is torn there, since every whole crash keeps the length of that slot at most
`l` or leaves fewer than its six bytes. -/
theorem TailW.pinJ {v : World} (h : TailW id nm ps cp l v) (hn : nm.name.size = 8) :
    PinJ nm ps cp l v := by
  intro d hd ⟨hsz, x, hx, hlt⟩
  have hj := slotIndex_lt x.slot
  have hb : Metadata.blobBytes d nm.partition nm.name = bytesAt d nm := rfl
  refine ⟨nm.name, cp, slotIndex x.slot, hn, rfl, hj, by rw [hb]; exact hsz,
    by rw [hb]; exact (slotCrc_iff _ x.slot).mpr (pageResult_slot hx).2, hd, ?_⟩
  intro e he heq
  obtain ⟨c0, κ, L', hg, hL, hw, hcov, hbytes⟩ := h.whole rfl he
  -- the six bytes of the slot in the unit
  have hs : (cp * (ps + 12) + ps + 6 * slotIndex x.slot,
      cp * (ps + 12) + ps + 6 * slotIndex x.slot + 6) ∈
      (slotUnit ps nm.partition nm.name cp (slotIndex x.slot) d).spans e := by
    simp [CheckedUnit.spans, slotUnit]
  have hle := slotLe_crashLog hj hs L' κ c0 hL hw hcov (slotLe_of_good hg hj)
  rw [← hbytes] at hle
  -- the slot of `d` claims the length of `x`
  have hd2 : lenAt (bytesAt d nm) (cp * (ps + 12) + ps + 6 * slotIndex x.slot) = x.len.toNat := by
    rw [← slotLen_pageAt hsz, slotOf_of_pageResult hx]
  -- the unit's slot bytes are equal in `e` and `d`
  have hext : (e.bytesOf nm).extract (cp * (ps + 12) + ps + 6 * slotIndex x.slot)
      (cp * (ps + 12) + ps + 6 * slotIndex x.slot + 6) =
      (bytesAt d nm).extract (cp * (ps + 12) + ps + 6 * slotIndex x.slot)
      (cp * (ps + 12) + ps + 6 * slotIndex x.slot + 6) := by
    have := congrArg (fun bs => bs[1]?) heq
    simp only [CheckedUnit.bytes, slotUnit, List.map_cons, List.map_nil,
      List.getElem?_cons_succ, List.getElem?_cons_zero, Option.some.injEq] at this
    exact this
  have hsz6 : cp * (ps + 12) + ps + 6 * slotIndex x.slot + 6 ≤ (bytesAt d nm).size := by
    rw [Nat.succ_mul] at hsz; omega
  have e0 := getD_of_extract_eq (k := 0) (by omega) hsz6 hext
  have e1 := getD_of_extract_eq (k := 1) (by omega) hsz6 hext
  unfold SlotLe lenAt at hle
  unfold lenAt at hd2
  simp only [Nat.add_zero] at e0
  rw [e0, show cp * (ps + 12) + ps + 6 * slotIndex x.slot + 1 =
    cp * (ps + 12) + ps + 6 * slotIndex x.slot + 1 from rfl, e1, hd2] at hle
  omega

end pin


/-! ## The shape across completions, closes and the requests of the tail -/

section steps

variable {id : Nat} {nm : BlobName} {ps cp l : Nat}

/-- The visible bytes of a file whose log is a base log then `L`. -/
theorem visible_append (F : File) (L : List Mutation) :
    ({ F with log := F.log ++ L } : File).visible = applyLog F.visible L := by
  simp [File.visible, applyLog, List.foldl_append]

/-- The completion of any pending request keeps the shape: a write of a page image logs it or
the bytes of its failure, a sync with Ok makes the log the durable bytes of a new good base, and
every other outcome leaves the file. -/
theorem TailW.completeAt {v : World} (h : TailW id nm ps cp l v) (i : Nat)
    (fate : Option Nat) : TailW id nm ps cp l (v.completeAt i fate) := by
  cases hp : v.pending[i]? with
  | none =>
    have hw : v.completeAt i fate = v := by simp [World.completeAt, hp]
    rw [hw]
    exact h
  | some p =>
    obtain ⟨hd, hpend⟩ := World.completeAt_disk v i fate p hp
    have hnd' := h.1.completeAt i fate
    obtain ⟨-, F, L, hF, hname, hlink, htent, hlease, hgood, hlog, hinf⟩ := h
    rcases hinf with hi | ⟨r, mk, hr, hreq, hmk⟩
    · simp only [inflight, List.map_eq_nil_iff] at hi
      rw [hi] at hp
      exact nomatch hp
    · -- the one request in flight is `r`, at index 0
      simp only [inflight, List.map_eq_singleton_iff] at hr
      obtain ⟨q, hq, hqr⟩ := hr
      rw [hq] at hp
      have hi0 : i = 0 := by
        cases i with
        | zero => rfl
        | succ n => simp at hp
      subst hi0
      simp only [List.getElem?_cons_zero, Option.some.injEq] at hp
      have hp' := hp.symm
      subst hp'
      simp only [Prod.mk.injEq] at hqr
      obtain ⟨hreq', hmark⟩ := hqr
      have hpend' : (v.completeAt 0 fate).pending = [] := by rw [hpend, hq]; rfl
      have hidle : inflight (v.completeAt 0 fate) = [] := by simp [inflight, hpend']
      have hh : v.disk.handle? id = some { F with log := F.log ++ L } := by
        simp [Disk.handle?, hF, hlease]
      rw [hreq'] at hd
      rcases hreq with ⟨img, himg, rfl⟩ | ⟨rfl, hg⟩
      · -- the write of a page image: logged, or the bytes of its failure, or nothing
        have hne : img.size ≠ 0 := by rw [himg.1]; omega
        simp only [Disk.complete, Disk.completeWrite, hh, hne, if_false] at hd
        have hkeep : ∀ L₂, TailLog ps cp l L₂ →
            (v.completeAt 0 fate).disk = v.disk.logMuts id L₂ →
            TailW id nm ps cp l (v.completeAt 0 fate) := by
          intro L₂ hL₂ hd'
          refine ⟨hnd', F, L ++ L₂, ?_, hname, hlink, htent, hlease, hgood,
            tailLog_append hlog hL₂, .inl hidle⟩
          rw [hd', Disk.logMuts_file hF, List.append_assoc]
        have hnone : (v.completeAt 0 fate).disk = v.disk →
            TailW id nm ps cp l (v.completeAt 0 fate) := by
          intro hd'
          refine ⟨hnd', F, L, by rw [hd']; exact hF, hname, hlink, htent, hlease, hgood, hlog,
            .inl hidle⟩
        split at hd
        · cases fate <;> exact hnone hd
        · cases fate with
          | some c =>
            refine hkeep _ (tailLog_failedWrite _ img _ _) hd
          | none =>
            simp only [Bool.false_and, Bool.false_eq_true, if_false] at hd
            refine hkeep _ ?_ hd
            intro m hm
            rw [List.mem_singleton] at hm
            subst hm
            exact .img img himg
      · -- a sync: with Ok the log becomes durable, a good base with an empty log
        simp only [Disk.complete, Disk.completeSync, hh] at hd
        cases fate with
        | some c =>
          refine ⟨hnd', F, L, by rw [hd]; exact hF, hname, hlink, htent, hlease, hgood, hlog,
            .inl hidle⟩
        | none =>
          simp only [hname, Option.isNone_some, Bool.false_eq_true, if_false] at hd
          have hm : p.mark = F.base + (F.log ++ L).length := by
            rw [hmark]; exact hmk rfl
          refine ⟨hnd', { F with
              durable := applyLog F.visible L
              log := []
              base := F.base + (F.log ++ L).length }, [], ?_, hname, hlink, htent, hlease, ?_,
              (fun _ h => nomatch h), .inl hidle⟩
          · rw [hd, Disk.setFile_file hF]
            congr 1
            simp only [File.settle, hm, Nat.add_sub_cancel_left, List.take_length,
              List.drop_length, Nat.min_self, List.append_nil]
            simp [File.visible, applyLog, List.foldl_append, hname]
          · intro c hc
            rw [cuts_of_log_nil rfl c] at hc
            rw [hc]
            exact hg

/-- Every effect other than an issue keeps the shape: when it returns and when the process
dies. -/
theorem tailW_stable :
    World.Stable (fun e => ∀ r, e ≠ .issue r) (TailW id nm ps cp l) where
  next := fun _ he _ _ _ hw hx =>
    exec_preserves_next _ (fun _ _ hd hp h => tailW_congr hd hp h)
      (fun _ i fate h => h.completeAt i fate) he hx hw
  crash := fun _ he _ _ hw hx =>
    exec_preserves_crash _ (fun _ _ hd hp h => tailW_congr hd hp h)
      (fun _ i fate h => h.completeAt i fate) he hx hw

/-- A close keeps the shape: the background completions keep it, then the close releases the
lease of one file at most. -/
theorem TailW.close {v v' : World} (h : TailW id nm ps cp l v) {id' t : Nat}
    (hx : v.exec (.issue (.close id')) = .next t v') : TailW id nm ps cp l v' := by
  have hT : Tame v' := h.1.exec_issue (issuable_of_leavesNothing _ rfl) hx
  rw [exec_issue_close] at hx
  cases hx
  have hb : TailW id nm ps cp l (beforeIssue v) :=
    background_preserves _ (fun _ _ hd hp h => tailW_congr hd hp h)
      (fun _ i fate h => h.completeAt i fate) _ _ v h
  obtain ⟨-, F, L, hF, hname, hlink, htent, hlease, hgood, hlog, hinf⟩ := hb
  -- the file of the tail, its lease released at most
  have hfile : ∃ F' : File, ((beforeIssue v).disk.completeClose id').2.1.files[id]? =
      some { F' with log := F'.log ++ L } ∧ F'.name = F.name ∧ F'.link = F.link ∧
      F'.tentative = F.tentative ∧ F'.lease ≠ .absent ∧ F'.durable = F.durable ∧
      F'.log = F.log ∧ F'.base = F.base := by
    unfold Disk.completeClose
    split
    · rename_i g hg
      split
      · by_cases hid : id' = id
        · subst hid
          rw [hF] at hg
          cases hg
          refine ⟨{ F with lease := .released }, ?_, rfl, rfl, rfl, by simp, rfl, rfl, rfl⟩
          rw [Disk.setFile_file hF]
        · refine ⟨F, ?_, rfl, rfl, rfl, hlease, rfl, rfl, rfl⟩
          rw [Metadata.Real.setFile_other _ (Ne.symm hid)]
          exact hF
      · exact ⟨F, hF, rfl, rfl, rfl, hlease, rfl, rfl, rfl⟩
    · exact ⟨F, hF, rfl, rfl, rfl, hlease, rfl, rfl, rfl⟩
  obtain ⟨F', hF', hn, hl, ht, hle, hdu, hlo, hba⟩ := hfile
  have hcuts : ∀ c, Cuts F' c ↔ Cuts F c := fun c => by
    simp only [Cuts, hdu, hlo]
  have hvis : F'.visible = F.visible := by simp [File.visible, hdu, hlo]
  refine ⟨hT, F', L, hF', by rw [hn]; exact hname, by rw [hl]; exact hlink,
    by rw [ht]; exact htent, hle, fun c hc => hgood c ((hcuts c).mp hc), hlog, ?_⟩
  rcases hinf with hi | ⟨r, mk, hr, hreq, hmk⟩
  · exact .inl (by simpa [inflight] using hi)
  · refine .inr ⟨r, mk, by simpa [inflight] using hr, ?_, fun h => by rw [hmk h, hba, hlo]⟩
    rcases hreq with ⟨img, himg, rfl⟩ | ⟨rfl, hg⟩
    · exact .inl ⟨img, himg, rfl⟩
    · exact .inr ⟨rfl, by rw [hvis]; exact hg⟩

/-- A buffer effect or a close keeps the shape: what the destructors of an exit at rest do. -/
theorem tailW_closeStable : World.Stable CloseEff (TailW id nm ps cp l) where
  next := by
    rintro e (he | ⟨id', rfl⟩) v r v' hv hx
    · exact tailW_stable.next e (fun q hq => by subst hq; exact he.elim) v r v' hv hx
    · exact hv.close hx
  crash := by
    rintro e (he | ⟨id', rfl⟩) v v' hv hx
    · exact tailW_stable.crash e (fun q hq => by subst hq; exact he.elim) v v' hv hx
    · exact absurd hx (exec_issue_ne_crash v v' _)

/-- The write of a page image issued in an idle world of the shape: in flight, it keeps the
shape. -/
theorem TailW.cutWrite {v : World} (h : TailW id nm ps cp l v) (hi : v.pending = [])
    {img : Bytes} (himg : ImgOk ps l img) :
    TailW id nm ps cp l (v.cutAt (.write id (cp * (ps + 12)) img false)) := by
  obtain ⟨ht, F, L, hF, hname, hlink, htent, hlease, hgood, hlog, -⟩ := h
  have hT : Tame (v.cutAt (.write id (cp * (ps + 12)) img false)) :=
    ht.issue (issuable_write (w1 := v) (id := id) (by simp [Disk.handle?, hF, hlease]) _ _ _)
      rfl rfl
  exact ⟨hT, F, L, hF, hname, hlink, htent, hlease, hgood, hlog,
    .inr ⟨_, v.disk.mark (.write id (cp * (ps + 12)) img false),
      by simp [inflight, World.cutAt, hi], .inl ⟨img, himg, rfl⟩, fun h => by cases h⟩⟩

/-- A sync of the tail issued in an idle world of the shape whose visible tail is good: in flight,
it keeps the shape. -/
theorem TailW.cutSync {v : World} (h : TailW id nm ps cp l v) (hi : v.pending = [])
    (hg : ∀ f, v.disk.files[id]? = some f → PageGood ps cp l f.visible) :
    TailW id nm ps cp l (v.cutAt (.sync id)) := by
  obtain ⟨ht, F, L, hF, hname, hlink, htent, hlease, hgood, hlog, -⟩ := h
  have hg' := hg _ hF
  rw [visible_append] at hg'
  have hT : Tame (v.cutAt (.sync id)) := ht.issue (issuable_of_leavesNothing _ rfl) rfl rfl
  exact ⟨hT, F, L, hF, hname, hlink, htent, hlease, hgood, hlog,
    .inr ⟨_, v.disk.mark (.sync id), by simp [inflight, World.cutAt, hi], .inr ⟨rfl, hg'⟩,
      fun _ => by simp [Disk.mark, hF]⟩⟩

/-- A request of the tail issued and awaited in an idle world of the shape, when the request in
flight keeps the shape: the world its reply arrives in keeps it. -/
theorem TailW.after {v : World} (hi : v.pending = []) {r : Request}
    (hc : TailW id nm ps cp l (v.cutAt r)) : TailW id nm ps cp l (v.after r) := by
  have h := hc.completeAt 0 (World.fateOf (v.tape v.pos))
  refine tailW_congr ?_ ?_ h
  · rw [(World.completeAt_disk _ 0 _ ⟨v.next, r, v.disk.mark r⟩
      (by simp [World.cutAt, hi])).1]
    simp [World.after, World.completion, World.cutAt, hi, World.peek]
  · rw [(World.completeAt_disk _ 0 _ ⟨v.next, r, v.disk.mark r⟩
      (by simp [World.cutAt, hi])).2]
    simp [World.after, World.cutAt, hi]

end steps


