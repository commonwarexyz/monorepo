import Commonware.Glue.Instances
import Commonware.Glue.Closure
import Commonware.Runtime.CrashOpLaws
import Commonware.Proofs.PagedWriterTorn
import Commonware.Runtime.DeathPoints
import Commonware.Runtime.Visited

/-!
# Crash safety of a page write on the storage model

The storage level of the partial-page rewrite. One `Blob::write_at` of the extracted class,
run on the model blob, with the write inside one physical page.

```text
 blob bytes   ..... | page at po, n bytes ................. | .....
 the write                 | bytes at po + k |                    k + bytes.size <= n

 world                         page in every crash state
 w (before)                    some m1 with P m1                       (hypothesis)
 w.cutAt write (crash)         m1 with any subset of bytes landed      crashSafe_cutAt_write
 w.after write (Ok or Err)     the same set                            closure law
 w.after write (Ok, SYNC)      m1 with all of bytes landed             crashSafe_after_sync_write
```

`PageIn` is the invariant on disks: the blob is still linked under its name and its page
satisfies a predicate. The statements have the shape of DESIGN.md section 7: from
`CrashSafe` before the operation to `CrashSafe` in every world it can leave.

The blob is a plain handle: linked under a name, with a settled directory entry and a
committed version. Nothing else is pending (idle world).
-/

namespace Commonware.Proofs.Paged

open Commonware Commonware.Runtime Commonware.Glue

/-! ## The page of a blob and its crash images -/

/-- `m` is `a` after any subset of `bytes`, written at index `k`, landed on it. -/
def MixAt (a : Array U8) (k : Nat) (bytes m : Array U8) : Prop :=
  m.size = a.size ∧
    ∀ j : Nat, m[j]? = a[j]? ∨ (k ≤ j ∧ j < k + bytes.size ∧ m[j]? = bytes[j - k]?)

/-- `m` is `a` after all of `bytes`, written at index `k`, landed on it. -/
def Overlaid (a : Array U8) (k : Nat) (bytes m : Array U8) : Prop :=
  m.size = a.size ∧
    ∀ j : Nat, j < a.size →
      m[j]? = if k ≤ j ∧ j < k + bytes.size then bytes[j - k]? else a[j]?

/-- A write of a whole page that lands in part is a byte-wise mix of the two pages. -/
theorem MixAt.mix {a bytes m : Array U8} (h : MixAt a 0 bytes m) : Mix a bytes m :=
  ⟨h.1, fun j => (h.2 j).imp id (fun h' => by simpa using h'.2.2)⟩

/--
The invariant on disks: file `id` is linked under `nm`, holds the page of `n` bytes at offset
`po`, and that page satisfies `P`.
-/
def PageIn (id : Nat) (nm : BlobName) (po n : Nat) (P : Array U8 → Prop) (d : Disk) : Prop :=
  ∃ g, d.files[id]? = some g ∧ g.name = some nm ∧ po + n ≤ g.durable.size ∧
    P (g.durable.extract po (po + n))

/-- A weaker page predicate gives a weaker invariant. -/
theorem PageIn.mono {id : Nat} {nm : BlobName} {po n : Nat} {P Q : Array U8 → Prop}
    (h : ∀ m, P m → Q m) {d : Disk} (hd : PageIn id nm po n P d) : PageIn id nm po n Q d := by
  obtain ⟨g, h1, h2, h3, h4⟩ := hd
  exact ⟨g, h1, h2, h3, h _ h4⟩

/-- The page after a torn write inside it: any subset of the written bytes landed. -/
theorem page_writeMasked (c1 : Bytes) (po n k : Nat) (bytes : Bytes) (keep : Nat → Bool)
    (tail : Nat) (hsz : po + n ≤ c1.size) :
    MixAt (c1.extract po (po + n)) k bytes
      ((writeMasked c1 (po + k) bytes keep tail).extract po (po + n)) := by
  have hle := size_le_writeMasked c1 (po + k) bytes keep tail
  refine ⟨by simp only [Array.size_extract]; omega, fun j => ?_⟩
  by_cases hj : j < n
  · rw [Array.getElem?_extract, ite_eq_left (by omega), Array.getElem?_extract,
      ite_eq_left (by omega), Bytes.getElem?_eq_getD (by omega),
      Bytes.getElem?_eq_getD (by omega), getD_writeMasked]
    split
    · refine Or.inr ⟨by omega, by omega, ?_⟩
      rw [Bytes.getElem?_eq_getD (by omega), show po + j - (po + k) = j - k by omega]
    · exact Or.inl rfl
  · exact Or.inl (by
      rw [Array.getElem?_eq_none (by simp only [Array.size_extract]; omega),
        Array.getElem?_eq_none (by simp only [Array.size_extract]; omega)])

/-- The page after a complete write inside it. -/
theorem page_applyWrite (c1 : Bytes) (po n k : Nat) (bytes : Bytes) (hsz : po + n ≤ c1.size) :
    Overlaid (c1.extract po (po + n)) k bytes
      ((applyWrite c1 (po + k) bytes).extract po (po + n)) := by
  have hle : c1.size ≤ (applyWrite c1 (po + k) bytes).size := size_le_writeMasked ..
  refine ⟨by simp only [Array.size_extract]; omega, fun j hj => ?_⟩
  have hj' : j < n := by
    simp only [Array.size_extract] at hj
    omega
  rw [Array.getElem?_extract, ite_eq_left (by omega), Bytes.getElem?_eq_getD (by omega),
    getD_applyWrite]
  by_cases h : k ≤ j ∧ j < k + bytes.size
  · have ha := h.1
    have hb := h.2
    have h1 : po + k ≤ po + j ∧ po + j < po + k + bytes.size := ⟨by omega, by omega⟩
    rw [ite_eq_left h1, ite_eq_left h, Bytes.getElem?_eq_getD (by omega),
      show po + j - (po + k) = j - k by omega]
  · have h1 : ¬ (po + k ≤ po + j ∧ po + j < po + k + bytes.size) :=
      fun h' => h ⟨by have := h'.1; omega, by have := h'.2; omega⟩
    rw [ite_eq_right h1, ite_eq_right h, Array.getElem?_extract, ite_eq_left (by omega),
      Bytes.getElem?_eq_getD (by omega)]

/-! ## A plain handle -/

/-- File `id` of the disk is a plain handle `f`: a blob of this run whose open is alive, linked
under `nm`, with a settled directory entry and a committed version.

The open of a writer's blob is alive while the writer holds it: Rust shares an open only through
`Arc` (`Blob` is not `Clone`), and the open ends at the drop of its last `Arc`
(`Std.Arc.drop`, `Blob.close`). -/
structure Plain (d : Disk) (id : Nat) (f : File) (nm : BlobName) : Prop where
  handle : d.handle? id = some f
  name : f.name = some nm
  settled : f.link = .settled
  committed : f.tentative = false
  held : f.lease = .held

theorem Plain.file {d : Disk} {id : Nat} {f : File} {nm : BlobName} (h : Plain d id f nm) :
    d.files[id]? = some f :=
  Disk.handle_file h.handle

/-- On an idle world the invariant speaks about every crash content of the blob. -/
theorem pageIn_of_crashContents {w : World} (hi : w.pending = []) {id : Nat} {f : File}
    {nm : BlobName} (hp : Plain w.disk id f nm) {po n : Nat} {P : Array U8 → Prop}
    (hpre : CrashSafe (PageIn id nm po n P) w) {c1 : Bytes}
    (hc1 : crashContents f.durable f.log c1) :
    po + n ≤ c1.size ∧ P (c1.extract po (po + n)) := by
  obtain ⟨d2, hcr, h2⟩ :=
    (Disk.crashed_settled_file_iff hp.file hp.name hp.settled hp.committed c1).mpr hc1
  obtain ⟨g, hg, _, hsz, hP⟩ := hpre d2 ((crashStates_idle hi d2).mpr hcr)
  rw [h2] at hg
  cases hg
  exact ⟨hsz, hP⟩

/-- The invariant holds in every crash state when it holds for every crash content. -/
theorem crashSafe_of_crashContents {w : World} (hi : w.pending = []) {id : Nat} {f : File}
    {nm : BlobName} (hp : Plain w.disk id f nm) {po n : Nat} {P : Array U8 → Prop}
    (h : ∀ c1, crashContents f.durable f.log c1 → po + n ≤ c1.size ∧ P (c1.extract po (po + n))) :
    CrashSafe (PageIn id nm po n P) w := by
  intro d hd
  obtain ⟨c, hc, h2⟩ := Disk.crashed_settled_file ((crashStates_idle hi d).mp hd) hp.file
    hp.name hp.settled hp.committed
  exact ⟨_, h2, rfl, h c hc⟩

/-- The crash states of a disk after mutations were appended to the log of a plain handle. -/
theorem pageIn_logMuts {d d2 : Disk} {id : Nat} {f : File} {nm : BlobName}
    (hp : Plain d id f nm) (ms : List Mutation) {po n : Nat} {Q : Array U8 → Prop}
    (h : ∀ c, crashContents f.durable (f.log ++ ms) c →
      po + n ≤ c.size ∧ Q (c.extract po (po + n)))
    (hcr : (d.logMuts id ms).crashed d2) : PageIn id nm po n Q d2 := by
  obtain ⟨c, hc, h2⟩ := Disk.crashed_settled_file (f := { f with log := f.log ++ ms }) hcr
    (Disk.logMuts_file hp.file ms) hp.name hp.settled hp.committed
  exact ⟨_, h2, rfl, h c hc⟩

/-! ## One write inside the page -/

variable {w : World} {id : Nat} {f : File} {nm : BlobName} {po n k : Nat} {bytes : Bytes}
  {P : Array U8 → Prop}

/--
A crash with the write in flight: the page is a page of before with any subset of the
written bytes landed. The SYNC option changes nothing while the write is in flight.
-/
theorem crashSafe_cutAt_write (hi : w.pending = []) (hp : Plain w.disk id f nm)
    (hb : bytes.size ≠ 0) (hr : po + k + dataOffset + bytes.size ≤ fileMax)
    (hpre : CrashSafe (PageIn id nm po n P) w) (sync : Bool) :
    CrashSafe (PageIn id nm po n fun m => ∃ m1, P m1 ∧ MixAt m1 k bytes m)
      (w.cutAt (.write id (po + k) bytes sync)) := by
  intro d hd
  obtain ⟨choice, hcr⟩ := (crashStates_cutAt hi _ d).mp hd
  rw [Disk.interrupt_write_plain hp.handle _ _ sync hb hr] at hcr
  refine pageIn_logMuts hp _ (fun c hc => ?_) hcr
  obtain ⟨c1, hc1, hw⟩ := (crashContents_append _ _ _ _).mp hc
  obtain ⟨keep, tail, rfl⟩ := (crashContents_unsynced_write _ _ _ _).mp hw
  obtain ⟨hsz, hP⟩ := pageIn_of_crashContents hi hp hpre hc1
  exact ⟨Nat.le_trans hsz (size_le_writeMasked ..), _, hP, page_writeMasked c1 po n k bytes
    keep tail hsz⟩

/--
After the write completed, with Ok or with an error: no crash state beyond those of the write
in flight. This is the closure law of the storage model, which needs a well formed disk.
-/
theorem crashSafe_after_write (hi : w.pending = []) (hwf : w.disk.WellFormed)
    (hp : Plain w.disk id f nm) (hb : bytes.size ≠ 0)
    (hr : po + k + dataOffset + bytes.size ≤ fileMax)
    (hpre : CrashSafe (PageIn id nm po n P) w) (sync : Bool) :
    CrashSafe (PageIn id nm po n fun m => ∃ m1, P m1 ∧ MixAt m1 k bytes m)
      (w.after (.write id (po + k) bytes sync)) :=
  CrashSafe.after_of_cut hi
    (completionWithin_of_wellFormed hwf _ (by cases World.fateOf (w.tape w.pos) <;> rfl))
    (crashSafe_cutAt_write hi hp hb hr hpre sync)

/-- A write to a plain handle that replies Ok is logged with its SYNC option. -/
theorem completion_write_ok (hp : Plain w.disk id f nm) {off : Nat} {sync : Bool}
    (hb : bytes.size ≠ 0) (hr : off + dataOffset + bytes.size ≤ fileMax)
    (hok : (w.completion (.write id off bytes sync)).1 = .unit (.Ok ())) :
    (w.completion (.write id off bytes sync)).2.1 =
      w.disk.logMuts id [.write off bytes sync] := by
  unfold World.completion at hok ⊢
  cases hfate : World.fateOf (w.tape w.pos) with
  | none => exact Disk.complete_write_plain hp.handle hp.name off bytes sync hb hr _ _ _
  | some c =>
    rw [hfate] at hok
    simp [Disk.complete, Disk.completeWrite, hp.handle, hp.name, hb, Nat.not_lt.mpr hr] at hok

/--
After a write with the SYNC option replied Ok: in every crash state the page is a page of
before with all of the written bytes on it. "Durably persist the submitted bytes before
returning."
-/
theorem crashSafe_after_sync_write (hi : w.pending = []) (hp : Plain w.disk id f nm)
    (hb : bytes.size ≠ 0) (hr : po + k + dataOffset + bytes.size ≤ fileMax)
    (hpre : CrashSafe (PageIn id nm po n P) w)
    (hok : (w.completion (.write id (po + k) bytes true)).1 = .unit (.Ok ())) :
    CrashSafe (PageIn id nm po n fun m => ∃ m1, P m1 ∧ Overlaid m1 k bytes m)
      (w.after (.write id (po + k) bytes true)) := by
  intro d hd
  have hcr := (crashStates_after hi _ d).mp hd
  rw [completion_write_ok hp hb hr hok] at hcr
  refine pageIn_logMuts hp _ (fun c hc => ?_) hcr
  obtain ⟨c1, hc1, cuts, rfl⟩ := (crashContents_append _ _ _ _).mp hc
  obtain ⟨hsz, hP⟩ := pageIn_of_crashContents hi hp hpre hc1
  have hcl : crashLog cuts c1 [.write (po + k) bytes true] = applyWrite c1 (po + k) bytes := rfl
  rw [hcl]
  exact ⟨Nat.le_trans hsz (size_le_writeMasked ..), _, hP, page_applyWrite c1 po n k bytes hsz⟩

/-! ## The partial-page rewrite -/

open commonware_runtime.utils.buffer.paged
open Commonware.Proofs.PagedImage

/-- The page predicate of the rewrite: a torn rewrite of the durable page `d0` that keeps the
bytes its checksum `c` covers and the slot of `c`. -/
def Kept (d0 : Array U8) (c : ActiveChecksum) (m : Array U8) : Prop :=
  TornRewrite d0 m c.len.toNat c.slot

/-- A page that is kept validates: to `c`, or to the other slot when that slot verifies. -/
theorem Kept.validates {d0 m : Array U8} {c : ActiveChecksum} (hd0 : d0.size < 2 ^ 64)
    (hc : Checksum.validate_page d0 = pure (some c)) (h : Kept d0 c m) (w : World) :
    wp (Checksum.validate_page m)
      { ok := fun res w' => w' = w ∧ ∃ c', res = some c' ∧
          (c' = c ∨ (c'.slot = otherSlot c.slot ∧ SlotVerifies m c'.slot ∧
            slotOf (footer m) c'.slot = (c'.len, c'.crc))) } w :=
  Checksum.validate_page_torn d0 m hd0 c hc h w

/-- The invariant holds when the durable page is `d0` and nothing is logged, as after a
completed sync. -/
theorem crashSafe_kept_of_settled (hi : w.pending = []) (hp : Plain w.disk id f nm)
    (d0 : Array U8) (c : ActiveChecksum) (hlog : f.log = [])
    (hsz : po + d0.size ≤ f.durable.size) (hd0 : f.durable.extract po (po + d0.size) = d0) :
    CrashSafe (PageIn id nm po d0.size (Kept d0 c)) w := by
  refine crashSafe_of_crashContents hi hp (fun c1 hc1 => ?_)
  rw [hlog, crashContents_nil] at hc1
  subst hc1
  rw [hd0]
  exact ⟨hsz, TornRewrite.refl _ _ _⟩

/--
What the invariant of the rewrite means for recovery. In every crash state the blob is still
linked under its name, the physical page is whole, and `validate_page` on it returns a
checksum: the durable one, or the content of the other slot when that slot verifies.
-/
theorem crashSafe_kept_validates {d0 : Array U8} {c : ActiveChecksum} (hd0 : d0.size < 2 ^ 64)
    (hc : Checksum.validate_page d0 = pure (some c))
    (h : CrashSafe (PageIn id nm po d0.size (Kept d0 c)) w) (d : Disk) (hd : crashStates w d) :
    ∃ g, d.files[id]? = some g ∧ g.name = some nm ∧ po + d0.size ≤ g.durable.size ∧
      ∀ w' : World, wp (Checksum.validate_page (g.durable.extract po (po + d0.size)))
        { ok := fun res w'' => w'' = w' ∧ ∃ c', res = some c' ∧
            (c' = c ∨ (c'.slot = otherSlot c.slot ∧
              SlotVerifies (g.durable.extract po (po + d0.size)) c'.slot ∧
              slotOf (footer (g.durable.extract po (po + d0.size))) c'.slot =
                (c'.len, c'.crc))) } w' := by
  obtain ⟨g, hg, hn, hsz, hk⟩ := h d hd
  exact ⟨g, hg, hn, hsz, fun w' => hk.validates hd0 hc w'⟩

/-- What a crash image `m` of the page image of `payload` over `d0` validates to, by
`rewrite_crash_old_new_or_collision`: the old checksum, the new one, or the contents of the
other slot after a CRC collision there. -/
def OldNewOrCollision (d0 : Array U8) (c : ActiveChecksum) (payload m : Array U8) : Prop :=
  pageResult m = some c ∨
    pageResult m = some ⟨otherSlot c.slot, newLen payload, Std.crc32 payload⟩ ∨
    (pageResult m = some (slotChecksum m (otherSlot c.slot)) ∧
      SlotCollision m (otherSlot c.slot) (slotOf (footer d0) (otherSlot c.slot))
        (newLen payload, Std.crc32 payload))

/--
One write of a whole page through the extracted `Blob` class, for any page predicate: in
every world the write can leave, every crash state holds a page of before with any subset of
the submitted bytes landed.

Premises: an idle fresh world with a well formed disk, a plain handle, a nonempty page inside
the file limit, `hpre`, and `hinto`: in `w` the buffer argument converts into an `IoBufs`
handle, valid with some others, that shows `img`, and the conversion changes neither the
disk, the requests in flight or done, nor the ticket counter. For an `IoBufs` handle the
conversion is the identity.

Outcomes: ok (`Ok` or an error) and a crash with the write in flight, all with the property
above. No panic, no divergence.
-/
theorem page_write_crashSafe {Impl1 : Type}
    [core.convert.Into Impl1 commonware_runtime.iobuf.bufs.IoBufs] (hi : w.pending = [])
    (hf : w.Fresh) (hwf : w.disk.WellFormed) {b : Blob} (hp : Plain w.disk b.id f nm)
    (img : Array U8) (h0 : img.size ≠ 0) (offset : U64)
    (hr : offset.toNat + dataOffset + img.size ≤ fileMax) (bufs : Impl1)
    (hinto : wp (core.convert.Into.into (T := commonware_runtime.iobuf.bufs.IoBufs) bufs)
      { ok := fun io w₁ => (∃ hs, Buf.Bufs w₁ (.bufs io :: hs))
          ∧ Buf.view w₁ (.bufs io) = some img ∧ w₁.disk = w.disk ∧ w₁.pending = w.pending
          ∧ w₁.done = w.done ∧ w₁.next = w.next } w)
    (options : commonware_runtime.WriteOptions)
    (hpre : CrashSafe (PageIn b.id nm offset.toNat n P) w) :
    wp (do let fut ← commonware_runtime.Blob.write_at b offset bufs options; Future.await fut)
      { ok := fun _ w' =>
          CrashSafe (PageIn b.id nm offset.toNat n fun m => ∃ m1, P m1 ∧ Mix m1 img m) w'
        crash := CrashSafe (PageIn b.id nm offset.toNat n fun m => ∃ m1, P m1 ∧ Mix m1 img m) }
      w := by
  have hmix : ∀ d, PageIn b.id nm offset.toNat n (fun m => ∃ m1, P m1 ∧ MixAt m1 0 img m) d →
      PageIn b.id nm offset.toNat n (fun m => ∃ m1, P m1 ∧ Mix m1 img m) d :=
    fun d => PageIn.mono (fun m ⟨m1, h1, hm⟩ => ⟨m1, h1, hm.mix⟩)
  rw [blob_write_at_world, pure_bind]
  refine wp_writeAtFut b offset bufs options
    (wp_mono hinto ?_ False.elim (fun _ => False.elim) False.elim)
  rintro io w₁ ⟨⟨hs, hio⟩, hv, hd, hpd, hdn, hn⟩
  refine ⟨hs, hio, fun bytes hv' => ?_⟩
  rw [hv, Option.some.injEq] at hv'
  subst hv'
  -- The conversion left what the write reads of the world.
  have hi₁ : w₁.pending = [] := by rw [hpd]; exact hi
  have hf₁ : w₁.Fresh := ⟨by rw [hdn, hn]; exact hf.done, by rw [hpd, hn]; exact hf.pending⟩
  have hp₁ : Plain w₁.disk b.id f nm := hd ▸ hp
  have hwf₁ : w₁.disk.WellFormed := hd ▸ hwf
  have hpre₁ : CrashSafe (PageIn b.id nm offset.toNat n P) w₁ := fun d hd' => hpre d (by
    unfold crashStates inflight at hd' ⊢
    rw [hd, hpd] at hd'
    exact hd')
  have hh : w₁.disk.handle? b.id ≠ none := by rw [hp₁.handle]; exact Option.some_ne_none _
  rw [wp_writeFut hi₁ hf₁ hh]
  split
  · exact fun d hd => hmix d
      (crashSafe_cutAt_write (k := 0) hi₁ hp₁ h0 (by omega) hpre₁ _ d hd)
  · exact fun r _ d hd => hmix d
      (crashSafe_after_write (k := 0) hi₁ hwf₁ hp₁ h0 (by omega) hpre₁ _ d hd)

/--
Crash closure of one page write that protects the durable checksum. `d0` is a physical page
and `c` a checksum in it. Assume every crash state of `w` holds, at `offset` of the blob, a
torn rewrite of `d0` that keeps `c` (`hpre`). Submit a page `img` that is itself such a torn
rewrite (`himg`), with or without the SYNC option. Then the same holds in every crash state
of every world the write can leave.

Premises: an idle fresh world with a well formed disk, a plain handle, an offset inside the
file limit, and `hinto` as for `page_write_crashSafe`.
Outcomes: ok (`Ok` or an error) and a crash with the write in flight, all with the property
above. No panic, no divergence.
Not covered: pending requests of other tasks, and a blob that is unlinked or not committed.
-/
theorem rewrite_write_crashSafe {Impl1 : Type}
    [core.convert.Into Impl1 commonware_runtime.iobuf.bufs.IoBufs] (hi : w.pending = [])
    (hf : w.Fresh) (hwf : w.disk.WellFormed) {b : Blob} (hp : Plain w.disk b.id f nm)
    (d0 : Array U8) (c : ActiveChecksum) (img : Array U8) (himg : Kept d0 c img)
    (h0 : d0.size ≠ 0) (offset : U64) (hr : offset.toNat + dataOffset + d0.size ≤ fileMax)
    (bufs : Impl1)
    (hinto : wp (core.convert.Into.into (T := commonware_runtime.iobuf.bufs.IoBufs) bufs)
      { ok := fun io w₁ => (∃ hs, Buf.Bufs w₁ (.bufs io :: hs))
          ∧ Buf.view w₁ (.bufs io) = some img ∧ w₁.disk = w.disk ∧ w₁.pending = w.pending
          ∧ w₁.done = w.done ∧ w₁.next = w.next } w)
    (options : commonware_runtime.WriteOptions)
    (hpre : CrashSafe (PageIn b.id nm offset.toNat d0.size (Kept d0 c)) w) :
    wp (do let fut ← commonware_runtime.Blob.write_at b offset bufs options; Future.await fut)
      { ok := fun _ w' => CrashSafe (PageIn b.id nm offset.toNat d0.size (Kept d0 c)) w'
        crash := CrashSafe (PageIn b.id nm offset.toNat d0.size (Kept d0 c)) } w := by
  have hsz : img.size = d0.size := himg.1
  have key : ∀ m, (∃ m1, Kept d0 c m1 ∧ Mix m1 img m) → Kept d0 c m :=
    fun m ⟨m1, h1, hm⟩ => TornRewrite.mix h1 himg hm
  refine wp_mono (page_write_crashSafe hi hf hwf hp img (by omega) offset (by omega) bufs hinto
    options hpre) ?_ id ?_ id
  · exact fun _ _ h d hd => (h d hd).mono key
  · exact fun _ h d hd => (h d hd).mono key

/--
One `Blob::write_at` of a partial page image keeps the durable checksum safe at every crash.
`d0` is the durable physical page, validated by `validate_page` to checksum `c`. The write
submits the page that `Writer::to_physical_pages` builds for the buffered partial page
`payload` with `durable = Some(c)` (`PagedImage.pageImage`), where `payload` starts with the
durable bytes. If every crash state before the write holds a torn rewrite of `d0` that keeps
`c` (`hpre`), then so does every crash state of every world the write can leave.

Premises: an idle fresh world with a well formed disk, a plain handle, `hext`, an offset
inside the file limit, `hpre`, and `hinto` as for `page_write_crashSafe`: the buffer argument
converts into a handle that shows the page image, and the conversion leaves the disk and the
requests.

Outcomes: ok (`Ok` or an error) and a crash with the write in flight, all with the
invariant. No panic, no divergence. By `crashSafe_kept_validates` the page then validates.

The premise `hpre` holds right after a sync (`crashSafe_kept_of_settled`) and is kept by
every further rewrite that protects `c`. So `durable_page_state` may trail
`partial_page_state` over several unsynced flushes. Not covered: `flush_internal` around the
write (see `PagedWriterBuild.lean`), pending requests of other tasks.
-/
theorem write_page_image_crashSafe {Impl1 : Type}
    [core.convert.Into Impl1 commonware_runtime.iobuf.bufs.IoBufs] (hi : w.pending = [])
    (hf : w.Fresh) (hwf : w.disk.WellFormed) {b : Blob} (hp : Plain w.disk b.id f nm)
    (d0 : Array U8) (hd0 : d0.size < 2 ^ 64) (c : ActiveChecksum)
    (hc : Checksum.validate_page d0 = pure (some c)) (pageSize : Nat)
    (hsz : d0.size = pageSize + 12) (payload : Array U8) (hle : payload.size ≤ pageSize)
    (hext : ∀ i : Nat, i < c.len.toNat → payload[i]? = d0[i]?) (offset : U64)
    (hr : offset.toNat + dataOffset + d0.size ≤ fileMax) (bufs : Impl1)
    (hinto : wp (core.convert.Into.into (T := commonware_runtime.iobuf.bufs.IoBufs) bufs)
      { ok := fun io w₁ => (∃ hs, Buf.Bufs w₁ (.bufs io :: hs))
          ∧ Buf.view w₁ (.bufs io) = some (pageImage pageSize payload (oldOf c))
          ∧ w₁.disk = w.disk ∧ w₁.pending = w.pending ∧ w₁.done = w.done ∧ w₁.next = w.next } w)
    (options : commonware_runtime.WriteOptions)
    (hpre : CrashSafe (PageIn b.id nm offset.toNat d0.size (Kept d0 c)) w) :
    wp (do let fut ← commonware_runtime.Blob.write_at b offset bufs options; Future.await fut)
      { ok := fun _ w' => CrashSafe (PageIn b.id nm offset.toNat d0.size (Kept d0 c)) w'
        crash := CrashSafe (PageIn b.id nm offset.toNat d0.size (Kept d0 c)) } w :=
  rewrite_write_crashSafe hi hf hwf hp d0 c _
    (pageImage_tornRewrite d0 c (pageResult_of_validate hd0 hc) pageSize hsz payload hle hext)
    (by omega) offset hr bufs hinto options hpre

/--
One `Blob::write_at` of a partial page image leaves the old checksum, the new one, or a CRC
collision at every crash. The durable page is `d0` in every crash state before the write
(`hpre`, the state after a sync), and its other slot is inert (`hinert`). Then in every crash
state of every world the write can leave the page validates to one of three values.

- Old: the durable checksum `c`.
- New: the checksum of `payload` in the other slot.
- Collision: the contents of the other slot, which hold neither what `d0` held there nor the
  new checksum, so the slot was written in part, and which verify.

Premises: an idle fresh world with a well formed disk, a plain handle, `hext`, `hinert`, an
offset inside the file limit, `hpre`, and `hinto` as for `page_write_crashSafe`: the buffer
argument converts into a handle that shows the page image, and the conversion leaves the
disk and the requests.

Outcomes: ok (`Ok` or an error) and a crash with the write in flight, all with the property
above. No panic, no divergence. No property of the CRC is assumed. Not covered:
`flush_internal` around the write, pending requests of other tasks.
-/
theorem write_page_image_old_new_or_collision {Impl1 : Type}
    [core.convert.Into Impl1 commonware_runtime.iobuf.bufs.IoBufs] (hi : w.pending = [])
    (hf : w.Fresh) (hwf : w.disk.WellFormed) {b : Blob} (hp : Plain w.disk b.id f nm)
    (d0 : Array U8) (c : ActiveChecksum) (hc : pageResult d0 = some c) (pageSize : Nat)
    (hsz : d0.size = pageSize + 12) (payload : Array U8) (hle : payload.size ≤ pageSize)
    (hext : ∀ i : Nat, i < c.len.toNat → payload[i]? = d0[i]?) (hinert : inertB d0 c = true)
    (offset : U64) (hr : offset.toNat + dataOffset + d0.size ≤ fileMax) (bufs : Impl1)
    (hinto : wp (core.convert.Into.into (T := commonware_runtime.iobuf.bufs.IoBufs) bufs)
      { ok := fun io w₁ => (∃ hs, Buf.Bufs w₁ (.bufs io :: hs))
          ∧ Buf.view w₁ (.bufs io) = some (pageImage pageSize payload (oldOf c))
          ∧ w₁.disk = w.disk ∧ w₁.pending = w.pending ∧ w₁.done = w.done ∧ w₁.next = w.next } w)
    (options : commonware_runtime.WriteOptions)
    (hpre : CrashSafe (PageIn b.id nm offset.toNat d0.size (· = d0)) w) :
    wp (do let fut ← commonware_runtime.Blob.write_at b offset bufs options; Future.await fut)
      { ok := fun _ w' => CrashSafe (PageIn b.id nm offset.toNat d0.size
          (OldNewOrCollision d0 c payload)) w'
        crash := CrashSafe (PageIn b.id nm offset.toNat d0.size
          (OldNewOrCollision d0 c payload)) } w := by
  have himg := pageImage_size pageSize payload (oldOf c) hle
  have key : ∀ m, (∃ m1, m1 = d0 ∧ Mix m1 (pageImage pageSize payload (oldOf c)) m) →
      OldNewOrCollision d0 c payload m := by
    rintro m ⟨m1, rfl, hm⟩
    exact rewrite_crash_old_new_or_collision m1 c hc pageSize hsz payload hle hext hinert m hm
  refine wp_mono (page_write_crashSafe hi hf hwf hp _ (by omega) offset (by omega) bufs hinto
    options hpre) ?_ id ?_ id
  · exact fun _ _ h d hd => (h d hd).mono key
  · exact fun _ h d hd => (h d hd).mono key


/-! ## A death at any point of the write

The two statements above are `wp` judgments: they cover a death at the return and at each
wait. `M.crashSafe_of_wp` lifts them to a death at any point of the run, given their
premises with every oracle tape. Only `hinto` reads the tape.
-/

/--
A death at any point of one `Blob::write_at` of a partial page image keeps the durable
checksum safe: every crash state of every world the write passes through, for any fuel,
holds at `offset` a torn rewrite of `d0` that keeps `c`.

Premises: those of `write_page_image_crashSafe`, with `hinto` for every oracle tape: the
conversion of the buffer argument shows the page image and leaves the disk and the requests
whatever the oracle answers. The claim is made at each visited world whose disk is well
formed, as `M.crashSafe_of_wp` asks.

Outcomes. A `wpv` fact, so a run with undefined behaviour does not meet it.
- ok and crash: the invariant in every crash state, as `write_page_image_crashSafe` states.
- panic, divergence: never.
- every visited world: the invariant in every crash state.
-/
theorem write_page_image_crashSafe_always {Impl1 : Type}
    [core.convert.Into Impl1 commonware_runtime.iobuf.bufs.IoBufs] (hi : w.pending = [])
    (hf : w.Fresh) (hwf : w.disk.WellFormed) {b : Blob} (hp : Plain w.disk b.id f nm)
    (d0 : Array U8) (hd0 : d0.size < 2 ^ 64) (c : ActiveChecksum)
    (hc : Checksum.validate_page d0 = pure (some c)) (pageSize : Nat)
    (hsz : d0.size = pageSize + 12) (payload : Array U8) (hle : payload.size ≤ pageSize)
    (hext : ∀ i : Nat, i < c.len.toNat → payload[i]? = d0[i]?) (offset : U64)
    (hr : offset.toNat + dataOffset + d0.size ≤ fileMax) (bufs : Impl1)
    (hinto : ∀ τ, wp (core.convert.Into.into (T := commonware_runtime.iobuf.bufs.IoBufs) bufs)
      { ok := fun io w₁ => (∃ hs, Buf.Bufs w₁ (.bufs io :: hs))
          ∧ Buf.view w₁ (.bufs io) = some (pageImage pageSize payload (oldOf c))
          ∧ w₁.disk = w.disk ∧ w₁.pending = w.pending ∧ w₁.done = w.done ∧ w₁.next = w.next }
      (w.withTape τ))
    (options : commonware_runtime.WriteOptions)
    (hpre : CrashSafe (PageIn b.id nm offset.toNat d0.size (Kept d0 c)) w) :
    wpv (fun v => v.disk.WellFormed →
        CrashSafe (PageIn b.id nm offset.toNat d0.size (Kept d0 c)) v)
      (do let fut ← commonware_runtime.Blob.write_at b offset bufs options; Future.await fut)
      { ok := fun _ w' => CrashSafe (PageIn b.id nm offset.toNat d0.size (Kept d0 c)) w'
        crash := CrashSafe (PageIn b.id nm offset.toNat d0.size (Kept d0 c)) } w :=
  wpv_of_wp (write_page_image_crashSafe hi hf hwf hp d0 hd0 c hc pageSize hsz payload hle hext
    offset hr bufs (hinto w.tape) options hpre) fun _ ⟨_, hv⟩ hwfv => M.crashSafe_of_wp
    (fun τ => write_page_image_crashSafe (w := w.withTape τ) hi ⟨hf.1, hf.2⟩ hwf hp d0 hd0 c hc
      pageSize hsz payload hle hext offset hr bufs (hinto τ) options hpre)
    (fun _ _ h => h) (fun _ h => h) id id hv hwfv

/--
A death at any point of one `Blob::write_at` of a partial page image leaves the old
checksum, the new one, or a CRC collision: every crash state of every world the write passes
through, for any fuel, holds a page that validates to one of the three values of
`write_page_image_old_new_or_collision`.

Premises: those of `write_page_image_old_new_or_collision`, with `hinto` for every oracle
tape. The claim is made at each visited world whose disk is well formed, as
`M.crashSafe_of_wp` asks.

Outcomes. A `wpv` fact, so a run with undefined behaviour does not meet it. No property of
the CRC is assumed.
- ok and crash: the property in every crash state, as
  `write_page_image_old_new_or_collision` states.
- panic, divergence: never.
- every visited world: the property in every crash state.
-/
theorem write_page_image_old_new_or_collision_always {Impl1 : Type}
    [core.convert.Into Impl1 commonware_runtime.iobuf.bufs.IoBufs] (hi : w.pending = [])
    (hf : w.Fresh) (hwf : w.disk.WellFormed) {b : Blob} (hp : Plain w.disk b.id f nm)
    (d0 : Array U8) (c : ActiveChecksum) (hc : pageResult d0 = some c) (pageSize : Nat)
    (hsz : d0.size = pageSize + 12) (payload : Array U8) (hle : payload.size ≤ pageSize)
    (hext : ∀ i : Nat, i < c.len.toNat → payload[i]? = d0[i]?) (hinert : inertB d0 c = true)
    (offset : U64) (hr : offset.toNat + dataOffset + d0.size ≤ fileMax) (bufs : Impl1)
    (hinto : ∀ τ, wp (core.convert.Into.into (T := commonware_runtime.iobuf.bufs.IoBufs) bufs)
      { ok := fun io w₁ => (∃ hs, Buf.Bufs w₁ (.bufs io :: hs))
          ∧ Buf.view w₁ (.bufs io) = some (pageImage pageSize payload (oldOf c))
          ∧ w₁.disk = w.disk ∧ w₁.pending = w.pending ∧ w₁.done = w.done ∧ w₁.next = w.next }
      (w.withTape τ))
    (options : commonware_runtime.WriteOptions)
    (hpre : CrashSafe (PageIn b.id nm offset.toNat d0.size (· = d0)) w) :
    wpv (fun v => v.disk.WellFormed → CrashSafe (PageIn b.id nm offset.toNat d0.size
        (OldNewOrCollision d0 c payload)) v)
      (do let fut ← commonware_runtime.Blob.write_at b offset bufs options; Future.await fut)
      { ok := fun _ w' => CrashSafe (PageIn b.id nm offset.toNat d0.size
          (OldNewOrCollision d0 c payload)) w'
        crash := CrashSafe (PageIn b.id nm offset.toNat d0.size
          (OldNewOrCollision d0 c payload)) } w :=
  wpv_of_wp (write_page_image_old_new_or_collision hi hf hwf hp d0 c hc pageSize hsz payload hle
    hext hinert offset hr bufs (hinto w.tape) options hpre) fun _ ⟨_, hv⟩ hwfv =>
  M.crashSafe_of_wp
    (fun τ => write_page_image_old_new_or_collision (w := w.withTape τ) hi ⟨hf.1, hf.2⟩ hwf hp
      d0 c hc pageSize hsz payload hle hext hinert offset hr bufs (hinto τ) options hpre)
    (fun _ _ h => h) (fun _ h => h) id id hv hwfv

end Commonware.Proofs.Paged
