import Commonware.Proofs.JournalRealScope
import Commonware.Proofs.PagedWriterAlways
import Commonware.Proofs.PagedWriterScan

set_option linter.unusedSimpArgs false

/-!
# What a crash inside the sync of the fixed journal backs, from above

The recovery of the journal trusts a page of a blob as far as its CRC record claims and its
CRC-32C verifies. The rewrite of the page the items end in, which `Inner::sync` and
`Inner::commit` make through the tail writer, can leave a torn record. Here: such a crash
backs no item that the journal does not hold, but for a torn slot whose CRC verifies.

```text
 page cp of blob lo     | logical bytes, ps | len1 crc1 | len2 crc2 |
 before the call        both slots claim at most the bytes of the items in page cp (RecordLe)
 the page image         both slots claim at most those bytes: the new slot claims all of them,
                        the other keeps the old checksum (recordLe_img)
 a crash inside         each byte of the page is old or new (writeMasked). The page validates
                        to a slot that claims at most those bytes, or to a slot that holds
                        neither its old nor its new value and verifies (TornSlot)
```

`UpPage` is the claim on the bytes of one blob, `start_sync_up` proves it for every world the
tail writer's `start_sync` passes through, and `upPage_validPrefix` turns it into a bound on the
valid prefix a reopen trusts.
At rest no write is in flight: the record of the tail page claims at most the buffered bytes
(`RecJ`, `JournalRealRest.lean`), so no crash state backs a position past the size of the
journal (`RepI.upper`).
-/

namespace Commonware.Proofs.Interface.Journal.Real

open Commonware Commonware.Runtime Commonware.Glue
open commonware_runtime.utils.buffer.paged
open commonware_runtime.utils.buffer.paged.writer
open commonware_runtime.iobuf.bufs (IoBufs)
open Commonware.Proofs.Paged Commonware.Proofs.PagedBuild Commonware.Proofs.PagedSync
open Commonware.Proofs.PagedInv Commonware.Proofs.PagedJournal
open Commonware.Proofs.PagedTip (un)
open Commonware.Proofs.PagedImage (pageImage newLen)

/-! ## Records that claim at most a length -/

/--
Page `cp` of the bytes `c` holds a torn slot: `c` is bytes `c0` that meet `P` with part of one
physical page `img` landed at page `cp`, the records of both claim at most `l` bytes, and page
`cp` of `c` validates to a slot that holds neither its value in `c0` nor its value in `img`
and verifies: a mix of the two whose CRC-32C verifies by coincidence. Its least member: part of
the new slot landed, so that the slot claims more than `l` bytes and holds the CRC-32C of that
many leading bytes of the page.
-/
def TornSlot (P : Bytes → Prop) (ps cp l : Nat) (c : Bytes) : Prop :=
  ∃ (c0 img : Bytes) (keep : Nat → Bool) (tail : Nat) (o : Slot), P c0 ∧
    img.size = ps + 12 ∧ RecordLe l (pageAt ps c0 cp) ∧ RecordLe l img ∧
    c = writeMasked c0 (cp * (ps + 12)) img keep tail ∧
    pageResult (pageAt ps c cp) = some (slotChecksum (pageAt ps c cp) o) ∧
    SlotCollision (pageAt ps c cp) o (slotOf (footer (pageAt ps c0 cp)) o)
      (slotOf (footer img) o)

/-- Page `cp` of the bytes `c` validates to a slot that claims at most `l` bytes, or holds a
torn slot over bytes that meet `P`. -/
def UpPage (P : Bytes → Prop) (ps cp l : Nat) (c : Bytes) : Prop :=
  ∀ x, pageResult (pageAt ps c cp) = some x → x.len.toNat ≤ l ∨ TornSlot P ps cp l c

/-- A page whose record claims at most `l` bytes validates to at most `l` bytes. -/
theorem upPage_of_le {P : Bytes → Prop} {ps cp l : Nat} {c : Bytes}
    (h : RecordLe l (pageAt ps c cp)) : UpPage P ps cp l c := by
  intro x hx
  left
  have hv := slotOf_of_pageResult hx
  have := h x.slot
  rw [hv] at this
  exact this

/-- Bytes with part of one physical page landed at page `cp` meet `UpPage`, when the records of
the bytes before and of the page claim at most `l` bytes: a slot that claims more holds neither
value. -/
theorem upPage_of_masked {P : Bytes → Prop} {ps cp l : Nat} {c0 img : Bytes}
    {keep : Nat → Bool} {tail : Nat} (hP : P c0) (hsz : img.size = ps + 12)
    (h0 : RecordLe l (pageAt ps c0 cp)) (hi : RecordLe l img) :
    UpPage P ps cp l (writeMasked c0 (cp * (ps + 12)) img keep tail) := by
  intro x hx
  by_cases hle : x.len.toNat ≤ l
  · exact .inl hle
  · right
    obtain ⟨hxe, hver⟩ := pageResult_slot hx
    have hv := slotOf_of_pageResult hx
    refine ⟨c0, img, keep, tail, x.slot, hP, hsz, h0, hi, rfl, by rw [hx, ← hxe], ?_, ?_,
      hver⟩
    · intro he
      have := h0 x.slot
      rw [← he, hv] at this
      exact hle this
    · intro he
      have := hi x.slot
      rw [← he, hv] at this
      exact hle this

/-- Page `cp` of the bytes `c` is a whole physical page that holds a torn slot (`TornSlot`): the
form of the exception that a reopen can read. -/
def TornPage (P : Bytes → Prop) (ps cp l : Nat) (c : Bytes) : Prop :=
  TornSlot P ps cp l c ∧ (cp + 1) * (ps + 12) ≤ c.size

/-- A valid prefix past page `cp` of `c` that `UpPage` bounds by `l < ps` bytes in that page needs a
torn slot: page `cp` is whole and validates to a slot that claims more than `l` bytes
(`validPrefix_page`). -/
theorem upPage_validPrefix {P : Bytes → Prop} {ps cp l L : Nat} {c : Bytes} (hps : 0 < ps)
    (hl : l < ps) (h : UpPage P ps cp l c) (hv : ValidPrefix ps c L) :
    L ≤ cp * ps + l ∨ TornPage P ps cp l c := by
  by_cases hL : L ≤ cp * ps + l
  · exact .inl hL
  · obtain ⟨hsz, x, hx, hlen⟩ := PagedScan.validPrefix_page (q := cp) hps hv (by omega)
    rcases h x hx with h1 | h1
    · exfalso
      rcases hlen with h2 | h2 <;> omega
    · exact .inr ⟨h1, hsz⟩

/-! ## The tail writer -/

section writer

variable {Phase : Type} {s : Writer Blob Phase} {w : World} {g : Ghost}

/-- The record of the page image a flush writes claims at most the buffered bytes: the new
slot claims all of them, and the other keeps the durable checksum, which claims fewer
(`Ready.grow`), or holds zeros. -/
theorem recordLe_img (h : Ready s w g) :
    RecordLe (tipOf w s).size (imgOf s (tipOf w s) s.durable_page_state) := by
  have hle := Nat.le_of_lt h.tip_lt
  have hn : (newLen (tipOf w s)).toNat = (tipOf w s).size :=
    newLen_toNat _ (by have := psOf_lt s; have := h.tip_lt; omega)
  intro o
  cases hd : s.durable_page_state with
  | none =>
    show (slotOf (footer (pageImage (psOf s) (tipOf w s) none)) o).1.toNat ≤ _
    rw [footer_pageImage_none _ _ hle]
    cases o <;> simp [slotOf, hn]
  | some a =>
    have hg := h.grow hd
    show (slotOf (footer (pageImage (psOf s) (tipOf w s) (oldOf a))) o).1.toNat ≤ _
    rw [footer_pageImage _ _ _ hle]
    unfold rewriteRecord
    cases ha : a.slot <;> cases o <;> simp [slotOf, hn] <;> omega

/--
`Writer::start_sync` with less than one page buffered, in every world it passes through: page
`current_page` of the blob validates to at most the buffered bytes, or holds a torn slot over
a crash content of the file at the start.

Premises: `Inv s w g`, `Fits s`, `SmallTip s`, and `hstart`: every crash content of the file
at the start meets `P` and its record of page `current_page` claims at most the buffered bytes.
Outcomes: the claim is about every visited world, so it holds before an Ok or Err return, a
panic, a crash or divergence alike.
-/
theorem start_sync_up
    (hinv : Inv s w g) (hfit : Fits s) (hsm : SmallTip s)
    {P : Bytes → Prop}
    (hstart : ∀ c, Cuts g.f c →
      P c ∧ RecordLe (un s.buffer.len) (pageAt (psOf s) c (cpOf s))) :
    (Writer.start_sync.closure_0 s).Always
      (SafeAt (FileIn s.blob.val.id g.nm (UpPage P (psOf s) (cpOf s) (un s.buffer.len)))) w := by
  refine PagedAlways.start_sync_always_of PagedAlways.blobDropAlways_close
    PagedInv.blobDropSafe_close hinv hfit hsm
    (Commonware.Proofs.PagedSync.safeAt_of_rel hinv.held hinv.rel fun c hc =>
      upPage_of_le (hstart c hc).2) ?_
  intro g1 w₅ io hs' hr5 hnm hset _ hb hv
  have hw := PagedAlways.ready_torn_write hr5 false hb hv
  have hlen : (tipOf w₅ (waitedW s)).size = un s.buffer.len := hr5.inv.shape.tip_size
  rw [hnm] at hw
  refine PagedAlways.always_file_mono hw fun c hc => ?_
  obtain ⟨c1, keep, tail, hc1, rfl⟩ := hc
  obtain ⟨hp, hr⟩ := hstart c1 (hset.2 c1 hc1)
  have hi := recordLe_img hr5
  rw [hlen] at hi
  exact upPage_of_masked hp (hr5.img_size _) hr hi

end writer

/-! ## The journal -/

section journal

open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked)
open Commonware.Proofs.Durability
open Commonware.Proofs.Journal.Model
open Commonware.Proofs.FixedJournal.R3Always
open commonware_storage.journal.contiguous.blobs (Writable)
open commonware_storage.journal.contiguous.fixed (Inner)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)
open commonware_storage.metadata (Config)

variable {G : Geom} {lo : Nat} {home : Config Unit}

/-- The bytes that object `id`, linked under `nm`, holds in a crash state of world `w`. -/
def OldAt (w : World) (id : Nat) (nm : BlobName) (c : Bytes) : Prop :=
  ∃ d, crashStates w d ∧ FileIn id nm (fun c' => c' = c) d

/-- Page `current_page` of the tail blob of `blobs`, blob `lo`, validates to at most the buffered
bytes, or holds a torn slot over the bytes the blob held in a crash state of `w`. -/
def UpJ (G : Geom) (lo : Nat) (blobs : Writable Storage) (w : World) : Disk → Prop :=
  FileIn blobs.tail.blob.val.id ⟨G.part, G.key lo⟩
    (UpPage (OldAt w blobs.tail.blob.val.id ⟨G.part, G.key lo⟩) G.ps (cpOf blobs.tail)
      (un blobs.tail.buffer.len))

/-- `UpJ` reads the objects of the blob partition only. -/
theorem upJ_local (G : Geom) (lo : Nat) (blobs : Writable Storage) (w : World) :
    Disk.LocalTo G.part (UpJ G lo blobs w) := by
  rintro d d' hs ⟨g, hg, hn, hq⟩
  exact ⟨g, hs.left _ g hg (.inl ⟨_, hn, rfl⟩), hn, hq⟩

/--
From a world at rest, `Writable::start_sync` in every visited world: page `current_page` of the
tail blob validates to at most the buffered bytes, or holds a torn slot over the bytes the blob
held in a crash state of `w`.

Premises: a world at rest, `Holds`, and every crash state of `w` holds a record of that page
that claims at most the buffered bytes (`RecJ`).
-/
theorem blobs_start_up
    (hpart : G.part ≠ home.partition) (blobs : Writable Storage) (n k : U64) {w : World}
    (hr : Rest home w) (hh : Holds G lo blobs n k w) (hup : CrashSafe (RecJ G lo blobs) w) :
    (Writable.start_sync.closure_0 blobs).Always (SafeAt (UpJ G lo blobs w)) w := by
  obtain ⟨-, hfit, hsm, -, -, -, g, t, -⟩ := id hh
  have hO : SafeAt (FileIn blobs.tail.blob.val.id ⟨G.part, G.key lo⟩ fun c =>
      OldAt w blobs.tail.blob.val.id ⟨G.part, G.key lo⟩ c ∧
        RecordLe (un blobs.tail.buffer.len) (pageAt G.ps c (cpOf blobs.tail))) w := by
    refine ⟨tame_of_rest hr, fun d hd => ?_⟩
    obtain ⟨f, hf, hn, hc⟩ := hup d hd
    exact ⟨f, hf, hn, ⟨d, hd, f, hf, hn, rfl⟩, hc.2⟩
  have h0 : SafeAt (UpJ G lo blobs w) w :=
    PagedAlways.safeAt_file_mono (fun c hc => upPage_of_le hc.2) hO
  -- The wait keeps the records of the start, which the start of the tail's sync rests on.
  have hB := wait_tail_always t hO
  refine start_sync_walk hpart blobs n hr hh h0 fun _ _ hr₁ t₁ _ _ _ => ?_
  have hstart := (t₁.inv.rel.crashSafe_iff t₁.inv.held.plain).mp
    (by rw [t₁.name]; exact (hB.result_ok hr₁).2)
  have hU := start_sync_up t₁.inv hfit hsm (P := OldAt w blobs.tail.blob.val.id
    ⟨G.part, G.key lo⟩) (fun c hc => by rw [t₁.ps]; exact hstart c hc)
  rw [t₁.name, t₁.ps] at hU
  exact hU

/--
From a world at rest, `Inner::commit` in every visited world: page `current_page` of the tail
blob validates to at most the buffered bytes, or holds a torn slot over the bytes the blob held
in a crash state of `w`. Premises as `R3Always.commit_always`, and `RecJ` in every crash state
of `w`.
-/
theorem commit_up
    {A : Type} (j : Inner Storage A) (k : U64) {w : World} (hr : Rest home w)
    (hpart : G.part ≠ home.partition) (hh : Holds G lo j.blobs j.bounds.«end» k w)
    (hap : Apart j.checkpoint.metadata j.blobs w)
    (h2 : j.checkpoint.metadata._0.state.blobs.size = 2) (hup : CrashSafe (RecJ G lo j.blobs) w) :
    (Inner.commit.closure_0 j).Always (SafeAt (UpJ G lo j.blobs w)) w :=
  commit_walk j k hr hpart hh hap h2 (blobs_start_up hpart j.blobs j.bounds.«end» k hr hh hup)

/--
From a world at rest, `Inner::sync` in every visited world: page `current_page` of the tail
blob validates to at most the buffered bytes, or holds a torn slot over the bytes the blob held
in a crash state of `w`. The commit of the checkpoint writes no blob of the blob partition
(`persist_always`). Premises: `SyncReady`, and `RecJ` in every crash state of `w`.
-/
theorem sync_up
    {A : Type} (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w) (hup : CrashSafe (RecJ G lo j.blobs) w) :
    (Inner.sync.closure_0 j).Always (SafeAt (UpJ G lo j.blobs w)) w := by
  refine sync_walk j k hr (blobs_start_up hr.part j.blobs j.bounds.«end» k hr.rest hr.holds hup)
    fun _ w₂ hpost hv₂ => ?_
  obtain ⟨hkept₂, hkeep₂, hrest₂, -⟩ := hpost
  have hlive₂ : (storeContract 0).Live j.checkpoint.metadata w₂ :=
    (hkept₂.liveRest hr.live hr.home hr.rest.rest hrest₂.rest hkeep₂).1
  exact (persist_always hr.part j.checkpoint j.perBlob
    j.bounds.start j.bounds.«end» hlive₂ hr.home hr.room hr.keys (tame_of_rest hrest₂)
    (I := UpJ G lo j.blobs w) (upJ_local G lo j.blobs w) hv₂.2).mono
    fun v hv => (⟨hv.1, fun d hd => (hv.2 d hd).1⟩ : SafeAt _ v)

/--
A crash state whose page `current_page` of the tail blob meets `UpPage P` backs no position past
the end `n` of the tail, but for a whole torn page there over bytes that meet `P`.

Premises: `TailAt` of the tail with end `n` in blob `lo` short of its end, less than one page
buffered, items of nonzero size, a crash state with one object per name, and `UpPage P` of the
tail page in it.
-/
theorem backed_le_of_up {P : Bytes → Prop} {blobs : Writable Storage} {g : Ghost} {n : U64}
    {w : World} (t : TailAt G lo blobs.tail g n w) (hsm : SmallTip blobs.tail)
    (hlt : n.toNat < (lo + 1) * G.perBlob) (hit : 0 < G.item) (hlo : lo * G.perBlob ≤ n.toNat)
    {d : Disk} (hnd : d.namesDistinct)
    (hu : FileIn blobs.tail.blob.val.id ⟨G.part, G.key lo⟩
      (UpPage P G.ps (cpOf blobs.tail) (un blobs.tail.buffer.len)) d) {x : U64}
    (hx : Backed G lo d x) :
    x.toNat ≤ n.toNat ∨ FileIn blobs.tail.blob.val.id ⟨G.part, G.key lo⟩
      (TornPage P G.ps (cpOf blobs.tail) (un blobs.tail.buffer.len)) d := by
  by_cases hxn : x.toNat ≤ n.toNat
  · exact .inl hxn
  · right
    obtain ⟨f, hf, hn, hup⟩ := hu
    obtain ⟨id', f', hf', hn', hv⟩ := hx lo (Nat.le_refl _) (by omega)
    have hid : id' = blobs.tail.blob.val.id := hnd _ _ _ _ _ hf' hf hn' hn
    subst hid
    rw [hf] at hf'
    cases hf'
    have hps : 0 < G.ps := t.ps ▸ t.inv.shape.ps_pos
    have hl : un blobs.tail.buffer.len < G.ps := t.ps ▸ hsm
    refine ⟨f, hf, hn, ?_⟩
    rcases upPage_validPrefix hps hl hup hv with h1 | h1
    · exfalso
      have hsz : cpOf blobs.tail * G.ps + un blobs.tail.buffer.len =
          G.bytesBelow lo n.toNat := by
        have := t.size
        unfold PagedInv.sizeOf at this
        rw [t.ps] at this
        exact this
      unfold LawsW.Geom.bytesBelow at hsz h1
      have hlt' : n.toNat < lo * G.perBlob + G.perBlob := by
        rw [Nat.add_mul, Nat.one_mul] at hlt
        exact hlt
      have hm1 : min G.perBlob (n.toNat - lo * G.perBlob) = n.toNat - lo * G.perBlob :=
        Nat.min_eq_right (by omega)
      have hm2 : n.toNat - lo * G.perBlob + 1 ≤ min G.perBlob (x.toNat - lo * G.perBlob) :=
        Nat.le_min.mpr ⟨by omega, by omega⟩
      rw [hm1] at hsz
      have h3 := Nat.mul_le_mul_right G.item hm2
      rw [Nat.succ_mul] at h3
      omega
    · exact h1

/-- A crash state in which `UpJ` holds backs no position past the end `n` of the tail, but for a
whole torn page `current_page` of the tail blob over the bytes it held in a crash state of `w'`.
Premises as `backed_le_of_up`. -/
theorem backed_le_of_upJ {blobs : Writable Storage} {g : Ghost} {n : U64} {w w' : World}
    (t : TailAt G lo blobs.tail g n w) (hsm : SmallTip blobs.tail)
    (hlt : n.toNat < (lo + 1) * G.perBlob) (hit : 0 < G.item) (hlo : lo * G.perBlob ≤ n.toNat)
    {d : Disk} (hnd : d.namesDistinct) (hu : UpJ G lo blobs w' d) {x : U64}
    (hx : Backed G lo d x) :
    x.toNat ≤ n.toNat ∨ FileIn blobs.tail.blob.val.id ⟨G.part, G.key lo⟩
      (TornPage (OldAt w' blobs.tail.blob.val.id ⟨G.part, G.key lo⟩) G.ps (cpOf blobs.tail)
        (un blobs.tail.buffer.len)) d :=
  backed_le_of_up t hsm hlt hit hlo hnd hu hx

/-- A crash state that meets `RecJ` backs no position past the end `n` of the tail: the record
of the tail page claims at most the buffered bytes, so no slot of it verifies over more.
Premises as `backed_le_of_up`, with `RecJ` of the crash state. -/
theorem backed_le_of_recJ {blobs : Writable Storage} {g : Ghost} {n : U64} {w : World}
    (t : TailAt G lo blobs.tail g n w) (hsm : SmallTip blobs.tail)
    (hlt : n.toNat < (lo + 1) * G.perBlob) (hit : 0 < G.item) (hlo : lo * G.perBlob ≤ n.toNat)
    {d : Disk} (hnd : d.namesDistinct) (hu : RecJ G lo blobs d) {x : U64}
    (hx : Backed G lo d x) : x.toNat ≤ n.toNat := by
  rcases backed_le_of_up (P := fun _ => False) t hsm hlt hit hlo hnd
    (PagedSync.FileIn.mono (fun c hc => upPage_of_le hc.2) hu) hx with
    h | ⟨f, -, -, ⟨c0, -, -, -, -,
      h0, -⟩, -⟩
  · exact h
  · exact h0.elim

/-- In every crash state of world `v`, every backed position lies at or below `n`, but for a
whole torn page `current_page` of the tail blob of `blobs`, blob `lo`, over the bytes it held in a
crash state of `w`. -/
def UpperAt (G : Geom) (lo : Nat) (blobs : Writable Storage) (w : World) (n : U64) (v : World) :
    Prop :=
  ∀ d, crashStates v d → ∀ x : U64, Backed G lo d x → x.toNat ≤ n.toNat ∨
    FileIn blobs.tail.blob.val.id ⟨G.part, G.key lo⟩
      (TornPage (OldAt w blobs.tail.blob.val.id ⟨G.part, G.key lo⟩) G.ps (cpOf blobs.tail)
        (un blobs.tail.buffer.len)) d

/--
`Inner::sync` from a world at rest, in every world it passes through, also when it never
returns: every crash state backs no position past `bounds.end`, but for a torn slot of page
`current_page` of the tail blob, blob `lo`: a slot that holds neither its value in a crash state
of `w` nor its value in a page image whose record claims at most the buffered bytes, and whose
CRC-32C verifies (`TornSlot`).

Premises: `SyncReady` (as `R3Always.sync_always`), every crash state of `w` holds a record of
that page that claims at most the buffered bytes (`RecJ`), `bounds.end` in blob `lo` (at or
past its first position, short of its end), and items of nonzero size.
-/
theorem sync_backed_le
    {A : Type} (j : Inner Storage A) (k : U64) {w : World}
    (hr : SyncReady G lo home j k w) (hup : CrashSafe (RecJ G lo j.blobs) w)
    (hlt : j.bounds.«end».toNat < (lo + 1) * G.perBlob)
    (hlo : lo * G.perBlob ≤ j.bounds.«end».toNat) (hit : 0 < G.item) :
    (Inner.sync.closure_0 j).Always (UpperAt G lo j.blobs w j.bounds.«end») w := by
  obtain ⟨-, hsm, -, -, -, g, t, -⟩ := hr.holds.2
  refine (sync_up j k hr hup).mono fun v hv d hd x hx => ?_
  exact backed_le_of_upJ t hsm hlt hit hlo
    (Disk.namesDistinct_crashStates hv.1.disk.names hd) (hv.2 d hd) hx

/--
`Inner::commit` from a world at rest, in every world it passes through, also when it never
returns: every crash state backs no position past `bounds.end`, but for a torn slot of page
`current_page` of the tail blob, as `sync_backed_le`.

Premises: those of `R3Always.commit_always`, `RecJ` in every crash state of `w`, `bounds.end`
in blob `lo` (at or past its first position, short of its end), and items of nonzero size.
-/
theorem commit_backed_le
    {A : Type} (j : Inner Storage A) (k : U64) {w : World}
    (hr : Rest home w) (hpart : G.part ≠ home.partition)
    (hh : Holds G lo j.blobs j.bounds.«end» k w) (hap : Apart j.checkpoint.metadata j.blobs w)
    (h2 : j.checkpoint.metadata._0.state.blobs.size = 2) (hup : CrashSafe (RecJ G lo j.blobs) w)
    (hlt : j.bounds.«end».toNat < (lo + 1) * G.perBlob)
    (hlo : lo * G.perBlob ≤ j.bounds.«end».toNat) (hit : 0 < G.item) :
    (Inner.commit.closure_0 j).Always (UpperAt G lo j.blobs w j.bounds.«end») w := by
  have hc := commit_up j k hr hpart hh hap h2 hup
  obtain ⟨-, -, hsm, -, -, -, g, t, -⟩ := hh
  refine hc.mono fun v hv d hd x hx => ?_
  exact backed_le_of_upJ t hsm hlt hit hlo
    (Disk.namesDistinct_crashStates hv.1.disk.names hd) (hv.2 d hd) hx

/-! ## At rest -/

/--
At rest, every crash state of the world of a handle backs no position past its size: the record
of the tail page claims at most the buffered bytes (`RepI.tip_le`), and the items end short of
the end of blob `lo` (`RepI.end_lt`). No exception: no write is in flight.

Premises: `RepI a j w` and items of nonzero size.
-/
theorem RepI.upper
    {A : Type} [commonware_codec.codec.FixedSize A] {a : View A R3Pub.JCfg}
    {j : Inner Storage A} {w : World} (h : RepI a j w)
    (hit : 0 < (geomOf (A := A) a.cfg).item) :
    CrashSafe (fun d => ∀ x : U64, Backed (geomOf (A := A) a.cfg) (loOf a.cfg a.start) d x →
      x.toNat ≤ a.size) w := by
  obtain ⟨k, -, hr, -⟩ := h.ready
  obtain ⟨-, -, hsm, -, -, -, g, t, -⟩ := hr.holds
  intro d hd x hx
  have hle := backed_le_of_recJ t hsm (by rw [h.size]; exact h.end_lt) hit
    (by rw [h.size]; exact h.lo_le) (Disk.namesDistinct_crashStates hr.rest.wf.names hd)
    (h.tip_le d hd) hx
  rw [h.size] at hle
  exact hle

end journal

end Commonware.Proofs.Interface.Journal.Real
