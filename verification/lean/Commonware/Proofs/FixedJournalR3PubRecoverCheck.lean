import Commonware.Proofs.FixedJournalR3Main
import Commonware.Proofs.PagedWriterOpenEq
import Commonware.Proofs.FixedJournalR3PubFalse
import Commonware.Proofs.UtilsTryJoinAll

/-!
# The law of `Writable::recover`: false without the counter, and its premises hold

`RecoverLaw` (`FixedJournalR3PubRecover.lean`) is proved (`recoverLaw_of_debug`). Checks of its
statement, on worlds
that the generated code builds: the checkpoint store of partition `q` holds the two copies
that the generated `Wrapper::empty` returns (`NoCounter.storeOf`, as `liveStore` of
`MetadataRealExamples.lean` for one partition).

```text
 recoverLawNoCounter_false   the law without OpenTail and WApart is false for every valid
                             layout and every store partition: from a world with an empty weak
                             memory and no writer, recover opens the tail blob 0, and the open
                             draws a page id from a counter the weak memory does not have
 openTail_empty_weak         that world meets no OpenTail: the restated law does not cover it
 recoverLaw_premises         every premise of RecoverLaw holds at once, for every store
                             partition: the store above, the id counter that Atomic::new made
                             after it, and no writer, so the tail blob 0 is opened
 recoverLaw_applies          RecoverLaw applies there: its premises are these
```
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open Commonware.Proofs.FixedJournal
open Commonware.Proofs.FixedJournal.LawsW (Geom)
open Commonware.Proofs.Journal.Model (Rest Backed)
open commonware_storage.metadata (Config)
open commonware_storage.metadata.storage (Wrapper)
open commonware_storage.journal.contiguous.blobs (Partition Writable)
open commonware_storage.journal.contiguous.checkpoint (Checkpoint)

/-! ## The law without the counter is false -/

/--
The statement of `Writable::recover` without `R3R.OpenTail` and `R3R.WApart`: from a world at rest
whose blob partition is not the partition of the store, with writers that meet `Tailed`, a
usable checkpoint store of `home`, a layout that names blob `x` by its eight byte name and keys
that ascend, `recoverThen` meets `recoverPost`. False for every valid layout
(`recoverLawNoCounter_false`).
-/
def RecoverLawNoCounter
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit) : Prop :=
  ∀ (part : Partition Storage) (p : FixedRecovery.Pending Storage) (tail size : U64)
    (ctx : Storage) (cfg : JCfg) (cp : Checkpoint Storage) (w : World), Rest home w →
    G.part ≠ home.partition → Tailed G lo part p tail size w →
    (storeContract n).Live cp.metadata w → ((storeContract n).abs cp.metadata).home = home →
    (∀ x : U64, G.key x.toNat = blobKey x) → (p.entries.map Prod.fst).Pairwise (· < ·) →
    wp (recoverThen part p tail ctx cfg cp) (recoverPost n G lo home cp tail size w) w

namespace NoCounter

/-- A journal configuration for the error exit of `recoverThen`: the run never reads it. -/
def dummyCfg : JCfg where
  partition := "p"
  items_per_blob := ⟨1, by decide⟩
  page_cache := cache0
  write_buffer := ⟨1, by decide⟩
  replay_buffer := ⟨1, by decide⟩

/-- Blob `i` of a checkpoint store of partition `q`: open in this run, linked under its name,
empty, nothing logged. -/
def fileAt (q : String) (i : Nat) : File :=
  { name := some ⟨q, nameOf i⟩, version := some 0, durable := #[], log := [], base := 0,
    link := .settled, tentative := false, lease := .held }

/-- A world whose disk holds the two blobs of a store of partition `q` and nothing else. Nothing
is in flight, the oracle answers 0, the weak memory is empty. -/
def worldAt (q : String) : World :=
  { World.init with disk := ⟨[fileAt q 0, fileAt q 1], [q]⟩ }

/-- `worldAt q` with the oracle position and the cells of another world. -/
def worldRec (q : String) (pos : Nat) (cells : List CellSlot) : World :=
  { worldAt q with pos := pos, cells := cells }

theorem linksAgree_worldAt (q : String) : (worldAt q).disk.linksAgree := by
  intro id f k hf hl
  have hmem : f = fileAt q 0 ∨ f = fileAt q 1 := by
    have := List.mem_of_getElem? hf
    simpa [worldAt] using this
  rcases hmem with rfl | rfl <;> simp [fileAt] at hl

theorem wf_worldAt (q : String) : (worldAt q).disk.WellFormed where
  names := by
    intro i j f g n hi hj hfn hgn
    rcases i with _ | _ | i <;> rcases j with _ | _ | j <;>
      simp [worldAt, fileAt, nameOf] at hi hj
    · rfl
    · subst hi; subst hj; simp only [Option.some.injEq] at hfn hgn; rw [← hfn] at hgn; cases hgn
    · subst hi; subst hj; simp only [Option.some.injEq] at hfn hgn; rw [← hfn] at hgn; cases hgn
    · rfl
  links := linksAgree_worldAt q
  unfinished := by
    intro i f hf hv
    rcases i with _ | _ | i <;> simp [worldAt, fileAt] at hf
    · subst hf; simp at hv
    · subst hf; simp at hv

/-- The buffer `Wrapper::empty` makes for blob handle 0 in `worldAt q`, and the world after. -/
noncomputable def emptyA (q : String) : commonware_runtime.iobuf.buf.IoBufMut × World :=
  Classical.choose (wrapper_empty_runs (worldAt q) (Buf.bufs_nil (worldAt q)) 0)

theorem emptyA_spec (q : String) :
    (Wrapper.empty (B := Blob) (K := U64) (⟨0⟩ : Blob)).result (worldAt q) =
        .ok (wrapOf 0 (emptyA q).1) (emptyA q).2 ∧
      Buf.Bufs (emptyA q).2 [.mut (emptyA q).1] ∧
      Buf.view (emptyA q).2 (.mut (emptyA q).1) = some #[] ∧
      Buf.Unmoved [] (worldAt q) (emptyA q).2 ∧ Buf.Stays [] (worldAt q) (emptyA q).2 :=
  Classical.choose_spec (wrapper_empty_runs (worldAt q) (Buf.bufs_nil (worldAt q)) 0)

/-- The buffer `Wrapper::empty` makes for blob handle 1 after the first, and the world after. -/
noncomputable def emptyB (q : String) : commonware_runtime.iobuf.buf.IoBufMut × World :=
  Classical.choose (wrapper_empty_runs (emptyA q).2 (emptyA_spec q).2.1 1)

theorem emptyB_spec (q : String) :
    (Wrapper.empty (B := Blob) (K := U64) (⟨1⟩ : Blob)).result (emptyA q).2 =
        .ok (wrapOf 1 (emptyB q).1) (emptyB q).2 ∧
      Buf.Bufs (emptyB q).2 [.mut (emptyB q).1, .mut (emptyA q).1] ∧
      Buf.view (emptyB q).2 (.mut (emptyB q).1) = some #[] ∧
      Buf.Unmoved [.mut (emptyA q).1] (emptyA q).2 (emptyB q).2 ∧
      Buf.Stays [] (emptyA q).2 (emptyB q).2 :=
  Classical.choose_spec (wrapper_empty_runs (emptyA q).2 (emptyA_spec q).2.1 1)

/-- The world after both copies were made. -/
noncomputable def worldOf (q : String) : World := (emptyB q).2

/-- A store of partition `q` with no entries over the two copies that `Wrapper::empty` made:
cursor 0, next version 1, the key order changed at version 1, so no copy is fresh. -/
noncomputable def storeOf (q : String) : Store :=
  ⟨commonware_storage.metadata.storage.Inner.make (context := ⟨⟩) (map := ⟨[]⟩)
    (partition := q)
     (state := { cursor := 0, next_version := 1, key_order_changed := 1,
                 blobs := #[wrapOf 0 (emptyA q).1, wrapOf 1 (emptyB q).1], pending := none })
     (sync_overwrites := ⟨⟩) (sync_rewrites := ⟨⟩) (keys := ⟨⟩)⟩

theorem storeOf_copy (q : String) (i : Nat) (hi : i < 2) :
    ∃ b, copy (storeOf q)._0 i = wrapOf i b := by
  match i, hi with
  | 0, _ => exact ⟨_, rfl⟩
  | 1, _ => exact ⟨_, rfl⟩

/-- Only cells and the oracle position differ between `worldAt q` and `worldOf q`. -/
theorem worldOf_stays (q : String) : Buf.Stays [] (worldAt q) (worldOf q) :=
  (emptyA_spec q).2.2.2.2.trans (emptyB_spec q).2.2.2.2

/-- `worldOf q` is `worldAt q` with other cells and another oracle position. -/
theorem worldOf_eq (q : String) : ∃ pos cells, worldOf q = worldRec q pos cells := by
  obtain ⟨hd, hp, hdo, hn, ht, htr, hwk, hv, -⟩ := worldOf_stays q
  refine ⟨(worldOf q).pos, (worldOf q).cells, ?_⟩
  revert hd hp hdo hn ht htr hwk hv
  generalize worldOf q = W
  cases W
  intro hd hp hdo hn ht htr hwk hv
  simp only at hd hp hdo hn ht htr hwk hv
  subst hd hp hdo hn ht htr hwk hv
  rfl

theorem storeOf_bufs (q : String) : Buf.Bufs (worldOf q) (bufsOf (storeOf q)._0 ++ []) :=
  Buf.perm (emptyB_spec q).2.1 (List.Perm.swap _ _ [])

theorem storeOf_view (q : String) (i : Nat) (hi : i < 2) :
    Buf.view (worldOf q) (.mut (copy (storeOf q)._0 i).data) = some #[] := by
  match i, hi with
  | 0, _ =>
    exact ((emptyB_spec q).2.2.2.1 _ (List.mem_singleton_self _)).trans (emptyA_spec q).2.2.1
  | 1, _ => exact (emptyB_spec q).2.2.1

theorem storeOf_copies (q : String) (i : Nat) (hi : i < 2) :
    copiesOf (worldOf q) (storeOf q)._0 i = #[] := by
  simp only [copiesOf, storeOf_view q i hi, Option.getD_some]

theorem storeOf_valid (q : String) : Valid (worldOf q) (storeOf q)._0 := by
  refine ValidAt.congr (cb := fun _ => #[]) ?_ (storeOf_copies q)
  exact {
    two := rfl
    cursor := by show (0 : Nat) < 2; decide
    sorted := List.Pairwise.nil
    next := rfl
    wins := by show (if (0 : Nat) = 0 then (0 : U64) ≤ 0 else (0 : U64) < 0); decide
    step := .inr (by show (0 : U64) < 1; decide)
    koc := by show (1 : U64) ≤ 1; decide
    sub := fun _ h => absurd h List.not_mem_nil
    size := fun _ _ => by show 0 < 2 ^ 63; decide
    ver := fun i hi => by
      match i, hi with
      | 0, _ => exact congrArg Prod.fst copyOf_empty
      | 1, _ => exact congrArg Prod.fst copyOf_empty
    fresh := fun i hi => by
      match i, hi with
      | 0, _ => exact fun h => absurd h (by show ¬ ((1 : U64) ≤ 0); decide)
      | 1, _ => exact fun h => absurd h (by show ¬ ((1 : U64) ≤ 0); decide)
    loads := fun _ _ => ⟨0, [], image_empty⟩ }

theorem holdsCopy_fileAt (q : String) (i : Nat) (hi : i < 2) (wr : Wrap) (hid : wr.blob.id = i) :
    HoldsCopy (worldAt q).disk q i wr #[] (fileAt q i) := by
  match i, hi with
  | 0, _ =>
    refine ⟨by rw [hid]; rfl, rfl, rfl, rfl, rfl, ?_, rfl, fun _ h => absurd h List.not_mem_nil,
      .inl rfl⟩
    intro j g hj hg
    rcases j with _ | _ | j
    · exact absurd hid.symm hj
    · simp only [worldAt, List.getElem?_cons_succ, List.getElem?_cons_zero,
        Option.some.injEq] at hg
      subst hg
      exact ⟨by simp [fileAt, nameOf], by simp [fileAt]⟩
    · simp [worldAt] at hg
  | 1, _ =>
    refine ⟨by rw [hid]; rfl, rfl, rfl, rfl, rfl, ?_, rfl, fun _ h => absurd h List.not_mem_nil,
      .inl rfl⟩
    intro j g hj hg
    rcases j with _ | _ | j
    · simp only [worldAt, List.getElem?_cons_zero, Option.some.injEq] at hg
      subst hg
      exact ⟨by simp [fileAt, nameOf], by simp [fileAt]⟩
    · exact absurd hid.symm hj
    · simp [worldAt] at hg

theorem storeOf_holds (q : String) (i : Nat) (hi : i < 2) :
    HoldsCopy (worldOf q).disk q i (copy (storeOf q)._0 i) (copiesOf (worldOf q) (storeOf q)._0 i)
      (fileAt q i) := by
  rw [(worldOf_stays q).1, storeOf_copies q i hi]
  obtain ⟨b, hb⟩ := storeOf_copy q i hi
  rw [hb]
  exact holdsCopy_fileAt q i hi _ rfl

/-- `storeOf q` is live without a started sync in `worldOf q`. -/
theorem storeOf_idle (q : String) : LiveIdle (storeOf q) (worldOf q) where
  valid := storeOf_valid q
  idle := (worldOf_stays q).2.1
  fresh := by
    obtain ⟨-, hp, hd, hn, -⟩ := worldOf_stays q
    exact ⟨by rw [hd, hn]; exact (World.fresh_init []).done,
      by rw [hp, hn]; exact (World.fresh_init []).pending⟩
  quiet := rfl
  copies := fun i hi => ⟨fileAt q i, storeOf_holds q i hi⟩
  shows := bufShows_of_bufs (storeOf_bufs q)

theorem live_storeOf
    (n : Nat) (q : String) : (storeContract n).Live (storeOf q) (worldOf q) :=
  (storeContract_live_iff n (storeOf q) (worldOf q)).2
    ⟨.inl (storeOf_idle q), by rw [(worldOf_stays q).1]; exact linksAgree_worldAt q⟩

theorem rest_worldOf (home : Config Unit) : Rest home (worldOf home.partition) := by
  obtain ⟨hd, hp, hdo, hn, -⟩ := worldOf_stays home.partition
  refine RealOps.RestJ.empty ⟨?_, ?_, ?_⟩ ?_
  · rw [hp]; rfl
  · exact ⟨by rw [hdo, hn]; exact (World.fresh_init []).done,
      by rw [hp, hn]; exact (World.fresh_init []).pending⟩
  · rw [hd]; exact linksAgree_worldAt home.partition
  · rw [hd]; exact wf_worldAt home.partition

private theorem next_id_ub (cr : commonware_runtime.utils.buffer.paged.cache.CacheRef)
    (Q : Post U64) (w : World) (hw : w.weak = Commonware.Weak.Mem.empty) :
    ¬ wp (commonware_runtime.utils.buffer.paged.cache.CacheRef.next_id' cr) Q w := by
  intro h
  simp only [commonware_runtime.utils.buffer.paged.cache.CacheRef.next_id',
    Commonware.Sync.Weak.fetch_add, Commonware.Sync.Weak.rmw, Commonware.Sync.Weak.access,
    wp_bind, wp_draw, Post.bind_ok] at h
  rw [wp_op] at h
  simp only [World.exec, Post.bind_ok] at h
  have hnone : ∀ (w' : World) (ch : Nat), w'.weak = Commonware.Weak.Mem.empty →
      (w'.weakStep [] (.access (.rmw cr.next_id.id
        (CellUpd.add (RInt.toInt (1 : U64)) (RInt.signed U64) (RInt.bits U64))
        Commonware.Weak.Ord.rlx) ch)).1 = none := by
    intro w' ch hw'
    simp [World.weakStep, WeakAccess.run, WeakAccess.toOp, WeakAccess.prep,
      Commonware.Weak.Op.step, Commonware.Weak.Op.stepAt, Commonware.Weak.Mem.loc,
      hw', Commonware.Weak.Mem.empty]
  have hdraw : w.draw.2.weak = Commonware.Weak.Mem.empty := hw
  rw [hnone _ _ hdraw] at h
  simp only [wp_ub] at h

/-- `Buffer::from` that accepts its arguments changes cells and the oracle position only
(`PagedTip.Laws.from_spec`) and keeps the handles `hs` valid: from a world with an empty weak
memory it returns in a world with an empty weak memory where `hs` are valid, so it meets no
postcondition that fails in every such world. -/
private theorem from_ub {R : Post commonware_runtime.utils.buffer.paged.tip.Buffer} {w : World}
    {hs : List Buf.Handle} (offset : U64) (data : Array U8) (cap ps : Usize)
    (hok : 0 < PagedTip.un ps ∧ PagedTip.un cap % PagedTip.un ps = 0 ∧ PagedTip.SeedOk data ps)
    (hpc : PagedTip.un ps ≤ PagedTip.un cap) (hdata : data.size < 2 ^ 64) (hb : Buf.Bufs w hs)
    (hR : ∀ b w', w'.weak = Commonware.Weak.Mem.empty → Buf.Bufs w' hs → ¬ R.ok b w')
    (hw : w.weak = Commonware.Weak.Mem.empty) :
    ¬ wp (commonware_runtime.utils.buffer.paged.tip.Buffer.«from» offset data cap ps) R w := by
  intro h
  have h2 := Journal.wp_and h (PagedTip.Laws.from_spec (hs := hs) offset data cap ps hb hdata hpc)
  obtain ⟨b, w', -, hr, hspec⟩ := exists_result_of_wp
    (wp_mono h2 (fun _ _ x => x) (fun hp => (hp.2 hok).elim) (fun _ hc => hc.2) (fun hd => hd.2))
  exact hR b w' ((hspec.2.2.2.2.2.2.2.2.2.1.2.2.2.2.2.2.1).trans hw)
    (Buf.forget (Buf.forget hspec.1.bufs)) hr

/-- `IoBuf::default()`, its bytes (`as_ref`), `Buffer::from` of them and the drop of the `IoBuf`
change cells and the oracle position only: from a world with an empty weak memory the code
after them starts in a world with an empty weak memory. So when that code meets no
postcondition from such a world, neither does the sequence. `Buffer::from` accepts no bytes for a
page size that divides the capacity. -/
private theorem default_from_ub {α : Type} {Q : Post α} {w : World}
    (cap ps : Usize) (k : commonware_runtime.utils.buffer.paged.tip.Buffer → M α)
    (hok : 0 < PagedTip.un ps ∧ PagedTip.un cap % PagedTip.un ps = 0)
    (hpc : PagedTip.un ps ≤ PagedTip.un cap)
    (hk : ∀ b w', w'.weak = Commonware.Weak.Mem.empty → ¬ wp (k b) Q w')
    (hw : w.weak = Commonware.Weak.Mem.empty) :
    ¬ wp (core.default.Default.default (Self := commonware_runtime.iobuf.buf.IoBuf))
      (Q.bind fun t => do
        let d ← core.convert.AsRef.as_ref (T := Array U8) t
        let b ← commonware_runtime.utils.buffer.paged.tip.Buffer.«from» 0 d cap ps
        core.mem.drop_glue t
        k b) w := by
  intro h
  have h2 := Journal.wp_and (Journal.wp_and h (Buf.default_buf (Buf.bufs_nil w)))
    (Buf.default_buf_stays w)
  obtain ⟨t, w1, -, ⟨ht, hbufs, hview, -⟩, hst⟩ := exists_result_of_wp
    (wp_mono h2 (fun _ _ x => x) (fun hp => hp.1.2) (fun _ hc => hc.1.2) (fun hd => hd.1.2))
  have hw1 : w1.weak = Commonware.Weak.Mem.empty := hst.2.2.2.2.2.2.1.trans hw
  simp only [Post.bind_ok, wp_bind] at ht
  have h3 := Journal.wp_and ht (Buf.buf_as_ref hbufs)
  obtain ⟨d, w2, -, hd, rfl, hv⟩ := exists_result_of_wp
    (wp_mono h3 (fun _ _ x => x) (fun hp => hp.2) (fun _ hc => hc.2) (fun hd => hd.2))
  rw [hview] at hv
  cases hv
  simp only [Post.bind_ok] at hd
  rw [wp_bind] at hd
  refine from_ub (hs := [.buf t]) 0 #[] cap ps ⟨hok.1, hok.2, hok.1, .inl rfl⟩ hpc (by decide)
    hbufs
    (fun b w' hw' hb' hb => ?_) hw1 hd
  -- The drop of the `IoBuf` changes cells only (`Buf.drop_buf_stays`).
  simp only [Post.bind_ok, wp_bind] at hb
  have h4 := Journal.wp_and (Journal.wp_and hb (Buf.drop_buf (hs := []) hb'))
    (Buf.drop_buf_stays t w' (hs := []) hb')
  obtain ⟨u, w3, -, ⟨h5, -⟩, hst3⟩ := exists_result_of_wp
    (wp_mono h4 (fun _ _ x => x) (fun hp => hp.1.2) (fun _ hc => hc.1.2) (fun hd => hd.1.2))
  simp only [Post.bind_ok] at h5
  exact hk b w3 (hst3.2.2.2.2.2.2.1.trans hw') h5

private theorem wp_drop_cont {α β : Type} {m : M α} {f : α → M β} {Q : Post β} {w : World}
    (h : wp (m >>= f) Q w) :
    wp m { ok := fun _ _ => True, panic := True, crash := fun _ => True, div := True } w := by
  rw [wp_bind] at h
  exact wp_mono h (fun _ _ _ => trivial) (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)

end NoCounter

open NoCounter in
/--
The statement of `Writable::recover` without `R3R.OpenTail` is false for every valid layout and
every partition of the store: a blob partition name that is valid, of at most 255 bytes and not
the partition of the store, a nonzero number of items per blob, a page size in `(0, 2^16)` and
the layout that names blob `x` by its eight byte name.

The run: the world where `Wrapper::empty` built the checkpoint store, at rest, with an empty
weak memory and no journal blob, no writer, tail blob 0. `Writable::recover` opens blob 0
(`Partition::open`), `Writer::<Recovering>::open` reads nothing from the empty blob and builds
the tip, and `CacheRef::next_id` runs `fetch_add` on a location the weak memory does not have:
undefined behaviour, which no postcondition accepts.
-/
theorem recoverLawNoCounter_false
    (n : Nat) (G : Geom) (lo : Nat) (home : Config Unit)
    (hpart : validPartition G.part = true) (hlen : G.part.utf8ByteSize ≤ 255)
    (hne : G.part ≠ home.partition) (hpb : 0 < G.perBlob) (hps0 : 0 < G.ps) (hps16 : G.ps < 2 ^ 16)
    (hkey : ∀ x : U64, G.key x.toNat = blobKey x) :
    ¬ RecoverLawNoCounter n G lo home := by
  intro hRec
  let ps16 : U16 := UInt16.ofNat G.ps
  have hps16' : ps16 ≠ 0 := fun h => by
    have : ps16.toNat = G.ps := Nat.mod_eq_of_lt hps16
    rw [h] at this
    exact absurd this (by simp; omega)
  let cr : commonware_runtime.utils.buffer.paged.cache.CacheRef := ⟨⟨ps16, hps16'⟩, ⟨0⟩, default⟩
  let part : Partition Storage := ⟨⟨⟩, G.part, cr, ⟨1, by decide⟩⟩
  have hps_eq :
      (Commonware.Proofs.PagedBuild.WriterEnv.pageSizeOf part.page_cache).val.toNat = G.ps := by
    show (UInt16.ofNat G.ps).toNat = G.ps
    exact Nat.mod_eq_of_lt hps16
  have hTailed : Tailed G lo part ⟨[]⟩ 0 0 (worldOf home.partition) := {
    backed := fun _ _ _ _ hlt => by simp at hlt
    name := rfl
    page := hps_eq
    key := hkey 0
    per_blob := hpb
    tail_eq := by simp [Nat.zero_div]
    writers := fun _ h => by cases h
    sealable := fun _ h => by cases h
    holds := fun _ _ hlt => by simp at hlt
  }
  have hHome : ((storeContract n).abs (storeOf home.partition)).home = home := by
    cases home with
    | mk p c =>
      cases c
      rfl
  have hwp0 := hRec part ⟨[]⟩ 0 0 ⟨⟩ dummyCfg ⟨storeOf home.partition⟩ (worldOf home.partition)
    (rest_worldOf home) hne hTailed (live_storeOf n home.partition) hHome hkey List.Pairwise.nil
  obtain ⟨pos, cells, hW⟩ := worldOf_eq home.partition
  rw [hW] at hwp0

  -- The postcondition that accepts every outcome: undefined behaviour still fails it.
  unfold recoverThen at hwp0
  rw [wp_bind] at hwp0
  have hwp : wp (Writable.recover.closure_0 part ⟨[]⟩ 0)
      { ok := fun _ _ => True, panic := True, crash := fun _ => True, div := True }
      (worldRec home.partition pos cells) :=
    wp_mono hwp0 (fun _ _ _ => trivial) (fun _ => trivial) (fun _ _ => trivial) (fun _ => trivial)
  clear hwp0
  unfold Writable.recover.closure_0 at hwp
  rw [M.onDrops_bind, wp_onDrops] at hwp
  have h0lt : ∀ n : Nat, (Nat.toUInt64 0).toNat * n < 2 ^ 63 := fun n => by
    rw [show (Nat.toUInt64 0).toNat = 0 from rfl, Nat.zero_mul]; decide
  simp only [pure_bind, core.iter.traits.double_ended.DoubleEndedIterator.next_back,
    alloc.collections.btree.map.BTreeMap.keys, core.iter.traits.iterator.Iterator.next,
    core.option.Option_RefT.copied, alloc.collections.btree.map.BTreeMap.len,
    alloc.vec.Vec_Global.with_capacity, core.iter.traits.collect.IntoIterator.into_iter,
    List.map_nil, List.getLast?_nil, List.length_nil, h0lt, ↓reduceIte] at hwp
  rw [wp_rustLoop_unfold] at hwp
  -- The loop ends at once: the iterator over the writers is empty, and its drop drops none.
  have hiter : core.mem.drop_glue ({ rest := [] } : alloc.collections.btree.map.IntoIter U64
      (commonware_runtime.utils.buffer.paged.writer.Writer (commonware_runtime.Storage.Blob Storage)
        commonware_runtime.utils.buffer.paged.writer.Recovering) alloc.alloc.Global) =
      (pure () : M Unit) := rfl
  simp only [List.head?_nil, List.tail_nil, hiter,
    Commonware.Proofs.TryJoinAll.wp_try_join_all_nil, Commonware.Proofs.TryJoinAll.wp_joinNil,
    Future.await, core.ops.try_trait.Try.branch, pure_bind, wp_bind, wp_withDrop, wp_withDrops,
    Post.bind_ok] at hwp

  -- The tail has no writer: Partition::open of blob 0 in the blob partition.
  unfold commonware_storage.journal.contiguous.blobs.Partition.«open»
    commonware_storage.journal.contiguous.blobs.Partition.«open».closure_0 at hwp
  simp only [Future.await, wp_pure, wp_bind, wp_withDrop, wp_withDrops, M.onDrop_bind, wp_onDrop,
    M.onDrops_bind, wp_onDrops, pure_bind,
    core.num.U64.to_be_bytes, core.ops.deref.Deref.deref,
    commonware_runtime.Storage.«open», openFut, Post.bind_ok] at hwp
  change wp (Storage.open ⟨⟩ G.part (Commonware.Std.beBytes 8 0)) _
    (worldRec home.partition pos cells) at hwp
  rw [wp_open (w := worldRec home.partition pos cells) (hi := rfl)
    (hf := ⟨(World.fresh_init []).done, (World.fresh_init []).pending⟩)] at hwp
  have htape0 : (worldRec home.partition pos cells).tape
      (worldRec home.partition pos cells).pos ≠ 1 := by
    show (0 : Nat) ≠ 1; decide
  simp only [htape0, ↓reduceIte] at hwp
  have hcomp :
      ((worldRec home.partition pos cells).completion
        (.open G.part (Commonware.Std.beBytes 8 0) 0 0)).1 =
      .opened (.Ok (⟨2⟩, 0, 0)) := by
    have hne' : home.partition ≠ G.part := hne.symm
    have hne0 : (some (BlobName.mk home.partition (nameOf 0)) ==
        some ⟨G.part, Commonware.Std.beBytes 8 0⟩) = false := by
      rw [beq_eq_false_iff_ne]
      intro h
      exact hne' (congrArg BlobName.partition (Option.some.inj h))
    have hne1 : (some (BlobName.mk home.partition (nameOf 1)) ==
        some ⟨G.part, Commonware.Std.beBytes 8 0⟩) = false := by
      rw [beq_eq_false_iff_ne]
      intro h
      exact hne' (congrArg BlobName.partition (Option.some.inj h))
    have hmiss : Disk.find ⟨[fileAt home.partition 0, fileAt home.partition 1], [home.partition]⟩
        ⟨G.part, Commonware.Std.beBytes 8 0⟩ = none := by
      unfold Disk.find Disk.lookup
      simp [fileAt, List.findIdx?, List.findIdx?.go, hne0, hne1]
    have hf0 :
        World.fateOf ((worldRec home.partition pos cells).tape
          (worldRec home.partition pos cells).pos) = none := rfl
    have hn : namesFit G.part (some (Commonware.Std.beBytes 8 0)) = true :=
      namesFit_some hlen (by first | simp | decide) (by first | simp | decide)
    unfold World.completion
    rw [hf0]
    simp only [Disk.complete, Disk.completeOpen, hpart, hn, Bool.not_true, Bool.or_self,
      Nat.lt_irrefl,
      Bool.false_eq_true, ↓reduceIte, worldRec, worldAt, hmiss, List.length_cons, List.length_nil]
    rfl
  have hwp2 := hwp (.Ok (⟨2⟩, 0, 0)) hcomp
  clear hwp
  simp only [openResult, resOf, Post.bind_ok, wp_pure, core.ops.try_trait.Try.branch,
    core.num.nonzero.NonZero.get, core.clone.Clone.clone,
    commonware_runtime.utils.buffer.paged.cache.CacheRef.Clone.clone,
    commonware_runtime.utils.buffer.paged.writer.Writer_Append.new,
    pure_bind] at hwp2

  -- Only the open itself matters: the continuation after it is dropped.
  have hwp2 := wp_drop_cont hwp2
  simp only [Post.bind_ok, wp_pure, core.num.nonzero.NonZero.get,
    commonware_runtime.utils.buffer.paged.writer.Writer_Append.new.closure_0,
    commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.«open»,
    commonware_runtime.utils.buffer.paged.writer.Writer_Recovering.«open».closure_0,
    Commonware.Std.Arc.new, Commonware.Sync.Atomic.new,
    commonware_runtime.utils.buffer.paged.cache.CacheRef.page_size',
    commonware_utils.Widen.widen, commonware_utils.NonZero_U16.Widen_U64.widen,
    core.convert.From.«from»,
    commonware_runtime.utils.buffer.paged.writer.Writer_Append.read_last_valid_page,
    commonware_runtime.utils.buffer.paged.writer.Writer_Append.read_last_valid_page.closure_0,
    Future.await, M.onDrop_bind, pure_bind, wp_bind, wp_onDrop, wp_withDrop, wp_newCell,
    M.onDrops_bind, wp_onDrops, wp_withDrops] at hwp2

  -- An empty blob: read_last_valid_page reads nothing.
  have hps_lt : (UInt16.ofNat G.ps).toNat < 2 ^ 16 := (UInt16.ofNat G.ps).toNat_lt
  have h1 : RInt.toInt (UInt16.ofNat G.ps).toUInt64 = ((UInt16.ofNat G.ps).toNat : Int) := by
    show ((UInt16.ofNat G.ps).toUInt64.toNat : Int) = _
    simp [UInt16.toNat_toUInt64]
  have hrange : RInt.InRange U64 (((UInt16.ofNat G.ps).toNat : Int) + 12) := by
    refine ⟨?_, ?_⟩
    · show (0 : Int) ≤ _; omega
    · show _ ≤ (2 ^ 64 - 1 : Int); omega
  have hadd : U64.add (UInt16.ofNat G.ps).toUInt64 (12 : U64) =
      pure (RInt.ofInt (((UInt16.ofNat G.ps).toNat : Int) + 12)) := by
    show RInt.check (RInt.toInt (UInt16.ofNat G.ps).toUInt64 + RInt.toInt (12 : U64)) = _
    rw [h1, show RInt.toInt (12 : U64) = 12 from rfl]
    unfold RInt.check
    rw [ite_eq_left_iff]; intro h; exact absurd hrange h
  let pps : U64 := RInt.ofInt (((UInt16.ofNat G.ps).toNat : Int) + 12)
  have hpps_toInt : RInt.toInt pps = ((UInt16.ofNat G.ps).toNat : Int) + 12 :=
    RInt.toInt_ofInt_of_inRange hrange
  have hne0 : pps ≠ 0 := by
    intro heq
    have := congrArg RInt.toInt heq
    rw [hpps_toInt] at this
    change ((UInt16.ofNat G.ps).toNat : Int) + 12 = 0 at this
    omega
  have hrem0 : U64.rem (0 : U64) pps = pure (0 : U64) := by
    show RInt.rem (0 : U64) pps = _
    unfold RInt.rem
    have hnz : RInt.toInt pps ≠ 0 := by rw [hpps_toInt]; omega
    have hnotm1 : RInt.toInt pps ≠ -1 := by rw [hpps_toInt]; omega
    simp [hnz, hnotm1]
    rfl
  rw [hadd] at hwp2
  simp only [wp_pure, pure_bind, wp_bind, Post.bind_ok, wp_massert] at hwp2
  have hne0b : (!(pps == (0 : U64))) = true := by
    simp [hne0]
  have hwp3 := hwp2.1 hne0b
  clear hwp2
  change wp (U64.rem (0 : U64) pps) _ _ at hwp3
  rw [hrem0] at hwp3
  simp only [wp_pure, wp_bind, Post.bind_ok] at hwp3
  have hsub0 : U64.sub (Nat.toUInt64 0) (0 : U64) = pure (0 : U64) := rfl
  rw [hsub0] at hwp3
  simp only [wp_pure, Post.bind_ok] at hwp3
  rw [wp_rustLoop_unfold] at hwp3

  -- Writer_Recovering::open sizes the buffer, builds the tip and draws a page id.
  simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte, pure_bind, wp_bind, Post.bind_ok,
    wp_pure,
    core.ops.try_trait.Try.branch] at hwp3
  have hpsU64 : (UInt16.ofNat G.ps).toUInt64.toNat = G.ps := by
    rw [UInt16.toNat_toUInt64]; exact Nat.mod_eq_of_lt hps16
  have hpsNe0 : (UInt16.ofNat G.ps).toUInt64.toNat ≠ 0 := by omega
  have hcapLt : Commonware.Proofs.PagedTip.nextMul (Commonware.Proofs.PagedTip.un (1 : Usize))
      (UInt16.ofNat G.ps).toUInt64.toNat < 2 ^ 64 := by
    unfold Commonware.Proofs.PagedTip.nextMul
    have h1 : Commonware.Proofs.PagedTip.un (1 : Usize) = 1 := rfl
    rw [h1, hpsU64]
    split <;> omega
  have hadj := Commonware.Proofs.PagedOpen.adjusted_capacity_eq (1 : Usize)
    (UInt16.ofNat G.ps).toUInt64 hpsNe0 (by omega) hcapLt
  rw [hadj] at hwp3
  simp only [wp_bind, Post.bind_ok, wp_pure, core.option.Option.unwrap_or_default] at hwp3
  have hmul0 : U64.mul (0 : U64) (UInt16.ofNat G.ps).toUInt64 = pure (0 : U64) := by
    show RInt.check (RInt.toInt (0 : U64) * RInt.toInt (UInt16.ofNat G.ps).toUInt64) =
      pure (0 : U64)
    rw [show RInt.toInt (0 : U64) = 0 from rfl, Int.zero_mul]; rfl
  rw [hmul0] at hwp3
  simp only [wp_bind, Post.bind_ok, wp_pure] at hwp3
  have hpsUz : Commonware.Proofs.PagedTip.un (U64.toUsize (UInt16.ofNat G.ps).toUInt64) = G.ps := by
    simpa [Commonware.Proofs.PagedTip.un, U64.toUsize] using hpsU64
  have hadjLt : Commonware.Proofs.PagedOpen.adjCap
      (Commonware.Proofs.PagedTip.un (1 : Usize)) (UInt16.ofNat G.ps).toUInt64.toNat < 2 ^ 64 := by
    unfold Commonware.Proofs.PagedOpen.adjCap
    omega
  have hadjMod : Commonware.Proofs.PagedTip.un
      (Commonware.Proofs.PagedTip.uz (Commonware.Proofs.PagedOpen.adjCap
        (Commonware.Proofs.PagedTip.un (1 : Usize)) (UInt16.ofNat G.ps).toUInt64.toNat)) %
      Commonware.Proofs.PagedTip.un (U64.toUsize (UInt16.ofNat G.ps).toUInt64) = 0 := by
    rw [hpsUz, Commonware.Proofs.PagedTip.un_uz _ hadjLt]
    unfold Commonware.Proofs.PagedOpen.adjCap Commonware.Proofs.PagedTip.nextMul
    rw [hpsU64]
    have h1 : Commonware.Proofs.PagedTip.un (1 : Usize) = 1 := rfl
    rw [h1]
    by_cases hm : 1 % G.ps = 0
    · simp only [hm, ↓reduceIte]
      have hmax : max 1 (G.ps * 2) = G.ps * 2 := Nat.max_eq_right (by omega)
      rw [hmax, Nat.mul_mod_right]
    · simp only [hm, ↓reduceIte]
      have hgt1 : 1 < G.ps := by
        rcases Nat.eq_or_lt_of_le hps0 with heq | hlt
        · rw [← heq] at hm; simp at hm
        · exact hlt
      have hmod1 : 1 % G.ps = 1 := Nat.mod_eq_of_lt hgt1
      have hsub : 1 + (G.ps - 1 % G.ps) = G.ps := by omega
      rw [hsub, Nat.max_eq_right (by omega), Nat.mul_mod_right]
  have hweak_after : ∀ (w : World) (r : Request), (w.after r).weak = w.weak := fun _ _ => rfl
  have hweak_addCell : ∀ (w : World) c, (w.addCell c).weak = w.weak := fun _ _ => rfl
  have hadjPc : Commonware.Proofs.PagedTip.un (U64.toUsize (UInt16.ofNat G.ps).toUInt64) ≤
      Commonware.Proofs.PagedTip.un
        (Commonware.Proofs.PagedTip.uz (Commonware.Proofs.PagedOpen.adjCap
          (Commonware.Proofs.PagedTip.un (1 : Usize)) (UInt16.ofNat G.ps).toUInt64.toNat)) := by
    rw [hpsUz, Commonware.Proofs.PagedTip.un_uz _ hadjLt]
    unfold Commonware.Proofs.PagedOpen.adjCap
    rw [hpsU64]
    omega
  refine default_from_ub _ _ _ ⟨by rw [hpsUz]; exact hps0, hadjMod⟩ hadjPc (fun b w' hw' hb => ?_)
    (by rw [hweak_addCell, hweak_after]; rfl) hwp3
  simp only [wp_bind] at hb
  exact next_id_ub cr _ _ hw' hb

/-- In the world of `recoverLawNoCounter_false` the weak memory is empty, so no partition handle
meets `R3R.OpenTail` there: the restated law does not cover that run. -/
theorem openTail_empty_weak (G : Geom) (part : Partition Storage)
    (p : FixedRecovery.Pending Storage) (tail : U64) (q : String) :
    ¬ R3R.OpenTail G part p tail (NoCounter.worldOf q) := by
  intro h
  obtain ⟨_, l, hl, -⟩ := h.cnt
  rw [(NoCounter.worldOf_stays q).2.2.2.2.2.2.1] at hl
  simp [NoCounter.worldAt, World.init, Commonware.Weak.Mem.empty, Commonware.Weak.Mem.loc] at hl

/-! ## The premises of the law hold together -/

/-- `Atomic::new` of the weak memory run in `NoCounter.worldOf q` returns a handle and a world
in which the handle's location holds the counter 0, and that world differs from the first by one
weak access (`Weak.wp_new_weakCounter`). -/
theorem counter_runs (q : String) : ∃ c : Commonware.Sync.Atomic U64 × World,
    (Commonware.Sync.Weak.new (0 : U64)).result (NoCounter.worldOf q) = .ok c.1 c.2 ∧
      c.2.WeakCounter c.1.id (0 : U64) ∧ World.WeakStep c.1.id (NoCounter.worldOf q) c.2 := by
  have h : wp (Commonware.Sync.Weak.new (0 : U64))
      { ok := fun a w' => w'.WeakCounter a.id (0 : U64) ∧
          World.WeakStep a.id (NoCounter.worldOf q) w' } (NoCounter.worldOf q) :=
    Commonware.Sync.Weak.wp_new_weakCounter (0 : U64) fun _ hc hs => ⟨hc, hs⟩
  obtain ⟨a, w', hr, hc, hs⟩ := exists_result_of_wp h
  exact ⟨(a, w'), hr, hc, hs⟩

/-- The handle and the world that `Atomic::new` returns in `NoCounter.worldOf q`. -/
noncomputable def counterRun (q : String) : Commonware.Sync.Atomic U64 × World :=
  Classical.choose (counter_runs q)

theorem counterRun_spec (q : String) :
    (Commonware.Sync.Weak.new (0 : U64)).result (NoCounter.worldOf q) =
        .ok (counterRun q).1 (counterRun q).2 ∧
      (counterRun q).2.WeakCounter (counterRun q).1.id (0 : U64) ∧
      World.WeakStep (counterRun q).1.id (NoCounter.worldOf q) (counterRun q).2 :=
  Classical.choose_spec (counter_runs q)

/-- The page size of the example as a `NonZeroU16`: `G.ps` as a `u16`, or 1 where that is zero,
which no geometry with `0 < G.ps < 2^16` has. -/
def psOf (G : Geom) : core.num.nonzero.NonZero U16 :=
  if h : UInt16.ofNat G.ps = 0 then ⟨1, by decide⟩ else ⟨UInt16.ofNat G.ps, h⟩

/-- The partition handle of the example: blob partition `G.part`, a page cache of page size
`G.ps` whose id counter is the one `counterRun q` made, a write buffer of one byte. -/
noncomputable def partOf (G : Geom) (q : String) : Partition Storage :=
  ⟨⟨⟩, G.part, ⟨psOf G, (counterRun q).1, default⟩, ⟨1, by decide⟩⟩

/--
Every premise of `RecoverLaw` holds in one world, for every layout with a page size in
`(0, 2^16)`, a nonzero number of items per blob and the layout that names blob `x` by its eight
byte name, and every store partition `q` other than the blob partition. The world: the one
where the generated `Wrapper::empty` built the live store `NoCounter.storeOf q`, followed by
the `Atomic::new` that made the id counter of the page cache (`counterRun q`). No writer: the tail blob 0 has none and no item lies below
position 0 (`TailExact`), no object is linked under its name, `R3R.OpenTail` holds what its
open needs, and the keys of the empty map ascend. A statement about values, no outcomes.
-/
theorem recoverLaw_premises
    (n : Nat) (G : Geom) (lo : Nat) (q : String) (hne : G.part ≠ q)
    (hpb : 0 < G.perBlob) (hps0 : 0 < G.ps) (hps16 : G.ps < 2 ^ 16)
    (hkey : ∀ x : U64, G.key x.toNat = blobKey x) :
    Rest ⟨q, ()⟩ (counterRun q).2 ∧ G.part ≠ (⟨q, ()⟩ : Config Unit).partition ∧
      Tailed G lo (partOf G q) ⟨[]⟩ 0 0 (counterRun q).2 ∧ TailExact G ⟨[]⟩ 0 0 ∧
      (storeContract n).Live (⟨NoCounter.storeOf q⟩ : Checkpoint Storage).metadata
        (counterRun q).2 ∧
      ((storeContract n).abs (⟨NoCounter.storeOf q⟩ : Checkpoint Storage).metadata).home =
        ⟨q, ()⟩ ∧
      R3R.WApart (⟨[]⟩ : FixedRecovery.Pending Storage).entries (counterRun q).2 ∧
      R3R.CountsOut n ⟨NoCounter.storeOf q⟩
        (⟨[]⟩ : FixedRecovery.Pending Storage).entries (counterRun q).2 ∧
      R3R.OpenTail G (partOf G q) ⟨[]⟩ 0 (counterRun q).2 ∧
      ((⟨[]⟩ : FixedRecovery.Pending Storage).entries.map Prod.fst).Pairwise (· < ·) := by
  obtain ⟨-, hcnt, ⟨m, vs, hw⟩, -, -⟩ := counterRun_spec q
  obtain ⟨pos, cells, hW⟩ := NoCounter.worldOf_eq q
  have hdW : (counterRun q).2.disk = (NoCounter.worldOf q).disk := by rw [hw]
  have hd : (counterRun q).2.disk = (NoCounter.worldAt q).disk := by rw [hdW, hW]; rfl
  have hp : (counterRun q).2.pending = [] := by rw [hw, hW]; rfl
  have hf : (counterRun q).2.Fresh := by
    rw [hw, hW]
    exact ⟨(World.fresh_init []).done, (World.fresh_init []).pending⟩
  have hc : (counterRun q).2.cells = (NoCounter.worldOf q).cells := by rw [hw]
  have hl : (counterRun q).2.disk.linksAgree := by rw [hd]; exact NoCounter.linksAgree_worldAt q
  have hwf : (counterRun q).2.disk.WellFormed := by rw [hd]; exact NoCounter.wf_worldAt q
  have hps : (UInt16.ofNat G.ps).toNat = G.ps := Nat.mod_eq_of_lt hps16
  have hnz : UInt16.ofNat G.ps ≠ 0 := fun h => by
    rw [h] at hps
    exact absurd hps (by simp; omega)
  have hpsOf : (psOf G).val = UInt16.ofNat G.ps := by simp [psOf, hnz]
  have hno : ∀ (j : Nat) (f : File), (counterRun q).2.disk.files[j]? = some f →
      f.name ≠ some (R3R.nmOf G 0) := by
    intro j f hf hn
    rw [hd] at hf
    have hmem : f ∈ (NoCounter.worldAt q).disk.files := List.mem_of_getElem? hf
    simp only [NoCounter.worldAt, List.mem_cons, List.not_mem_nil, or_false] at hmem
    rcases hmem with rfl | rfl <;>
      simp [NoCounter.fileAt, R3R.nmOf] at hn <;> exact absurd hn.1.symm hne
  have hte : TailExact G ⟨[]⟩ 0 0 :=
    ⟨Or.inr (And.intro (fun _ h => nomatch h) (by simp [LawsW.Geom.bytesBelow])), by decide⟩
  refine ⟨RealOps.RestJ.empty ⟨hp, hf, hl⟩ hwf, hne, ?_, hte, ?_, rfl, ?_,
    (by intro _ h; cases h), ?_, List.Pairwise.nil⟩
  · exact {
      backed := fun _ _ _ _ hlt => by simp at hlt
      name := rfl
      page := by show (psOf G).val.toNat = G.ps; rw [hpsOf]; exact hps
      key := hkey 0
      per_blob := hpb
      tail_eq := by simp [Nat.zero_div]
      writers := fun _ h => by cases h
      sealable := fun _ h => by cases h
      holds := fun _ _ hlt => by simp at hlt }
  · exact (storeContract_live_iff n (NoCounter.storeOf q) (counterRun q).2).2
      ⟨.inl ((NoCounter.storeOf_idle q).congr hdW hp hf hc), hl⟩
  · exact R3R.WApart.nil _
  · refine ⟨?_, ?_, ?_, fun _ j f hf hn => absurd hn (hno j f hf), ⟨0, hcnt⟩⟩
    · exact (psOf G).ne
    · show PagedTip.nextMul (PagedTip.un (1 : Usize)) G.ps < 2 ^ 64
      unfold PagedTip.nextMul
      have h1 : PagedTip.un (1 : Usize) = 1 := rfl
      rw [h1]
      split <;> omega
    · intro _
      exact ⟨by unfold dataOffset fileMax; omega, fun j f hf hn => absurd hn (hno j f hf)⟩

/-- `RecoverLaw` applies at the example of `recoverLaw_premises`: its premises are those. -/
theorem recoverLaw_applies
    {n : Nat} {G : Geom} {lo : Nat} {q : String}
    (h : RecoverLaw n G lo ⟨q, ()⟩) (hne : G.part ≠ q) (hpb : 0 < G.perBlob) (hps0 : 0 < G.ps)
    (hps16 : G.ps < 2 ^ 16) (hkey : ∀ x : U64, G.key x.toNat = blobKey x) (ctx : Storage)
    (cfg : JCfg) :
    wp (recoverThen (partOf G q) ⟨[]⟩ 0 ctx cfg ⟨NoCounter.storeOf q⟩)
      (recoverApartPost n G lo ⟨q, ()⟩ ⟨NoCounter.storeOf q⟩ 0 0 (counterRun q).2)
      (counterRun q).2 := by
  obtain ⟨h1, h2, h3, h3', h4, h5, h6, h6', h7, h8⟩ :=
    recoverLaw_premises n G lo q hne hpb hps0 hps16 hkey
  exact h _ _ _ _ ctx cfg ⟨NoCounter.storeOf q⟩ _ h1 h2 h3 h3' h4 h5 h6 h6' h7 hkey h8

end Commonware.Proofs.FixedJournal.R3Pub
