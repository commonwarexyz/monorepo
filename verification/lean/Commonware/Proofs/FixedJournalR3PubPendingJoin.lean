import Commonware.Runtime.QuietLaws
import Commonware.Runtime.WorldFrameLaws
import Commonware.Proofs.UtilsTryJoinAllElems
import Commonware.Proofs.FixedJournalR3PubPending

/-!
# The join of the sync futures from one claim per future

`joinSyncs` (FixedJournalR3PubPending.lean) is the generated `try_join_all` of the sync
futures of `sync_pending`, awaited. `wp_join_elems` (UtilsTryJoinAllElems.lean) proves such an
await from one claim per future. This file fixes the claims that `joinPost` needs and proves
`joinPost` from them (`joinSyncs_of_claims`). What is left is what each sync future does: the
claim on a pending future (`PS`) and the steps of the others it survives (`Rl`).

```text
 claim          on                     what it says, from the world w0 of the call
 JoinInv        every world            the world is tame and every crash state is one of w0,
                                       every request in flight is a sync of a blob of xs, the
                                       disk is well formed and the tickets fresh, the blobs of
                                       xs are outside the store, the objects of the store and
                                       its fence stay those of w0, the replies of w0 stay,
                                       every blob object of w0 keeps its name, link, count of
                                       mutations and visible bytes, and of the cells of w0
                                       only drop cells of xs changed
 JoinOut i v    the value of future i  the key, blob handle and tip of entry i, all its bytes
                                       backed in every crash state, no sync of its blob in
                                       flight, and its drop cells as in w0
 error          after an error         nothing more
```

From these `joinPost` follows: a crash or an error keeps every crash state one of `w0`, so the
copies are old and no backing is lost. Ok leaves nothing in flight (every request in flight is
a sync of a future that has not returned), no cell changed, and the objects of the store and
the replies of `w0` stay (`HomeKept`).
-/

namespace Commonware.Proofs.FixedJournal.R3Pub

open Commonware Commonware.Runtime Commonware.Glue
open Commonware.Proofs.Metadata Commonware.Proofs.Metadata.Real Commonware.Proofs.Checkpoint
open commonware_storage.metadata (Config)
open Commonware.Proofs.Journal Commonware.Proofs.FixedRecovery
open Commonware.Proofs.FixedJournal Commonware.Proofs.FixedJournal.RealOps
open Commonware.Proofs.FixedJournal.LawsW (Geom BlobBacked)
open Commonware.Proofs.Journal.Model (Rest)
open Commonware.Proofs.TryJoinAll

/-! ## The claims -/

/-- What holds of every world `w` of the join of the sync futures of `xs`, from the world
`w0` of the call. The world is tame and every crash state of `w` is one of `w0` (`Shrinks`).
Every request in flight is a sync through a blob handle of `xs`. The disk is well formed and
the tickets are fresh and in use once (`TicketsOk`). The objects behind the handles of `xs` are
outside the partition of the
store, the objects of that partition and the indexes that fence it are those of `w0`
(`Framed`), the replies of `w0` stay, every blob object of `w0` keeps its name, link, count
of mutations and visible bytes (`FilesKept`), and of the cells of `w0` only the drop cells of
the writers of `xs` changed. -/
structure JoinInv (home : Config Unit) (xs : List (U64 × Wr Storage)) (w0 w : World) :
    Prop where
  shrinks : Runtime.Shrinks w0 w
  syncs : ∀ q ∈ w.pending, ∃ x ∈ xs, q.req = .sync x.2.blob.val.id
  wf : w.disk.WellFormed
  fresh : w.Fresh
  tickets : w.TicketsOk
  out : ∀ i, handleIds xs i → NotIn home.partition w.disk i
  framed : Framed home.partition (w0.disk.partIdx home.partition) w0.disk w
  replies : ∀ t x, w0.reply? t = some x → w.reply? t = some x
  files : FilesKept w0 w
  cells : Buf.CellsOut (dropCells (xs.map (·.2)) w0) w0 w

/-- Every crash state of a world of the claims is one of `w0`. -/
theorem JoinInv.sub {home : Config Unit} {xs : List (U64 × Wr Storage)} {w0 w : World}
    (h : JoinInv home xs w0 w) : ∀ d, crashStates w d → crashStates w0 d :=
  h.shrinks.2

/-- The objects of the store's partition in a world of the claims are those of `w0`. -/
theorem JoinInv.same {home : Config Unit} {xs : List (U64 × Wr Storage)} {w0 w : World}
    (h : JoinInv home xs w0 w) : w0.disk.SameOn home.partition w.disk :=
  h.framed.sameOn

/-- What holds of the value `v` that sync future `i` returned, in the world `w`: the key,
the blob handle and the tip of entry `i` of `xs`, all its bytes in valid pages of every crash
state, no sync of its blob in flight, and its drop cells as in `w0`. -/
def JoinOut (G : Geom) (xs : List (U64 × Wr Storage)) (w0 : World) (i : Nat)
    (v : U64 × Wr Storage) (w : World) : Prop :=
  ∃ x, xs[i]? = some x ∧ v.1 = x.1 ∧ v.2.blob = x.2.blob ∧
    PagedInv.handles v.2 = PagedInv.handles x.2 ∧
    CrashSafe (BlobBacked G.ps ⟨G.part, G.key x.1.toNat⟩ (PagedInv.sizeOf x.2)) w ∧
    (∀ q ∈ w.pending, q.req ≠ .sync x.2.blob.val.id) ∧
    ∀ c ∈ dropCells [x.2] w0, c < w0.cells.length → w.cells[c]? = w0.cells[c]?

section claims

variable {n : Nat} {G : Geom} {home : Config Unit} {xs : List (U64 × Wr Storage)}
  {w0 w : World}

/-- The claims hold in the world of the call. -/
theorem JoinInv.start (hr : Rest home w0) (hpart : G.part ≠ home.partition)
    (hw : ∀ x ∈ xs, ∃ D, WrOf G x.1.toNat x.2 D w0) : JoinInv home xs w0 w0 := by
  have htk : w0.TicketsOk :=
    ⟨hr.rest.fresh.done, fun p hp => (by simp [hr.rest.idle] at hp), (by simp [hr.rest.idle]),
      fun p hp => (by simp [hr.rest.idle] at hp)⟩
  refine ⟨Runtime.Shrinks.refl (Tame.of_pending_nil hr.wf hr.rest.idle), ?_, hr.wf,
    hr.rest.fresh, htk, ?_, Framed.of_idle (Disk.fenced_partIdx hr.wf.links _) hr.rest.idle,
    fun _ _ h => h,
    FilesSame.refl _, Buf.CellsOut.refl _ _⟩
  · intro q hq
    rw [hr.rest.idle] at hq
    cases hq
  rintro i ⟨x, hx, hxi⟩
  obtain ⟨D, ⟨g, hi, -, hnm, -⟩, -⟩ := hw x hx
  have hp := hi.held.plain
  rw [hxi] at hp
  refine ⟨_, hp.file, ?_⟩
  rintro (⟨m, hm, hmp⟩ | ⟨m, hm, -⟩)
  · rw [hp.name, hnm] at hm
    cases hm
    exact hpart hmp
  · rw [hp.settled] at hm
    cases hm

/-- A draw changes only the oracle position. -/
theorem JoinInv.draw (h : JoinInv home xs w0 w) : JoinInv home xs w0 w.draw.2 :=
  ⟨⟨Tame.congr (w := w) (w' := w.draw.2) rfl rfl h.shrinks.1, h.shrinks.2⟩, h.syncs, h.wf,
    ⟨h.fresh.1, h.fresh.2⟩, h.tickets.draw, h.out,
    Framed.congr (w := w) (w' := w.draw.2) rfl rfl h.framed, h.replies, h.files, h.cells⟩

/-- Every crash state of a world of the claims shows old copies and loses no backing. -/
theorem JoinInv.crash (h : JoinInv home xs w0 w) : (joinPost n G home xs w0).crash w :=
  ⟨fun d hd => ⟨d, h.sub d hd, rfl⟩, fun _ _ hb d hd => hb d (h.sub d hd)⟩

/-- An error return in a world of the claims meets `joinPost`. -/
theorem JoinInv.err (h : JoinInv home xs w0 w) (e : RErr) :
    (joinPost n G home xs w0).ok (.Err e) w := by
  refine ⟨(h.crash (n := n) (G := G)).1, (h.crash (n := n) (G := G)).2, fun q hq => ?_, h.wf,
    h.cells⟩
  obtain ⟨x, hx, hq'⟩ := h.syncs q hq
  rw [hq']
  exact ⟨⟨x, hx, rfl⟩, h.out _ ⟨x, hx, rfl⟩⟩

/-- Two lists of the same length whose entries match pointwise have equal images. -/
theorem map_eq_of_getElem? {α β γ : Type} {f : α → γ} {g : β → γ} {as : List α} {bs : List β}
    (hlen : as.length = bs.length)
    (h : ∀ (i : Nat) (a : α) (b : β), as[i]? = some a → bs[i]? = some b → f a = g b) :
    as.map f = bs.map g := by
  apply List.ext_getElem?
  intro i
  rw [List.getElem?_map, List.getElem?_map]
  by_cases hi : i < as.length
  · rw [List.getElem?_eq_getElem hi, List.getElem?_eq_getElem (hlen ▸ hi)]
    simp only [Option.map_some, Option.some.injEq]
    exact h i _ _ (List.getElem?_eq_getElem hi) (List.getElem?_eq_getElem (hlen ▸ hi))
  · rw [List.getElem?_eq_none (by omega), List.getElem?_eq_none (by omega)]
    rfl

/-- An Ok return in a world of the claims, with the claim of every value, meets `joinPost`. -/
theorem JoinInv.ok (h : JoinInv home xs w0 w) (vs : List (U64 × Wr Storage))
    (hlen : vs.length = xs.length) (hv : ∀ i v, vs[i]? = some v → JoinOut G xs w0 i v w) :
    (joinPost n G home xs w0).ok (.Ok vs.toArray) w := by
  have hget : ∀ (i : Nat) (a b : U64 × Wr Storage), vs[i]? = some a → xs[i]? = some b →
      a.1 = b.1 ∧ a.2.blob = b.2.blob ∧
      PagedInv.handles a.2 = PagedInv.handles b.2 ∧
      CrashSafe (BlobBacked G.ps ⟨G.part, G.key b.1.toNat⟩ (PagedInv.sizeOf b.2)) w ∧
      (∀ q ∈ w.pending, q.req ≠ .sync b.2.blob.val.id) ∧
      ∀ c ∈ dropCells [b.2] w0, c < w0.cells.length → w.cells[c]? = w0.cells[c]? := by
    intro i a b ha hb
    obtain ⟨x, hx, h1, h2, h3, h4, h5, h6⟩ := hv i a ha
    rw [hx] at hb
    cases hb
    exact ⟨h1, h2, h3, h4, h5, h6⟩
  have hidx : ∀ x ∈ xs, ∃ (i : Nat) (a : U64 × Wr Storage), vs[i]? = some a ∧
      xs[i]? = some x := by
    intro x hx
    obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hx
    exact ⟨i, vs[i]'(hlen ▸ hi), List.getElem?_eq_getElem _, List.getElem?_eq_getElem hi⟩
  have hidle : w.pending = [] := by
    apply List.eq_nil_iff_forall_not_mem.mpr
    intro q hq
    obtain ⟨x, hx, hq'⟩ := h.syncs q hq
    obtain ⟨i, a, ha, hb⟩ := hidx x hx
    exact (hget i a x ha hb).2.2.2.2.1 q hq hq'
  refine ⟨(h.crash (n := n) (G := G)).1, (h.crash (n := n) (G := G)).2, ?_, ?_, ?_, ?_, ?_, ?_,
    ?_⟩
  · exact ⟨⟨h.same, h.replies⟩, (h.crash (n := n) (G := G)).1⟩
  · exact RestJ.empty ⟨hidle, h.fresh, h.wf.links⟩ h.wf
  · refine ⟨h.cells.1, fun c hc _ => ?_⟩
    by_cases hd : c ∈ dropCells (xs.map (·.2)) w0
    · obtain ⟨y, hy, hcy⟩ := List.mem_flatMap.mp hd
      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hy
      obtain ⟨i, a, ha, hb⟩ := hidx x hx
      exact (hget i a x ha hb).2.2.2.2.2 c (by simpa [dropCells] using hcy) hc
    · exact h.cells.2 c hc hd
  · refine map_eq_of_getElem? hlen ?_
    intro i a b ha hb
    exact (hget i a b ha hb).1
  · refine map_eq_of_getElem? hlen ?_
    intro i a b ha hb
    exact (hget i a b ha hb).2.1
  · intro x hx
    obtain ⟨i, a, ha, hb⟩ := hidx x hx
    exact (hget i a x ha hb).2.2.2.1
  · refine map_eq_of_getElem? hlen ?_
    intro i a b ha hb
    rw [(hget i a b ha hb).2.1, (hget i a b ha hb).2.2.1]

end claims

/-! ## The join from the claims -/

variable {n : Nat} {G : Geom} {home : Config Unit} {A : Type}

/--
The await of the generated `try_join_all` of the sync futures of `xs` meets `joinPost`, from
the claims of the sync futures. The claims on the world (`JoinInv`) and on a returned value
(`JoinOut`) are fixed here. The claim on a pending future (`PS`) and the steps of the other
futures that a future survives (`Rl`) are the parameters.

Premises: a world at rest whose blob partition is not the partition of the store, writers of
their blobs (`WrOf`), fewer than `2^64` of them, and the obligations of `wp_join_elems` at
these claims: `PS` and `JoinOut` survive `Rl` (`hps`, `hout`), every poll of a future from
`JoinInv` and `PS` meets `elemPollPost` (`hpoll`), every drop after an error of a pending
future (`hcancel`) or of a returned value (`hdropv`) meets `elemDropPost`, a draw is a step
of `Rl` of every future (`hrely`), and the sync future of entry `i` meets `PS i` in the
world of the call (`hstart`).
Outcomes: `joinPost`. Ok and Err as it says, panic never, crash with old copies and no backing
lost, divergence allowed (the await is a poll loop).
-/
theorem joinSyncs_of_claims
    {PS : Nat → Future (core.result.Result (U64 × Wr Storage) RErr) → World → Prop}
    {Rl : Nat → World → World → Prop} (xs : List (U64 × Wr Storage)) (w0 : World)
    (hr : Rest home w0) (hpart : G.part ≠ home.partition)
    (hw : ∀ x ∈ xs, ∃ D, WrOf G x.1.toNat x.2 D w0) (hlen : xs.length < 2 ^ 64)
    (hps : ∀ i f w w', PS i f w → Rl i w w' → PS i f w')
    (hout : ∀ i v w w', JoinOut G xs w0 i v w → Rl i w w' → JoinOut G xs w0 i v w')
    (hpoll : ∀ i f w, JoinInv home xs w0 w → PS i f w →
      wp (Future.poll f) (elemPollPost PS (JoinOut G xs w0) Rl (JoinInv home xs w0)
        (fun (_ : RErr) (_ : World) => True) False (joinPost n G home xs w0).crash i w) w)
    (hcancel : ∀ e i f w, JoinInv home xs w0 w → PS i f w →
      wp (M.cancel f) (elemDropPost Rl (JoinInv home xs w0)
        (fun (_ : RErr) (_ : World) => True) False (joinPost n G home xs w0).crash e i w) w)
    (hdropv : ∀ e i v w, JoinInv home xs w0 w → JoinOut G xs w0 i v w →
      wp (core.mem.drop_glue v) (elemDropPost Rl (JoinInv home xs w0)
        (fun (_ : RErr) (_ : World) => True) False (joinPost n G home xs w0).crash e i w) w)
    (hrely : ∀ w, JoinInv home xs w0 w → ∀ i, Rl i w w.draw.2)
    (hstart : ∀ i x, xs[i]? = some x → PS i (syncFut A x) w0) :
    wp (joinSyncs A xs) { joinPost n G home xs w0 with div := True } w0 := by
  unfold joinSyncs
  refine wp_join_elems (PS := PS) (OUT := JoinOut G xs w0) (Rl := Rl)
    (J := JoinInv home xs w0) (ERR := fun _ _ => True)
    (cr := (joinPost n G home xs w0).crash) hps hout hpoll
    (fun e i f w hJ _ hf => hcancel e i f w hJ hf) (fun e i v w hJ _ hv => hdropv e i v w hJ hv)
    (fun w hJ => ⟨hJ.draw, hrely w hJ⟩) (fun w hJ => hJ.crash) _ (by simpa using hlen)
    (JoinInv.start hr hpart hw) ?_ _ (fun _ h => h) trivial ?_ ?_
  · intro i f hf
    simp only [List.getElem?_map] at hf
    cases hx : xs[i]? with
    | none => rw [hx] at hf; cases hf
    | some x =>
      rw [hx] at hf
      cases hf
      exact hstart i x hx
  · intro vs w' hl hJ hv
    exact hJ.ok (n := n) vs (by simpa using hl) hv
  · intro e w' hJ _
    exact hJ.err (n := n) (G := G) e

end Commonware.Proofs.FixedJournal.R3Pub
