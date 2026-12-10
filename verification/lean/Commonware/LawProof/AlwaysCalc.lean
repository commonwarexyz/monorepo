import Commonware.LawProof.WithinLaws
import Commonware.LawProof.VocabLaws

/-!
# Every visited world of a buffer call

`X_always` of `Std/BufferLawsAlways.lean` says that every world the run of a call passes
through differs from its start only as `Stays fp` allows, for `fp` the footprint of the handles
it takes. `Stays` has two parts. Within `BufEff` gives the first in every world: a cell
operation or a draw changes no disk, request, reply, ticket, tape or trace, only grows the oracle
position, and never removes a cell. The second part, the cells of the start that changed, needs
the cells each effect writes. `BufIn fp` is the footprint whose cell operations write only cells
of `fp`:

```text
 effect                                   BufIn fp
 draw, cell new, cell get                 always
 cell upd/lock/unlock/... of cell c       c ∈ fp
 issue, wait, poll, emit, yield, weak,    never
 task

 m.Within (BufIn fp),  Stays fp w0 w1
 -----------------------------------------   always_stays_of_within
 m.Always (Stays fp w0) w1
```

So `X_always` is the walk of `WithinCalc.lean` with `BufIn fp` in place of `BufEff`: the leaf of
a cell write asks `c ∈ fp`. A walk with `fp = []` shows a call that writes no cell
(`always_stays_read`): every visited world is `Stays fp w` for every `fp`.

The walk is static: a write whose cell is computed by an earlier call is only seen through an
equation that names the cell (`add_bind`), and a write whose cell is read from memory needs
the world, through `always_bind_of_wp` (`Runtime/Visited.lean`).
-/

namespace Commonware.LawProof

open Commonware

/-- The cell that a cell operation can change: none for `new` and `get`. -/
def cellTarget : CellOp → Option Nat
  | .new _ | .get _ => none
  | .upd id _ | .lock id | .tryLock id | .unlock id _ | .rlock id | .tryRlock id | .runlock id
  | .downgrade id _ => some id

/-- A buffer effect that changes no cell outside `fp`. -/
def BufIn (fp : List Nat) : Eff → Prop
  | .cell op => ∀ c, cellTarget op = some c → c ∈ fp
  | .draw => True
  | _ => False

theorem bufIn_bufEff {fp : List Nat} {e : Eff} (h : BufIn fp e) : BufEff e := by
  cases e <;> first | trivial | exact h.elim

/-- A cell operation changes only its target and never removes a cell. -/
theorem step_frame {op : CellOp} {cs cs' : List CellSlot} {r : op.Resp}
    (h : op.step cs = some (r, cs')) :
    cs.length ≤ cs'.length ∧
      ∀ c, cellTarget op ≠ some c → c < cs.length → cs'[c]? = cs[c]? := by
  cases op <;> simp only [CellOp.step, cellTarget] at h ⊢ <;> (repeat' split at h) <;>
    simp only [Option.some.injEq, Prod.mk.injEq, reduceCtorEq] at h <;>
    (obtain ⟨-, rfl⟩ := h) <;>
    first
    | exact ⟨Nat.le_refl _, fun _ _ _ => rfl⟩
    | exact ⟨by simp, fun c hc _ => List.getElem?_set_ne (fun he => hc (congrArg some he))⟩
    | exact ⟨by simp, fun c _ hc => List.getElem?_append_left hc⟩

/-- `Stays fp w0` is kept by every effect of `BufIn fp`. -/
theorem stable_bufIn (fp : List Nat) (w0 : World) : World.Stable (BufIn fp) (Stays fp w0) := by
  constructor
  · intro e he w r w' hw hx
    obtain ⟨h1, h2, h3, h4, h5, h6, hw1, hw2, h7, h8, h9⟩ := hw
    cases e with
    | cell op =>
      obtain ⟨cs, hs, rfl⟩ := World.exec_cell_next hx
      obtain ⟨hl, hc⟩ := step_frame hs
      refine ⟨h1, h2, h3, h4, h5, h6, hw1, hw2, h7, Nat.le_trans h8 hl, fun c hc0 hcf => ?_⟩
      rw [← h9 c hc0 hcf]
      exact hc c (fun ht => hcf (he c ht)) (Nat.lt_of_lt_of_le hc0 h8)
    | draw =>
      simp only [World.exec, Exec.next.injEq] at hx
      obtain ⟨-, rfl⟩ := hx
      exact ⟨h1, h2, h3, h4, h5, h6, hw1, hw2, Nat.le_succ_of_le h7, h8, h9⟩
    | _ => exact he.elim
  · intro e he w w' _ hx
    cases e with
    | cell op => exact absurd hx (World.exec_cell_ne_crash op w w')
    | draw => exact nomatch hx
    | _ => exact he.elim

/-- Code that writes only cells of `fp`, started in a world that `Stays fp` of `w0`, passes
only through such worlds. -/
theorem always_stays_of_within {α : Type} {m : M α} {fp : List Nat} {w0 w1 : World}
    (hm : m.Within (BufIn fp)) (h1 : Stays fp w0 w1) : m.Always (Stays fp w0) w1 :=
  hm.always (stable_bufIn fp w0) h1

/-- Code that writes no cell passes only through worlds that `Stays fp` of its start, for every
`fp`. -/
theorem always_stays_read {α : Type} {m : M α} (hm : m.Within (BufIn [])) (fp : List Nat)
    (w : World) : m.Always (Stays fp w) w :=
  (always_stays_of_within hm (stays_refl [] w)).mono fun _ h => h.mono fun _ h' => nomatch h'

/-- A run that does not panic passes only through the worlds of the program itself: what
replaces its panics never runs. -/
theorem Prog.visits_of_onPanic {α : Type} {p h : Prog α} {w w' : World}
    (hp : p.run w ≠ .panic) (hv : (p.onPanic h).Visits w w') : p.Visits w w' := by
  induction p generalizing w with
  | panic => exact absurd rfl hp
  | op e k ih =>
    simp only [Prog.onPanic] at hv
    cases hv with
    | here => exact .here _ _
    | next hx hv' =>
      simp only [Prog.run_op, hx] at hp
      exact .next hx (ih _ hp hv')
    | crash hx => exact .crash hx
  | mark m p ih =>
    simp only [Prog.onPanic] at hv
    cases hv with
    | here => exact .here _ _
    | mark hv' => exact .mark (ih hp hv')
  | _ => exact hv

/-- A call that does not panic at `w` passes only through its own worlds: the cleanups of its
unwind edge never run. The `Always` counterpart of `M.wp_unwinding_of_noPanic`. -/
theorem always_unwinding {α : Type} {cs : List (M Unit)} {m : M α} {V : World → Prop}
    {w : World} (hp : m.result w ≠ .panic) (h : m.Always V w) :
    (M.unwinding cs m).Always V w := by
  intro w' ⟨n, hv⟩
  have hn : m.run n w ≠ .panic := fun e =>
    hp ((M.result_eq_run m w n (by rw [e]; exact fun h => nomatch h)).trans e)
  rw [M.tree_unwinding] at hv
  exact h w' ⟨n, Prog.visits_of_onPanic hn hv⟩

/-- `always_unwinding` with the absence of a panic read off a `wp` fact whose post allows none. -/
theorem always_unwinding_of_wp {α : Type} {cs : List (M Unit)} {m : M α} {V : World → Prop}
    {w : World} {Q : Post α} (hQ : ¬ Q.panic) (hw : wp m Q w) (h : m.Always V w) :
    (M.unwinding cs m).Always V w :=
  always_unwinding (fun e => hQ (by unfold wp at hw; rw [e] at hw; exact hw)) h

/-- A larger footprint allows more writes. -/
theorem bufIn_mono {fp fp' : List Nat} (h : ∀ c ∈ fp, c ∈ fp') {e : Eff} (he : BufIn fp e) :
    BufIn fp' e := by
  cases e with
  | cell op => exact fun c hc => h c (he c hc)
  | draw => trivial
  | _ => exact he.elim

theorem within_cell_in {fp : List Nat} (op : CellOp)
    (h : ∀ c, cellTarget op = some c → c ∈ fp) : (M.cell op).Within (BufIn fp) :=
  M.within_cell h

theorem within_draw_in {fp : List Nat} : M.draw.Within (BufIn fp) := M.within_draw trivial

macro_rules
  | `(tactic| within_leaf) => `(tactic| exact within_cell_in _ (by simp [cellTarget]))
macro_rules | `(tactic| within_leaf) => `(tactic| exact within_draw_in)

/-! ## Values that flow through a bind

The walk takes `m >>= f` as `m`, then `f a` for every `a`. A bind of `pure v` and a pointer
offset keep the value: `f` gets `v`, and the offset pointer in the same allocation. So a write
through the offset pointer is seen as a write of that allocation's cell.
-/

theorem within_pure_bind {A : Eff → Prop} {α β : Type} {a : α} {f : α → M β}
    (h : (f a).Within A) : (pure a >>= f).Within A := by
  rw [pure_bind]; exact h

/-- `p.add(n)` returns the pointer at offset `o + n` of the same allocation, or does not return. -/
theorem add_bind_into {β : Type} (a bs s o n : Nat) (f : Raw.Ptr → M β) :
    Raw.add (.into a bs s o) n >>= f =
      Raw.add (.into a bs s o) n >>= fun _ => f (.into a bs s (o + n)) := by
  unfold Raw.add
  split
  · next h => subst h; rfl
  · show (Raw.load a >>= fun x => if x.live && o + n ≤ s then pure _ else M.ub) >>= f = _
    rw [bind_assoc, bind_assoc]
    congr 1; funext x
    split <;> rfl

/-- `p.add(n)` on a pointer without allocation returns it or does not return. -/
theorem add_bind_addr {β : Type} (d n : Nat) (f : Raw.Ptr → M β) :
    Raw.add (.addr d) n >>= f = Raw.add (.addr d) n >>= fun _ => f (.addr d) := by
  unfold Raw.add
  split
  · next h => subst h; rfl
  · rfl

theorem within_add_bind_into {A : Eff → Prop} {β : Type} {a bs s o n : Nat}
    {f : Raw.Ptr → M β} (hadd : (Raw.add (.into a bs s o) n).Within A)
    (hf : (f (.into a bs s (o + n))).Within A) : (Raw.add (.into a bs s o) n >>= f).Within A := by
  rw [add_bind_into]; exact hadd.bind fun _ => hf

theorem within_add_bind_addr {A : Eff → Prop} {β : Type} {d n : Nat} {f : Raw.Ptr → M β}
    (hadd : (Raw.add (.addr d) n).Within A) (hf : (f (.addr d)).Within A) :
    (Raw.add (.addr d) n >>= f).Within A := by
  rw [add_bind_addr]; exact hadd.bind fun _ => hf

macro_rules | `(tactic| within_leaf) => `(tactic| apply within_pure_bind)
macro_rules | `(tactic| within_leaf) => `(tactic| apply within_add_bind_into)
macro_rules | `(tactic| within_leaf) => `(tactic| apply within_add_bind_addr)

end Commonware.LawProof
