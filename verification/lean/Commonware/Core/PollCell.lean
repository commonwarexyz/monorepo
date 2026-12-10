import Commonware.Core.Cells
import Commonware.Core.PollLaws

/-!
# Cell encodings for recorded poll paths

Every effect and response in `Prog.Answer` is first order. Encoding `Prog.Answer` into `Val`
lets a shared cell store the recorded path of a suspended `Future R`, so `futures::future::Shared`
can drive any `Future R` through `World.cells` without changing `World` or `Val`.
-/

namespace Commonware

open Commonware.Runtime

/-! ## Cell encodings for first-order runtime and effect types -/

instance : Cell Char where
  enc c := .int c.toNat
  dec
    | .int (.ofNat n) => if h : n.isValidChar then some (Char.ofNatAux n h) else none
    | _ => none
  dec_enc c := by
    have hv : c.toNat.isValidChar := c.valid
    simp only [hv, ↓reduceDIte, Option.some.injEq]
    cases c with
    | mk v hv' =>
      simp only [Char.ofNatAux, Char.toNat]
      congr 1

instance : Cell String where
  enc s := Cell.enc s.toList
  dec v := (Cell.dec (T := List Char) v).map String.ofList
  dec_enc s := by simp

instance : Cell CellUpd where
  enc
    | .put v => Val.ctor 0 [Cell.enc v]
    | .cas old new => Val.ctor 1 [Cell.enc old, Cell.enc new]
    | .add d s b => Val.ctor 2 [Cell.enc d, Cell.enc s, Cell.enc b]
    | .casFst old new => Val.ctor 3 [Cell.enc old, Cell.enc new]
  dec v :=
    match v.unctor with
    | some (0, [a]) => do pure (.put (← Cell.dec a))
    | some (1, [a, b]) => do pure (.cas (← Cell.dec a) (← Cell.dec b))
    | some (2, [a, b, c]) => do pure (.add (← Cell.dec a) (← Cell.dec b) (← Cell.dec c))
    | some (3, [a, b]) => do pure (.casFst (← Cell.dec a) (← Cell.dec b))
    | _ => none
  dec_enc := by cell_dec_enc

instance : Cell CellOp where
  enc
    | .new v => Val.ctor 0 [Cell.enc v]
    | .get id => Val.ctor 1 [Cell.enc id]
    | .upd id u => Val.ctor 2 [Cell.enc id, Cell.enc u]
    | .lock id => Val.ctor 3 [Cell.enc id]
    | .tryLock id => Val.ctor 4 [Cell.enc id]
    | .unlock id v => Val.ctor 5 [Cell.enc id, Cell.enc v]
    | .rlock id => Val.ctor 6 [Cell.enc id]
    | .tryRlock id => Val.ctor 7 [Cell.enc id]
    | .runlock id => Val.ctor 8 [Cell.enc id]
    | .downgrade id v => Val.ctor 9 [Cell.enc id, Cell.enc v]
  dec v :=
    match v.unctor with
    | some (0, [a]) => do pure (.new (← Cell.dec a))
    | some (1, [a]) => do pure (.get (← Cell.dec a))
    | some (2, [a, b]) => do pure (.upd (← Cell.dec a) (← Cell.dec b))
    | some (3, [a]) => do pure (.lock (← Cell.dec a))
    | some (4, [a]) => do pure (.tryLock (← Cell.dec a))
    | some (5, [a, b]) => do pure (.unlock (← Cell.dec a) (← Cell.dec b))
    | some (6, [a]) => do pure (.rlock (← Cell.dec a))
    | some (7, [a]) => do pure (.tryRlock (← Cell.dec a))
    | some (8, [a]) => do pure (.runlock (← Cell.dec a))
    | some (9, [a, b]) => do pure (.downgrade (← Cell.dec a) (← Cell.dec b))
    | _ => none
  dec_enc := by cell_dec_enc

instance : Cell Runtime.Error where
  enc
    | .injected c => Val.ctor 0 [Cell.enc c]
    | .partitionNameInvalid => Val.ctor 1 []
    | .partitionMissing => Val.ctor 2 []
    | .blobMissing => Val.ctor 3 []
    | .blobInsufficientLength => Val.ctor 4 []
    | .offsetOverflow => Val.ctor 5 []
    | .blobVersionMismatch => Val.ctor 6 []
    | .blobAlreadyOpen => Val.ctor 7 []
    | .invalidHandle => Val.ctor 8 []
  dec v :=
    match v.unctor with
    | some (0, [a]) => do pure (.injected (← Cell.dec a))
    | some (1, []) => some .partitionNameInvalid
    | some (2, []) => some .partitionMissing
    | some (3, []) => some .blobMissing
    | some (4, []) => some .blobInsufficientLength
    | some (5, []) => some .offsetOverflow
    | some (6, []) => some .blobVersionMismatch
    | some (7, []) => some .blobAlreadyOpen
    | some (8, []) => some .invalidHandle
    | _ => none
  dec_enc := by cell_dec_enc

instance : Cell Runtime.Blob where
  enc b := Cell.enc b.id
  dec v := (Cell.dec v).map Runtime.Blob.mk
  dec_enc b := by simp

instance : Cell Runtime.Request where
  enc
    | .open p n vlo vhi => Val.ctor 0 [Cell.enc p, Cell.enc n, Cell.enc vlo, Cell.enc vhi]
    | .remove p n => Val.ctor 1 [Cell.enc p, Cell.enc n]
    | .scan p => Val.ctor 2 [Cell.enc p]
    | .read id off len => Val.ctor 3 [Cell.enc id, Cell.enc off, Cell.enc len]
    | .write id off bs s => Val.ctor 4 [Cell.enc id, Cell.enc off, Cell.enc bs, Cell.enc s]
    | .resize id len => Val.ctor 5 [Cell.enc id, Cell.enc len]
    | .sync id => Val.ctor 6 [Cell.enc id]
    | .close id => Val.ctor 7 [Cell.enc id]
  dec v :=
    match v.unctor with
    | some (0, [a, b, c, d]) => do
        pure (.open (← Cell.dec a) (← Cell.dec b) (← Cell.dec c) (← Cell.dec d))
    | some (1, [a, b]) => do pure (.remove (← Cell.dec a) (← Cell.dec b))
    | some (2, [a]) => do pure (.scan (← Cell.dec a))
    | some (3, [a, b, c]) => do pure (.read (← Cell.dec a) (← Cell.dec b) (← Cell.dec c))
    | some (4, [a, b, c, d]) => do
        pure (.write (← Cell.dec a) (← Cell.dec b) (← Cell.dec c) (← Cell.dec d))
    | some (5, [a, b]) => do pure (.resize (← Cell.dec a) (← Cell.dec b))
    | some (6, [a]) => do pure (.sync (← Cell.dec a))
    | some (7, [a]) => do pure (.close (← Cell.dec a))
    | _ => none
  dec_enc := by cell_dec_enc

instance : Cell Runtime.Reply where
  enc
    | .unit r => Val.ctor 0 [Cell.enc r]
    | .bytes r => Val.ctor 1 [Cell.enc r]
    | .opened r => Val.ctor 2 [Cell.enc r]
    | .names r => Val.ctor 3 [Cell.enc r]
  dec v :=
    match v.unctor with
    | some (0, [a]) => do pure (.unit (← Cell.dec a))
    | some (1, [a]) => do pure (.bytes (← Cell.dec a))
    | some (2, [a]) => do pure (.opened (← Cell.dec a))
    | some (3, [a]) => do pure (.names (← Cell.dec a))
    | _ => none
  dec_enc := by cell_dec_enc

instance : Cell Event where
  enc
    | .issued t r => Val.ctor 0 [Cell.enc t, Cell.enc r]
    | .done t r ok => Val.ctor 1 [Cell.enc t, Cell.enc r, Cell.enc ok]
    | .note tag args => Val.ctor 2 [Cell.enc tag, Cell.enc args]
    | .tls key v => Val.ctor 3 [Cell.enc key, v]
  dec v :=
    match v.unctor with
    | some (0, [a, b]) => do pure (.issued (← Cell.dec a) (← Cell.dec b))
    | some (1, [a, b, c]) => do pure (.done (← Cell.dec a) (← Cell.dec b) (← Cell.dec c))
    | some (2, [a, b]) => do pure (.note (← Cell.dec a) (← Cell.dec b))
    | some (3, [a, b]) => do pure (.tls (← Cell.dec a) b)
    | _ => none
  dec_enc := by cell_dec_enc

private def encCellResp : (c : CellOp) → c.Resp → Val
  | .new _, r => Cell.enc r
  | .get _, r | .upd .., r | .lock _, r | .rlock _, r => Cell.enc r
  | .tryLock _, r | .tryRlock _, r => Cell.enc r
  | .unlock .., r | .runlock _, r | .downgrade .., r => Cell.enc r

private def decCellResp : (c : CellOp) → Val → Option c.Resp
  | .new _, v => Cell.dec v
  | .get _, v | .upd .., v | .lock _, v | .rlock _, v => Cell.dec v
  | .tryLock _, v | .tryRlock _, v => Cell.dec v
  | .unlock .., v | .runlock _, v | .downgrade .., v => Cell.dec v

private theorem decCellResp_encCellResp (c : CellOp) (r : c.Resp) :
    decCellResp c (encCellResp c r) = some r := by
  cases c <;> simp [encCellResp, decCellResp]

instance : Cell Weak.Ord where
  enc
    | .rlx => Val.ctor 0 []
    | .acq => Val.ctor 1 []
    | .rel => Val.ctor 2 []
    | .acqRel => Val.ctor 3 []
    | .sc => Val.ctor 4 []
  dec v :=
    match v.unctor with
    | some (0, []) => some .rlx
    | some (1, []) => some .acq
    | some (2, []) => some .rel
    | some (3, []) => some .acqRel
    | some (4, []) => some .sc
    | _ => none
  dec_enc := by cell_dec_enc

instance : Cell WeakAccess where
  enc
    | .load x o => Val.ctor 0 [Cell.enc x, Cell.enc o]
    | .store x v o => Val.ctor 1 [Cell.enc x, Cell.enc v, Cell.enc o]
    | .rmw x u o => Val.ctor 2 [Cell.enc x, Cell.enc u, Cell.enc o]
    | .cas x a b s f => Val.ctor 3 [Cell.enc x, Cell.enc a, Cell.enc b, Cell.enc s, Cell.enc f]
    | .fence o => Val.ctor 4 [Cell.enc o]
    | .create v sc => Val.ctor 5 [Cell.enc v, Cell.enc sc]
    | .naRead x => Val.ctor 6 [Cell.enc x]
    | .naWrite x v => Val.ctor 7 [Cell.enc x, Cell.enc v]
  dec v :=
    match v.unctor with
    | some (0, [x, o]) => do pure (.load (← Cell.dec x) (← Cell.dec o))
    | some (1, [x, v, o]) => do pure (.store (← Cell.dec x) (← Cell.dec v) (← Cell.dec o))
    | some (2, [x, u, o]) => do pure (.rmw (← Cell.dec x) (← Cell.dec u) (← Cell.dec o))
    | some (3, [x, a, b, s, f]) => do
        pure (.cas (← Cell.dec x) (← Cell.dec a) (← Cell.dec b) (← Cell.dec s) (← Cell.dec f))
    | some (4, [o]) => do pure (.fence (← Cell.dec o))
    | some (5, [v, sc]) => do pure (.create (← Cell.dec v) (← Cell.dec sc))
    | some (6, [x]) => do pure (.naRead (← Cell.dec x))
    | some (7, [x, v]) => do pure (.naWrite (← Cell.dec x) (← Cell.dec v))
    | _ => none
  dec_enc := by cell_dec_enc

instance : Cell WeakOp where
  enc
    | .fork => Val.ctor 0 []
    | .join l r => Val.ctor 1 [Cell.enc l, Cell.enc r]
    | .access a k => Val.ctor 2 [Cell.enc a, Cell.enc k]
  dec v :=
    match v.unctor with
    | some (0, []) => some .fork
    | some (1, [l, r]) => do pure (.join (← Cell.dec l) (← Cell.dec r))
    | some (2, [a, k]) => do pure (.access (← Cell.dec a) (← Cell.dec k))
    | _ => none
  dec_enc := by cell_dec_enc

private def encWeakResp : (o : WeakOp) → o.Resp → Val
  | .fork, r => Cell.enc r
  | .join .., r => Cell.enc r
  | .access .., r => Cell.enc r

private def decWeakResp : (o : WeakOp) → Val → Option o.Resp
  | .fork, v => Cell.dec v
  | .join .., v => Cell.dec v
  | .access .., v => Cell.dec v

private theorem decWeakResp_encWeakResp (o : WeakOp) (r : o.Resp) :
    decWeakResp o (encWeakResp o r) = some r := by
  cases o <;> simp [encWeakResp, decWeakResp]

instance : Cell Prog.Answer where
  enc
    | ⟨.draw, r⟩ => Val.ctor 0 [Cell.enc r]
    | ⟨.emit ev, _⟩ => Val.ctor 1 [Cell.enc ev]
    | ⟨.issue q, r⟩ => Val.ctor 2 [Cell.enc q, Cell.enc r]
    | ⟨.wait t, r⟩ => Val.ctor 3 [Cell.enc t, Cell.enc r]
    | ⟨.poll t, r⟩ => Val.ctor 4 [Cell.enc t, Cell.enc r]
    | ⟨.cell c, r⟩ => Val.ctor 5 [Cell.enc c, encCellResp c r]
    | ⟨.yield, _⟩ => Val.ctor 6 []
    | ⟨.weak p o, r⟩ => Val.ctor 7 [Cell.enc p, Cell.enc o, encWeakResp o r]
    | ⟨.task .sleep, _⟩ => Val.ctor 8 []
    | ⟨.task .panicking, r⟩ => Val.ctor 9 [Cell.enc r]
    | ⟨.tls k p, r⟩ => Val.ctor 10 [Cell.enc k, Cell.enc p, Cell.enc r]
  dec v :=
    match v.unctor with
    | some (0, [a]) => do pure ⟨.draw, ← Cell.dec a⟩
    | some (1, [a]) => do pure ⟨.emit (← Cell.dec a), ()⟩
    | some (2, [a, b]) => do pure ⟨.issue (← Cell.dec a), ← Cell.dec b⟩
    | some (3, [a, b]) => do pure ⟨.wait (← Cell.dec a), ← Cell.dec b⟩
    | some (4, [a, b]) => do pure ⟨.poll (← Cell.dec a), ← Cell.dec b⟩
    | some (5, [a, b]) => do
        let c ← Cell.dec (T := CellOp) a
        let r ← decCellResp c b
        pure ⟨.cell c, r⟩
    | some (6, []) => some ⟨.yield, ()⟩
    | some (7, [a, b, c]) => do
        let p ← Cell.dec (T := List Bool) a
        let o ← Cell.dec (T := WeakOp) b
        let r ← decWeakResp o c
        pure ⟨.weak p o, r⟩
    | some (8, []) => some ⟨.task .sleep, ()⟩
    | some (9, [a]) => do pure ⟨.task .panicking, ← Cell.dec a⟩
    | some (10, [a, b, c]) => do
        pure ⟨.tls (← Cell.dec (T := String) a) (← Cell.dec (T := Option Val) b),
          ← Cell.dec (T := Option Val) c⟩
    | _ => none
  dec_enc x := by
    rcases x with ⟨e, r⟩
    cases e with
    | task o =>
      cases o <;> simp [Val.unctor_ctor]
    | _ => simp [Val.unctor_ctor, decCellResp_encCellResp, decWeakResp_encWeakResp]

/-! ## Semantics of `M.pollOnceWithPath` -/

/-- One poll returning the option result and recorded path directly. -/
theorem M.run_pollOnceWithPath {α : Type} (m : M α) (n : Nat) (w : World) :
    (M.pollOnceWithPath m).run n w = match (m.tree n).pollTree w with
      | .ok x w' => .ok (x.1, (m.tree n).pollPath w) w'
      | .panic => .panic
      | .ub => .ub
      | .crash w' => .crash w'
      | .div => .div := by
  show (Prog.pollGo (m.tree n) []).run w = _
  rw [Prog.run_pollGo]
  cases (m.tree n).pollTree w <;> simp

theorem M.result_pollOnceWithPath {α : Type} (m : M α) (n : Nat) (w : World)
    (h : (m.tree n).pollTree w ≠ .div) :
    (M.pollOnceWithPath m).result w = match (m.tree n).pollTree w with
      | .ok x w' => .ok (x.1, (m.tree n).pollPath w) w'
      | .panic => .panic
      | .ub => .ub
      | .crash w' => .crash w'
      | .div => .div := by
  rw [← M.run_pollOnceWithPath]
  apply M.result_eq_run
  rw [M.run_pollOnceWithPath]
  cases hp : (m.tree n).pollTree w <;> simp_all

end Commonware
