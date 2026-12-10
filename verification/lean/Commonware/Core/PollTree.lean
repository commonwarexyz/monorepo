import Commonware.Core.Conc
import Commonware.Core.Run

/-!
# The direct semantics of one poll

`Prog.pollGo` turns a tree into the tree of one poll of it, which records the answers it
received. This file says what that poll does on a world, without the record.

```text
 p:               issue r ---- wait t ---- wait u ---- ret a
 pollTree p w:    issue r ---- poll t = some x ---- poll u = none        stop here
                  = ok (none, rest) w'   with   rest = wait u ---- ret a
 pollPath p w:    [issue r -> ticket, wait t -> x]                 the answers received
```

A `lock` or `rlock` of a cell is the other point where a poll can stop: after one scheduling
draw that is not 0, or when the operation that never blocks answers busy. The remaining tree
then starts at that `lock` or `rlock`. A `yield` or a `sleep` stops a poll as well. The poll
records it, and the remaining tree is what follows it behind a `here` mark. The scope marks a
poll passes stay in front of the remaining tree, so a drop of it knows what is owed
(`M.cancel`).

A poll that reaches `ub` is `ub`. One that reaches `abort` is a crash at the current world,
as in `Prog.run`.

- `Prog.pollTree p w`: the outcome of one poll of `p` on `w` with the remaining tree.
- `Prog.pollPath p w`: the answers that poll received.
- `Prog.run_pollGo`: the interpreter run of `pollGo p path` has the outcome of `pollTree p w`
  and returns the record `path ++ pollPath p w`.
- `Prog.follow_pollPath`, the residue lemma: following `pollPath p w` on `p` gives exactly the
  remaining tree of `pollTree p w`.
- `Prog.pollTree_bind`, `Prog.pollPath_bind`: a poll of a sequence.
-/

namespace Commonware

namespace Prog

variable {α β : Type}

/-! ## Following recorded answers -/

@[simp] theorem dropHeres_ret (a : α) : (Prog.ret a).dropHeres = .ret a := rfl
@[simp] theorem dropHeres_panic : (Prog.panic : Prog α).dropHeres = .panic := rfl
@[simp] theorem dropHeres_ub : (Prog.ub : Prog α).dropHeres = .ub := rfl
@[simp] theorem dropHeres_abort : (Prog.abort : Prog α).dropHeres = .abort := rfl
@[simp] theorem dropHeres_div : (Prog.div : Prog α).dropHeres = .div := rfl
@[simp] theorem dropHeres_op (e : Eff) (k : e.Resp → Prog α) : (Prog.op e k).dropHeres = .op e k :=
  rfl
@[simp] theorem dropHeres_here (p : Prog α) : (Prog.mark .here p).dropHeres = p.dropHeres := rfl
@[simp] theorem dropHeres_push (c : Cleanup) (p : Prog α) :
    (Prog.mark (.push c) p).dropHeres = .mark (.push c) p.dropHeres := rfl
@[simp] theorem dropHeres_pop (p : Prog α) :
    (Prog.mark .pop p).dropHeres = .mark .pop p.dropHeres := rfl
@[simp] theorem dropHeres_unwind (p : Prog α) :
    (Prog.mark .unwind p).dropHeres = .mark .unwind p.dropHeres := rfl

@[simp] theorem follow_nil (p : Prog α) : follow p [] = p.dropHeres := by
  cases p <;> rfl

@[simp] theorem follow_div (path : List Answer) : follow (.div : Prog α) path = .div := by
  cases path <;> rfl

/-- Following the answer of the head effect continues with its continuation. -/
theorem follow_cons_op (e : Eff) (k : e.Resp → Prog α) (r : e.Resp) (rest : List Answer)
    (he : e ≠ .yield) (hs : e ≠ .task .sleep) :
    follow (.op e k) (⟨e, r⟩ :: rest) = follow (k r) rest := by
  simp [follow, Eff.isStop_iff, he, hs]

/-- After a last `yield` the rest stands before what follows it. -/
@[simp] theorem follow_yield_last (k : Unit → Prog α) :
    follow (.op .yield k) [⟨.yield, ()⟩] = .mark .here (k ()) := by
  simp [follow, Eff.isStop_iff]

/-- A `yield` with more answers after it is passed. -/
theorem follow_yield_cons (k : Unit → Prog α) (a : Answer) (rest : List Answer) :
    follow (.op .yield k) (⟨.yield, ()⟩ :: a :: rest) = follow (k ()) (a :: rest) := by
  simp [follow]

/-- After a last `sleep` the rest stands before what follows it. -/
@[simp] theorem follow_sleep_last (k : Unit → Prog α) :
    follow (.op (.task .sleep) k) [⟨.task .sleep, ()⟩] = .mark .here (k ()) := by
  simp [follow, Eff.isStop_iff]

/-- A `sleep` with more answers after it is passed. -/
theorem follow_sleep_cons (k : Unit → Prog α) (a : Answer) (rest : List Answer) :
    follow (.op (.task .sleep) k) (⟨.task .sleep, ()⟩ :: a :: rest) =
      follow (k ()) (a :: rest) := by
  simp [follow]

/-- A `here` is passed by every record. -/
@[simp] theorem follow_here (p : Prog α) (path : List Answer) :
    follow (.mark .here p) path = follow p path := by
  cases path <;> simp [follow]

/-- A `push` or a `pop` stays in front of the rest. -/
@[simp] theorem follow_push (c : Cleanup) (p : Prog α) (path : List Answer) :
    follow (.mark (.push c) p) path = .mark (.push c) (follow p path) := by
  cases path <;> simp [follow]

@[simp] theorem follow_pop (p : Prog α) (path : List Answer) :
    follow (.mark .pop p) path = .mark .pop (follow p path) := by
  cases path <;> simp [follow]

/-- The start of an unwind stays in front of the rest. -/
@[simp] theorem follow_unwind (p : Prog α) (path : List Answer) :
    follow (.mark .unwind p) path = .mark .unwind (follow p path) := by
  cases path <;> simp [follow]

/-- A record that answers something passes the `here` marks at the root. -/
theorem follow_dropHeres (p : Prog α) {path : List Answer} (h : path ≠ []) :
    follow p.dropHeres path = follow p path := by
  induction p with
  | mark m q ih =>
    cases m with
    | here => simp only [dropHeres_here, follow_here, ih]
    | push c => simp only [dropHeres_push, follow_push, ih]
    | pop => simp only [dropHeres_pop, follow_pop, ih]
    | unwind => simp only [dropHeres_unwind, follow_unwind, ih]
  | _ => rfl

/-- Following two records in a row is following their concatenation, when the second answers. -/
theorem follow_append (p : Prog α) (path : List Answer) {rest : List Answer} (h : rest ≠ []) :
    follow p (path ++ rest) = follow (follow p path) rest := by
  induction path generalizing p with
  | nil => simp [follow_dropHeres p h]
  | cons a path ih =>
    obtain ⟨e', r⟩ := a
    induction p with
    | op e k =>
      simp only [List.cons_append, follow]
      split
      · rename_i he
        subst he
        by_cases hy : e' = .yield ∨ e' = .task .sleep
        · cases path with
          | nil => simp [hy, h, follow_dropHeres _ h]
          | cons b path => simpa using ih (k r)
        · simpa [hy] using ih (k r)
      · simp
    | mark m q ihq =>
      cases m with
      | here => simpa only [follow_here] using ihq
      | push c => simp only [follow_push]; rw [ihq]
      | pop => simp only [follow_pop]; rw [ihq]
      | unwind => simp only [follow_unwind]; rw [ihq]
    | _ => simp [follow]

/-- A record that ends where the first part returns `a`, then a record of the second part. -/
theorem follow_bind_ret {p : Prog α} {path : List Answer} {a : α} (h : follow p path = .ret a)
    (f : α → Prog β) (rest : List Answer) :
    follow (p.bind f) (path ++ rest) = follow (f a) rest := by
  induction p generalizing path with
  | ret b =>
    cases path with
    | nil =>
      simp only [follow_nil, dropHeres_ret, Prog.ret.injEq] at h
      subst h; rfl
    | cons x path => obtain ⟨e', r⟩ := x; simp [follow] at h
  | op e k ih =>
    cases path with
    | nil => simp at h
    | cons x path =>
      obtain ⟨e', r⟩ := x
      simp only [follow] at h
      split at h
      · rename_i he
        subst he
        split at h
        · exact absurd h (by simp)
        · rename_i hy
          simp only [bind_op, List.cons_append, follow, ↓reduceDIte]
          rw [if_neg]
          · exact ih r h
          · intro ⟨hy', hn⟩
            exact hy ⟨hy', (List.append_eq_nil_iff.mp hn).1⟩
      · simp at h
  | mark m q ih =>
    cases m with
    | here =>
      simp only [follow_here] at h
      simp only [bind_mark, follow_here]
      exact ih h
    | push c => simp at h
    | pop => simp at h
    | unwind => simp at h
  | _ =>
    cases path with
    | nil => simp at h
    | cons x path => obtain ⟨e', r⟩ := x; simp [follow] at h

/-! ## The direct semantics of one poll -/

/-- The outcome of a poll whose remaining tree stays behind the mark `m`. -/
def markRest (m : Mark) : Outcome (Option α × Prog α) → Outcome (Option α × Prog α)
  | .ok x w => .ok (x.1, .mark m x.2) w
  | o => o

theorem markRest_ub {m : Mark} {o : Outcome (Option α × Prog α)} (h : markRest m o = .ub) :
    o = .ub := by
  cases o <;> simp_all [markRest]

theorem markRest_ok {m : Mark} {o : Outcome (Option α × Prog α)} {x : Option α × Prog α}
    {w' : World} (h : markRest m o = .ok x w') : ∃ y, o = .ok y w' ∧ x = (y.1, .mark m y.2) := by
  cases o with
  | ok y w =>
    simp only [markRest, Outcome.ok.injEq] at h
    exact ⟨y, by rw [h.2], h.1.symm⟩
  | _ => simp [markRest] at h

/-- The root of `p` without its scope marks. -/
def unmark : Prog α → Prog α
  | .mark _ p => unmark p
  | p => p

theorem run_unmark (p : Prog α) (w : World) : p.unmark.run w = p.run w := by
  induction p with
  | mark m p ih => exact ih
  | _ => rfl

/-- The marks at the root of `r` in front of `q`. -/
def graft : Prog α → Prog β → Prog β
  | .mark m r, q => .mark m (graft r q)
  | _, q => q

theorem graft_le (r : Prog α) {q q' : Prog β} (h : le q q') : le (r.graft q) (r.graft q') := by
  induction r with
  | mark m r ih => exact .mark _ _ m.le_refl ih
  | _ => exact h

/-- The outcome of a poll, its remaining tree behind the root marks of `r`. -/
def graftRest (r : Prog α) : Outcome (Option β × Prog β) → Outcome (Option β × Prog β)
  | .ok x w => .ok (x.1, r.graft x.2) w
  | o => o

@[simp] theorem graftRest_ret (a : α) (o : Outcome (Option β × Prog β)) :
    graftRest (.ret a) o = o := by
  cases o <;> rfl

/--
One poll of `p` on `w`: the result if `p` returned, and the remaining tree. Every effect runs
as in `Prog.run`, except that a `wait t` first consumes one scheduling draw: not 0 stops the
poll there. After a 0 it is answered by `World.exec (.poll t)`. When that answer is `none` the
poll stops and the remaining tree starts at this `wait`. A `lock` or `rlock` first consumes one
scheduling draw. A draw that is not 0 stops the poll there. After a 0 the
operation that never blocks answers, and busy stops the poll. A `yield` or a `sleep` stops the
poll, and the remaining tree is what follows it. The remaining tree of a poll that returned is
the return, behind the marks the poll passed. It is not a future: `M.pollOnce` leaves the spent
future there (`M.pollRest`), whose poll panics.
-/
def pollTree : Prog α → World → Outcome (Option α × Prog α)
  | .ret a, w => .ok (some a, .ret a) w
  | .panic, _ => .panic
  | .ub, _ => .ub
  | .abort, w => .crash w
  | .div, _ => .div
  | .op (.wait t) k, w =>
    if w.draw.1 = 0 then
      match w.draw.2.exec (.poll t) with
      | .next (some reply) w' => pollTree (k reply) w'
      | .next none w' => .ok (none, .op (.wait t) k) w'
      | .crash w' => .crash w'
      | .hang => .div
    else .ok (none, .op (.wait t) k) w.draw.2
  | .op .draw k, w =>
    match w.exec .draw with
    | .next r w' => pollTree (k r) w'
    | .crash w' => .crash w'
    | .hang => .div
  | .op (.emit ev) k, w =>
    match w.exec (.emit ev) with
    | .next r w' => pollTree (k r) w'
    | .crash w' => .crash w'
    | .hang => .div
  | .op (.issue q) k, w =>
    match w.exec (.issue q) with
    | .next r w' => pollTree (k r) w'
    | .crash w' => .crash w'
    | .hang => .div
  | .op (.poll t) k, w =>
    match w.exec (.poll t) with
    | .next r w' => pollTree (k r) w'
    | .crash w' => .crash w'
    | .hang => .div
  | .op (.cell (.lock id)) k, w =>
    if w.draw.1 = 0 then
      match w.draw.2.exec (.cell (.tryLock id)) with
      | .next (some (some v)) w' => pollTree (k (some v)) w'
      | .next (some none) w' => .ok (none, .op (.cell (.lock id)) k) w'
      | .next none w' => pollTree (k none) w'
      | .crash w' => .crash w'
      | .hang => .div
    else .ok (none, .op (.cell (.lock id)) k) w.draw.2
  | .op (.cell (.rlock id)) k, w =>
    if w.draw.1 = 0 then
      match w.draw.2.exec (.cell (.tryRlock id)) with
      | .next (some (some v)) w' => pollTree (k (some v)) w'
      | .next (some none) w' => .ok (none, .op (.cell (.rlock id)) k) w'
      | .next none w' => pollTree (k none) w'
      | .crash w' => .crash w'
      | .hang => .div
    else .ok (none, .op (.cell (.rlock id)) k) w.draw.2
  | .op (.cell (.new v)) k, w =>
    match w.exec (.cell (.new v)) with
    | .next r w' => pollTree (k r) w'
    | .crash w' => .crash w'
    | .hang => .div
  | .op (.cell (.get id)) k, w =>
    match w.exec (.cell (.get id)) with
    | .next r w' => pollTree (k r) w'
    | .crash w' => .crash w'
    | .hang => .div
  | .op (.cell (.upd id u)) k, w =>
    match w.exec (.cell (.upd id u)) with
    | .next r w' => pollTree (k r) w'
    | .crash w' => .crash w'
    | .hang => .div
  | .op (.cell (.tryLock id)) k, w =>
    match w.exec (.cell (.tryLock id)) with
    | .next r w' => pollTree (k r) w'
    | .crash w' => .crash w'
    | .hang => .div
  | .op (.cell (.unlock id v)) k, w =>
    match w.exec (.cell (.unlock id v)) with
    | .next r w' => pollTree (k r) w'
    | .crash w' => .crash w'
    | .hang => .div
  | .op (.cell (.tryRlock id)) k, w =>
    match w.exec (.cell (.tryRlock id)) with
    | .next r w' => pollTree (k r) w'
    | .crash w' => .crash w'
    | .hang => .div
  | .op (.cell (.runlock id)) k, w =>
    match w.exec (.cell (.runlock id)) with
    | .next r w' => pollTree (k r) w'
    | .crash w' => .crash w'
    | .hang => .div
  | .op (.cell (.downgrade id v)) k, w =>
    match w.exec (.cell (.downgrade id v)) with
    | .next r w' => pollTree (k r) w'
    | .crash w' => .crash w'
    | .hang => .div
  | .op .yield k, w => .ok (none, .mark .here (k ())) w
  | .op (.weak q o) k, w =>
    match w.exec (.weak q o) with
    | .next r w' => pollTree (k r) w'
    | .crash w' => .crash w'
    | .hang => .div
  | .op (.task .sleep) k, w => .ok (none, .mark .here (k ())) w
  | .op (.task .panicking) k, w =>
    match w.exec (.task .panicking) with
    | .next r w' => pollTree (k r) w'
    | .crash w' => .crash w'
    | .hang => .div
  | .op (.tls key put) k, w =>
    match w.exec (.tls key put) with
    | .next r w' => pollTree (k r) w'
    | .crash w' => .crash w'
    | .hang => .div
  | .mark .here p, w => pollTree p w
  | .mark m p, w => markRest m (pollTree p w)

/-- The answers one poll of `p` on `w` receives, in order. See `Prog.pollTree`. -/
def pollPath : Prog α → World → List Answer
  | .op (.wait t) k, w =>
    if w.draw.1 = 0 then
      match w.draw.2.exec (.poll t) with
      | .next (some reply) w' => ⟨.wait t, reply⟩ :: pollPath (k reply) w'
      | _ => []
    else []
  | .op .draw k, w =>
    match w.exec .draw with
    | .next r w' => ⟨.draw, r⟩ :: pollPath (k r) w'
    | _ => []
  | .op (.emit ev) k, w =>
    match w.exec (.emit ev) with
    | .next r w' => ⟨.emit ev, r⟩ :: pollPath (k r) w'
    | _ => []
  | .op (.issue q) k, w =>
    match w.exec (.issue q) with
    | .next r w' => ⟨.issue q, r⟩ :: pollPath (k r) w'
    | _ => []
  | .op (.poll t) k, w =>
    match w.exec (.poll t) with
    | .next r w' => ⟨.poll t, r⟩ :: pollPath (k r) w'
    | _ => []
  | .op (.cell (.lock id)) k, w =>
    if w.draw.1 = 0 then
      match w.draw.2.exec (.cell (.tryLock id)) with
      | .next (some (some v)) w' => ⟨.cell (.lock id), some v⟩ :: pollPath (k (some v)) w'
      | .next none w' => ⟨.cell (.lock id), none⟩ :: pollPath (k none) w'
      | _ => []
    else []
  | .op (.cell (.rlock id)) k, w =>
    if w.draw.1 = 0 then
      match w.draw.2.exec (.cell (.tryRlock id)) with
      | .next (some (some v)) w' => ⟨.cell (.rlock id), some v⟩ :: pollPath (k (some v)) w'
      | .next none w' => ⟨.cell (.rlock id), none⟩ :: pollPath (k none) w'
      | _ => []
    else []
  | .op (.cell (.new v)) k, w =>
    match w.exec (.cell (.new v)) with
    | .next r w' => ⟨.cell (.new v), r⟩ :: pollPath (k r) w'
    | _ => []
  | .op (.cell (.get id)) k, w =>
    match w.exec (.cell (.get id)) with
    | .next r w' => ⟨.cell (.get id), r⟩ :: pollPath (k r) w'
    | _ => []
  | .op (.cell (.upd id u)) k, w =>
    match w.exec (.cell (.upd id u)) with
    | .next r w' => ⟨.cell (.upd id u), r⟩ :: pollPath (k r) w'
    | _ => []
  | .op (.cell (.tryLock id)) k, w =>
    match w.exec (.cell (.tryLock id)) with
    | .next r w' => ⟨.cell (.tryLock id), r⟩ :: pollPath (k r) w'
    | _ => []
  | .op (.cell (.unlock id v)) k, w =>
    match w.exec (.cell (.unlock id v)) with
    | .next r w' => ⟨.cell (.unlock id v), r⟩ :: pollPath (k r) w'
    | _ => []
  | .op (.cell (.tryRlock id)) k, w =>
    match w.exec (.cell (.tryRlock id)) with
    | .next r w' => ⟨.cell (.tryRlock id), r⟩ :: pollPath (k r) w'
    | _ => []
  | .op (.cell (.runlock id)) k, w =>
    match w.exec (.cell (.runlock id)) with
    | .next r w' => ⟨.cell (.runlock id), r⟩ :: pollPath (k r) w'
    | _ => []
  | .op (.cell (.downgrade id v)) k, w =>
    match w.exec (.cell (.downgrade id v)) with
    | .next r w' => ⟨.cell (.downgrade id v), r⟩ :: pollPath (k r) w'
    | _ => []
  | .op .yield _, _ => [⟨.yield, ()⟩]
  | .op (.weak q o) k, w =>
    match w.exec (.weak q o) with
    | .next r w' => ⟨.weak q o, r⟩ :: pollPath (k r) w'
    | _ => []
  | .op (.task .sleep) _, _ => [⟨.task .sleep, ()⟩]
  | .op (.task .panicking) k, w =>
    match w.exec (.task .panicking) with
    | .next r w' => ⟨.task .panicking, r⟩ :: pollPath (k r) w'
    | _ => []
  | .op (.tls key put) k, w =>
    match w.exec (.tls key put) with
    | .next r w' => ⟨.tls key put, r⟩ :: pollPath (k r) w'
    | _ => []
  | .mark _ p, w => pollPath p w
  | _, _ => []

@[simp] theorem pollTree_ret (a : α) (w : World) :
    pollTree (.ret a) w = .ok (some a, .ret a) w := rfl
@[simp] theorem pollTree_panic (w : World) : pollTree (.panic : Prog α) w = .panic := rfl
@[simp] theorem pollTree_ub (w : World) : pollTree (.ub : Prog α) w = .ub := rfl
@[simp] theorem pollTree_abort (w : World) : pollTree (.abort : Prog α) w = .crash w := rfl
@[simp] theorem pollTree_div (w : World) : pollTree (.div : Prog α) w = .div := rfl
@[simp] theorem pollPath_ret (a : α) (w : World) : pollPath (.ret a) w = [] := rfl
@[simp] theorem pollPath_panic (w : World) : pollPath (.panic : Prog α) w = [] := rfl
@[simp] theorem pollPath_div (w : World) : pollPath (.div : Prog α) w = [] := rfl

/--
A poll at a `wait`. One scheduling draw first: not 0 stops the poll there, whatever the ticket
holds. After a 0 the oracle completes pending requests as at every poll, and the poll continues
with the stored reply of the ticket, or stops when there is none.
-/
theorem pollTree_wait (t : Nat) (k : Runtime.Reply → Prog α) (w : World) :
    pollTree (.op (.wait t) k) w =
      if w.draw.1 = 0 then
        match (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t with
        | some reply => pollTree (k reply) (w.draw.2.background
          (fun _ => true) w.draw.2.pending.length)
        | none => .ok (none, .op (.wait t) k) (w.draw.2.background
          (fun _ => true) w.draw.2.pending.length)
      else .ok (none, .op (.wait t) k) w.draw.2 := by
  rw [pollTree]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte, World.exec]
    cases (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t <;> rfl
  · simp only [hd, ↓reduceIte]

theorem pollPath_wait (t : Nat) (k : Runtime.Reply → Prog α) (w : World) :
    pollPath (.op (.wait t) k) w =
      if w.draw.1 = 0 then
        match (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t with
        | some reply => ⟨.wait t, reply⟩ :: pollPath (k reply) (w.draw.2.background
          (fun _ => true) w.draw.2.pending.length)
        | none => []
      else [] := by
  rw [pollPath]
  by_cases hd : w.draw.1 = 0
  · simp only [hd, ↓reduceIte, World.exec]
    cases (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t <;> rfl
  · simp only [hd, ↓reduceIte]

/-- A poll at a cell operation that cannot be pending runs the operation. -/
theorem pollTree_cell (c : CellOp) (k : c.Resp → Prog α) (w : World)
    (hl : ∀ id, c ≠ .lock id) (hr : ∀ id, c ≠ .rlock id) :
    pollTree (.op (.cell c) k) w = match w.exec (.cell c) with
      | .next r w' => pollTree (k r) w'
      | .crash w' => .crash w'
      | .hang => .div := by
  cases c <;> first
    | exact absurd rfl (hl _)
    | exact absurd rfl (hr _)
    | (rw [pollTree]; cases w.exec _ <;> rfl)

theorem pollPath_cell (c : CellOp) (k : c.Resp → Prog α) (w : World)
    (hl : ∀ id, c ≠ .lock id) (hr : ∀ id, c ≠ .rlock id) :
    pollPath (.op (.cell c) k) w = match w.exec (.cell c) with
      | .next r w' => ⟨.cell c, r⟩ :: pollPath (k r) w'
      | _ => [] := by
  cases c <;> first
    | exact absurd rfl (hl _)
    | exact absurd rfl (hr _)
    | (rw [pollPath]; cases w.exec _ <;> rfl)

/--
A poll at any effect but a `wait`, a `lock` and an `rlock` runs the effect. Those three are
the points where a poll can stop.
-/
@[simp] theorem pollTree_yield (k : Unit → Prog α) (w : World) :
    pollTree (.op .yield k) w = .ok (none, .mark .here (k ())) w := rfl

@[simp] theorem pollPath_yield (k : Unit → Prog α) (w : World) :
    pollPath (.op .yield k) w = [⟨.yield, ()⟩] := rfl

@[simp] theorem pollTree_sleep (k : Unit → Prog α) (w : World) :
    pollTree (.op (.task .sleep) k) w = .ok (none, .mark .here (k ())) w := rfl

@[simp] theorem pollPath_sleep (k : Unit → Prog α) (w : World) :
    pollPath (.op (.task .sleep) k) w = [⟨.task .sleep, ()⟩] := rfl

theorem pollTree_op (e : Eff) (k : e.Resp → Prog α) (w : World) (he : ∀ t, e ≠ .wait t)
    (hc : ∀ id, e ≠ .cell (.lock id) ∧ e ≠ .cell (.rlock id)) (hy : e ≠ .yield)
    (hs : e ≠ .task .sleep := by intro h; cases h) :
    pollTree (.op e k) w = match w.exec e with
      | .next r w' => pollTree (k r) w'
      | .crash w' => .crash w'
      | .hang => .div := by
  cases e with
  | wait t => exact absurd rfl (he t)
  | yield => exact absurd rfl hy
  | task o =>
    cases o with
    | sleep => exact absurd rfl hs
    | panicking => rw [pollTree]; cases w.exec _ <;> rfl
  | cell c =>
    rw [pollTree_cell c k w (fun id h => (hc id).1 (h ▸ rfl)) fun id h => (hc id).2 (h ▸ rfl)]
    cases w.exec _ <;> rfl
  | _ => rw [pollTree]; cases w.exec _ <;> rfl

theorem pollPath_op (e : Eff) (k : e.Resp → Prog α) (w : World) (he : ∀ t, e ≠ .wait t)
    (hc : ∀ id, e ≠ .cell (.lock id) ∧ e ≠ .cell (.rlock id)) (hy : e ≠ .yield)
    (hs : e ≠ .task .sleep := by intro h; cases h) :
    pollPath (.op e k) w = match w.exec e with
      | .next r w' => ⟨e, r⟩ :: pollPath (k r) w'
      | _ => [] := by
  cases e with
  | wait t => exact absurd rfl (he t)
  | yield => exact absurd rfl hy
  | task o =>
    cases o with
    | sleep => exact absurd rfl hs
    | panicking => rw [pollPath]; cases w.exec _ <;> rfl
  | cell c =>
    rw [pollPath_cell c k w (fun id h => (hc id).1 (h ▸ rfl)) fun id h => (hc id).2 (h ▸ rfl)]
    cases w.exec _ <;> rfl
  | _ => rw [pollPath]; cases w.exec _ <;> rfl

/-! ## The residue lemma -/

/-- A scheduling draw returns the next oracle answer and advances the oracle. -/
theorem _root_.World.exec_draw (w : World) : w.exec .draw = .next w.draw.1 w.draw.2 := rfl

/--
The interpreter run of `pollGo` has the outcome of `pollTree`. Its record is the given one
extended by `pollPath`.
-/
theorem run_pollGo (p : Prog α) (path : List Answer) (w : World) :
    (pollGo p path).run w = match pollTree p w with
      | .ok x w' => .ok (x.1, path ++ pollPath p w) w'
      | .panic => .panic
      | .ub => .ub
      | .crash w' => .crash w'
      | .div => .div := by
  induction p generalizing path w with
  | ret a => simp [pollGo]
  | panic => rfl
  | ub => rfl
  | abort => rfl
  | div => rfl
  | op e k ih =>
    cases e with
    | wait t =>
      rw [pollGo, run_op, pollTree, pollPath, World.exec_draw]
      by_cases hd : w.draw.1 = 0
      · simp only [hd, ↓reduceIte, run_op]
        cases w.draw.2.exec (.poll t) with
        | next r w' =>
          cases r with
          | none => simp
          | some reply =>
            simp only [ih reply]
            cases pollTree (k reply) w' <;> simp
        | crash w' => rfl
        | hang => rfl
      · simp [hd]
    | cell c =>
      rcases c.poll_cases with h | h | ⟨hl, hr⟩
      rotate_left 2
      · rw [pollGo_cell _ _ _ hl hr, run_op, pollTree_cell _ _ _ hl hr,
          pollPath_cell _ _ _ hl hr]
        cases w.exec _ with
        | next r w' => simp only [ih r]; cases pollTree (k r) w' <;> simp
        | crash w' => rfl
        | hang => rfl
      all_goals
        obtain ⟨id, rfl⟩ := h
        rw [pollGo, run_op, pollTree, pollPath, World.exec_draw]
        by_cases hd : w.draw.1 = 0
        · simp only [hd, ↓reduceIte, run_op]
          cases w.draw.2.exec _ with
          | next r w' =>
            rcases r with _ | _ | v
            · simp only [ih none]; cases pollTree (k none) w' <;> simp
            · simp
            · simp only [ih (some v)]; cases pollTree (k (some v)) w' <;> simp
          | crash w' => rfl
          | hang => rfl
        · simp [hd]
    | yield => simp [pollGo, pollTree, pollPath]
    | task o =>
      cases o with
      | sleep => simp [pollGo, pollTree, pollPath]
      | panicking =>
        rw [pollGo, run_op, pollTree, pollPath]
        cases w.exec _ with
        | next r w' => simp only [ih r]; cases pollTree (k r) w' <;> simp
        | crash w' => rfl
        | hang => rfl
    | _ =>
      rw [pollGo, run_op, pollTree, pollPath]
      cases w.exec _ with
      | next r w' => simp only [ih r]; cases pollTree (k r) w' <;> simp
      | crash w' => rfl
      | hang => rfl
  | mark m p ih =>
    simp only [pollGo, pollPath]
    rw [ih]
    cases m <;> simp only [pollTree] <;> cases pollTree p w <;> rfl

/-- The residue lemma: the answers a poll received lead from the tree to the remaining tree. -/
theorem follow_pollPath {p : Prog α} {w w' : World} {x : Option α × Prog α}
    (h : pollTree p w = .ok x w') : follow p (pollPath p w) = x.2 := by
  induction p generalizing w x with
  | ret a => simp only [pollTree_ret, Outcome.ok.injEq] at h; simp [← h.1]
  | panic => simp at h
  | ub => simp at h
  | abort => simp at h
  | div => simp at h
  | op e k ih =>
    cases e with
    | wait t =>
      rw [pollTree] at h
      rw [pollPath]
      by_cases hd : w.draw.1 = 0
      · simp only [hd, ↓reduceIte] at h ⊢
        cases hx : w.draw.2.exec (.poll t) with
        | next r w₁ =>
          rw [hx] at h
          cases r with
          | none => simp only [Outcome.ok.injEq] at h; simp [← h.1]
          | some reply => rw [follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih reply h
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
      · simp only [hd, ↓reduceIte, Outcome.ok.injEq] at h ⊢
        simp [← h.1]
    | cell c =>
      rcases c.poll_cases with hc | hc | ⟨hl, hr⟩
      rotate_left 2
      · rw [pollTree_cell _ _ _ hl hr] at h
        rw [pollPath_cell _ _ _ hl hr]
        cases hx : w.exec _ with
        | next r w₁ => rw [hx] at h; rw [follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih r h
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
      all_goals
        obtain ⟨id, rfl⟩ := hc
        rw [pollTree] at h
        rw [pollPath]
        by_cases hd : w.draw.1 = 0
        · simp only [hd, ↓reduceIte] at h ⊢
          cases hx : w.draw.2.exec _ with
          | next r w₁ =>
            rw [hx] at h
            rcases r with _ | _ | v
            · rw [follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih none h
            · simp only [Outcome.ok.injEq] at h; simp [← h.1]
            · rw [follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih (some v) h
          | crash w₁ => rw [hx] at h; simp at h
          | hang => rw [hx] at h; simp at h
        · simp only [hd, ↓reduceIte, Outcome.ok.injEq] at h ⊢
          simp [← h.1]
    | yield =>
      rw [pollTree] at h
      rw [pollPath]
      simp only [Outcome.ok.injEq] at h
      simp [← h.1]
    | task o =>
      cases o with
      | sleep =>
        rw [pollTree] at h
        rw [pollPath]
        simp only [Outcome.ok.injEq] at h
        simp [← h.1]
      | panicking =>
        rw [pollTree] at h
        rw [pollPath]
        cases hx : w.exec _ with
        | next r w₁ =>
          rw [hx] at h; rw [follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih r h
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
    | _ =>
      rw [pollTree] at h
      rw [pollPath]
      cases hx : w.exec _ with
      | next r w₁ => rw [hx] at h; rw [follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih r h
      | crash w₁ => rw [hx] at h; simp at h
      | hang => rw [hx] at h; simp at h
  | mark m p ih =>
    rw [pollPath]
    cases m with
    | here => rw [follow_here]; exact ih h
    | push c =>
      obtain ⟨y, hy, rfl⟩ := markRest_ok h
      rw [follow_push, ih hy]
    | pop =>
      obtain ⟨y, hy, rfl⟩ := markRest_ok h
      rw [follow_pop, ih hy]
    | unwind =>
      obtain ⟨y, hy, rfl⟩ := markRest_ok h
      rw [follow_unwind, ih hy]

/-- The remaining tree of a poll that returned a result is the return, behind scope marks. -/
theorem pollTree_some {p : Prog α} {w w' : World} {a : α} {rest : Prog α}
    (h : pollTree p w = .ok (some a, rest) w') : rest.unmark = .ret a := by
  induction p generalizing w rest with
  | mark m p ih =>
    cases m with
    | here => exact ih h
    | _ =>
      obtain ⟨⟨o, r⟩, hy, hx⟩ := markRest_ok h
      simp only [Prod.mk.injEq] at hx
      obtain ⟨rfl, rfl⟩ := hx
      have := ih hy
      exact this
  | ret b =>
    simp only [pollTree_ret, Outcome.ok.injEq, Prod.mk.injEq, Option.some.injEq] at h
    rw [← h.1.2, h.1.1]; rfl
  | panic => simp at h
  | ub => simp at h
  | abort => simp at h
  | div => simp at h
  | op e k ih =>
    cases e with
    | wait t =>
      rw [pollTree] at h
      by_cases hd : w.draw.1 = 0
      · simp only [hd, ↓reduceIte] at h
        cases hx : w.draw.2.exec (.poll t) with
        | next r w₁ =>
          rw [hx] at h
          cases r with
          | none => simp at h
          | some reply => exact ih reply h
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
      · simp [hd] at h
    | cell c =>
      rcases c.poll_cases with hc | hc | ⟨hl, hr⟩
      rotate_left 2
      · rw [pollTree_cell _ _ _ hl hr] at h
        cases hx : w.exec _ with
        | next r w₁ => rw [hx] at h; exact ih r h
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
      all_goals
        obtain ⟨id, rfl⟩ := hc
        rw [pollTree] at h
        by_cases hd : w.draw.1 = 0
        · simp only [hd, ↓reduceIte] at h
          cases hx : w.draw.2.exec _ with
          | next r w₁ =>
            rw [hx] at h
            rcases r with _ | _ | v
            · exact ih none h
            · simp at h
            · exact ih (some v) h
          | crash w₁ => rw [hx] at h; simp at h
          | hang => rw [hx] at h; simp at h
        · simp [hd] at h
    | yield => simp [pollTree] at h
    | task o =>
      cases o with
      | sleep => simp [pollTree] at h
      | panicking =>
        rw [pollTree] at h
        cases hx : w.exec _ with
        | next r w₁ => rw [hx] at h; exact ih r h
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
    | _ =>
      rw [pollTree] at h
      cases hx : w.exec _ with
      | next r w₁ => rw [hx] at h; exact ih r h
      | crash w₁ => rw [hx] at h; simp at h
      | hang => rw [hx] at h; simp at h

/--
A poll reaches undefined behaviour only where the tree has it: for a property `P` of trees that
every subtree of an effect or a mark inherits and that `ub` lacks, a poll of a tree with `P` is
not `ub`.
-/
theorem pollTree_ne_ub {P : Prog α → Prop} (hk : ∀ e k, P (.op e k) → ∀ r, P (k r))
    (hm : ∀ m q, P (.mark m q) → P q) (hub : ¬ P .ub) {p : Prog α} (hp : P p) (w : World) :
    pollTree p w ≠ .ub := by
  intro h
  induction p generalizing w with
  | mark m q ih =>
    cases m with
    | here => exact ih (hm _ _ hp) w h
    | _ => exact ih (hm _ _ hp) w (markRest_ub h)
  | ret b => simp at h
  | panic => simp at h
  | ub => exact hub hp
  | abort => simp at h
  | div => simp at h
  | op e k ih =>
    have hc := hk e k hp
    cases e with
    | wait t =>
      rw [pollTree] at h
      by_cases hd : w.draw.1 = 0
      · simp only [hd, ↓reduceIte] at h
        cases hx : w.draw.2.exec (.poll t) with
        | next r w₁ =>
          rw [hx] at h
          cases r with
          | none => simp at h
          | some reply => exact ih reply (hc reply) w₁ h
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
      · simp [hd] at h
    | cell c =>
      rcases c.poll_cases with hcs | hcs | ⟨hl, hr⟩
      rotate_left 2
      · rw [pollTree_cell _ _ _ hl hr] at h
        cases hx : w.exec _ with
        | next r w₁ => rw [hx] at h; exact ih r (hc r) w₁ h
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
      all_goals
        obtain ⟨id, rfl⟩ := hcs
        rw [pollTree] at h
        by_cases hd : w.draw.1 = 0
        · simp only [hd, ↓reduceIte] at h
          cases hx : w.draw.2.exec _ with
          | next r w₁ =>
            rw [hx] at h
            rcases r with _ | _ | v
            · exact ih none (hc none) w₁ h
            · simp at h
            · exact ih (some v) (hc (some v)) w₁ h
          | crash w₁ => rw [hx] at h; simp at h
          | hang => rw [hx] at h; simp at h
        · simp [hd] at h
    | yield => simp [pollTree] at h
    | task o =>
      cases o with
      | sleep => simp [pollTree] at h
      | panicking =>
        rw [pollTree] at h
        cases hx : w.exec _ with
        | next r w₁ => rw [hx] at h; exact ih r (hc r) w₁ h
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
    | _ =>
      rw [pollTree] at h
      cases hx : w.exec _ with
      | next r w₁ => rw [hx] at h; exact ih r (hc r) w₁ h
      | crash w₁ => rw [hx] at h; simp at h
      | hang => rw [hx] at h; simp at h

/--
A poll that returned no result stopped at a `wait`, at a `lock` or an `rlock` of a cell, or
immediately after a `yield` or a `sleep`. A stop at a `wait` says nothing about its ticket:
the scheduling draw in front of it may stop the poll after the reply was stored.
-/
theorem pollTree_none {p : Prog α} {w w' : World} {rest : Prog α}
    (h : pollTree p w = .ok (none, rest) w') :
    (∃ t k, rest.unmark = .op (.wait t) k) ∨
      (∃ id k, rest.unmark = .op (.cell (.lock id)) k) ∨
      (∃ id k, rest.unmark = .op (.cell (.rlock id)) k) ∨
      (∃ (pref : List Answer) (a : Answer), a.1.IsStop ∧ pollPath p w = pref ++ [a]) := by
  induction p generalizing w rest with
  | mark m q ih =>
    rw [pollPath]
    cases m with
    | here => exact ih h
    | _ =>
      obtain ⟨⟨o, r⟩, hy, hx⟩ := markRest_ok h
      simp only [Prod.mk.injEq] at hx
      obtain ⟨rfl, rfl⟩ := hx
      have := ih hy
      exact this
  | ret b => simp at h
  | panic => simp at h
  | ub => simp at h
  | abort => simp at h
  | div => simp at h
  | op e k ih =>
    cases e with
    | wait t =>
      rw [pollTree_wait] at h
      rw [pollPath_wait]
      by_cases hd : w.draw.1 = 0
      · simp only [hd, ↓reduceIte] at h ⊢
        cases hreply : (w.draw.2.background (fun _ => true) w.draw.2.pending.length).reply? t with
        | some reply =>
          simp only [hreply] at h ⊢
          rcases ih _ h with r | r | r | ⟨pref, a, ha, hp⟩
          · exact .inl r
          · exact .inr (.inl r)
          · exact .inr (.inr (.inl r))
          · exact .inr (.inr (.inr ⟨⟨.wait t, reply⟩ :: pref, a, ha, by simp [hp]⟩))
        | none =>
          simp only [hreply, Outcome.ok.injEq, Prod.mk.injEq, true_and] at h
          exact .inl ⟨t, k, by rw [← h.1]; rfl⟩
      · simp only [hd, ↓reduceIte, Outcome.ok.injEq, Prod.mk.injEq, true_and] at h
        exact .inl ⟨t, k, by rw [← h.1]; rfl⟩
    | yield =>
      exact .inr (.inr (.inr ⟨[], ⟨.yield, ()⟩, .yield, by rw [pollPath]; rfl⟩))
    | task o =>
      cases o with
      | sleep =>
        exact .inr (.inr (.inr ⟨[], ⟨.task .sleep, ()⟩, .sleep, by rw [pollPath]; rfl⟩))
      | panicking =>
        rw [pollTree] at h
        rw [pollPath]
        cases hx : w.exec _ with
        | next r w₁ =>
          rw [hx] at h
          rcases ih r h with r | r | r | ⟨pref, a, ha, hp⟩
          · exact .inl r
          · exact .inr (.inl r)
          · exact .inr (.inr (.inl r))
          · exact .inr (.inr (.inr ⟨⟨_, r⟩ :: pref, a, ha, by simp [hp]⟩))
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
    | cell c =>
      rcases c.poll_cases with ⟨id, rfl⟩ | ⟨id, rfl⟩ | ⟨hl, hr⟩
      rotate_left 2
      · rw [pollTree_cell _ _ _ hl hr] at h
        rw [pollPath_cell _ _ _ hl hr]
        cases hx : w.exec _ with
        | next r w₁ =>
          rw [hx] at h
          rcases ih r h with r | r | r | ⟨pref, a, ha, hp⟩
          · exact .inl r
          · exact .inr (.inl r)
          · exact .inr (.inr (.inl r))
          · exact .inr (.inr (.inr ⟨⟨.cell c, r⟩ :: pref, a, ha, by simp [hp]⟩))
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
      all_goals
        rw [pollTree] at h
        rw [pollPath]
        by_cases hd : w.draw.1 = 0
        · simp only [hd, ↓reduceIte] at h ⊢
          cases hx : w.draw.2.exec _ with
          | next r w₁ =>
            rw [hx] at h
            rcases r with _ | _ | v
            · rcases ih none h with r | r | r | ⟨pref, a, ha, hp⟩
              · exact .inl r
              · exact .inr (.inl r)
              · exact .inr (.inr (.inl r))
              · dsimp only
                first
                  | exact .inr (.inr (.inr ⟨⟨.cell (.lock id), none⟩ :: pref, a, ha,
                      by rw [hp]; rfl⟩))
                  | exact .inr (.inr (.inr ⟨⟨.cell (.rlock id), none⟩ :: pref, a, ha,
                      by rw [hp]; rfl⟩))
            · simp only [Outcome.ok.injEq, Prod.mk.injEq, true_and] at h
              first
                | exact .inr (.inl ⟨id, k, by rw [← h.1]; rfl⟩)
                | exact .inr (.inr (.inl ⟨id, k, by rw [← h.1]; rfl⟩))
            · rcases ih (some v) h with r | r | r | ⟨pref, a, ha, hp⟩
              · exact .inl r
              · exact .inr (.inl r)
              · exact .inr (.inr (.inl r))
              · dsimp only
                first
                  | exact .inr (.inr (.inr ⟨⟨.cell (.lock id), some v⟩ :: pref, a, ha,
                      by rw [hp]; rfl⟩))
                  | exact .inr (.inr (.inr ⟨⟨.cell (.rlock id), some v⟩ :: pref, a, ha,
                      by rw [hp]; rfl⟩))
          | crash w₁ => rw [hx] at h; simp at h
          | hang => rw [hx] at h; simp at h
        · simp only [hd, ↓reduceIte, Outcome.ok.injEq, Prod.mk.injEq, true_and] at h
          first
            | exact .inr (.inl ⟨id, k, by rw [← h.1]; rfl⟩)
            | exact .inr (.inr (.inl ⟨id, k, by rw [← h.1]; rfl⟩))
    | _ =>
      rw [pollTree] at h
      rw [pollPath]
      cases hx : w.exec _ with
      | next r w₁ =>
        rw [hx] at h
        rcases ih r h with r | r | r | ⟨pref, a, ha, hp⟩
        · exact .inl r
        · exact .inr (.inl r)
        · exact .inr (.inr (.inl r))
        · exact .inr (.inr (.inr ⟨⟨_, r⟩ :: pref, a, ha, by simp [hp]⟩))
      | crash w₁ => rw [hx] at h; simp at h
      | hang => rw [hx] at h; simp at h

/-- A poll that stops before `p` returns follows into `p.bind f` the same way. -/
theorem follow_bind_pollPath_none {p : Prog α} {w w' : World} {rest : Prog α}
    (h : pollTree p w = .ok (none, rest) w') (f : α → Prog β) :
    follow (p.bind f) (pollPath p w) = rest.bind f := by
  induction p generalizing w rest with
  | mark m q ih =>
    rw [bind_mark, pollPath]
    cases m with
    | here => rw [follow_here]; exact ih h
    | push c =>
      obtain ⟨⟨o, r⟩, hy, hx⟩ := markRest_ok h
      simp only [Prod.mk.injEq] at hx
      obtain ⟨rfl, rfl⟩ := hx
      rw [follow_push, ih hy]; rfl
    | pop =>
      obtain ⟨⟨o, r⟩, hy, hx⟩ := markRest_ok h
      simp only [Prod.mk.injEq] at hx
      obtain ⟨rfl, rfl⟩ := hx
      rw [follow_pop, ih hy]; rfl
    | unwind =>
      obtain ⟨⟨o, r⟩, hy, hx⟩ := markRest_ok h
      simp only [Prod.mk.injEq] at hx
      obtain ⟨rfl, rfl⟩ := hx
      rw [follow_unwind, ih hy]; rfl
  | ret b => simp at h
  | panic => simp at h
  | ub => simp at h
  | abort => simp at h
  | div => simp at h
  | op e k ih =>
    cases e with
    | wait t =>
      rw [pollTree] at h
      rw [bind_op, pollPath]
      by_cases hd : w.draw.1 = 0
      · simp only [hd, ↓reduceIte] at h ⊢
        cases hx : w.draw.2.exec (.poll t) with
        | next r w₁ =>
          rw [hx] at h
          cases r with
          | none =>
            simp only [Outcome.ok.injEq, Prod.mk.injEq, true_and] at h
            rw [← h.1]; rfl
          | some reply => rw [follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih reply h
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
      · simp only [hd, ↓reduceIte, Outcome.ok.injEq, Prod.mk.injEq, true_and] at h ⊢
        rw [← h.1]; rfl
    | yield =>
      simp only [pollTree, Outcome.ok.injEq, Prod.mk.injEq, true_and] at h
      rw [bind_op, pollPath, follow_yield_last, ← h.1]; rfl
    | task o =>
      cases o with
      | sleep =>
        simp only [pollTree, Outcome.ok.injEq, Prod.mk.injEq, true_and] at h
        rw [bind_op, pollPath, follow_sleep_last, ← h.1]; rfl
      | panicking =>
        rw [pollTree] at h
        rw [bind_op, pollPath]
        cases hx : w.exec _ with
        | next r w₁ =>
          rw [hx] at h; rw [follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih r h
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
    | cell c =>
      rcases c.poll_cases with ⟨id, rfl⟩ | ⟨id, rfl⟩ | ⟨hl, hr⟩
      rotate_left 2
      · rw [pollTree_cell _ _ _ hl hr] at h
        rw [bind_op, pollPath_cell _ _ _ hl hr]
        cases hx : w.exec _ with
        | next r w₁ => rw [hx] at h; rw [follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih r h
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
      all_goals
        rw [pollTree] at h
        rw [bind_op, pollPath]
        by_cases hd : w.draw.1 = 0
        · simp only [hd, ↓reduceIte] at h ⊢
          cases hx : w.draw.2.exec _ with
          | next r w₁ =>
            rw [hx] at h
            rcases r with _ | _ | v
            · rw [follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih none h
            · simp only [Outcome.ok.injEq, Prod.mk.injEq, true_and] at h
              rw [← h.1]; rfl
            · rw [follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih (some v) h
          | crash w₁ => rw [hx] at h; simp at h
          | hang => rw [hx] at h; simp at h
        · simp only [hd, ↓reduceIte, Outcome.ok.injEq, Prod.mk.injEq, true_and] at h ⊢
          rw [← h.1]; rfl
    | _ =>
      rw [pollTree] at h
      rw [bind_op, pollPath]
      cases hx : w.exec _ with
      | next r w₁ => rw [hx] at h; rw [follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih r h
      | crash w₁ => rw [hx] at h; simp at h
      | hang => rw [hx] at h; simp at h

/--
A poll that returned `a` follows into `p.bind f` and on into `f a`, behind the marks the poll
passed.
-/
theorem follow_bind_pollPath_some {p : Prog α} {w w' : World} {a : α} {r : Prog α}
    (h : pollTree p w = .ok (some a, r) w') (f : α → Prog β) (more : List Answer) :
    follow (p.bind f) (pollPath p w ++ more) = r.graft (follow (f a) more) := by
  induction p generalizing w r with
  | mark m q ih =>
    rw [bind_mark, pollPath]
    cases m with
    | here => rw [follow_here]; exact ih h
    | push c =>
      obtain ⟨⟨o, r'⟩, hy, hx⟩ := markRest_ok h
      simp only [Prod.mk.injEq] at hx
      obtain ⟨rfl, rfl⟩ := hx
      rw [follow_push, ih hy]; rfl
    | pop =>
      obtain ⟨⟨o, r'⟩, hy, hx⟩ := markRest_ok h
      simp only [Prod.mk.injEq] at hx
      obtain ⟨rfl, rfl⟩ := hx
      rw [follow_pop, ih hy]; rfl
    | unwind =>
      obtain ⟨⟨o, r'⟩, hy, hx⟩ := markRest_ok h
      simp only [Prod.mk.injEq] at hx
      obtain ⟨rfl, rfl⟩ := hx
      rw [follow_unwind, ih hy]; rfl
  | ret b =>
    simp only [pollTree_ret, Outcome.ok.injEq, Prod.mk.injEq, Option.some.injEq] at h
    obtain ⟨⟨rfl, rfl⟩, -⟩ := h
    simp only [bind_ret, pollPath_ret, List.nil_append]; rfl
  | panic => simp at h
  | ub => simp at h
  | abort => simp at h
  | div => simp at h
  | op e k ih =>
    cases e with
    | wait t =>
      rw [pollTree] at h
      rw [bind_op, pollPath]
      by_cases hd : w.draw.1 = 0
      · simp only [hd, ↓reduceIte] at h ⊢
        cases hx : w.draw.2.exec (.poll t) with
        | next r w₁ =>
          rw [hx] at h
          cases r with
          | none =>
            simp at h
          | some reply =>
            rw [List.cons_append, follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih reply h
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
      · simp [hd] at h
    | yield => simp [pollTree] at h
    | task o =>
      cases o with
      | sleep => simp [pollTree] at h
      | panicking =>
        rw [pollTree] at h
        rw [bind_op, pollPath]
        cases hx : w.exec _ with
        | next r w₁ =>
          rw [hx] at h
          rw [List.cons_append, follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih r h
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
    | cell c =>
      rcases c.poll_cases with ⟨id, rfl⟩ | ⟨id, rfl⟩ | ⟨hl, hr⟩
      rotate_left 2
      · rw [pollTree_cell _ _ _ hl hr] at h
        rw [bind_op, pollPath_cell _ _ _ hl hr]
        cases hx : w.exec _ with
        | next r w₁ =>
          rw [hx] at h
          rw [List.cons_append, follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih r h
        | crash w₁ => rw [hx] at h; simp at h
        | hang => rw [hx] at h; simp at h
      all_goals
        rw [pollTree] at h
        rw [bind_op, pollPath]
        by_cases hd : w.draw.1 = 0
        · simp only [hd, ↓reduceIte] at h ⊢
          cases hx : w.draw.2.exec _ with
          | next r w₁ =>
            rw [hx] at h
            rcases r with _ | _ | v
            · rw [List.cons_append, follow_cons_op _ _ _ _ (by simp) (by simp)]
              exact ih none h
            · simp at h
            · rw [List.cons_append, follow_cons_op _ _ _ _ (by simp) (by simp)]
              exact ih (some v) h
          | crash w₁ => rw [hx] at h; simp at h
          | hang => rw [hx] at h; simp at h
        · simp [hd] at h
    | _ =>
      rw [pollTree] at h
      rw [bind_op, pollPath]
      cases hx : w.exec _ with
      | next r w₁ =>
        rw [hx] at h
        rw [List.cons_append, follow_cons_op _ _ _ _ (by simp) (by simp)]; exact ih r h
      | crash w₁ => rw [hx] at h; simp at h
      | hang => rw [hx] at h; simp at h

/-! ## A poll of a sequence -/

/--
A poll of a sequence polls the first part and, when that returned, the second part. The marks
the first part passed stay in front of the remaining tree.
-/
theorem pollTree_bind (p : Prog α) (f : α → Prog β) (w : World) :
    pollTree (p.bind f) w = match pollTree p w with
      | .ok (some a, r) w' => graftRest r (pollTree (f a) w')
      | .ok (none, rest) w' => .ok (none, rest.bind f) w'
      | .panic => .panic
      | .ub => .ub
      | .crash w' => .crash w'
      | .div => .div := by
  induction p generalizing w with
  | ret a => simp
  | panic => rfl
  | ub => rfl
  | abort => rfl
  | div => rfl
  | op e k ih =>
    cases e with
    | wait t =>
      rw [bind_op, pollTree, pollTree]
      by_cases hd : w.draw.1 = 0
      · simp only [hd, ↓reduceIte]
        cases w.draw.2.exec (.poll t) with
        | next r w' =>
          cases r with
          | none => rfl
          | some reply => exact ih reply w'
        | crash w' => rfl
        | hang => rfl
      · simp only [hd, ↓reduceIte]; rfl
    | cell c =>
      rcases c.poll_cases with ⟨id, rfl⟩ | ⟨id, rfl⟩ | ⟨hl, hr⟩
      rotate_left 2
      · rw [bind_op, pollTree_cell _ _ _ hl hr, pollTree_cell _ _ _ hl hr]
        cases w.exec _ with
        | next r w' => exact ih r w'
        | crash w' => rfl
        | hang => rfl
      all_goals
        rw [bind_op, pollTree, pollTree]
        by_cases hd : w.draw.1 = 0
        · simp only [hd, ↓reduceIte]
          cases w.draw.2.exec _ with
          | next r w' =>
            rcases r with _ | _ | v
            · exact ih none w'
            · rfl
            · exact ih (some v) w'
          | crash w' => rfl
          | hang => rfl
        · simp only [hd, ↓reduceIte]
          rfl
    | yield => simp [pollTree]
    | task o =>
      cases o with
      | sleep => simp [pollTree]
      | panicking =>
        rw [bind_op, pollTree, pollTree]
        cases w.exec _ with
        | next r w' => exact ih r w'
        | crash w' => rfl
        | hang => rfl
    | _ =>
      rw [bind_op, pollTree, pollTree]
      cases w.exec _ with
      | next r w' => exact ih r w'
      | crash w' => rfl
      | hang => rfl
  | mark m q ih =>
    cases m with
    | here => simp only [bind_mark, pollTree]; exact ih w
    | _ =>
      simp only [bind_mark, pollTree]
      rw [ih w]
      cases pollTree q w with
      | ok x w' =>
        obtain ⟨o, r⟩ := x
        cases o with
        | some a => cases hfa : pollTree (f a) w' <;> simp [hfa, markRest, graftRest, graft]
        | none => simp [markRest]
      | _ => simp [markRest]

/-- The answers of a poll of a sequence: those of the first part, then those of the second. -/
theorem pollPath_bind (p : Prog α) (f : α → Prog β) (w : World) :
    pollPath (p.bind f) w = match pollTree p w with
      | .ok (some a, _) w' => pollPath p w ++ pollPath (f a) w'
      | _ => pollPath p w := by
  induction p generalizing w with
  | ret a => simp
  | panic => rfl
  | ub => rfl
  | abort => rfl
  | div => rfl
  | op e k ih =>
    cases e with
    | wait t =>
      rw [bind_op, pollPath, pollPath, pollTree]
      by_cases hd : w.draw.1 = 0
      · simp only [hd, ↓reduceIte]
        cases w.draw.2.exec (.poll t) with
        | next r w' =>
          cases r with
          | none => rfl
          | some reply =>
            simp only [ih reply w']
            cases pollTree (k reply) w' with
            | ok x w'' => obtain ⟨o, rest⟩ := x; cases o <;> simp
            | _ => simp
        | crash w' => rfl
        | hang => rfl
      · simp only [hd, ↓reduceIte]
    | cell c =>
      rcases c.poll_cases with ⟨id, rfl⟩ | ⟨id, rfl⟩ | ⟨hl, hr⟩
      rotate_left 2
      · rw [bind_op, pollPath_cell _ _ _ hl hr, pollPath_cell _ _ _ hl hr,
          pollTree_cell _ _ _ hl hr]
        cases w.exec _ with
        | next r w' =>
          simp only [ih r w']
          cases pollTree (k r) w' with
          | ok x w'' => obtain ⟨o, rest⟩ := x; cases o <;> simp
          | _ => simp
        | crash w' => rfl
        | hang => rfl
      all_goals
        rw [bind_op, pollPath, pollPath, pollTree]
        by_cases hd : w.draw.1 = 0
        · simp only [hd, ↓reduceIte]
          cases w.draw.2.exec _ with
          | next r w' =>
            rcases r with _ | _ | v
            · simp only [ih none w']
              cases pollTree (k none) w' with
              | ok x w'' => obtain ⟨o, rest⟩ := x; cases o <;> simp
              | _ => simp
            · rfl
            · simp only [ih (some v) w']
              cases pollTree (k (some v)) w' with
              | ok x w'' => obtain ⟨o, rest⟩ := x; cases o <;> simp
              | _ => simp
          | crash w' => rfl
          | hang => rfl
        · simp only [hd, ↓reduceIte]
    | yield => simp [pollPath, pollTree]
    | task t =>
      cases t with
      | sleep => simp [pollPath, pollTree]
      | panicking =>
        rw [bind_op, pollPath, pollPath, pollTree]
        cases w.exec _ with
        | next r w' =>
          simp only [ih r w']
          cases pollTree (k r) w' with
          | ok x w'' => obtain ⟨o, rest⟩ := x; cases o <;> simp
          | _ => simp
        | crash w' => rfl
        | hang => rfl
    | _ =>
      rw [bind_op, pollPath, pollPath, pollTree]
      cases w.exec _ with
      | next r w' =>
        simp only [ih r w']
        cases pollTree (k r) w' with
        | ok x w'' => obtain ⟨o, rest⟩ := x; cases o <;> simp
        | _ => simp
      | crash w' => rfl
      | hang => rfl
  | mark m q ih =>
    simp only [bind_mark, pollPath]
    rw [ih w]
    cases m with
    | here => rfl
    | _ =>
      simp only [pollTree]
      cases pollTree q w with
      | ok x w' => obtain ⟨o, r⟩ := x; cases o <;> simp [markRest]
      | _ => simp [markRest]

end Prog

end Commonware
