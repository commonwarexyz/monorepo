import Commonware.Core.Loop

/-!
# Interleaving, cancellation and single polls

```text
 both sa sb p q      run p and q interleaved, one effect at a time, the oracle picks the side.
                     When a side returns x and its stop test holds, the other side is dropped.

 task p:   issue w1 ---- wait w1 --------- ret a
 task q:        issue w2 --------- wait w2 ------- ret b      one of the interleavings
```

`M.both`, `M.join` and `M.select` are the concurrency of separate tasks. They run at the path
of the current task and share its view, so a weak access in a side is undefined behaviour
(`M.noWeak`): tasks that make weak accesses interleave with `M.par` (Core/WeakPar.lean), each
with its own view. `M.joinUntil` interleaves futures that one task polls (`M.bothInTask`), with
the view of that task.

A side that is stopped is dropped where it stands: it runs the cleanups it owes
(`Prog.cancel`), then the run returns. Requests it had issued stay pending in the world and
may still complete. While the run goes, it owes the drops of both sides, the first side's
first, as one cleanup (`Prog.dropTwo`), so a drop of the whole run drops both sides where they
stand:

```text
 a state of the run      push (dropTwo p sp q sq), here     p, q: where the sides stand
                                                            sp, sq: cleanups of marks passed
 a side moves            its effect, pop, then the next state
 a side stops the run    cancel of the other side, pop, ret
 the first side returns  pop, the second side runs alone with the marks it passed pushed again
```

A side that panics ends the run with a panic, and no cleanup runs (TRUST.md, Unwinding).
`M.join` never stops early, `M.select` stops at the first result. Futures joined or selected
inside one task are polled by that task, one poll of each at a time: `Future.join` and
`Future.select` at the end of this file.
-/

namespace Commonware

/-- A weak access. Fork and join are not accesses. -/
def Eff.IsAccess : Eff → Prop
  | .weak _ (.access _ _) => True
  | _ => False

/-- Not a weak effect. -/
def Eff.IsWeak : Eff → Prop
  | .weak _ _ => True
  | _ => False

/-- An effect at which a single poll stops with the rest after it: a yield (the task woke
itself) or a sleep (the task waits for a wake). -/
inductive Eff.IsStop : Eff → Prop where
  | yield : Eff.IsStop .yield
  | sleep : Eff.IsStop (.task .sleep)

@[simp] theorem Eff.isStop_iff {e : Eff} : e.IsStop ↔ e = .yield ∨ e = .task .sleep := by
  constructor
  · intro h; cases h <;> simp
  · rintro (rfl | rfl)
    · exact .yield
    · exact .sleep

instance (e : Eff) : Decidable e.IsStop := decidable_of_iff _ Eff.isStop_iff.symm

namespace Prog

variable {α β : Type}

/--
What a drop of two futures runs: each future where it stands, the first first, each one stack
entry that runs the stack it owes (`owes`), as Rust drops the two fields of a tuple. A cleanup
that panics starts an unwind and the rest still runs (`runAll`). `div` when a root is not
unfolded yet.
-/
def dropTwo (p : Prog α) (sp : List Cleanup) (q : Prog β) (sq : List Cleanup) : Cleanup :=
  match p.owes sp, q.owes sq with
  | some a, some b => (runAll [(runAll a).toCleanup, (runAll b).toCleanup]).toCleanup
  | _, _ => .div

theorem dropTwo_le {p p' : Prog α} (hp : le p p') {sp sp' : List Cleanup}
    (hsp : Cleanup.StackLe sp sp') {q q' : Prog β} (hq : le q q') {sq sq' : List Cleanup}
    (hsq : Cleanup.StackLe sq sq') : (dropTwo p sp q sq).le (dropTwo p' sp' q' sq') := by
  unfold dropTwo
  cases ha : p.owes sp with
  | none => exact .div _
  | some a =>
    cases hb : q.owes sq with
    | none => exact .div _
    | some b =>
      obtain ⟨a', ha', hla⟩ := owes_le hp hsp ha
      obtain ⟨b', hb', hlb⟩ := owes_le hq hsq hb
      simp only [ha', hb']
      exact toCleanup_le (runAll_le (.cons (toCleanup_le (runAll_le hla))
        (.cons (toCleanup_le (runAll_le hlb)) .nil)))

/--
`both` when the first side is at effect `e`: the walk of the second side to its next node.
`sq0`, `q0`: where the second side stands and the cleanups of the marks it passed before.
`sq`, `q`: the walk from there, through the marks at its root. `left r sq0 q0`: the run after
`e` answered `r`. `da`: the drop of the first side. `dr sq q`: what the run owes when the second
side stands at `q`.
-/
def bothGo (sb : β → Bool) (e : Eff)
    (left : e.Resp → List Cleanup → Prog β → Prog (Option α × Option β)) (da : Prog Unit)
    (dr : List Cleanup → Prog β → Cleanup) (sq0 : List Cleanup) (q0 : Prog β) :
    List Cleanup → Prog β → Prog (Option α × Option β)
  | _, .ret b =>
    if sb b then da.bind fun _ => .mark .pop (.ret (none, some b))
    else .op e fun r => .mark .pop (left r sq0 q0)
  | _, .panic => .panic
  | _, .ub => .ub
  | _, .abort => .abort
  | _, .div => .div
  | sq, .op e' k' =>
    .op .draw fun n =>
      if n % 2 = 0 then .op e fun r => .mark .pop (left r sq0 q0)
      else .op e' fun r' => .mark .pop (.mark (.push (dr sq (k' r')))
        (.mark .here (bothGo sb e left da dr sq (k' r') sq (k' r'))))
  | sq, .mark m q => bothGo sb e left da dr sq0 q0 (m.step sq) q

/--
`both` in one state: the first side stands at `p0` and walks from there through the marks at
its root (`sp`, `p`), the second side stands at `q0`. The state's cleanup is already pushed.
-/
def bothAt (sa : α → Bool) (sb : β → Bool) (sq0 : List Cleanup) (q0 : Prog β)
    (sp0 : List Cleanup) (p0 : Prog α) : List Cleanup → Prog α → Prog (Option α × Option β)
  | _, .ret a =>
    if sa a then (q0.cancel sq0).bind fun _ => .mark .pop (.ret (some a, none))
    else .mark .pop (pushAll sq0 (q0.bind fun b => .ret (some a, some b)))
  | _, .panic => .panic
  | _, .ub => .ub
  | _, .abort => .abort
  | _, .div => .div
  | sp, .op e k =>
    bothGo sb e
      (fun r sq q => .mark (.push (dropTwo (k r) sp q sq))
        (.mark .here (bothAt sa sb sq q sp (k r) sp (k r))))
      (p0.cancel sp0) (fun sq q => dropTwo p0 sp0 q sq) sq0 q0 sq0 q0
  | sp, .mark m p => bothAt sa sb sq0 q0 sp0 p0 (m.step sp) p

/--
Run two programs interleaved. A side that returns a value on which its stop test holds ends the
run, and the other side is dropped where it stands: its component of the result is `none`. The
run stands at its root until its first poll (`here`), so a drop of an unpolled run drops both
sides unpolled, even when a side returns without an effect.
-/
def both (sa : α → Bool) (sb : β → Bool) (p : Prog α) (q : Prog β) :
    Prog (Option α × Option β) :=
  .mark (.push (dropTwo p [] q [])) (.mark .here (bothAt sa sb [] q [] p [] p))

theorem bothGo_le (sb : β → Bool) (e : Eff)
    {left left' : e.Resp → List Cleanup → Prog β → Prog (Option α × Option β)}
    (hl : ∀ r sq sq' q q', Cleanup.StackLe sq sq' → le q q' → le (left r sq q) (left' r sq' q'))
    {da da' : Prog Unit} (hda : le da da') {dr dr' : List Cleanup → Prog β → Cleanup}
    (hdr : ∀ sq sq' q q', Cleanup.StackLe sq sq' → le q q' → (dr sq q).le (dr' sq' q'))
    {q q' : Prog β} (hq : le q q') :
    ∀ {sq0 sq0' : List Cleanup} {q0 q0' : Prog β} {sq sq' : List Cleanup},
      Cleanup.StackLe sq0 sq0' → le q0 q0' → Cleanup.StackLe sq sq' →
      le (bothGo sb e left da dr sq0 q0 sq q) (bothGo sb e left' da' dr' sq0' q0' sq' q') := by
  induction hq with
  | div q => intros; exact .div _
  | ret b =>
    intro _ _ _ _ _ _ hs0 hq0 _
    simp only [bothGo]
    split
    · exact bind_le hda fun _ => le_refl _
    · exact .op e _ _ fun r => .mark _ _ .pop (hl r _ _ _ _ hs0 hq0)
  | panic => intros; exact .panic
  | ub => intros; exact .ub
  | abort => intros; exact .abort
  | op e' k k' h ih =>
    intro _ _ _ _ _ _ hs0 hq0 hs
    simp only [bothGo]
    refine .op .draw _ _ fun n => ?_
    split
    · exact .op e _ _ fun r => .mark _ _ .pop (hl r _ _ _ _ hs0 hq0)
    · exact .op e' _ _ fun r' => .mark _ _ .pop
        (.mark _ _ (.push (hdr _ _ _ _ hs (h r'))) (.mark _ _ .here (ih r' hs (h r') hs)))
  | mark q q' hm _ ih =>
    intro _ _ _ _ _ _ hs0 hq0 hs
    simp only [bothGo]
    exact ih hs0 hq0 (Mark.step_le hm hs)

theorem bothAt_le (sa : α → Bool) (sb : β → Bool) {p p' : Prog α} (hp : le p p') :
    ∀ {sq0 sq0' : List Cleanup} {q0 q0' : Prog β} {sp0 sp0' : List Cleanup} {p0 p0' : Prog α}
      {sp sp' : List Cleanup}, Cleanup.StackLe sq0 sq0' → le q0 q0' →
      Cleanup.StackLe sp0 sp0' → le p0 p0' → Cleanup.StackLe sp sp' →
      le (bothAt sa sb sq0 q0 sp0 p0 sp p) (bothAt sa sb sq0' q0' sp0' p0' sp' p') := by
  induction hp with
  | div p => intros; exact .div _
  | ret a =>
    intro _ _ _ _ _ _ _ _ _ _ hsq0 hq0 _ _ _
    simp only [bothAt]
    split
    · exact bind_le (cancel_le hq0 hsq0) fun _ => le_refl _
    · exact .mark _ _ .pop (pushAll_le hsq0 (bind_le hq0 fun _ => le_refl _))
  | panic => intros; exact .panic
  | ub => intros; exact .ub
  | abort => intros; exact .abort
  | op e k k' h ih =>
    intro _ _ _ _ _ _ _ _ _ _ hsq0 hq0 hsp0 hp0 hsp
    simp only [bothAt]
    exact bothGo_le sb e
      (fun r _ _ _ _ hs hq => .mark _ _ (.push (dropTwo_le (h r) hsp hq hs))
        (.mark _ _ .here (ih r hs hq hsp (h r) hsp)))
      (cancel_le hp0 hsp0) (fun _ _ _ _ hs hq => dropTwo_le hp0 hsp0 hq hs)
      hq0 hsq0 hq0 hsq0
  | mark p p' hm _ ih =>
    intro _ _ _ _ _ _ _ _ _ _ hsq0 hq0 hsp0 hp0 hsp
    simp only [bothAt]
    exact ih hsq0 hq0 hsp0 hp0 (Mark.step_le hm hsp)

/-- `both` respects the order in both programs. -/
theorem both_le (sa : α → Bool) (sb : β → Bool) {p p' : Prog α} (hp : le p p')
    {q q' : Prog β} (hq : le q q') : le (both sa sb p q) (both sa sb p' q') :=
  .mark _ _ (.push (dropTwo_le hp .nil hq .nil))
    (.mark _ _ .here (bothAt_le sa sb hp .nil hq .nil hp .nil))

/-- One recorded response of a run: the effect and what it answered. -/
abbrev Answer := Σ e : Eff, e.Resp

/--
The program after it received the recorded answers. `div` when the record does not fit. The
scope marks passed on the way stay in front (`push`, `pop`), so that a drop of the rest knows
what is owed. The program stops at the next node, so the `here` marks in front of it go. After
a last `yield` or `sleep` it stops before what follows it, and a `here` says so.
-/
def follow (p : Prog α) : List Answer → Prog α
  | [] => p.dropHeres
  | ⟨e', r⟩ :: rest =>
    match p with
    | .op e k =>
      if h : e' = e then
        if e.IsStop ∧ rest = [] then .mark .here (k (h ▸ r))
        else follow (k (h ▸ r)) rest
      else .div
    | .mark .here q => follow q (⟨e', r⟩ :: rest)
    | .mark m q => .mark m (follow q (⟨e', r⟩ :: rest))
    | _ => .div

theorem follow_le {p p' : Prog α} (hp : le p p') (path : List Answer) :
    le (follow p path) (follow p' path) := by
  cases path with
  | nil => simp only [follow]; exact dropHeres_le hp
  | cons a rest =>
    obtain ⟨e', r⟩ := a
    induction hp generalizing rest e' r with
    | div q => exact .div _
    | ret a => exact .div _
    | panic => exact .div _
    | ub => exact .div _
    | abort => exact .div _
    | op e k k' h ih =>
      have hk : ∀ x, le (follow (k x) rest) (follow (k' x) rest) := fun x => by
        cases rest with
        | nil => simp only [follow]; exact dropHeres_le (h x)
        | cons b rest' => exact ih x rest' b.1 b.2
      simp only [follow]
      split
      · split
        · exact .mark _ _ .here (h _)
        · exact hk _
      · exact .div _
    | mark q q' hm _ ih =>
      cases hm with
      | push hc => simp only [follow]; exact .mark _ _ (.push hc) (ih rest e' r)
      | pop => simp only [follow]; exact .mark _ _ .pop (ih rest e' r)
      | here => simp only [follow]; exact ih rest e' r
      | unwind => simp only [follow]; exact .mark _ _ .unwind (ih rest e' r)

/--
Run a program until it returns or is pending. Returns the result if there is one, and the
answers received on the way.

```text
 wait t            one scheduling draw. Not 0: pending, whatever the ticket holds.
                   0: asked as poll t. No reply yet: pending
 lock id, rlock id one scheduling draw. Not 0: pending. 0: asked as tryLock, tryRlock.
                   Busy: pending
 yield, sleep      pending. The stop is recorded, so the rest starts after it
 mark              no effect. The rest keeps it (Prog.follow)
 any other effect  runs as it is
 ub, abort         as in a run: undefined behaviour, or a crash at the current world
```

The draw in front of a polled lock is the pending answer that a lock future may give while the
lock looks free: the lock was handed to an older waiter, or the task has to yield. The draw in
front of a polled ticket is the pending answer of tokio's task budget: every storage backend
hands out a oneshot receiver, whose poll runs `coop::poll_proceed` before it reads, so a
single poll can be pending although the reply is stored. An await is not affected: the budget
is refilled when the task yields, and `wait t` stays one effect.
-/
def pollGo : Prog α → List Answer → Prog (Option α × List Answer)
  | .ret a, path => .ret (some a, path)
  | .panic, _ => .panic
  | .ub, _ => .ub
  | .abort, _ => .abort
  | .div, _ => .div
  | .op (.wait t) k, path =>
    .op .draw fun d =>
      if d = 0 then
        .op (.poll t) fun r =>
          match r with
          | some reply => pollGo (k reply) (path ++ [⟨.wait t, reply⟩])
          | none => .ret (none, path)
      else .ret (none, path)
  | .op .draw k, path => .op .draw fun r => pollGo (k r) (path ++ [⟨.draw, r⟩])
  | .op (.emit ev) k, path => .op (.emit ev) fun r => pollGo (k r) (path ++ [⟨.emit ev, r⟩])
  | .op (.issue q) k, path => .op (.issue q) fun r => pollGo (k r) (path ++ [⟨.issue q, r⟩])
  | .op (.poll t) k, path => .op (.poll t) fun r => pollGo (k r) (path ++ [⟨.poll t, r⟩])
  | .op (.cell (.lock id)) k, path =>
    .op .draw fun d =>
      if d = 0 then
        .op (.cell (.tryLock id)) fun r =>
          match r with
          | some (some v) => pollGo (k (some v)) (path ++ [⟨.cell (.lock id), some v⟩])
          | some none => .ret (none, path)
          | none => pollGo (k none) (path ++ [⟨.cell (.lock id), none⟩])
      else .ret (none, path)
  | .op (.cell (.rlock id)) k, path =>
    .op .draw fun d =>
      if d = 0 then
        .op (.cell (.tryRlock id)) fun r =>
          match r with
          | some (some v) => pollGo (k (some v)) (path ++ [⟨.cell (.rlock id), some v⟩])
          | some none => .ret (none, path)
          | none => pollGo (k none) (path ++ [⟨.cell (.rlock id), none⟩])
      else .ret (none, path)
  | .op (.cell (.new v)) k, path =>
    .op (.cell (.new v)) fun r => pollGo (k r) (path ++ [⟨.cell (.new v), r⟩])
  | .op (.cell (.get id)) k, path =>
    .op (.cell (.get id)) fun r => pollGo (k r) (path ++ [⟨.cell (.get id), r⟩])
  | .op (.cell (.upd id u)) k, path =>
    .op (.cell (.upd id u)) fun r => pollGo (k r) (path ++ [⟨.cell (.upd id u), r⟩])
  | .op (.cell (.tryLock id)) k, path =>
    .op (.cell (.tryLock id)) fun r => pollGo (k r) (path ++ [⟨.cell (.tryLock id), r⟩])
  | .op (.cell (.unlock id v)) k, path =>
    .op (.cell (.unlock id v)) fun r => pollGo (k r) (path ++ [⟨.cell (.unlock id v), r⟩])
  | .op (.cell (.tryRlock id)) k, path =>
    .op (.cell (.tryRlock id)) fun r => pollGo (k r) (path ++ [⟨.cell (.tryRlock id), r⟩])
  | .op (.cell (.runlock id)) k, path =>
    .op (.cell (.runlock id)) fun r => pollGo (k r) (path ++ [⟨.cell (.runlock id), r⟩])
  | .op (.cell (.downgrade id v)) k, path =>
    .op (.cell (.downgrade id v)) fun r => pollGo (k r) (path ++ [⟨.cell (.downgrade id v), r⟩])
  | .op .yield _, path => .ret (none, path ++ [⟨.yield, ()⟩])
  | .op (.weak q o) k, path => .op (.weak q o) fun r => pollGo (k r) (path ++ [⟨.weak q o, r⟩])
  | .op (.task .sleep) _, path => .ret (none, path ++ [⟨.task .sleep, ()⟩])
  | .op (.task .panicking) k, path =>
    .op (.task .panicking) fun r => pollGo (k r) (path ++ [⟨.task .panicking, r⟩])
  | .op (.tls key put) k, path =>
    .op (.tls key put) fun r => pollGo (k r) (path ++ [⟨.tls key put, r⟩])
  | .mark _ p, path => pollGo p path

/-- A poll runs a cell operation that cannot be pending as it is. -/
theorem pollGo_cell (c : CellOp) (k : c.Resp → Prog α) (path : List Answer)
    (hl : ∀ id, c ≠ .lock id) (hr : ∀ id, c ≠ .rlock id) :
    pollGo (.op (.cell c) k) path =
      .op (.cell c) fun r => pollGo (k r) (path ++ [⟨.cell c, r⟩]) := by
  cases c <;> first | exact absurd rfl (hl _) | exact absurd rfl (hr _) | rw [pollGo]

theorem pollGo_le {p p' : Prog α} (hp : le p p') (path : List Answer) :
    le (pollGo p path) (pollGo p' path) := by
  induction hp generalizing path with
  | div q => exact .div _
  | ret a => exact le_refl _
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | op e k k' h ih =>
    cases e with
    | wait t =>
      simp only [pollGo]
      refine .op _ _ _ fun d => ?_
      split
      · refine .op _ _ _ fun r => ?_
        cases r with
        | none => exact le_refl _
        | some reply => exact ih reply _
      · exact le_refl _
    | draw => simp only [pollGo]; exact .op _ _ _ fun r => ih r _
    | emit ev => simp only [pollGo]; exact .op _ _ _ fun r => ih r _
    | issue q => simp only [pollGo]; exact .op _ _ _ fun r => ih r _
    | poll t => simp only [pollGo]; exact .op _ _ _ fun r => ih r _
    | yield => simp only [pollGo]; exact le_refl _
    | weak q o => simp only [pollGo]; exact .op _ _ _ fun r => ih r _
    | task op =>
      cases op with
      | sleep => simp only [pollGo]; exact le_refl _
      | panicking => simp only [pollGo]; exact .op _ _ _ fun r => ih r _
    | tls key put => simp only [pollGo]; exact .op _ _ _ fun r => ih r _
    | cell c =>
      by_cases hl : ∃ id, c = .lock id
      · obtain ⟨id, rfl⟩ := hl
        simp only [pollGo]
        refine .op _ _ _ fun d => ?_
        split
        · refine .op _ _ _ fun r => ?_
          rcases r with _ | _ | v
          · exact ih none _
          · exact le_refl _
          · exact ih (some v) _
        · exact le_refl _
      · by_cases hr : ∃ id, c = .rlock id
        · obtain ⟨id, rfl⟩ := hr
          simp only [pollGo]
          refine .op _ _ _ fun d => ?_
          split
          · refine .op _ _ _ fun r => ?_
            rcases r with _ | _ | v
            · exact ih none _
            · exact le_refl _
            · exact ih (some v) _
          · exact le_refl _
        · rw [pollGo_cell c _ _ (fun id h => hl ⟨id, h⟩) (fun id h => hr ⟨id, h⟩),
            pollGo_cell c _ _ (fun id h => hl ⟨id, h⟩) (fun id h => hr ⟨id, h⟩)]
          exact .op _ _ _ fun r => ih r _
  | mark q q' _ _ ih => simp only [pollGo]; exact ih path

/-! ## Tasks that share one view -/

/-- A cleanup of a task under `M.both`: every weak access is undefined behaviour. -/
def _root_.Commonware.Cleanup.noWeak : Cleanup → Cleanup
  | .done => .done
  | .panic => .panic
  | .ub => .ub
  | .abort => .abort
  | .div => .div
  | .op (.weak _ (.access _ _)) _ => .ub
  | .op (.weak p .fork) k => .op (.weak p .fork) fun r => (k r).noWeak
  | .op (.weak p (.join l r')) k => .op (.weak p (.join l r')) fun r => (k r).noWeak
  | .op .draw k => .op .draw fun r => (k r).noWeak
  | .op (.emit ev) k => .op (.emit ev) fun r => (k r).noWeak
  | .op (.issue q) k => .op (.issue q) fun r => (k r).noWeak
  | .op (.wait t) k => .op (.wait t) fun r => (k r).noWeak
  | .op (.poll t) k => .op (.poll t) fun r => (k r).noWeak
  | .op (.cell c) k => .op (.cell c) fun r => (k r).noWeak
  | .op .yield k => .op .yield fun r => (k r).noWeak
  | .op (.task t) k => .op (.task t) fun r => (k r).noWeak
  | .op (.tls key put) k => .op (.tls key put) fun r => (k r).noWeak

/-- A mark of a task under `M.both`: the cleanup it pushes, with weak accesses undefined. -/
def _root_.Commonware.Mark.noWeak : Mark → Mark
  | .push c => .push c.noWeak
  | .pop => .pop
  | .here => .here
  | .unwind => .unwind

/--
A task under `M.both`, which shares its view with the other side: every weak access of the
tree, and of the cleanups its marks push, is undefined behaviour. Fork and join nodes stay.
-/
def noWeak : Prog α → Prog α
  | .ret a => .ret a
  | .panic => .panic
  | .ub => .ub
  | .abort => .abort
  | .div => .div
  | .op (.weak _ (.access _ _)) _ => .ub
  | .op (.weak p .fork) k => .op (.weak p .fork) fun r => noWeak (k r)
  | .op (.weak p (.join l r')) k => .op (.weak p (.join l r')) fun r => noWeak (k r)
  | .op .draw k => .op .draw fun r => noWeak (k r)
  | .op (.emit ev) k => .op (.emit ev) fun r => noWeak (k r)
  | .op (.issue q) k => .op (.issue q) fun r => noWeak (k r)
  | .op (.wait t) k => .op (.wait t) fun r => noWeak (k r)
  | .op (.poll t) k => .op (.poll t) fun r => noWeak (k r)
  | .op (.cell c) k => .op (.cell c) fun r => noWeak (k r)
  | .op .yield k => .op .yield fun r => noWeak (k r)
  | .op (.task t) k => .op (.task t) fun r => noWeak (k r)
  | .op (.tls key put) k => .op (.tls key put) fun r => noWeak (k r)
  | .mark m p => .mark m.noWeak (noWeak p)

theorem _root_.Commonware.Cleanup.noWeak_le {c c' : Cleanup} (h : c.le c') :
    c.noWeak.le c'.noWeak := by
  induction h with
  | div _ => exact .div _
  | done => exact .done
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | op e k k' _ ih =>
    cases e with
    | weak p o => cases o <;> first | exact .ub | exact .op _ _ _ ih
    | _ => exact .op _ _ _ ih

theorem _root_.Commonware.Mark.noWeak_le {m m' : Mark} (h : m.le m') :
    m.noWeak.le m'.noWeak := by
  cases h with
  | push hc => exact .push (Cleanup.noWeak_le hc)
  | pop => exact .pop
  | here => exact .here
  | unwind => exact .unwind

theorem noWeak_le {p p' : Prog α} (h : le p p') : le p.noWeak p'.noWeak := by
  induction h with
  | div _ => exact .div _
  | ret a => exact .ret a
  | panic => exact .panic
  | ub => exact .ub
  | abort => exact .abort
  | mark _ _ hm _ ih => exact .mark _ _ (Mark.noWeak_le hm) ih
  | op e k k' _ ih =>
    cases e with
    | weak p o => cases o <;> first | exact .ub | exact .op _ _ _ ih
    | _ => exact .op _ _ _ ih

/-- A node that is no weak access stays where it is. -/
theorem noWeak_op {e : Eff} (he : ¬ e.IsAccess) (k : e.Resp → Prog α) :
    (Prog.op e k).noWeak = .op e fun r => (k r).noWeak := by
  cases e with
  | weak p o => cases o <;> first | rfl | exact absurd trivial he
  | _ => rfl

/-- A weak access is undefined behaviour. -/
theorem noWeak_access (p : List Bool) (a : WeakAccess) (n : Nat)
    (k : (Eff.weak p (.access a n)).Resp → Prog α) :
    (Prog.op (.weak p (.access a n)) k).noWeak = .ub := rfl

/-- `noWeak` goes through sequencing. -/
theorem noWeak_bind {β : Type} (p : Prog α) (f : α → Prog β) :
    (p.bind f).noWeak = p.noWeak.bind fun x => (f x).noWeak := by
  induction p with
  | ret a => rfl
  | panic => rfl
  | ub => rfl
  | abort => rfl
  | div => rfl
  | op e k ih =>
    cases e with
    | weak q o =>
      cases o with
      | access a n => rfl
      | fork => simp only [bind_op, noWeak, ih]
      | join l r => simp only [bind_op, noWeak, ih]
    | _ => simp only [bind_op, noWeak, ih]
  | mark m p ih => simp only [bind_mark, noWeak, ih]

/-! ## A panic that a poll hands back

A poll of a hand-written future gets its receiver as `Pin<&mut Self>`. When it panics, the
future keeps what the poll wrote, and its owner drops it on its own unwind path: an awaiting
coroutine first in its cleanup chain, a combinator later with the rest of its state. The
translation passes the receiver by value, so a poll hands the state back on the panic path too
(`Commonware.PollOut.Panicked`). `catchPanic` is the point where a panic becomes that
value, and `unwindRun` runs the owner's drops while the panic is in flight.
-/

/-- `p` whose panics return `none` and whose results return `some`: Rust's
`catch_unwind`. The drops of the unwind ran inside `p` before its panic. -/
def catchPanic : Prog α → Prog (Option α)
  | .ret a => .ret (some a)
  | .panic => .ret none
  | .ub => .ub
  | .abort => .abort
  | .div => .div
  | .op e k => .op e fun r => catchPanic (k r)
  | .mark m p => .mark m (catchPanic p)

theorem catchPanic_le {p p' : Prog α} (h : le p p') : le p.catchPanic p'.catchPanic := by
  induction h with
  | div _ => exact .div _
  | ret a => exact .ret _
  | panic => exact .ret _
  | ub => exact .ub
  | abort => exact .abort
  | op e k k' _ ih => exact .op e _ _ ih
  | mark p p' hm _ ih => exact .mark _ _ hm ih

/-- A catch whose `none` panics again is no catch. -/
theorem catchPanic_bind_rethrow {β : Type} (p : Prog α) (k : α → Prog β) :
    (p.catchPanic.bind fun o => match o with | none => .panic | some a => k a) = p.bind k := by
  induction p with
  | op e f ih => simp only [catchPanic, bind_op, ih]
  | mark m p ih => simp only [catchPanic, bind_mark, ih]
  | _ => rfl

/-- A catch around a sequence: the catch of the first part, then the catch of the rest. -/
theorem catchPanic_bind {β : Type} (p : Prog α) (k : α → Prog β) :
    (p.bind k).catchPanic =
      p.catchPanic.bind fun o => match o with | none => .ret none | some a => (k a).catchPanic := by
  induction p with
  | op e f ih => simp only [catchPanic, bind_op, ih]
  | mark m p ih => simp only [catchPanic, bind_mark, ih]
  | _ => rfl

/--
The cleanups of a stack while a panic unwinds, as `unwindAll`, and then a return: the panic
goes on in the value the caller returns. Each entry is one drop call of a cleanup block, so a
panic that leaves one aborts.
-/
def unwindRun : List Cleanup → Prog Unit
  | [] => .ret ()
  | c :: s => c.unwindStep (unwindRun s) .abort

theorem unwindRun_le {s s' : List Cleanup} (h : Cleanup.StackLe s s') :
    le (unwindRun s) (unwindRun s') := by
  induction h with
  | nil => exact .ret ()
  | cons hc _ ih => exact Cleanup.unwindStep_le hc ih .abort

/-- The unwind of a stack is its run while unwinding, then the panic. -/
theorem unwindAll_eq_unwindRun (s : List Cleanup) :
    unwindAll s = (unwindRun s).bind fun _ => .panic := by
  induction s with
  | nil => rfl
  | cons c s ih =>
    have h : ∀ d : Cleanup, d.andThen (unwindAll s) .abort =
        (d.andThen (unwindRun s) .abort).bind fun _ => .panic := by
      intro d
      induction d with
      | done => exact ih
      | panic => rfl
      | ub => rfl
      | abort => rfl
      | div => rfl
      | op e f ihf => simp only [Cleanup.andThen, bind_op, ihf]
    cases c with
    | done => exact ih
    | div => rfl
    | panic => exact congrArg (Prog.mark .unwind) (h .panic)
    | ub => exact congrArg (Prog.mark .unwind) (h .ub)
    | abort => exact congrArg (Prog.mark .unwind) (h .abort)
    | op e f => exact congrArg (Prog.mark .unwind) (h (.op e f))

end Prog

end Commonware

namespace M

open Commonware

variable {α β : Type}

/-- `m` as a task under `M.both`: every weak access is undefined behaviour. -/
def noWeak (m : M α) : M α := ⟨fun n => (m.tree n).noWeak, fun n => Prog.noWeak_le (m.mono n)⟩

/--
Two futures that one task polls, interleaved, with early stop. See `Prog.both`. They run at
the path of that task, so a weak access in either is an access of that task with its view.
What `M.joinUntil` runs. Separate tasks interleave with `M.both` or `M.par`.
-/
def bothInTask (sa : α → Bool) (sb : β → Bool) (m : M α) (m' : M β) :
    M (Option α × Option β) :=
  ⟨fun n => Prog.both sa sb (m.tree n) (m'.tree n),
    fun n => Prog.both_le sa sb (m.mono n) (m'.mono n)⟩

/--
Run two tasks interleaved, with early stop. See `Prog.both`. Both run at the path of the
current task, so they share one view: a weak access in either side is undefined behaviour
(`M.noWeak`), and no fact about such a run can be proved. Tasks that make weak accesses
interleave with `M.par` (Core/WeakPar.lean), where each task has its own view.
-/
def both (sa : α → Bool) (sb : β → Bool) (m : M α) (m' : M β) : M (Option α × Option β) :=
  bothInTask sa sb m.noWeak m'.noWeak

/-- Run two computations interleaved until both have returned. -/
def join (m : M α) (m' : M β) : M (α × β) := do
  match ← both (fun _ => false) (fun _ => false) m m' with
  | (some a, some b) => pure (a, b)
  | _ => M.unreachable

/-- Run two computations interleaved until one returns. The other one is dropped. -/
def select (m : M α) (m' : M β) : M (α ⊕ β) := do
  match ← both (fun _ => true) (fun _ => true) m m' with
  | (some a, _) => pure (.inl a)
  | (none, some b) => pure (.inr b)
  | _ => M.unreachable

/-- Run a list of computations interleaved until all have returned. -/
def joinAll : List (M α) → M (List α)
  | [] => pure []
  | m :: rest => do
    let (a, as) ← join m (joinAll rest)
    pure (a :: as)

/--
Run a list of computations interleaved. The first result on which `stop` holds ends the run
and drops the others, whose entries are `none`. With `stop` testing for an error this is
`try_join_all`. The computations are futures that the awaiting task polls itself
(`M.bothInTask`).
-/
def joinUntil (stop : α → Bool) : List (M α) → M (List (Option α))
  | [] => pure []
  | m :: rest => do
    let stopped : List (Option α) → Bool := fun l => l.any fun
      | some x => stop x
      | none => true
    let (a, as) ← bothInTask stop stopped m (joinUntil stop rest)
    pure (a :: as.getD (rest.map fun _ => none))

/-- The computation after it received the recorded answers. -/
def after (m : M α) (path : List Prog.Answer) : M α :=
  ⟨fun n => (m.tree n).follow path, fun n => Prog.follow_le (m.mono n) path⟩

/--
One nonblocking poll, returning the result if any and the recorded answers received so far.
-/
def pollOnceWithPath (m : M α) : M (Option α × List Prog.Answer) :=
  ⟨fun n => Prog.pollGo (m.tree n) [], fun n => Prog.pollGo_le (m.mono n) []⟩

/--
What a poll leaves of `m`. After a poll that returned, the future is spent: polling or
awaiting it again panics, as the poll of a finished `async` block panics ("`async fn` resumed
after completion"), and dropping it runs nothing, as its last poll ran what it owned. After a
poll that stopped, it is the rest of `m` after the answers that poll received.
-/
def pollRest (m : M α) : Option α × List Prog.Answer → M α
  | (some _, _) => M.unreachable
  | (none, path) => m.after path

@[simp] theorem pollRest_some (m : M α) (a : α) (path : List Prog.Answer) :
    m.pollRest (some a, path) = M.unreachable := rfl

@[simp] theorem pollRest_none (m : M α) (path : List Prog.Answer) :
    m.pollRest (none, path) = m.after path := rfl

/-- What a poll left, with `k` applied to the rest of a poll that stopped. A spent future stays
spent. -/
def mapRest (k : M α → M α) : Option α × M α → M α
  | (some _, f) => f
  | (none, f) => k f

@[simp] theorem mapRest_some (k : M α → M α) (a : α) (f : M α) : mapRest k (some a, f) = f := rfl

@[simp] theorem mapRest_none (k : M α → M α) (f : M α) : mapRest k (none, f) = k f := rfl

@[simp] theorem mapRest_id (x : Option α × M α) : mapRest (fun f => f) x = x.2 := by
  obtain ⟨o, f⟩ := x
  cases o <;> rfl

/--
One nonblocking poll. Runs `m` until it returns or waits on a request that has not completed.
Returns the result if there is one, and what is left to poll or await later (`M.pollRest`).

```text
 poll returned a     (some a, spent)        a second poll panics, a drop runs nothing
 poll stopped        (none, rest of m)      the rest keeps the scope marks it passed
```
-/
def pollOnce (m : M α) : M (Option α × M α) :=
  ⟨fun n => (Prog.pollGo (m.tree n) []).bind fun x => .ret (x.1, m.pollRest x),
    fun n => Prog.bind_le (Prog.pollGo_le (m.mono n) []) fun _ => Prog.le_refl _⟩

/-! ## Dropping a future

A Rust future dropped at a suspension point runs the destructors of what it owns there. The
scope marks of its tree say what that is (Core/Prog.lean). An extracted async body is
`onDrop (drop of its captures) body`, and each `.await` in it is `withDrop (drop of the locals
live across it) awaitee`. The rest of a poll keeps the marks it passed (`Prog.follow`).

```text
 async fn f(g: G) { a.await; b.await }
   onDrop (drop g) (withDrop (drop g) a >>= fun _ => withDrop c₂ b)
 unstarted           push (drop g), here | pop ...        drop runs drop g
 pending in a        ... push (drop g) | a's own marks    drop runs a's, then drop g
 finished            every push popped                    drop runs nothing
```
-/

/-- `m` without its marks: what it runs as a task, which is not dropped where it stands. -/
def erase (m : M α) : M α := ⟨fun n => (m.tree n).erase, fun n => Prog.erase_le (m.mono n)⟩

@[simp] theorem tree_erase (m : M α) (n : Nat) : m.erase.tree n = (m.tree n).erase := rfl

@[simp] theorem erase_bind (m : M α) (f : α → M β) :
    (m >>= f).erase = m.erase >>= fun a => (f a).erase :=
  M.ext fun n => Prog.erase_bind _ _

@[simp] theorem erase_pure (a : α) : (pure a : M α).erase = pure a := M.ext fun _ => rfl

/-- One scope mark, with no effect. -/
def mark (mk : Mark) : M Unit := lift (.mark mk (.ret ()))

/-- A drop of the future `m` where it stands: the cleanups it owes, innermost first. -/
def cancel (m : M α) : M Unit :=
  ⟨fun n => (m.tree n).cancel [], fun n => Prog.cancel_le (m.mono n) .nil⟩

/-- `m`, owing the cleanup `c` while it runs: the scope of one `.await`. -/
def withDrop (c : M Unit) (m : M α) : M α :=
  ⟨fun n => .mark (.push (c.tree n).toCleanup) ((m.tree n).bind fun a => .mark .pop (.ret a)),
    fun n => .mark _ _ (.push (Prog.toCleanup_le (c.mono n)))
      (Prog.bind_le (m.mono n) fun _ => Prog.le_refl _)⟩

/-- The future `m`, owing `c` until its first poll: an async body and what it captures. -/
def onDrop (c : M Unit) (m : M α) : M α :=
  ⟨fun n => .mark (.push (c.tree n).toCleanup) (.mark .here (.mark .pop (m.tree n))),
    fun n => .mark _ _ (.push (Prog.toCleanup_le (c.mono n))) (.mark _ _ .here
      (.mark _ _ .pop (m.mono n)))⟩

/--
The drops of two parts of one value, `a` first, as Rust's drop glue of a pair runs them. Each
is its own stack entry (`Prog.runAll`): when `a` panics, `b` still runs and the panic goes
on, and a panic in `b` while `a`'s unwinds aborts.

```text
 a        b        result
 done     done     a's effects, then b's
 done     panics   a's effects, b's up to its panic, then panic
 panics   done     a's effects up to its panic, b's, then panic
 panics   panics   each one's effects up to its panic, then abort
```
-/
def dropBoth (a b : M Unit) : M Unit :=
  cancel (withDrop b (withDrop a (mark .here)))

@[simp] theorem tree_dropBoth (a b : M Unit) (n : Nat) :
    (dropBoth a b).tree n = Prog.runAll [(a.tree n).toCleanup, (b.tree n).toCleanup] := rfl

/-- The cleanups `cs` at the fuel `n`, one stack entry each, the first on top. -/
def stackAt (cs : List (M Unit)) (n : Nat) : List Cleanup :=
  cs.map fun c => (c.tree n).toCleanup

theorem stackAt_le (cs : List (M Unit)) (n : Nat) :
    Cleanup.StackLe (stackAt cs n) (stackAt cs (n + 1)) := by
  induction cs with
  | nil => exact .nil
  | cons c cs ih => exact .cons (Prog.toCleanup_le (c.mono n)) ih

/--
The drop of one value whose parts drop with `cs`, in order, each its own stack entry
(`Prog.runAll`), as rustc's drop glue of a struct, a tuple or a slice runs them. When a part
panics, the later parts still drop and the panic goes on. A panic that leaves one of them then
aborts. A part that is itself a value with parts runs its own glue inside its entry.
-/
def dropParts (cs : List (M Unit)) : M Unit :=
  ⟨fun n => Prog.runAll (stackAt cs n), fun n => Prog.runAll_le (stackAt_le cs n)⟩

@[simp] theorem tree_dropParts (cs : List (M Unit)) (n : Nat) :
    (dropParts cs).tree n = Prog.runAll (stackAt cs n) := rfl

theorem dropBoth_eq_dropParts (a b : M Unit) : dropBoth a b = dropParts [a, b] :=
  M.ext fun _ => rfl

/-- The drops `cs` while a panic unwinds, one stack entry each, the first first, then a return:
the caller goes on with the panic itself (`Commonware.PollOut.Panicked`). A panic that leaves
one of them aborts (`Prog.unwindRun`). -/
def unwindRun (cs : List (M Unit)) : M Unit :=
  ⟨fun n => Prog.unwindRun (stackAt cs n), fun n => Prog.unwindRun_le (stackAt_le cs n)⟩

@[simp] theorem tree_unwindRun (cs : List (M Unit)) (n : Nat) :
    (unwindRun cs).tree n = Prog.unwindRun (stackAt cs n) := rfl

/-- Rust's `catch_unwind` around `m`: a panic of `m` returns `none`, after the drops of its
unwind ran inside `m`. A poll turns its panics into `Commonware.PollOut.Panicked` with it. -/
def catchPanic (m : M α) : M (Option α) :=
  ⟨fun n => (m.tree n).catchPanic, fun n => Prog.catchPanic_le (m.mono n)⟩

@[simp] theorem tree_catchPanic (m : M α) (n : Nat) :
    (catchPanic m).tree n = (m.tree n).catchPanic := rfl

/-- A catch whose `none` panics again is no catch. -/
theorem catchPanic_bind_rethrow {β : Type} (m : M α) (k : α → M β) :
    (catchPanic m >>= fun o => match o with | none => M.panic | some a => k a) = m >>= k :=
  M.ext fun n => by
    simp only [tree_bind, tree_catchPanic]
    rw [← Prog.catchPanic_bind_rethrow (m.tree n) (fun a => (k a).tree n)]
    congr 1
    funext o
    cases o <;> rfl

/--
`k` of what `m` returns, and the handler `h` in place of a panic of `m`, after the drops of the
unwind of `m` ran inside it. A generated poll puts it around each statement that can panic,
with `h` the state the poll hands back (`Commonware.PollOut.Panicked`).

```text
 m returns a                       k a
 m panics                          h: the panic goes on in the value that h returns
 m crashes, is undefined, diverges the same
```
-/
def handBack (h : M β) (m : M α) (k : α → M β) : M β :=
  catchPanic m >>= fun o => match o with
    | none => h
    | some a => k a

/-- A hand-back whose handler panics again is no hand-back. -/
theorem handBack_panic (m : M α) (k : α → M β) : handBack M.panic m k = m >>= k := by
  unfold handBack
  exact catchPanic_bind_rethrow m k

/-- The result of a callee that hands back what it borrows: `none`, a panic of the callee,
panics here, after the caller wrote back what the callee left. -/
def rethrow : Option α → M α
  | none => M.panic
  | some a => pure a

/-- A hand-back around a return is the continuation of the value. -/
@[simp] theorem handBack_pure (h : M β) (a : α) (k : α → M β) : handBack h (pure a) k = k a :=
  M.ext fun _ => rfl

/-- A hand-back around `rethrow`: the handler where the callee panicked. -/
@[simp] theorem handBack_rethrow (h : M β) (o : Option α) (k : α → M β) :
    handBack h (rethrow o) k = match o with
      | none => h
      | some a => k a := by
  cases o <;> exact M.ext fun _ => rfl

end M

/-- One nonblocking poll of a future, as `now_or_never` on `&mut fut`. -/
abbrev Future.poll {α : Type} (f : Future α) : M (Option α × Future α) := M.pollOnce f

/-! ## Futures with a hand-written poll -/

/-- `core::task::Poll`. -/
inductive core.task.poll.Poll (T : Type) where
  | Ready (val : T)
  | Pending
  deriving Repr, Inhabited, DecidableEq

/-- `Poll::map`: the output of `Ready` through `f`, `Pending` as it is. -/
def core.task.poll.Poll.map {T U : Type} (self : core.task.poll.Poll T) (f : T → M U) :
    M (core.task.poll.Poll U) :=
  match self with
  | .Ready t => do pure (.Ready (← f t))
  | .Pending => pure .Pending

namespace Commonware

/--
What one poll returns besides the state it left. `Ready` and `Pending` are Rust's `Poll`.
`Panicked`: a panic unwinds out of the poll. The poll's own drops ran, and the state is as the
poll left it, for its owner to drop on the owner's unwind path.

```text
 Rust                                        model
 a poll writes self.a, then panics           (Panicked, the state with a written)
 the awaiting coroutine drops the awaitee    ofPollStep: the drop of that state as one entry
 as left, then its own locals                of the unwind, then the panic
 select! keeps a branch in its tuple         selectPollWith: (Panicked, the tuple as left)
```
-/
inductive PollOut (T : Type) where
  | Ready (t : T)
  | Pending
  | Panicked
  deriving Repr, Inhabited

/-- Rust's `Poll` as the outcome of a poll that did not panic. -/
def PollOut.ofPoll {T : Type} : core.task.poll.Poll T → PollOut T
  | .Ready t => .Ready t
  | .Pending => .Pending

/-- A `Future::poll`: one poll in state `s`, its outcome and the state it left, on every path. -/
abbrev PollFn (S T : Type) := S → M (PollOut T × S)

/-- A poll written with Rust's `Poll`, as the extractor writes a hand-written poll. Its panic
stays a panic of `M`: the state it left there is lost, and its owner drops nothing of it. -/
def PollFn.ofRust {S T : Type} (p : S → M (core.task.poll.Poll T × S)) : PollFn S T :=
  fun s => do
    let (r, s') ← p s
    pure (PollOut.ofPoll r, s')

/-- A poll called from code written with Rust's `Poll`: a poll that panicked panics there, and
the state it handed back is lost. -/
def PollFn.toRust {S T : Type} (p : PollFn S T) : S → M (core.task.poll.Poll T × S) :=
  fun s => do
    let (r, s') ← p s
    match r with
    | .Ready t => pure (.Ready t, s')
    | .Pending => pure (.Pending, s')
    | .Panicked => M.panic

/-- A poll written with Rust's `Poll` that goes to Core and back is the same poll. -/
theorem PollFn.toRust_ofRust {S T : Type} (p : S → M (core.task.poll.Poll T × S)) :
    PollFn.toRust (PollFn.ofRust p) = p := by
  funext s
  simp only [PollFn.toRust, PollFn.ofRust, bind_assoc, pure_bind]
  conv => rhs; rw [← bind_pure (p s)]
  congr 1
  funext x
  obtain ⟨r, s'⟩ := x
  cases r <;> rfl

/-- The outcome of a poll as Rust's `Poll`, where `Panicked` panics. Code that polls a future
writes back the state the poll left first and checks the outcome after, so a panic there hands
back that state too. -/
def PollOut.check {T : Type} : PollOut T → M (core.task.poll.Poll T)
  | .Ready t => pure (.Ready t)
  | .Pending => pure .Pending
  | .Panicked => M.panic

@[simp] theorem PollOut.check_ofPoll {T : Type} (r : core.task.poll.Poll T) :
    PollOut.check (PollOut.ofPoll r) = pure r := by
  cases r <;> rfl

/-- A hand-back around the check of a poll's outcome: the handler where the poll panicked. -/
@[simp] theorem PollOut.handBack_check {T β : Type} (h : M β) (r : PollOut T)
    (k : core.task.poll.Poll T → M β) :
    M.handBack h (PollOut.check r) k = match r with
      | .Ready t => k (.Ready t)
      | .Pending => k .Pending
      | .Panicked => h := by
  cases r <;> exact M.ext fun _ => rfl

/-- A poll called through `PollFn.toRust` is the poll, then the check of its outcome. -/
theorem PollFn.toRust_eq_check {S T : Type} (p : PollFn S T) (s : S) :
    PollFn.toRust p s = (do
      let (r, s') ← p s
      let r ← PollOut.check r
      pure (r, s')) := by
  simp only [PollFn.toRust]
  congr 1
  funext x
  obtain ⟨r, s'⟩ := x
  cases r
  · simp only [PollOut.check, pure_bind]
  · simp only [PollOut.check, pure_bind]
  · exact M.ext fun _ => rfl

/--
The body of the poll loop. `Ready` drops the state the poll left and exits. `Pending` sleeps
until a wake and polls the new state again, owing the drop of that state while it waits. The
wake may never come (`M.sleep`): Rust polls a task again only after a waker it gave is woken,
and nothing in the model says that one will be. `Panicked` drops the state the poll left as
one entry of the unwind, then the panic goes on: the cleanup of Rust's `.await` drops the
awaitee before the locals of the awaiting frame (`M.unwinding` around the await).
-/
def ofPollStep {S T : Type} (drop : S → M Unit) (poll : PollFn S T) (s : S) : M (S ⊕ T) := do
  let r ← poll s
  match r.1 with
  | .Ready t =>
    drop r.2
    pure (.inr t)
  | .Pending =>
    M.withDrop (drop r.2) M.sleep
    pure (.inl r.2)
  | .Panicked =>
    M.unwindRun [drop r.2]
    M.panic

/--
The future of a hand-written poll in state `s`, as `.await` runs it: the awaitee is moved
into the await and dropped there. `drop` is the destructor of the state.

```text
 unstarted                 owes drop s
 pending after a poll      owes drop s', the state that poll left, and sleeps: it is polled
                           again after a wake, or never (M.sleep)
 Ready t                   runs drop s' in the same poll, then returns t
 Panicked                  runs drop s' as an entry of the unwind, then panics
```

So no total post holds across a `Pending` of the loop: the oracle may leave the task asleep. A
total post needs every poll that the run makes to be `Ready`, which is what Rust guarantees
under no assumption about wakers.

A consumer that drops a child at the poll that returned `Ready` (`.await`, `Join`,
`FuturesUnordered`, `Shared`) sees the drop where Rust runs it. A holder that keeps a
finished future and drops it later sees it earlier. `select!` is such a holder: it drops its
tuple of branch futures in field order after the winning poll. `Future.selectWith` takes a
branch as its state, poll and drop for that reason. A branch given as `Future.ofPoll` to
`Future.select` runs its state drop inside the winning poll, before the branches in front of
it.

A hand-written future that the translation makes a computation this way, and that a combinator
then polls as a computation (`Future.branchPoll`), drops its state at a panic of its poll. Rust
drops it later, with the state of that combinator.
-/
def Future.ofPoll {S T : Type} (drop : S → M Unit) (poll : PollFn S T) (s : S) : Future T :=
  M.onDrop (drop s) (rustLoop (ofPollStep drop poll) s)

/--
A future whose value was taken. Polling it panics, as polling `MaybeDone::Gone` or a
completed `Select` does. Dropping it runs nothing.
-/
def Future.taken {α : Type} : Future α := M.unreachable

end Commonware

/-! ## In-task join and select of futures

A task that awaits a join or a select of futures polls them itself. Every poll of the join
polls each child that has not returned once, in order, and is ready when all have returned.
A select polls its futures in order and returns the first that is ready; the other future is
dropped after that poll, never inside one (`commonware_macros::select!` is biased). Between
two polls the task sleeps until a wake (`Future.ofPoll`).

```text
 poll 1:   child a: poll until it is pending     child b: poll until it is pending    Pending
 poll 2:   child a: poll again, ready 1          child b: poll again, ready 2         (1, 2)
```

A yield, a sleep or a pending wait inside a child ends only that child's poll (`M.pollOnce`),
so the other child is still polled in the same poll. `M.join` and `M.select` interleave whole runs
one effect at a time: they are the concurrency of separate tasks.

Dropping a join or a select drops its state (`Future.ofPoll`): an unfinished child where it
stands (`M.cancel`), a finished child's output with the destructor of its type.
-/

/--
The poll of a computation as a branch: one poll, and what it leaves as the new state.

```text
 the poll          outcome     state left
 returned a        Ready a     spent (M.pollRest): a later poll panics, its drop runs nothing
 stopped           Pending     the rest of the computation
 panicked          Panicked    Commonware.Future.taken: a later poll panics, its drop runs
                               nothing
```

A panicked computation ran the drops of its unwind inside the poll, as a coroutine does, and
Rust's coroutine is poisoned after it. The panic is handed back, so the combinator that polls
the computation drops the rest of its own state.
-/
def Future.branchPoll {α : Type} : Commonware.PollFn (Future α) α := fun f => do
  match ← M.catchPanic (M.pollOnce f) with
  | some (some a, rest) => pure (.Ready a, rest)
  | some (none, rest) => pure (.Pending, rest)
  | none => pure (.Panicked, Commonware.Future.taken)

/-- Called from code written with Rust's `Poll`, the poll of a computation is one poll of it. -/
theorem Future.toRust_branchPoll {α : Type} (f : Future α) :
    Commonware.PollFn.toRust Future.branchPoll f = (do
      let (r, rest) ← M.pollOnce f
      match r with
      | some a => pure (core.task.poll.Poll.Ready a, rest)
      | none => pure (core.task.poll.Poll.Pending, rest)) := by
  simp only [Commonware.PollFn.toRust, Future.branchPoll, bind_assoc]
  rw [← M.catchPanic_bind_rethrow (M.pollOnce f)]
  congr 1
  funext o
  rcases o with _ | ⟨_ | a, rest⟩ <;> simp only [pure_bind]

/-- A child of an in-task join: its output once it returned, else what is left to poll. -/
abbrev Future.Child (α : Type) := α ⊕ Future α

/--
One poll of a child that has not returned: the child as the poll left it, or `none` when the
poll panicked. A child that returned is not polled again. The rest of a child that returned
owes nothing: its last poll ran what it owned. A child whose poll panicked ran the drops of its
unwind inside the poll and owes nothing either (`Future.branchPoll`).
-/
def Future.Child.poll {α : Type} : Future.Child α → M (Option (Future.Child α))
  | .inl a => pure (some (.inl a))
  | .inr f => do
    match ← M.catchPanic (M.pollOnce f) with
    | some (some a, _) => pure (some (.inl a))
    | some (none, rest) => pure (some (.inr rest))
    | none => pure none

/-- Dropping a child: its output with `drop`, or the unfinished future where it stands. -/
def Future.Child.drop {α : Type} (drop : α → M Unit) : Future.Child α → M Unit
  | .inl a => drop a
  | .inr f => M.cancel f

/--
One poll of `join`: each child that has not returned is polled once, the first first. When
both returned, their outputs are taken and the children left behind are `Future.taken`. A
child whose poll panicked ends the poll: the join hands back its state with that child spent,
so its owner drops the other child where the panic left it, as Rust's owner drops the `Join`.

```text
 the poll of child 1 panics    Panicked   (taken, child 2 as the poll before left it)
 the poll of child 2 panics    Panicked   (child 1 as this poll left it, taken)
```
-/
def Future.joinPoll {α β : Type} (s : Future.Child α × Future.Child β) :
    M (Commonware.PollOut (α × β) × (Future.Child α × Future.Child β)) := do
  match ← s.1.poll with
  | none => pure (.Panicked, (.inr Commonware.Future.taken, s.2))
  | some a =>
    match ← s.2.poll with
    | none => pure (.Panicked, (a, .inr Commonware.Future.taken))
    | some b =>
      match a, b with
      | .inl x, .inl y =>
        pure (.Ready (x, y), (.inr Commonware.Future.taken, .inr Commonware.Future.taken))
      | _, _ => pure (.Pending, (a, b))

/-- Dropping the state of a join: its two children, in order (`M.dropBoth`). -/
def Future.joinDrop {α β : Type} (da : α → M Unit) (db : β → M Unit)
    (s : Future.Child α × Future.Child β) : M Unit :=
  M.dropBoth (s.1.drop da) (s.2.drop db)

/--
`futures::future::join` of two futures, awaited by one task: its state drops in field order.
`da` and `db` drop an output that a dropped join still holds. (`futures::join!` keeps its
futures in locals and drops them in reverse order.)
-/
def Future.join {α β : Type} (da : α → M Unit) (db : β → M Unit) (f : Future α)
    (g : Future β) : Future (α × β) :=
  Commonware.Future.ofPoll (Future.joinDrop da db) Future.joinPoll (.inr f, .inr g)

/--
One poll of `select`: the first future is polled, and the second only when the first is not
ready. The state keeps both futures, the winner spent (`M.pollRest`). The future that did not
win is dropped with the state, right after the winning poll and before the select returns
(`Future.select`).
-/
def Future.selectPoll {α β : Type} (s : Future α × Future β) :
    M (Commonware.PollOut (α ⊕ β) × (Future α × Future β)) := do
  let (ra, fa) ← Future.branchPoll s.1
  match ra with
  | .Ready a => pure (.Ready (.inl a), (fa, s.2))
  | .Panicked => pure (.Panicked, (fa, s.2))
  | .Pending =>
    let (rb, fb) ← Future.branchPoll s.2
    match rb with
    | .Ready b => pure (.Ready (.inr b), (fa, fb))
    | .Panicked => pure (.Panicked, (fa, fb))
    | .Pending => pure (.Pending, (fa, fb))

/--
Dropping the state of a select: both futures where they stand, in order (`M.dropBoth`). After
the winning poll the winner owes nothing and the other one runs what it owns.
-/
def Future.selectDrop {α β : Type} (s : Future α × Future β) : M Unit :=
  M.dropBoth (M.cancel s.1) (M.cancel s.2)

/-- `select!` of two futures, biased: the first ready result wins. -/
def Future.select {α β : Type} (f : Future α) (g : Future β) : Future (α ⊕ β) :=
  Commonware.Future.ofPoll Future.selectDrop Future.selectPoll (f, g)

/-! ## `select!` over the tuple of its branch futures

`commonware_macros::select!` expands to a biased `tokio::select!` (tokio-1.52.3
src/macros/select.rs:635-750). The macro moves the branch futures into a tuple that lives in
the block of the select. A `poll_fn` closure borrows the tuple and polls the branches in order.
The block ends after the await of that closure, and the tuple drops there: every branch in
field order, the winner in its place, with the state its last poll left.

```text
 select!(a, b, c), b ready at poll k
 polls 1 .. k-1   a pending, b pending, c pending
 poll k           a pending, b Ready v, c not polled
 then             drop a where it stands, drop the state b left, drop c where it stands
```

A branch is a state with its poll and its drop. Its poll runs no drop at `Ready`, so the tuple
keeps the winner's state until the select drops. The tuple is one value whose fields are the
branches: its drop is one stack entry per branch, in field order (`Future.selectAll`,
`M.dropParts`). While a panic unwinds, the tuple is one entry of the unwind: a branch whose drop
panics lets the later branches drop, as Rust's drop glue of the tuple does, and then the process
aborts. A select inside a branch is a future of its own: its tuple drops inside the one
entry of that branch. `Future.select` is the case of two computations: a computation runs the
drops of what it owns before it returns, as a coroutine does, so the drop of a finished one runs
nothing.
-/

/-- One poll of a biased select of two branches. The first branch is polled, and the second
only when the first is pending. No state drops: the tuple keeps both. A branch whose poll
panicked ends the poll, and the select hands back the tuple with that branch as it was left. -/
def Future.selectPollWith {A B α β : Type} (pa : Commonware.PollFn A α)
    (pb : Commonware.PollFn B β) : Commonware.PollFn (A × B) (α ⊕ β) := fun s => do
  let (ra, a) ← pa s.1
  match ra with
  | .Ready x => pure (.Ready (.inl x), (a, s.2))
  | .Panicked => pure (.Panicked, (a, s.2))
  | .Pending =>
    let (rb, b) ← pb s.2
    match rb with
    | .Ready y => pure (.Ready (.inr y), (a, b))
    | .Panicked => pure (.Panicked, (a, b))
    | .Pending => pure (.Pending, (a, b))

/-- The drop of the tuple of a select: the first field, then the second (`M.dropBoth`). -/
def Future.selectDropWith {A B : Type} (da : A → M Unit) (db : B → M Unit) (s : A × B) :
    M Unit :=
  M.dropBoth (da s.1) (db s.2)

/-- `select!` of two branches, awaited: the first ready output wins, and the tuple of branch
states drops in field order after the winning poll. More branches: `Future.selectAll`. -/
def Future.selectWith {A B α β : Type} (pa : Commonware.PollFn A α) (da : A → M Unit)
    (pb : Commonware.PollFn B β) (db : B → M Unit) (a : A) (b : B) : Future (α ⊕ β) :=
  Commonware.Future.ofPoll (Future.selectDropWith da db) (Future.selectPollWith pa pb) (a, b)

/-- `select!` of any number of branches, awaited. `poll` polls the branches in order
(`Future.selectPollWith` nested in the second field), and the first ready output wins. The
tuple of branch states drops after the winning poll as one value, one stack entry per branch in
field order (`M.dropParts`): tokio's `select!` keeps the branch futures in one flat tuple. -/
def Future.selectAll {S α : Type} (poll : Commonware.PollFn S α) (drops : S → List (M Unit))
    (s : S) : Future α :=
  Commonware.Future.ofPoll (fun s => M.dropParts (drops s)) poll s

/-- Two branches: `Future.selectWith` is `Future.selectAll` with the drops of both fields. -/
theorem Future.selectWith_eq_selectAll {A B α β : Type} (pa : Commonware.PollFn A α)
    (da : A → M Unit) (pb : Commonware.PollFn B β) (db : B → M Unit) (a : A) (b : B) :
    Future.selectWith pa da pb db a b =
      Future.selectAll (Future.selectPollWith pa pb) (fun s => [da s.1, db s.2]) (a, b) := by
  unfold Future.selectWith Future.selectAll
  congr 1

/-- The poll of `Future.select` polls its two computations as branches. -/
theorem Future.selectPoll_eq_with {α β : Type} :
    (Future.selectPoll : Future α × Future β → _) =
      Future.selectPollWith Future.branchPoll Future.branchPoll :=
  rfl

/-- `Future.select` is `Future.selectWith` at two computations, each dropped where it stands. -/
theorem Future.select_eq_with {α β : Type} (f : Future α) (g : Future β) :
    Future.select f g =
      Future.selectWith Future.branchPoll M.cancel Future.branchPoll M.cancel f g := by
  simp only [Future.select, Future.selectWith, Future.selectPoll_eq_with]
  rfl
