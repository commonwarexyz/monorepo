
-- A callable whose state counts its calls and whose destructor bumps a counter cell: the run
-- gives the result, the final state and the number of drops. Its calls do not panic, so it
-- runs none of the drops its caller lends it.
abbrev counted {R : Type} {F : Type} (call : F)
    (run : Commonware.Std.FnSt U64 F → M (R × Commonware.Std.FnSt U64 F)) :
    Option (R × Nat × Nat) :=
  match (do
      let c ← core.sync.atomic.Atomic_Usize.new (0 : Usize)
      let g : Commonware.Std.FnSt U64 F := ⟨fun _ => call, 0, fun _ => do
        let _ ← core.sync.atomic.Atomic_Usize.fetch_add c (1 : Usize)
          core.sync.atomic.Ordering.Relaxed
        pure ()⟩
      let (r, g) ← run g
      let d ← core.sync.atomic.Atomic_Usize.load c core.sync.atomic.Ordering.Relaxed
      pure (r, g.state, d)).run 40 (World.init []) with
    | .ok (r, s, d) _ => some (r, s.toNat, d.val.toNat) | _ => none

-- g x = 10 x + (calls so far): twice calls it at 1 and 2, so 10 + 21. The helper owns the
-- callable last and drops it once. The root gets it back with the state of both calls.
example : counted (R := U64) (fun (s : U64) (x : U64) => pure (x * 10 + s, s + 1))
    (fun g => lean_fnmut_root.pass_on g) = some (⟨31⟩, 2, 1) := by rfl

-- keep k v = (calls so far is even): of the keys 1, 2, 3, 4 in that order, 1 and 3 stay. The
-- root drops the callable once, at its end.
example : counted (R := Usize × alloc.collections.btree.map.BTreeMap U64 U64 alloc.alloc.Global)
    (fun (s : U64) (_ : U64) (_ : U64) => pure (s % 2 == 0, s + 1))
    (fun g => do
      let (n, m, g) ← lean_fnmut_root.retain_by ⟨[(1, 10), (2, 20), (3, 30), (4, 40)]⟩ g
      pure ((n, m), g))
    = some ((⟨2⟩, ⟨[(1, 10), (3, 30)]⟩), 4, 1) := by rfl
