-- Rust: f() = 177074. pop 1 takes 4 out, pop 2 reads 7 and sets 17, pop 5 finds a vacant entry
-- (100), remove 3 gives 9, remove 1 finds nothing (1000), get 2 gives 17, get 1 nothing (5000).
example : (match (lean_hashmap_entry.f).run 300 (World.init []) with
    | .ok n _ => some n
    | _ => none) = some (177074 : U64) := by rfl
