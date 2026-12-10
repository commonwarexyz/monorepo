
-- Rust: f() panics with "RefCell already borrowed" (the temporary Ref of the same statement
-- still holds the cell).
example : (lean_refcell_temp.f).run 300 (World.init []) = .panic := by rfl
