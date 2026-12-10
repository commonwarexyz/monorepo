
-- Rust: f() panics with "RefCell already borrowed" (the inner with borrows mutably while the outer
-- one holds a shared borrow).
example : (lean_tl_reenter_held.f).run 300 (World.init []) = .panic := by rfl
