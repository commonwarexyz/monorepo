
-- Rust: f() panics with "RefCell already borrowed" (a destructor writes K while the with holds
-- a shared borrow of it).
example : (lean_tl_dtor_held.f).run 300 (World.init []) = .panic := by rfl
