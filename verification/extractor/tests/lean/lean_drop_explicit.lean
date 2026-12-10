
/-- A trait object drops with the uninterpreted destructor. -/
example (e : core.error.Error.Dyn) :
    core.marker.Destruct.drop_glue e = Commonware.Std.unknown_drop e := rfl

/-- An external type without a model whose drop can run code: uninterpreted. -/
example (h : alloc.collections.binary_heap.BinaryHeap U64 alloc.alloc.Global) :
    core.marker.Destruct.drop_glue h = Commonware.Std.unknown_drop h := rfl

/-- An external type without a model whose drop runs nothing. -/
example (p : std.path.PathBuf) : core.marker.Destruct.drop_glue p = pure () := rfl

/-- The holder drops the fields whose drop runs code, in field order, one stack entry each. -/
example (x : lean_drop_explicit.Holder U64) :
    core.marker.Destruct.drop_glue x
      = M.dropParts [Commonware.Std.unknown_drop x.err, Commonware.Std.unknown_drop x.heap] := rfl

/-- A lock guard that a value holds drops through its drop model. -/
example {R T : Type} [Commonware.Cell T] (g : lock_api.mutex.MutexGuard R T) :
    core.marker.Destruct.drop_glue g = lock_api.mutex.MutexGuard.drop g := rfl

example {R T : Type} [Commonware.Cell T] (g : lock_api.rwlock.RwLockWriteGuard R T) :
    core.marker.Destruct.drop_glue g = lock_api.rwlock.RwLockWriteGuard.drop g := rfl

example {R T : Type} (g : lock_api.rwlock.RwLockReadGuard R T) :
    core.marker.Destruct.drop_glue g = lock_api.rwlock.RwLockReadGuard.drop g := rfl
