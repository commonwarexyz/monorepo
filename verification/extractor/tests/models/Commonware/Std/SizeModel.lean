-- Test model: functions of another crate whose hand models read the size of a type (exact.rs
-- sized_args). This file is never built.

def pos_size_decl.ext.Table.grow {T : Type} [Commonware.Std.MemSize T] (n : Usize) : M Unit :=
  pure ()
def neg_size_decl_box.ext.Table.grow {T : Type} [Commonware.Std.MemSize T] (n : Usize) : M Unit :=
  pure ()
def neg_size_decl_value.ext.Table.grow {T : Type} [Commonware.Std.MemSize T] (n : Usize) :
    M Unit :=
  pure ()
def neg_size_decl_other.ext.Table.grow {T : Type} [Commonware.Std.MemSize (Option T)]
    (n : Usize) : M Unit :=
  pure ()

-- hashbrown's HashTable::with_capacity, whose model reads the size of the element.
def hashbrown.table.HashTable_Global.with_capacity {T : Type} [Commonware.Std.MemSize T]
    (capacity : Usize) : M (hashbrown.table.HashTable T alloc.alloc.Global) :=
  M.panic

-- The table of a map whose entries are (K, V): the model reads the size of the pair.
def pos_size_pair.ext.Map.with_capacity {K V : Type} [Commonware.Std.MemSize (K × V)]
    (n : Usize) : M Unit :=
  pure ()
def neg_size_pair_nested.ext.Map.with_capacity {K V : Type}
    [Commonware.Std.MemSize (K × Option V)] (n : Usize) : M Unit :=
  pure ()
