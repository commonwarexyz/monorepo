//! The hand model of HashTable::with_capacity takes the size of the element (test models
//! SizeModel.lean): the call binds it to the size rustc lays u64 out with.
use hashbrown::HashTable;

pub fn f() -> HashTable<u64> {
    HashTable::with_capacity(4)
}
