// A type that an unknown_drops entry names drops with the uninterpreted destructor, stated
// by an instance of its own. Its Drop impl is not wired.
pub struct Tree {
    pub parent: Option<Box<Tree>>,
    pub id: u64,
}

impl Drop for Tree {
    fn drop(&mut self) {
        self.id = 0;
    }
}

pub fn f(t: Tree) -> u64 {
    drop(t);
    1
}
