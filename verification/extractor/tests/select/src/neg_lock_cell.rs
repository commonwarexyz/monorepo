// A parking_lot Mutex over a value that cannot live in a cell of the world: the model of the
// lock keeps its value in a cell (Std/Sync.lean), and Duration has no Cell instance.
pub fn f(m: &parking_lot::Mutex<std::time::Duration>) -> u64 {
    m.lock().as_secs()
}
