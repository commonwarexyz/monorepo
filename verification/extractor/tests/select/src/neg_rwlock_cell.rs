// A parking_lot RwLock over a value that cannot live in a cell of the world.
pub fn f(l: &parking_lot::RwLock<std::time::Duration>) -> u64 {
    l.read().as_secs()
}
