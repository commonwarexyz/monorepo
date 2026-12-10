// A Std model that discards elements whose drop runs code, without running it.
use std::collections::VecDeque;
pub struct Guard(u64);
impl Drop for Guard {
    fn drop(&mut self) {}
}
pub fn f(q: &mut VecDeque<Guard>) {
    q.truncate(1);
}
