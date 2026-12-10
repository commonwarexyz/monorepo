// The same value made by the Default impl of the lock, a trait method.
pub fn f() -> parking_lot::Mutex<std::time::Duration> {
    Default::default()
}
