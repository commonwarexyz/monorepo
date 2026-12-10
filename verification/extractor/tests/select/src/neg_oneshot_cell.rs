// A oneshot channel of a value that cannot live in a cell of the world: the model keeps the
// channel's state in a cell (Std/AsyncDeps.lean), and Duration has no Cell instance.
pub fn f() -> bool {
    let (tx, rx) = tokio::sync::oneshot::channel::<std::time::Duration>();
    drop(rx);
    tx.is_closed()
}
