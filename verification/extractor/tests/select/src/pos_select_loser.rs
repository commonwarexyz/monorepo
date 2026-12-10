// The second branch holds a value with a destructor across an await. When the first branch
// wins, the select drops the second one part way, and that destructor runs, in Rust and in the
// model: the drop of the tuple of branches cancels each where it stands.
pub struct Noisy(pub u8);

impl Drop for Noisy {
    fn drop(&mut self) {}
}

async fn pause() {}

async fn holds() -> u8 {
    let n = Noisy(1);
    pause().await;
    n.0
}

async fn other() -> u8 {
    2
}

pub async fn f() -> u8 {
    commonware_macros::select! {
        a = other() => a,
        b = holds() => b,
    }
}
