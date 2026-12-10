// The ? operator converts a payload whose drop changes an atomic into a boxed dyn Error.
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct Bomb(&'static AtomicUsize);

impl fmt::Debug for Bomb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("B")
    }
}

impl fmt::Display for Bomb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("B")
    }
}

impl std::error::Error for Bomb {}

impl Drop for Bomb {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

pub fn f(a: &'static AtomicUsize) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let r: Result<(), Bomb> = Err(Bomb(a));
    r?;
    Ok(())
}
