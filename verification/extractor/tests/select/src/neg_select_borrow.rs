// The first branch future holds a mutable borrow. When it loses it is dropped half way, and
// what it did to the place by then is not modelled.
async fn bump(x: &mut u8) -> u8 {
    *x += 1;
    *x
}

async fn other() -> u8 {
    0
}

pub async fn f(x: &mut u8) -> u8 {
    commonware_macros::select! {
        a = bump(x) => a,
        b = other() => b,
    }
}
