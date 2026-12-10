// A select over three futures that borrow nothing. The first one that finishes wins, in
// the order of the branches, and the others are dropped.
async fn left() -> u8 {
    1
}

async fn middle() -> u8 {
    2
}

async fn right() -> u8 {
    3
}

pub async fn f() -> u8 {
    commonware_macros::select! {
        a = left() => a,
        b = middle() => b + 10,
        _ = right() => 0,
    }
}
