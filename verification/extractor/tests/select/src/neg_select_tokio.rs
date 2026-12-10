// A select written with the tokio macro itself can carry conditions, an else branch and a
// random polling order. Only the commonware macro is recognised.
async fn left() -> u8 {
    1
}

async fn right() -> u8 {
    2
}

pub async fn f() -> u8 {
    commonware_macros::__reexport::tokio::select! {
        a = left() => a,
        b = right() => b,
    }
}
