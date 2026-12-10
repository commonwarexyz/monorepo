// The pattern of the first branch can fail. The macro then switches that branch off and
// keeps polling the other, which the translation does not model.
async fn maybe() -> Option<u8> {
    None
}

async fn other() -> u8 {
    0
}

pub async fn f() -> u8 {
    commonware_macros::select! {
        Some(a) = maybe() => a,
        b = other() => b,
    }
}
