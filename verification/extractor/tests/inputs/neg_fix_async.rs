// An async function that awaits a boxed future of itself: the function and its async body
// reach each other, refused at the function.
pub async fn depth(n: u64) -> u64 {
    if n == 0 { 0 } else { Box::pin(depth(n - 1)).await + 1 }
}

pub async fn f(n: u64) -> u64 {
    depth(n).await
}
