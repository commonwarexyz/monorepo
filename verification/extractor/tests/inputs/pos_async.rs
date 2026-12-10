// A control for async code: awaits in sequence, and async methods that take &mut self. The
// futures hold the borrow of the counter, and each await writes the new counter back.
pub struct Counter {
    pub n: u64,
}

impl Counter {
    pub async fn bump(&mut self, by: u64) -> u64 {
        self.n += by;
        self.n
    }

    pub async fn twice(&mut self, by: u64) -> u64 {
        let a = self.bump(by).await;
        let b = self.bump(by).await;
        a + b
    }
}

pub async fn f(c: &mut Counter) -> u64 {
    c.twice(3).await
}
