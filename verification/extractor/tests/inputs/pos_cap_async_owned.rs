// The async block of an async fn runs once per call and owns the vector it was given.
pub async fn f(v: Vec<u64>) -> usize {
    v.capacity()
}
