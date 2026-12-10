// A std type whose destructor runs code the model has no model for: dropping a File closes
// its descriptor.
pub fn f(file: std::fs::File) -> u64 {
    let _ = &file;
    1
}
