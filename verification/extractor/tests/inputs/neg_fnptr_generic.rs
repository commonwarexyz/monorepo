//! A generic function made into a pointer at a type parameter: make::<u8> and make::<u64> give
//! two different functions of one pointer type (Rust: f() = 2 + 9 = 11). Refused where the
//! pointer is made.

fn size_plus<T>(x: u64) -> u64 {
    x + core::mem::size_of::<T>() as u64
}

fn make<T>() -> fn(u64) -> u64 {
    size_plus::<T>
}

pub fn f() -> u64 {
    make::<u8>()(1) + make::<u64>()(1)
}
