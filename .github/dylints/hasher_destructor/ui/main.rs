// aux-build:commonware_cryptography.rs
// aux-build:dependency.rs

extern crate commonware_cryptography;
extern crate dependency;

use commonware_cryptography::{Hasher, Sponge, Verifier};
use dependency::{Buffer, Wrapper};

macro_rules! hasher {
    ($($hasher:ty),+ $(,)?) => {
        $(impl Hasher for $hasher {
            fn update(&mut self, _: &[u8]) {}
        })+
    };
}

struct Wiped([u64; 8]);

impl Drop for Wiped {
    fn drop(&mut self) {
        self.0 = [0; 8];
    }
}

// The type itself, or a part that it holds inline.
struct Outer {
    length: u64,
    inner: Wiped,
}
struct Array([Wiped; 2]);
struct Tuple((u8, Wiped));
struct OfWorkspace(Sponge);
struct InDependency(Wrapper<Wiped>);
enum Lazy {
    Empty,
    Ready(Wiped),
}
struct Generic<T>(Wiped, T);

hasher!(Wiped, Outer, Array, Tuple, OfWorkspace, InDependency, Lazy,);

impl<T> Hasher for Generic<T> {
    fn update(&mut self, _: &[u8]) {}
}

impl commonware_cryptography::transcript::Hasher for Wiped {}

// A plain state, a destructor of a dependency, a state that other memory holds, and an unknown one.
struct Plain([u64; 8]);
struct OfDependency(Buffer);
struct Shared(std::sync::Arc<Wiped>, Vec<Wiped>, Box<Wiped>);
struct Parameter<T>(T);

// Values that never drop.
struct Dormant(std::mem::ManuallyDrop<Wiped>);
struct Uninitialized(std::mem::MaybeUninit<Wiped>);
struct Empty([Wiped; 0]);

hasher!(Plain, OfDependency, Shared, Dormant, Uninitialized, Empty);

impl<T> Hasher for Parameter<T> {
    fn update(&mut self, _: &[u8]) {}
}

// Other traits, also one with the same name, and types without the trait.
struct Key(Wiped);

impl Key {
    fn sign(&self) {}
}

impl Verifier for Key {}

impl dependency::Hasher for Key {}

fn main() {}
