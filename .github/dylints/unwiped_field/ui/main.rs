// aux-build:zeroize.rs
// aux-build:commonware_cryptography.rs
// aux-build:marked.rs

extern crate commonware_cryptography;
extern crate marked;
extern crate zeroize;

use commonware_cryptography::{PublicKey, Verifier};
use std::{marker::PhantomData, rc::Rc, sync::Arc};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type Guarded = Zeroizing<[u8; 32]>;

#[derive(Clone, Copy)]
enum Version {
    V1,
    V2,
}

struct Scheme([u8; 32]);

impl commonware_cryptography::certificate::Verifier for Scheme {}

struct Wrapped(Guarded, u64);

struct Half(Guarded, [u8; 32]);

/// Fields that need no destructor.
struct Plain<'a, T: ZeroizeOnDrop, K: Verifier> {
    seed: Guarded,
    generic: T,
    public: PublicKey,
    public_generic: K,
    counter: u64,
    version: Version,
    wrapped: Wrapped,
    borrowed: &'a mut [u8; 32],
    optional: Option<Guarded>,
    table: Vec<Guarded>,
    shared: (Arc<Guarded>, Rc<Guarded>),
    boxed: Box<Guarded>,
    pair: [Guarded; 2],
    marker: PhantomData<[u8; 32]>,
}

impl<T: ZeroizeOnDrop, K: Verifier> ZeroizeOnDrop for Plain<'_, T, K> {}

/// The same kinds of fields with bytes that nobody wipes.
struct Forgotten<T> {
    seed: [u8; 32],                        //~ ERROR
    generic: T,                            //~ ERROR
    scheme: Scheme,                        //~ ERROR
    half: Half,                            //~ ERROR
    optional: Option<[u8; 32]>,            //~ ERROR
    table: Vec<u64>,                       //~ ERROR
    shared: Arc<[u8; 32]>,                 //~ ERROR
    counted: Rc<[u8; 32]>,                 //~ ERROR
    boxed: Box<[u8; 32]>,                  //~ ERROR
    pair: [[u8; 32]; 2],                   //~ ERROR
    tuple: (u8, [u8; 32]),                 //~ ERROR
    pointer: *mut u8,                      //~ ERROR
    raw: std::mem::ManuallyDrop<[u8; 32]>, //~ ERROR
    empty: std::mem::MaybeUninit<Guarded>, //~ ERROR
    // The label is public.
    #[cfg_attr(dylint_lib = "unwiped_field", allow(unwiped_field))]
    label: [u8; 32],
}

impl<T> ZeroizeOnDrop for Forgotten<T> {}

enum Loaded {
    Empty,
    Full([u8; 32]), //~ ERROR
}

impl ZeroizeOnDrop for Loaded {}

/// The destructor names the fields itself or through other functions.
struct Direct {
    seed: [u8; 32],
    called: [u8; 32],
    forgotten: [u8; 32],      //~ ERROR
    read_elsewhere: [u8; 32], //~ ERROR
}

impl Drop for Direct {
    fn drop(&mut self) {
        self.seed.zeroize();
        Self::clear(self);
        let other = Other { forgotten: [0; 32] };
        drop(other.forgotten);
        drop(Other::blank().forgotten);
    }
}

struct Other {
    forgotten: [u8; 32],
}

impl Other {
    fn blank() -> Self {
        Other { forgotten: [0; 32] }
    }
}

impl Direct {
    fn clear(&mut self) {
        self.called = [0; 32];
        // A cycle ends.
        if self.called[0] != 0 {
            self.clear();
        }
    }

    fn read(&self) -> u8 {
        self.read_elsewhere[0]
    }
}

impl ZeroizeOnDrop for Direct {}

struct Traits {
    seed: [u8; 32],
    forgotten: [u8; 32], //~ ERROR
    ignored: [u8; 32],   //~ ERROR
}

impl Zeroize for Traits {
    fn zeroize(&mut self) {
        // The derive of `zeroize` takes `self` apart like this.
        match self {
            Traits {
                seed, ignored: _, ..
            } => seed.zeroize(),
        }
        let Other {
            forgotten: _forgotten,
        } = &Other { forgotten: [0; 32] };
    }
}

impl Drop for Traits {
    fn drop(&mut self) {
        (&mut *self).zeroize();
    }
}

impl ZeroizeOnDrop for Traits {}

/// The derive of `zeroize` takes a tuple struct apart like this.
struct Derived([u8; 32], [u8; 32]);

impl Drop for Derived {
    fn drop(&mut self) {
        match self {
            Derived(first, second) => {
                first.zeroize();
                second.zeroize();
            }
        }
    }
}

impl ZeroizeOnDrop for Derived {}

/// A position that the pattern leaves out.
struct Gaps([u8; 32], [u8; 32], [u8; 32]); //~ ERROR

impl Drop for Gaps {
    fn drop(&mut self) {
        let Gaps(first, .., last) = self;
        first.zeroize();
        last.zeroize();
    }
}

impl ZeroizeOnDrop for Gaps {}

/// Each variant has its own fields.
enum Variants {
    First { seed: [u8; 32] },
    Second { seed: [u8; 32] }, //~ ERROR
    Third([u8; 32]),
    Fourth([u8; 32]), //~ ERROR
}

impl Drop for Variants {
    fn drop(&mut self) {
        match self {
            Variants::First { seed } => seed.zeroize(),
            Variants::Third(seed) => seed.zeroize(),
            _ => {}
        }
    }
}

impl ZeroizeOnDrop for Variants {}

/// Types that hold themselves.
enum Tree {
    End,
    Next(Box<Tree>),
    Leaf([u8; 32]),
}

struct Link(Option<Box<Link>>, Guarded);

struct Growing<T>(Option<Box<Growing<(T, T)>>>, T);

struct Recursive {
    tree: Tree,                //~ ERROR
    links: Link,               //~ ERROR
    growing: Growing<Guarded>, //~ ERROR
}

impl ZeroizeOnDrop for Recursive {}

/// Wrappers that suppress a destructor, or that hide a buffer of words.
struct Wrappers {
    dormant: std::mem::ManuallyDrop<Guarded>, //~ ERROR
    words: [std::num::Wrapping<u64>; 4],      //~ ERROR
    table: Vec<std::num::Wrapping<u64>>,      //~ ERROR
    word: std::num::Wrapping<u64>,
    boxed: Box<[Guarded]>,
    boxed_words: Box<[u64]>, //~ ERROR
    handled: std::mem::ManuallyDrop<Guarded>,
}

impl Drop for Wrappers {
    fn drop(&mut self) {
        // SAFETY: Nothing uses the value again.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.handled) };
    }
}

impl ZeroizeOnDrop for Wrappers {}

/// A destructor that reads a field does not wipe it.
struct Read {
    length: [u8; 32],  //~ ERROR
    shared: [u8; 32],  //~ ERROR
    matched: [u8; 32], //~ ERROR
    copied: [u8; 32],  //~ ERROR
    assigned: [u8; 32],
    element: [u8; 32],
    added: [u8; 32],
    borrowed: [u8; 32],
    iterated: Vec<u8>,
    cleared: Vec<u8>,                   // a change, although the bytes stay
    locked: std::sync::Mutex<[u8; 32]>, //~ ERROR
    nested: Other,
}

impl Drop for Read {
    fn drop(&mut self) {
        let _ = self.length.len();
        let _ = &self.shared;
        let _copied = self.copied;
        let Read { ref matched, .. } = *self;
        let _ = matched;
        self.assigned = [0; 32];
        self.element[0] = 0;
        self.added[self.length[0] as usize] ^= 1;
        let borrowed = &mut self.borrowed;
        borrowed.zeroize();
        self.iterated.iter_mut().for_each(|byte| *byte = 0);
        self.nested.forgotten.zeroize();
        self.cleared.clear();
        // The lint does not see a wipe through a shared reference.
        self.locked.lock().unwrap().zeroize();
    }
}

impl ZeroizeOnDrop for Read {}

/// A scheme that verifies certificates can hold the key of a signer.
struct Signer {
    scheme: Scheme, //~ ERROR
    public: PublicKey,
}

impl ZeroizeOnDrop for Signer {}

#[derive(marked::Marked)]
struct Skipped {
    #[zeroize(skip)]
    public: [u8; 32],
    #[zeroize(bound = "", skip)]
    both: [u8; 32],
    #[zeroize(bound = "")]
    bounded: [u8; 32], //~ ERROR
    #[other(skip)]
    other: [u8; 32], //~ ERROR
}

impl ZeroizeOnDrop for Skipped {}

#[derive(marked::Marked)]
enum SkippedVariant {
    #[zeroize(skip)]
    Public([u8; 32]),
    Forgotten([u8; 32]), //~ ERROR
}

impl ZeroizeOnDrop for SkippedVariant {}

/// The fields of `Inner` are not those of a type that dereferences to it.
struct Inner {
    tag: u8,
    key: [u8; 32],
}

impl Inner {
    fn clear(&mut self) {
        self.key.zeroize();
    }
}

macro_rules! dereferences {
    ($($outer:ident),+) => {
        $(impl std::ops::Deref for $outer {
            type Target = Inner;

            fn deref(&self) -> &Inner {
                &self.0
            }
        }

        impl std::ops::DerefMut for $outer {
            fn deref_mut(&mut self) -> &mut Inner {
                &mut self.0
            }
        }

        impl ZeroizeOnDrop for $outer {})+
    };
}

struct Outer(Inner); //~ ERROR

/// The index of `key` is that of the last field here.
struct Shifted(Inner, [u8; 32]); //~ ERROR

struct Method(Inner); //~ ERROR

struct Explicit(Inner); //~ ERROR

struct Projected(Inner);

dereferences!(Outer, Shifted, Method, Explicit, Projected);

impl Drop for Outer {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl Drop for Shifted {
    fn drop(&mut self) {
        self.0.key.zeroize();
        self.key.zeroize();
    }
}

impl Drop for Method {
    fn drop(&mut self) {
        self.clear();
    }
}

impl Drop for Explicit {
    fn drop(&mut self) {
        (**self).key.zeroize();
    }
}

impl Drop for Projected {
    fn drop(&mut self) {
        self.0.key.zeroize();
    }
}

/// Types without the promise.
struct NoMarker([u8; 32]);

impl Verifier for NoMarker {}

trait Unrelated {}

impl Unrelated for NoMarker {}

impl NoMarker {
    fn read(&self) {}
}

mod other {
    pub trait ZeroizeOnDrop {}
}

impl other::ZeroizeOnDrop for NoMarker {}

fn main() {}
