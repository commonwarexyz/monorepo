//! The Rust side of the kernel tests of the generated utils Cached (lean/Commonware/Proofs/
//! UtilsCached.lean): each program on the real utils/src/thread_local.rs, on a fresh thread, so
//! on a fresh thread-local store as the Lean tests run on a fresh world.

use crate::utils_thread_local::Cached;
use std::panic::catch_unwind;

crate::thread_local_cache!(static K: u64);

/// A copy of the pair the key's cell holds: (held, cached value).
fn slot() -> (bool, Option<u64>) {
    K.with(|c| *c.borrow())
}

/// A miss creates 3. The drop puts it back, and a hit runs reset, which sets 12.
fn k1() -> (u64, u64, (bool, Option<u64>)) {
    let g = Cached::take(&K, || Ok::<_, ()>(3), |v| {
        *v = 12;
        Ok(())
    })
    .unwrap();
    let a = *g;
    drop(g);
    let g = Cached::take(&K, || Ok::<_, ()>(7), |v| {
        *v = 12;
        Ok(())
    })
    .unwrap();
    let b = *g;
    drop(g);
    (a, b, slot())
}

/// A second take while the first guard is held panics.
fn k2() -> (u64, u64) {
    let g = Cached::take(&K, || Ok::<_, ()>(1), |_| Ok(())).unwrap();
    let h = Cached::take(&K, || Ok::<_, ()>(2), |_| Ok(())).unwrap();
    (*g, *h)
}

/// A write through the guard is what its drop puts back.
fn k3() -> (bool, Option<u64>) {
    let mut g = Cached::take(&K, || Ok::<_, ()>(0), |_| Ok(())).unwrap();
    *g = 11;
    drop(g);
    slot()
}

/// A reset that panics loses the cached value and frees the slot.
fn k4() -> (bool, Option<u64>) {
    drop(Cached::take(&K, || Ok::<_, ()>(1), |_| Ok(())).unwrap());
    let r = catch_unwind(|| Cached::take(&K, || Ok::<_, ()>(2), |_| panic!("reset")).map(|_| ()));
    assert!(r.is_err());
    slot()
}

/// A create that panics frees the slot.
fn k4b() -> (bool, Option<u64>) {
    let r = catch_unwind(|| {
        Cached::take(&K, || -> Result<u64, ()> { panic!("create") }, |_| Ok(())).map(|_| ())
    });
    assert!(r.is_err());
    slot()
}

/// A reset that writes, then panics: the unwind drops the written value, the slot is free and
/// empty.
fn k5() -> (bool, Option<u64>) {
    drop(Cached::take(&K, || Ok::<_, ()>(1), |_| Ok(())).unwrap());
    let r = catch_unwind(|| {
        Cached::take(&K, || Ok::<_, ()>(2), |v| {
            *v = 8;
            panic!("reset")
        })
        .map(|_| ())
    });
    assert!(r.is_err());
    slot()
}

/// A reset that writes, then fails: take puts the written value back and returns the error.
fn k6() -> (Result<(), u8>, (bool, Option<u64>)) {
    drop(Cached::take(&K, || Ok::<_, u8>(1), |_| Ok(())).unwrap());
    let r = Cached::take(&K, || Ok::<_, u8>(2), |v| {
        *v = 8;
        Err(4u8)
    })
    .map(|_| ());
    (r, slot())
}

/// The run of f on a fresh thread: its value, or PANIC and the message.
fn fresh(f: fn() -> String) -> String {
    std::thread::spawn(move || match catch_unwind(f) {
        Ok(v) => v,
        Err(e) => {
            let msg = e.downcast_ref::<&str>().map(|s| s.to_string());
            format!("PANIC {}", msg.or_else(|| e.downcast_ref::<String>().cloned()).unwrap_or_default())
        }
    })
    .join()
    .unwrap()
}

#[test]
fn cached_kernel_tests() {
    let runs = [
        ("k1", fresh(|| format!("{:?}", k1())), "(3, 12, (false, Some(12)))"),
        ("k2", fresh(|| format!("{:?}", k2())), "PANIC cache already held on this thread"),
        ("k3", fresh(|| format!("{:?}", k3())), "(false, Some(11))"),
        ("k4", fresh(|| format!("{:?}", k4())), "(false, None)"),
        ("k4b", fresh(|| format!("{:?}", k4b())), "(false, None)"),
        ("k5", fresh(|| format!("{:?}", k5())), "(false, None)"),
        ("k6", fresh(|| format!("{:?}", k6())), "(Err(4), (false, Some(8)))"),
    ];
    for (name, got, want) in runs {
        assert_eq!(got, want, "{name}");
    }
}
