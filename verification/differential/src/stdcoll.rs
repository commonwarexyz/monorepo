//! Random operation sequences on std collections, for the Lean models in
//! `verification/lean/Commonware/Std/{Iter,Collections,Deque,CoreNum,Format,Formatter}.lean`,
//! `Std/{Adapters,Sets,CoreArray,WriteBack,CoreInst}.lean`.
//! The `fe` texts run the `Display` impl of `commonware_codec::Error`, extracted, over them.
//!
//! One line per sequence: `std <op> ... = <result> ...`, one result token per operation.
//!
//! ```text
//!  op        Rust                                           result
//!  i,k,v     map.insert(k, v)                               old value or -
//!  r,k       map.remove(&k)                                 old value or -
//!  g,k       map.get(&k).copied()                           value or -
//!  l         map.len()                                      number
//!  f / b     map.keys().next() / next_back(), copied        key or -
//!  x         map.last_key_value()                           k:v or -
//!  e,k,v     if let Vacant(e) = map.entry(k) { e.insert(v) }  vac or occ
//!  t,n       keys().rev().take(n).copied().collect()        keys joined by : or .
//!  a,k       keys().any(|&b| b > k)                         true or false
//!  q         map.clone().into_iter() collected              k/v joined by : or .
//!  p,x / o   vec.push(x) / vec.pop()                        ok / value or -
//!  n / y / c vec.len() / is_empty() / clear()               number / bool / ok
//!  w,k       vec.retain(|&x| x != k)                        ok
//!  v         for x in vec.clone() collected                 values joined by : or .
//!  s,a,b     (a..=b) iterated, then one more next()         values joined by :, then ;end
//!  z,r,a,b,n extract_if over .. (r=0) or a..=b (r=1), the       taken k/v joined by :, then
//!            predicate bumps the value and takes it when       ; and the map after the
//!            (value + key) % 3 == 0, n calls of next, drop     iterator is dropped
//!  u,k,v,k,v map.extend(vec![(k, v), (k, v)])                  the map as k/v joined by :
//!  dn,c      deq = VecDeque::with_capacity(c), which panics      ok or panic
//!            when c elements take more than isize::MAX bytes
//!  db,x / dp deq.push_back(x) / deq.pop_front()             ok / value or -
//!  dm,x      *deq.front_mut() = x, then deq.front()         old front or -, :, front or -
//!  di / dr   deq.iter() / for x in &deq, collected          values joined by : or .
//!  do        deq.clone().into_iter() collected              values joined by : or .
//!  ds        deq.iter().map(as usize).fold(0, usize::saturating_add)   number
//!  dx,i      deq[i], which panics past the back            value or panic
//!  dw,i,x    deq[i] = x, which panics past the back        ok or panic
//!  sa,a,b    (a as usize).saturating_add(b as usize)        number
//!  fd,a      format!("{}|{}|{}|{}|{}") of a as u8, u16, u32, u64, usize   the text
//!  fw,a,b    format!("{}", Framed(a, b)): write_str, an integer's    the text
//!            Display::fmt, write!, write_str through one Formatter
//!  fe,k,a,b,c  format!("{};{:?}", e, e) of the codec error of        the text, spaces as _
//!            variant k with payload a or the texts CONTEXTS[b],
//!            CONTEXTS[c]: its Display and its derived Debug
//!  fx,k,a,b,c,m  write!(w, "{}", e) of the codec error of fe into a   ok or err, ;, and the
//!            writer w that holds at most m bytes and refuses a write   text w holds, spaces
//!            that does not fit whole (Cap), then / and the same for    as _
//!            write!(w, "{:?}", e)
//!  fy,a,b,m  write!(w, "{}", Framed(a, b)) into such a writer         the same
//!  dg,s,x,m  write!(w, "{:?}", v) into such a writer, v = None::<u64>   the same
//!            (s=0), Some(x) (1) or x: u64 (2): sees each write_str
//!  db,k,s,F,a,x,o,n,t  write!(w, "{:?}") (s=0) or "{:#?}" (s=1) of     ok or err, ;, and
//!            the derived Debug value k of debug_case into a FailAt     each write as x and
//!            writer that keeps each write and refuses write F on       its bytes in hex,
//!            (a, x, o, n: its fields, t: an index of STRS), or of an   joined by .
//!            error of core (k=9, 10)
//!  fp,s,n    format!("<{}>", Bad(n)) (s=0) or Bad(n).to_string()   the text (. if empty), or
//!                                                                      panic
//!            (s=1): Bad writes b n times and fails when n is odd
//!  bc,n,L    s.copy_to_bytes(n) of s: &[u8] = L, the default of      its bytes, ;, and the
//!            bytes::Buf, which panics past the end                   rest of s, or panic
//!  hx,L      const_hex::encode of the bytes L, given by value as a     the text (. if empty), ;,
//!            HexSrc whose as_ref and drop log                         the log
//!  bg,L      get_u8 of a Buf over L whose calls log (LogBuf)         value or panic, ;, log
//!  bm,k,R,n  put_slice (k=0), put_bytes (1) or put of a LogBuf (2)     ok or panic, ;, log
//!            of n bytes into a BufMut with room R that logs (LogMut)
//!  bv,k,L    s.chunks_vectored(&mut dst) of s: &[u8] = L into k      the count, ;, and the
//!            empty slices, the default of bytes::Buf                 slices joined by /
//!  vg,i      vec.get(i).copied()                            value or -
//!  vm,i,x    vec.get_mut(i), then *r = x, then vec.get(i)   old value or -, :, value or -
//!  vr,k,a,b  vec.get(r) for r = a..b, ..b, a.., .., ..=b (k=0..4)  values joined by : or ., or -
//!  vw,k,a,b,x  vec.get_mut(r) as vr, then fill with x       ok or -
//!  vd,k,a,b,n  vec.drain(r) for r = a..b, ..b, a.., .., a..=b  taken values / the vector,
//!            (k=0..4), n calls of next, then the drop          or panic
//!  pi,k,n    n calls of next on into_iter() of an argument under the bound
//!            impl IntoIterator<Item = u64>: vec (k=0), deque (1), deque.into_iter().map(x ^ 1)
//!            (2), vec.into_iter().chain(deque) (3), [n, 7] (4),
//!            vec.into_iter().filter(|x| x % 3 != 0) (5)        values joined by : or .
//!  de,x,y    deq.extend([x, y])                             the deque joined by : or .
//!  oi,s,x,n  n calls of next on (None, Some(x)) [s].into_iter()   values joined by : or .
//!  io,x,y,z  IoSlice::new(&[x, y, z] as u8), its bytes        bytes joined by : or .
//!  nf,s,L    first_it(q.iter()) (s=0) or first_it(v.iter()) (1)    value or -
//!  ne,s,n,L  n calls of next on into_iter() of &q, &v, &o, &m or    values (k/v for the map)
//!            v.to_vec() (s=0..4), o the first of L or None, m the   joined by : or .
//!            map i -> L[i]
//!  nl,s,n,L  n calls of next on q.iter().filter(p) (s=0) or       values joined by : or .
//!            v.into_iter().filter(p) (1), p = |x| x.0 % 3 != 0
//!  nc,t,n,A,B  n calls of next on a.into_iter().take(t).chain(b)   values joined by : or .
//!  nx,s,t,E,L  m.extend(items.into_iter().take(t).map(f)) with      the map as k/v, or the
//!            m: i -> E[i] and items (x % 4, x) for x in L (s=0),   deque, joined by : or .
//!            or the deque E extended with L (1). f logs m<k>
//!  nv,k,L    <[Noisy; k]>::try_from of a vector of L               values joined by : or ., or
//!                                                                  err: and the vector's values
//!  na,k,b    array::from_fn at length k whose closure counts its   values joined by : or .
//!            calls and makes b * 10 + calls. It logs f<i>
//!  no,s,x    (None, Some(x)) [s].clone()                           value or -
//!  nr,a,b,n,L  v.drain(a..b) of the Noisy of L, n calls of next,    taken / v, values joined
//!            the Drain dropped, then the taken items, then v       by : or .
//!  br,k,L    m.retain(c) on the map i -> Noisy(L[i]) with a        the map as k/v joined by
//!            closure c that owns Noisy(90 + k), counts its calls,  : or .
//!            logs p<key>, keeps (calls + k) % 3 != 0 and adds 10
//!            to a kept value when k = 1; then the map drops
//!  nw,x,S    steps S on clones of one Arc<Noisy> of Noisy(x) and     a letter per step, then
//!            one Weak (arc_case): clone the last, drop the last,      the final upgrade
//!            upgrade and keep, downgrade the first or Weak::new;
//!            then the clones dropped first to last, and an upgrade
//!  nq,x,S    steps S on a tokio oneshot channel of Noisy      a letter per step
//!            (oneshot_case): send Noisy(x), drop the sender, poll
//!            the receiver once (now_or_never), drop the receiver;
//!            then what is left drops, sender first
//!  nk,k,s,x,y  ok_or, unwrap_or, map_or, filter (k=0..3) of        the value or - or panic
//!            Some(Noisy(x)) (s=1) or None, or r.ok() (k=4) of
//!            Ok(Noisy(x)) (s=1) or Err(Noisy(y)), or filter whose
//!            predicate panics at a multiple of 3 (k=5), see option_case
//!  ml,x,S    steps S on a Mutex<u64> of x and at most one guard      a token per step and the
//!            (mutex_case): lock or try_lock, add through a guard,    value of into_inner,
//!            drop the guard, read                                    joined by :
//!  rw,x,S    steps S on an RwLock<u64> of x, read guards and at      a token per step and the
//!            most one write guard (rwlock_case): read or try_read,   value at the end,
//!            write or try_write, drop a guard, read                  joined by :
//!  tq,k,s,x,y  `?` on Ok(Noisy(x)) (s=1) or Err(Noisy(y)) in a fn   o<v>, e<w> or -
//!            returning Result<Noisy, Wrapped> whose From logs f<v>
//!            (k=0), or on Some(Noisy(x)) or None (k=1), see try_case
//!  nz,k,x    NonZero::<u16>/<usize>::new (k=0, 1), u32::try_from   value, -, or the
//!            (x as usize) (2), usize::try_from(x as u32) (3), (x) (4)  error's Debug text
//!  sl,k,L,a,b  len, l[a], split_at(a), copy_from_slice of a list of  value or panic
//!            length a from b, first, l[a] = b, is_empty (k=0..6)
//!  fu,L,S,D  steps S on a FuturesUnordered of tickers that are       a token per step;
//!            pending L[i] times (unordered_case): poll once, push,  log; D: the oracle
//!            clear; then the set drops                              answers of the model
//!  sh,k,n,L,B,t,x,y  size_hint of the std iterator k over L and B    lo/hi before and after
//!            (hint_case), before and after each of n calls of next   each next, joined by :
//!  en,n,L    n calls of next on noisy(L).into_iter().enumerate(),  i/v joined by :; log
//!            each item dropped, then the iterator drops
//!  tj,L,F,lo,hi,P,D  futures::future::try_join_all of ticks pending  p per pending poll, then
//!            L[i] times, failing where F[i] = 1, from an iterator    o<values> or e<v>; log;
//!            whose size hint is (lo, hi), true or not (join_case):   D: the oracle answers of
//!            polled at most P times, then dropped                    the model (big kind)
//!  ri,k,a,b,t  a..=b walked by next until None (k=0), then its     items joined by :, then
//!            start_bound, end_bound and one more next; or           ;bounds as i<v>/e<v> and
//!            (a..=b).any(x == t) (k=1) or .all(x != t) (k=2),       the next; or the bool
//!            whose closure logs s<x> (range_case)                   and the log
//!  on,x,y    Once::call_once twice on one Once with closures that   ok and the log
//!            own Noisy(x) and Noisy(y): the first runs (logs r<x>)
//!            and drops its value, the second is dropped unrun
//!  cr,L      crc_fast::checksum(Crc32Iscsi, L) of the bytes L      the u64 in decimal
//!  ts,k,L    <[u64; k]>::try_from(&L[..]), k = 0..3             values joined by : or ., or
//!                                                                 err
//!  at,k,o,p,x,y  one operation on AtomicU64::new(x) (atomic_case):  the result, ;, and a
//!            load (k=0) or store y (1) at ordering o, swap y (2),   SeqCst load after it, or
//!            fetch_add y (3), fetch_sub y (4), compare_exchange     panic
//!            of x (5) or x ^ 1 (6) with y at orderings o, p, each
//!            Relaxed, Release, Acquire, AcqRel or SeqCst (0..4)
//!  le,s,a    Layout::from_size_align(s, a), whose LayoutError       s/a or err, ;, the log
//!            drops (layout_case)
//!  wc,t,n    Vec::<u8>::with_capacity(n) (t=0) or Vec::<u64> (t=1)  ok<len> or panic
//!  nb,m,L,b  drop of a hashbrown::HashTable of the keys L, the one   ok or panic, ;, the log
//!            at index b loud: its drop panics (bomb_table_case)
//!  sd,k,n,b  drop of a collection of Bomb(0..n), the one at b loud    ok or panic, ;, the log
//!            (b = n: none): slice_drop_case
//!  yo,v,L,S  steps S on views of Bytes::from_owner of a LogOwner     a letter per step, ;, the
//!            of the bytes L whose drop logs o<v> (owner_case)         reads joined by /, ;, log
//!  yv,e,L    Bytes::from of a vector of the bytes L with e spare      len, bytes, is_unique,
//!            bytes of capacity, then a clone (from_vec_case)          is_unique after the clone
//!  yf,c,S    BytesMut::with_capacity(c), extend_from_slice of each    capacity, then the frozen
//!            list of S (joined by /), freeze (freeze_case)            Bytes: len, bytes, is_unique
//!  yk,L      copy_to_bytes(len) of a FadeBuf over L whose            len, bytes, is_unique, ;, log
//!            remaining answers len once, then 0 (fade_case)
//!  ug,k,x    Err(LoudDebug(x)).unwrap() (k=0), .expect("m") (1),      ok or panic, ;, the log
//!            Ok(LoudDebug(x)).unwrap_err() (2), .expect_err("m") (3),
//!            Ok(LoudDebug(x)).unwrap() (4): its Debug logs g<x>, its
//!            drop h<x> (unwrap_case)

//! ```
//!
//! The driver also writes `handle.txt`, one `commonware_runtime::Handle` operation per line,
//! `handle nh,k,x = <value>;<log>` (`handle_case`), which `differential-handle` replays, and
//! `join.txt`, one call of `commonware_utils::futures::try_join_all` per line,
//! `join cj,L,F,lo,hi,P,D = <value>;<log>` (`commonware_join_case`, the operands of `tj`),
//! which `differential-join` replays through the generated function.
//!
//! The operations whose code starts with `n` run on elements of `Noisy`, whose clone logs
//! `c<v>` and whose drop logs `d<v>`. Each makes its collections from the lists in its code
//! (values joined by `:`, or `.`), drops them at its end, and its result is the value, `;`,
//! and the log of the operation joined by `:` (or `.`). So a result shows every clone and
//! drop of an element, in order: those of the operation, then those of its collections.

use bytes::Buf as _;
use commonware_codec::Error as CodecError;
use commonware_utils::{
    TestRng,
    sync::{Mutex, RwLock},
};
use rand::RngExt as _;
use std::{
    collections::{BTreeMap, VecDeque, btree_map::Entry},
    fmt::Write as _,
    io::IoSlice,
    path::Path,
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
};

/// A key: mostly from a small set so that operations collide, sometimes near `u64::MAX`.
fn key(rng: &mut TestRng) -> u64 {
    match rng.random_range(0..10u32) {
        0..7 => rng.random_range(0..12u64),
        7 => u64::MAX - rng.random_range(0..3u64),
        _ => rng.random::<u64>(),
    }
}

/// Items joined by `:`, or `.` for none.
fn join(items: impl Iterator<Item = String>) -> String {
    let v: Vec<String> = items.collect();
    if v.is_empty() {
        ".".to_string()
    } else {
        v.join(":")
    }
}

/// An option rendered as its value or `-`.
fn opt(o: Option<u64>) -> String {
    o.map_or("-".to_string(), |v| v.to_string())
}

/// The first `n` items of `into_iter()` under the bound `IntoIterator<Item = u64>`.
fn pinned_take(items: impl IntoIterator<Item = u64>, n: usize) -> String {
    let mut it = items.into_iter();
    join((0..n).filter_map(|_| it.next()).map(|x| x.to_string()))
}

/// The texts of `Error::Invalid` in `fe`. None holds an underscore.
const CONTEXTS: [&str; 3] = ["Bytes", "", "keys not ascending"];

/// The codec error of variant `k` with payload `a` or the texts `CONTEXTS[b]`, `CONTEXTS[c]`.
/// `Wrapped` is left out: its boxed source has no value in Lean.
fn codec_error(k: u32, a: u64, b: usize, c: usize) -> CodecError {
    match k {
        0 => CodecError::EndOfBuffer,
        1 => CodecError::ExtraData(a as usize),
        2 => CodecError::InvalidVarint(a as usize),
        3 => CodecError::InvalidUsize,
        4 => CodecError::InvalidBool,
        5 => CodecError::InvalidEnum(a as u8),
        6 => CodecError::InvalidLength(a as usize),
        _ => CodecError::Invalid(CONTEXTS[b], CONTEXTS[c]),
    }
}

/// A `Display` impl that writes through both `Formatter` methods and an integer's `fmt`.
struct Framed(u64, usize);

impl std::fmt::Display for Framed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<")?;
        std::fmt::Display::fmt(&self.0, f)?;
        write!(f, "|{}", self.1)?;
        f.write_str(">")
    }
}

/// A writer that holds at most `cap` bytes. A write that does not fit whole is refused and
/// leaves the text as it was.
struct Cap {
    text: String,
    cap: usize,
}

impl std::fmt::Write for Cap {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        if self.text.len() + s.len() > self.cap {
            return Err(std::fmt::Error);
        }
        self.text.push_str(s);
        Ok(())
    }
}

/// A `Display` impl that writes `b` n times and then fails when n is odd.
struct Bad(u64);

impl std::fmt::Display for Bad {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for _ in 0..self.0 {
            f.write_str("b")?;
        }
        if self.0 % 2 == 1 {
            Err(std::fmt::Error)
        } else {
            Ok(())
        }
    }
}

/// `write!(w, "{}", v)` into an empty `Cap` of `cap` bytes: `ok` or `err`, `;`, and the text
/// the writer holds, spaces as `_`.
fn capped(v: &dyn std::fmt::Display, cap: usize) -> String {
    let mut w = Cap {
        text: String::new(),
        cap,
    };
    let r = write!(w, "{v}");
    let r = if r.is_ok() { "ok" } else { "err" };
    format!("{r};{}", w.text.replace(' ', "_"))
}

/// `write!(w, "{:?}", v)` into an empty `Cap` of `cap` bytes, as `capped`.
fn capped_debug(v: &dyn std::fmt::Debug, cap: usize) -> String {
    let mut w = Cap {
        text: String::new(),
        cap,
    };
    let r = write!(w, "{v:?}");
    let r = if r.is_ok() { "ok" } else { "err" };
    format!("{r};{}", w.text.replace(' ', "_"))
}

/// A writer that keeps each write as one item and refuses the write with index `fail`, and so
/// every write after it.
struct FailAt {
    items: Vec<String>,
    fail: usize,
}

impl std::fmt::Write for FailAt {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        if self.items.len() == self.fail {
            return Err(std::fmt::Error);
        }
        self.items.push(s.to_string());
        Ok(())
    }
}

/// Texts for the `str` fields of `debug_case`, ASCII only: quotes, backslashes, newlines, tabs,
/// returns, NUL, DEL and an escape character.
const STRS: [&str; 9] = [
    "",
    "ab",
    "a\"b",
    "x\ny",
    "t\tq\\",
    "\r\0",
    "\u{7f}\u{1b}",
    "\n\n",
    "key: v,",
];

#[derive(Debug)]
#[allow(dead_code)]
struct DbgS {
    a: u64,
    b: Option<u8>,
    c: &'static str,
}

#[derive(Debug)]
#[allow(dead_code)]
struct DbgT(u8, &'static str);

#[derive(Debug)]
#[allow(dead_code)]
enum DbgE {
    A,
    B(usize),
    C { x: u8 },
}

#[derive(Debug)]
#[allow(dead_code)]
struct DbgSix {
    a: u8,
    b: u8,
    c: u8,
    d: u8,
    e: u8,
    f: u8,
}

#[derive(Debug)]
#[allow(dead_code)]
struct DbgV {
    v: Vec<u8>,
    o: Option<Option<u64>>,
}

/// `write!(w, "{v:?}")`, or `"{v:#?}"` when `alt`, into an empty `FailAt` that refuses write
/// `fail`: `ok` or `err`, `;`, and each write as `x` and its bytes in hex, joined by `.`.
fn logged(v: &dyn std::fmt::Debug, alt: bool, fail: usize) -> String {
    let mut w = FailAt {
        items: Vec::new(),
        fail,
    };
    let r = if alt {
        write!(w, "{v:#?}")
    } else {
        write!(w, "{v:?}")
    };
    let r = if r.is_ok() { "ok" } else { "err" };
    let items: Vec<String> = w
        .items
        .iter()
        .map(|s| {
            format!(
                "x{}",
                s.bytes().map(|b| format!("{b:02x}")).collect::<String>()
            )
        })
        .collect();
    format!("{r};{}", items.join("."))
}

/// A `Debug` impl that writes `ALT` on a formatter with `#` and `COMPACT` otherwise.
struct AltProbe;

impl std::fmt::Debug for AltProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if f.alternate() { "ALT" } else { "COMPACT" })
    }
}

/// A `Debug` impl that formats its field with `write!`, which hands the field a formatter of
/// default options.
struct ViaWrite(AltProbe);

impl std::fmt::Debug for ViaWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

/// A `Debug` impl that hands its own formatter to `Display` of a `u32`, whose `pad_integral`
/// writes the empty prefix first under `#`.
struct ViaDisplay(u32);

impl std::fmt::Debug for ViaDisplay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

/// A `TryFromIntError` of the kind that `o` picks: `PosOverflow` from
/// `u32::try_from(usize::MAX)` (0), `NegOverflow` from `u32::try_from(-1i64)` (1), `Zero` from
/// `NonZero::<u32>::try_from(0)` (2).
fn int_error(o: u32) -> std::num::TryFromIntError {
    match o {
        0 => u32::try_from(usize::MAX).unwrap_err(),
        1 => u32::try_from(-1i64).unwrap_err(),
        _ => std::num::NonZero::<u32>::try_from(0u32).unwrap_err(),
    }
}

/// The `Debug` of value `k` through `logged`: derived for a struct, a tuple struct, the three
/// variants of an enum, a struct of six fields and a struct of a vector and a nested option, then
/// `ViaWrite` (7), `ViaDisplay` of the low 32 bits of `a` (8), the `TryFromIntError` of
/// `int_error(o)` (9) and the `TryFromSliceError` of `<[u8; 4]>::try_from` of three bytes (10).
fn debug_case(k: u32, alt: bool, fail: usize, a: u64, x: u8, o: u32, n: u8, t: usize) -> String {
    let s = STRS[t];
    match k {
        0 => logged(
            &DbgS {
                a,
                b: if o == 0 { None } else { Some(x) },
                c: s,
            },
            alt,
            fail,
        ),
        1 => logged(&DbgT(x, s), alt, fail),
        2 => logged(&DbgE::A, alt, fail),
        3 => logged(&DbgE::B(a as usize), alt, fail),
        4 => logged(&DbgE::C { x }, alt, fail),
        5 => logged(
            &DbgSix {
                a: x,
                b: x.wrapping_add(1),
                c: 2,
                d: 3,
                e: 4,
                f: x,
            },
            alt,
            fail,
        ),
        6 => {
            let o = match o {
                0 => None,
                1 => Some(None),
                _ => Some(Some(a)),
            };
            logged(
                &DbgV {
                    v: (0..n).collect(),
                    o,
                },
                alt,
                fail,
            )
        }
        7 => logged(&ViaWrite(AltProbe), alt, fail),
        8 => logged(&ViaDisplay(a as u32), alt, fail),
        9 => logged(&int_error(o), alt, fail),
        _ => logged(&<[u8; 4]>::try_from(&[x; 3][..]).unwrap_err(), alt, fail),
    }
}

/// The value of `f`, or `None` when it panics. The panic message is not printed.
fn quiet_catch<T>(f: impl FnOnce() -> T) -> Option<T> {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    std::panic::set_hook(hook);
    r.ok()
}

/// The log of the operations whose code starts with `n`.
mod log {
    use std::cell::RefCell;

    thread_local! {
        static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    /// Appends the event `tag` of the value `v`.
    pub fn note(tag: char, v: u64) {
        LOG.with(|l| l.borrow_mut().push(format!("{tag}{v}")));
    }

    /// The events since the last call, oldest first.
    pub fn take() -> Vec<String> {
        LOG.with(|l| std::mem::take(&mut *l.borrow_mut()))
    }
}

/// An element whose clone and drop are observable: they log `c<v>` and `d<v>`.
struct Noisy(u64);

impl Clone for Noisy {
    fn clone(&self) -> Self {
        log::note('c', self.0);
        Noisy(self.0)
    }
}

impl Drop for Noisy {
    fn drop(&mut self) {
        log::note('d', self.0);
    }
}

thread_local! {
    /// The clones of `Fussy` made so far and the one that panics (counted from 1, 0 for none).
    static FUSSY_CLONES: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
}

/// An element for `vec![x; n]` (op `fe`): its clone logs `c<v>` and makes `v + 10`, so that a
/// clone and the original drop with different values, and the clone counted by `FUSSY_CLONES`
/// panics. Its drop logs `d<v>`.
struct Fussy(u64);

impl Clone for Fussy {
    fn clone(&self) -> Self {
        log::note('c', self.0);
        let (made, at) = FUSSY_CLONES.with(|c| c.get());
        FUSSY_CLONES.with(|c| c.set((made + 1, at)));
        assert!(made + 1 != at, "the clone panics");
        Fussy(self.0 + 10)
    }
}

impl Drop for Fussy {
    fn drop(&mut self) {
        log::note('d', self.0);
    }
}

/// A short list of small values, so that predicates and keys collide.
fn small_list(rng: &mut TestRng) -> Vec<u64> {
    let n = rng.random_range(0..5usize);
    (0..n).map(|_| rng.random_range(0..7u64)).collect()
}

/// A list as its values joined by `:`, or `.` for none.
fn list_token(l: &[u64]) -> String {
    join(l.iter().map(|x| x.to_string()))
}

/// The elements of a list. Making them logs nothing.
fn noisy(l: &[u64]) -> Vec<Noisy> {
    l.iter().map(|&x| Noisy(x)).collect()
}

/// The first item of an iterator, then the drop of the iterator.
fn first_it<I: Iterator>(mut it: I) -> Option<I::Item> {
    it.next()
}

/// The items of `n` calls of `next` on `into_iter()`, then the drop of the iterator.
fn take_into<I: IntoIterator>(items: I, n: usize) -> Vec<I::Item> {
    let mut it = items.into_iter();
    (0..n).filter_map(|_| it.next()).collect()
}

/// The values of elements joined by `:`, or `.` for none.
fn values<'a>(xs: impl Iterator<Item = &'a Noisy>) -> String {
    join(xs.map(|x| x.0.to_string()))
}

/// `<[T; N]>::try_from` of a vector of `l`: the values of the array, or `err` and the values
/// of the vector it gives back when the lengths differ. Either is then dropped.
fn try_from_vec_case<const N: usize>(l: &[u64]) -> String {
    match <[Noisy; N]>::try_from(noisy(l)) {
        Ok(a) => {
            let shown = values(a.iter());
            drop(a);
            shown
        }
        Err(v) => {
            let shown = format!("err:{}", values(v.iter()));
            drop(v);
            shown
        }
    }
}

/// `array::from_fn` at length `N` with a closure that counts its calls: the values of the
/// array, which it then drops.
fn from_fn_case<const N: usize>(b: u64) -> String {
    let mut calls = 0u64;
    let a: [Noisy; N] = std::array::from_fn(|i| {
        calls += 1;
        log::note('f', i as u64);
        Noisy(b * 10 + calls)
    });
    let shown = values(a.iter());
    drop(a);
    shown
}

/// Steps on the clones of one `Arc<Noisy>` and one `Weak`. Step 0 clones the last clone, 1
/// drops the last clone, 2 upgrades the weak pointer and keeps the clone, 3 downgrades the
/// first clone, or takes `Weak::new()` when there is none. Then the clones drop first to last
/// and the weak pointer is upgraded once more.
fn arc_case(x: u64, steps: &[u32]) -> String {
    let mut held = vec![Arc::new(Noisy(x))];
    let mut weak = Arc::downgrade(&held[0]);
    let mut out = String::new();
    for &s in steps {
        out.push(match s {
            0 => match held.last() {
                Some(a) => {
                    let b = Arc::clone(a);
                    held.push(b);
                    'c'
                }
                None => '-',
            },
            1 => match held.pop() {
                Some(a) => {
                    drop(a);
                    'p'
                }
                None => '-',
            },
            2 => match weak.upgrade() {
                Some(a) => {
                    held.push(a);
                    's'
                }
                None => 'n',
            },
            _ => match held.first() {
                Some(a) => {
                    weak = Arc::downgrade(a);
                    'w'
                }
                None => {
                    weak = Weak::new();
                    'e'
                }
            },
        });
    }
    drop(held);
    out.push(if weak.upgrade().is_some() { 's' } else { 'n' });
    out
}

/// Steps on one `Mutex<u64>` and at most one guard. Step 0 locks, or tries to lock while the
/// guard is held. Step 1 adds 1 through the guard, or with no guard adds 2 through a
/// `try_lock` guard dropped at once. Step 2 drops the guard. Step 3 reads the value through
/// the guard, or under a lock dropped at once. Then the guard drops and `into_inner` ends it.
fn mutex_case(x: u64, steps: &[u32]) -> String {
    let m = Mutex::new(x);
    let mut g = None;
    let mut out = Vec::new();
    for &s in steps {
        out.push(match s {
            0 if g.is_none() => {
                g = Some(m.lock());
                "l".to_string()
            }
            0 => if m.try_lock().is_none() { "b" } else { "f" }.to_string(),
            1 => match g.as_mut() {
                Some(h) => {
                    **h += 1;
                    "i".to_string()
                }
                None => match m.try_lock() {
                    Some(mut h) => {
                        *h += 2;
                        "t".to_string()
                    }
                    None => "b".to_string(),
                },
            },
            2 => if g.take().is_some() { "u" } else { "-" }.to_string(),
            _ => match g.as_ref() {
                Some(h) => (**h).to_string(),
                None => (*m.lock()).to_string(),
            },
        });
    }
    drop(g);
    out.push(m.into_inner().to_string());
    out.join(":")
}

/// Steps on one `RwLock<u64>`, its read guards and at most one write guard. Step 0 takes a
/// read guard, by `try_read` while the write guard is held. Step 1 takes the write guard and
/// adds 1, by `try_write` while any guard is held. Step 2 drops the last read guard, step 3
/// the write guard. Step 4 reads the value through a guard, or under a read guard dropped at
/// once. Then the guards drop, write guard first, and the value is read once more.
fn rwlock_case(x: u64, steps: &[u32]) -> String {
    let l = RwLock::new(x);
    let mut reads = Vec::new();
    let mut w = None;
    let mut out = Vec::new();
    for &s in steps {
        out.push(match s {
            0 if w.is_some() => if l.try_read().is_none() { "b" } else { "f" }.to_string(),
            0 => {
                reads.push(l.read());
                "r".to_string()
            }
            1 if w.is_some() || !reads.is_empty() => {
                if l.try_write().is_none() { "b" } else { "f" }.to_string()
            }
            1 => {
                let mut h = l.write();
                *h += 1;
                w = Some(h);
                "w".to_string()
            }
            2 => if reads.pop().is_some() { "u" } else { "-" }.to_string(),
            3 => if w.take().is_some() { "v" } else { "-" }.to_string(),
            _ => match (w.as_ref(), reads.last()) {
                (Some(h), _) => (**h).to_string(),
                (None, Some(h)) => (**h).to_string(),
                (None, None) => (*l.read()).to_string(),
            },
        });
    }
    drop(w);
    drop(reads);
    out.push((*l.read()).to_string());
    out.join(":")
}

/// Steps on one oneshot channel of `Noisy`. Step 0 sends `Noisy(x)`: `o` when it is
/// accepted, `e` when it comes back, and then it drops. Step 1 drops the sender. Step 2 polls
/// the receiver once: `v` for the value, which then drops, `c` for a closed channel, `p` for
/// pending. Step 3 drops the receiver. A step on a half that is gone, or a poll after a ready
/// one, writes `-`. Then what is left drops, sender first.
fn oneshot_case(x: u64, steps: &[u32]) -> String {
    use futures::FutureExt as _;
    let (tx, rx) = commonware_utils::channel::oneshot::channel::<Noisy>();
    let (mut tx, mut rx, mut ready) = (Some(tx), Some(rx), false);
    let mut out = String::new();
    for &s in steps {
        out.push(match (s, tx.is_some(), rx.is_some() && !ready) {
            (0, true, _) => match tx.take().unwrap().send(Noisy(x)) {
                Ok(()) => 'o',
                Err(v) => {
                    drop(v);
                    'e'
                }
            },
            (1, true, _) => {
                drop(tx.take());
                'x'
            }
            (2, _, true) => match rx.as_mut().unwrap().now_or_never() {
                Some(Ok(v)) => {
                    ready = true;
                    drop(v);
                    'v'
                }
                Some(Err(_)) => {
                    ready = true;
                    'c'
                }
                None => 'p',
            },
            (3, _, _) if rx.is_some() => {
                drop(rx.take());
                'y'
            }
            _ => '-',
        });
    }
    drop(tx);
    drop(rx);
    out
}

/// One `Option` or `Result` method on `Noisy` values: `o.ok_or(Noisy(y))` (k=0),
/// `o.unwrap_or(Noisy(y))` (1), `o.map_or(Noisy(y), f)` with f logging `m<v>` and making
/// `Noisy(v + 10)` (2), `o.filter(|v| v.0 % 2 == 0)` (3), `r.ok()` (4), `o.filter(p)` with a
/// `p` that panics at a multiple of 3 (5: `panic`, after `filter` dropped the value), where o
/// is `Some(Noisy(x))` or `None` and r is `Ok(Noisy(x))` or `Err(Noisy(y))` as `some` says.
/// The value, then its drop.
fn option_case(k: u32, some: bool, x: u64, y: u64) -> String {
    let o = if some { Some(Noisy(x)) } else { None };
    let shown = match k {
        0 => match o.ok_or(Noisy(y)) {
            Ok(v) => format!("ok{}", v.0),
            Err(e) => format!("err{}", e.0),
        },
        1 => o.unwrap_or(Noisy(y)).0.to_string(),
        2 => o
            .map_or(Noisy(y), |v| {
                log::note('m', v.0);
                Noisy(v.0 + 10)
            })
            .0
            .to_string(),
        3 => opt(o.filter(|v| v.0 % 2 == 0).map(|v| v.0)),
        5 => quiet_catch(move || {
            let p = |v: &Noisy| {
                assert!(v.0 % 3 != 0, "the predicate panics");
                v.0 % 2 == 0
            };
            opt(o.filter(p).map(|v| v.0))
        })
        .unwrap_or_else(|| "panic".to_string()),
        _ => {
            drop(o);
            let r = if some { Ok(Noisy(x)) } else { Err(Noisy(y)) };
            opt(r.ok().map(|v| v.0))
        }
    };
    shown
}

/// A random list of steps below `k`, as the steps of the lock and `Arc` cases take them.
fn steps(rng: &mut TestRng, k: u32) -> Vec<u32> {
    (0..rng.random_range(0..9usize))
        .map(|_| rng.random_range(0..k))
        .collect()
}

/// The steps as a token: their digits, or `.` for none.
fn steps_token(s: &[u32]) -> String {
    if s.is_empty() {
        ".".to_string()
    } else {
        s.iter().map(|d| d.to_string()).collect()
    }
}

/// One operation on elements whose clone and drop are observable: its code and its result,
/// the value, then `;` and the log of the operation.
fn noisy_op(rng: &mut TestRng) -> (String, String) {
    assert!(
        log::take().is_empty(),
        "an operation left events in the log"
    );
    let (op, value) = match rng.random_range(0..11u32) {
        0 => {
            let (s, l) = (rng.random_range(0..2u32), small_list(rng));
            let first = if s == 0 {
                let q: VecDeque<Noisy> = noisy(&l).into();
                let x = first_it(q.iter()).map(|x| x.0);
                drop(q);
                x
            } else {
                let v = noisy(&l);
                let x = first_it(v.iter()).map(|x| x.0);
                drop(v);
                x
            };
            (format!("nf,{s},{}", list_token(&l)), opt(first))
        }
        1 => {
            let (s, n, l) = (
                rng.random_range(0..5u32),
                rng.random_range(0..3usize),
                small_list(rng),
            );
            let got = match s {
                0 => {
                    let q: VecDeque<Noisy> = noisy(&l).into();
                    let got = values(take_into(&q, n).into_iter());
                    drop(q);
                    got
                }
                1 => {
                    let v = noisy(&l);
                    let got = values(take_into(&v, n).into_iter());
                    drop(v);
                    got
                }
                2 => {
                    let o: Option<Noisy> = l.first().map(|&x| Noisy(x));
                    let got = values(take_into(&o, n).into_iter());
                    drop(o);
                    got
                }
                3 => {
                    let m: BTreeMap<u64, Noisy> = l
                        .iter()
                        .enumerate()
                        .map(|(i, &x)| (i as u64, Noisy(x)))
                        .collect();
                    let got = take_into(&m, n);
                    let got = join(got.into_iter().map(|(k, v)| format!("{k}/{}", v.0)));
                    drop(m);
                    got
                }
                _ => {
                    let v = noisy(&l);
                    let got = take_into(v.to_vec(), n);
                    let shown = values(got.iter());
                    drop(got);
                    drop(v);
                    shown
                }
            };
            (format!("ne,{s},{n},{}", list_token(&l)), got)
        }
        2 => {
            let (s, n, l) = (
                rng.random_range(0..2u32),
                rng.random_range(0..5usize),
                small_list(rng),
            );
            let got = if s == 0 {
                let q: VecDeque<Noisy> = noisy(&l).into();
                let mut f = q.iter().filter(|x| x.0 % 3 != 0);
                let got: Vec<u64> = (0..n).filter_map(|_| f.next()).map(|x| x.0).collect();
                drop(f);
                drop(q);
                join(got.into_iter().map(|x| x.to_string()))
            } else {
                let mut f = noisy(&l).into_iter().filter(|x| x.0 % 3 != 0);
                let got: Vec<Noisy> = (0..n).filter_map(|_| f.next()).collect();
                let shown = values(got.iter());
                drop(f);
                drop(got);
                shown
            };
            (format!("nl,{s},{n},{}", list_token(&l)), got)
        }
        3 => {
            let (t, n) = (rng.random_range(0..4usize), rng.random_range(0..7usize));
            let (a, b) = (small_list(rng), small_list(rng));
            let mut c = noisy(&a).into_iter().take(t).chain(noisy(&b));
            let got: Vec<Noisy> = (0..n).filter_map(|_| c.next()).collect();
            let shown = values(got.iter());
            drop(c);
            drop(got);
            (
                format!("nc,{t},{n},{},{}", list_token(&a), list_token(&b)),
                shown,
            )
        }
        4 => {
            let (s, t) = (rng.random_range(0..2u32), rng.random_range(0..5usize));
            let (e, l) = (small_list(rng), small_list(rng));
            let shown = if s == 0 {
                let mut m: BTreeMap<u64, Noisy> = e
                    .iter()
                    .enumerate()
                    .map(|(i, &x)| (i as u64, Noisy(x)))
                    .collect();
                let items: Vec<(u64, Noisy)> = l.iter().map(|&x| (x % 4, Noisy(x))).collect();
                m.extend(items.into_iter().take(t).map(|(k, x)| {
                    log::note('m', k);
                    (k, x)
                }));
                let shown = join(m.iter().map(|(k, v)| format!("{k}/{}", v.0)));
                drop(m);
                shown
            } else {
                let mut q: VecDeque<Noisy> = noisy(&e).into();
                q.extend(noisy(&l).into_iter().take(t).map(|x| {
                    log::note('m', x.0);
                    x
                }));
                let shown = values(q.iter());
                drop(q);
                shown
            };
            (
                format!("nx,{s},{t},{},{}", list_token(&e), list_token(&l)),
                shown,
            )
        }
        5 => {
            let (k, b) = (rng.random_range(0..4u32), rng.random_range(0..5u64));
            let shown = match k {
                0 => from_fn_case::<0>(b),
                1 => from_fn_case::<1>(b),
                2 => from_fn_case::<2>(b),
                _ => from_fn_case::<3>(b),
            };
            (format!("na,{k},{b}"), shown)
        }
        6 => {
            let (k, l) = (rng.random_range(0..4u32), small_list(rng));
            let shown = match k {
                0 => try_from_vec_case::<0>(&l),
                1 => try_from_vec_case::<1>(&l),
                2 => try_from_vec_case::<2>(&l),
                _ => try_from_vec_case::<3>(&l),
            };
            (format!("nv,{k},{}", list_token(&l)), shown)
        }
        7 => {
            let (n, l) = (rng.random_range(0..4usize), small_list(rng));
            let sum = noisy(&l).into_iter().take(n).fold(0u64, |a, x| a + x.0);
            (format!("nd,{n},{}", list_token(&l)), sum.to_string())
        }
        8 => {
            let l = small_list(rng);
            let a = rng.random_range(0..=l.len());
            let (b, n) = (rng.random_range(a..=l.len()), rng.random_range(0..3usize));
            let mut v = noisy(&l);
            let mut d = v.drain(a..b);
            let taken: Vec<Noisy> = (0..n).filter_map(|_| d.next()).collect();
            drop(d);
            let shown = format!("{}/{}", values(taken.iter()), values(v.iter()));
            drop(taken);
            drop(v);
            (format!("nr,{a},{b},{n},{}", list_token(&l)), shown)
        }
        9 => {
            let (k, l) = (rng.random_range(0..3u64), small_list(rng));
            let mut m: BTreeMap<u64, Noisy> = l
                .iter()
                .enumerate()
                .map(|(i, &x)| (i as u64, Noisy(x)))
                .collect();
            let owned = Noisy(90 + k);
            let mut calls = 0u64;
            m.retain(move |key, v| {
                let _held = &owned;
                calls += 1;
                log::note('p', *key);
                let keep = (calls + k) % 3 != 0;
                if keep && k == 1 {
                    v.0 += 10;
                }
                keep
            });
            let shown = join(m.iter().map(|(key, v)| format!("{key}/{}", v.0)));
            drop(m);
            (format!("br,{k},{}", list_token(&l)), shown)
        }
        _ => {
            let (s, x) = (rng.random_range(0..2u32), rng.random_range(0..7u64));
            let o = if s == 1 { Some(Noisy(x)) } else { None };
            let c = o.clone();
            let shown = opt(c.as_ref().map(|x| x.0));
            drop(c);
            drop(o);
            (format!("no,{s},{x}"), shown)
        }
    };
    let events = join(log::take().into_iter());
    (op, format!("{value};{events}"))
}

/// One operation at the limits of a model, from a stream of its own so that the other streams
/// draw as before: `wc` (a capacity past isize::MAX bytes), `nb` (a table drop that panics),
/// `nh` at a capacity whose table does not fit, `nk` k=5 (a predicate that panics), and the table
/// scripts `nh`, `vec![x; n]` (`fe`) and the integer edges `up`. Its code, then the value, `;`
/// and the log.
fn limit_op(rng: &mut TestRng) -> (String, String) {
    assert!(
        log::take().is_empty(),
        "an operation left events in the log"
    );
    let (op, value) = match rng.random_range(0..7u32) {
        0 => {
            // A capacity past isize::MAX bytes panics before any allocation. The others the op
            // takes allocate at most 800 bytes: a larger one would make the allocator abort.
            let t = rng.random_range(0..2u32);
            let caps: [usize; 6] = if t == 0 {
                [0, 1, 100, 1 << 63, (1 << 63) + 1, usize::MAX]
            } else {
                [0, 1, 100, 1 << 60, (1 << 60) + 1, usize::MAX]
            };
            let n = caps[rng.random_range(0..6usize)];
            let len = quiet_catch(|| {
                if t == 0 {
                    Vec::<u8>::with_capacity(n).len()
                } else {
                    Vec::<u64>::with_capacity(n).len()
                }
            });
            (
                format!("wc,{t},{n}"),
                len.map_or("panic".to_string(), |l| format!("ok{l}")),
            )
        }
        1 => {
            let mode = rng.random_range(0..2u64);
            let mut l: Vec<u64> = (0..100).collect();
            for i in (1..100).rev() {
                l.swap(i, rng.random_range(0..=i));
            }
            l.truncate(rng.random_range(1..40usize));
            let b = rng.random_range(0..l.len());
            (
                format!("nb,{mode},{},{b}", list_token(&l)),
                bomb_table_case(mode, &l, b),
            )
        }
        2 => {
            // A table whose bucket count or layout passes isize::MAX bytes: hashbrown panics
            // before it allocates.
            let mode = rng.random_range(0..2u64);
            let cap = [1usize << 59, 1 << 60, 1 << 61, usize::MAX][rng.random_range(0..4usize)];
            let p = rng.random_range(0..200u64);
            let steps = table_steps(rng, 0);
            let token = join(steps.iter().map(|(s, k)| format!("{s}{k}")));
            (
                format!("nh,{mode},{cap},{p},{token}"),
                table_script(mode, cap, p, &steps),
            )
        }
        4 => {
            let mode = rng.random_range(0..2u64);
            let cap = [0usize, 3, 14, 28, 56, 56][rng.random_range(0..6usize)];
            let p = rng.random_range(0..200u64);
            let steps = table_steps(rng, cap);
            let token = join(steps.iter().map(|(s, k)| format!("{s}{k}")));
            (
                format!("nh,{mode},{cap},{p},{token}"),
                table_script(mode, cap, p, &steps),
            )
        }
        5 => {
            let (x, n, k) = (
                rng.random_range(0..7u64),
                rng.random_range(0..5usize),
                rng.random_range(0..5u64),
            );
            FUSSY_CLONES.with(|c| c.set((0, k)));
            let shown = quiet_catch(|| {
                let v = vec![Fussy(x); n];
                let shown = join(v.iter().map(|f| f.0.to_string()));
                drop(v);
                shown
            });
            (
                format!("fe,{x},{n},{k}"),
                shown.unwrap_or_else(|| "panic".to_string()),
            )
        }
        6 => {
            const EDGE: [u64; 8] = [0, 1, 2, 3, (1 << 63) - 1, 1 << 63, (1 << 63) + 1, u64::MAX];
            let pick = |rng: &mut TestRng| {
                if rng.random_bool(0.5) {
                    EDGE[rng.random_range(0..8usize)] as usize
                } else {
                    rng.random_range(0..u64::MAX) as usize
                }
            };
            // Half of the time a pair whose product is 2^64 or next to it, or 2^63 itself.
            const PAIRS: [(usize, usize); 6] = [
                (1 << 63, 2),
                (1 << 63, 1),
                ((1 << 63) - 1, 2),
                (1 << 32, 1 << 32),
                ((1 << 63) + 1, 2),
                (usize::MAX, 1),
            ];
            let (a, b) = if rng.random_bool(0.5) {
                PAIRS[rng.random_range(0..6usize)]
            } else {
                (pick(rng), pick(rng))
            };
            let npot = quiet_catch(|| a.next_power_of_two())
                .map_or("panic".to_string(), |p| p.to_string());
            (
                format!("up,{a},{b}"),
                format!("{npot}/{}", a.saturating_mul(b)),
            )
        }
        _ => {
            let (s, x, y) = (
                rng.random_range(0..2u32),
                rng.random_range(0..7u64),
                rng.random_range(0..7u64),
            );
            (format!("nk,5,{s},{x},{y}"), option_case(5, s == 1, x, y))
        }
    };
    let events = join(log::take().into_iter());
    (op, format!("{value};{events}"))
}

/// One operation at an edge of a model that the other streams do not reach, from a stream of
/// its own.
///
/// ```text
///  op        Rust                                               result
///  ge,k,a,b,L  L.get(r) for r = a..b, ..b, a.., .., ..=b (k=0..4) or  values joined by :, . or -
///            L.get(a) (k=5), with bounds at or near usize::MAX
///  hd,n,s    a HashMap of the keys 0..n to Bombs, then its drop;      ok or panic, /, the log
///            the lone entry's drop panics when s is 1                 sorted
///  tp,s      the drop of (Bomb(1), Bomb(2)) whose part s panics       ok or panic
///            (s=0: none)
///  nh,0,28,p,S  table_script of a table that rehashes in place while  as nh
///            its hasher panics at key p, elements not yet in place
///            (p = 99: no panic)
///  sd,k,n,b  slice_drop_case                                       ok or panic
/// ```
fn edge_op(rng: &mut TestRng) -> (String, String) {
    assert!(
        log::take().is_empty(),
        "an operation left events in the log"
    );
    let (op, value) = match rng.random_range(0..5u32) {
        0 => {
            // An inclusive end of usize::MAX has no end + 1: get returns None, not a wrapped range.
            let l: Vec<u64> = (0..rng.random_range(0..4u64)).collect();
            let edges = [0usize, 1, l.len(), usize::MAX - 1, usize::MAX];
            let k = rng.random_range(0..6u32);
            let a = edges[rng.random_range(0..5usize)];
            let b = if rng.random_bool(0.5) {
                usize::MAX
            } else {
                edges[rng.random_range(0..5usize)]
            };
            let s = |s: Option<&[u64]>| {
                s.map_or("-".to_string(), |s| join(s.iter().map(|x| x.to_string())))
            };
            let r = match k {
                0 => s(l.get(a..b)),
                1 => s(l.get(..b)),
                2 => s(l.get(a..)),
                3 => s(l.get(..)),
                4 => s(l.get(..=b)),
                _ => opt(l.get(a).copied()),
            };
            (format!("ge,{k},{a},{b},{}", list_token(&l)), r)
        }
        1 => {
            // hashbrown drops the entries in bucket order, which RandomState decides: each drops
            // once. A panic of one drop leaks the entries after it, so only a lone entry panics.
            let n = rng.random_range(0..6u64);
            let loud = n == 1 && rng.random_bool(0.5);
            let mut m = std::collections::HashMap::new();
            for k in 0..n {
                m.insert(k, Bomb(k, loud));
            }
            let v = quiet_catch(move || drop(m)).map_or("panic", |()| "ok");
            let mut ev = log::take();
            ev.sort();
            (
                format!("hd,{n},{}", u8::from(loud)),
                format!("{v}/{}", join(ev.into_iter())),
            )
        }
        3 => {
            // The keys 0, 3, .., 81 fill buckets 0..27 of a table of 32 buckets (capacity 28,
            // mode 0: key 3j hashes to bucket j) as one run, so each remove leaves DELETED and no
            // growth. Key 84 then wants bucket 28, EMPTY, with at most half the capacity in use:
            // hashbrown rehashes in place (src/raw.rs reserve_rehash, rehash_in_place), and when
            // the hasher panics, its guard drops the elements not yet in place in index order.
            let keys: Vec<u64> = (0..28).map(|j| 3 * j).collect();
            let mut gone = keys.clone();
            for i in (1..gone.len()).rev() {
                gone.swap(i, rng.random_range(0..=i));
            }
            gone.truncate(rng.random_range(15..28usize));
            let kept: Vec<u64> = keys.iter().copied().filter(|k| !gone.contains(k)).collect();
            let p = if rng.random_bool(0.8) {
                kept[rng.random_range(0..kept.len())]
            } else {
                99
            };
            let mut steps: Vec<(char, u64)> = keys.iter().map(|&k| ('i', k)).collect();
            steps.extend(gone.iter().map(|&k| ('r', k)));
            steps.push(('i', 84));
            steps.push(('s', 0));
            let token = join(steps.iter().map(|(s, k)| format!("{s}{k}")));
            (
                format!("nh,0,28,{p},{token}"),
                table_script(0, 28, p, &steps),
            )
        }
        4 => {
            // Drop glue of a slice drops each element as its own stack entry.
            let k = rng.random_range(1..8u32);
            let n = if k == 7 { 3 } else { rng.random_range(0..6u64) };
            let b = rng.random_range(0..=n);
            (
                format!("sd,{k},{n},{b}"),
                slice_drop_case(k, n, b).to_string(),
            )
        }
        _ => {
            // Tuple drop glue drops the second part also after the drop of the first panicked.
            let s = rng.random_range(0..3u32);
            let t = (Bomb(1, s == 1), Bomb(2, s == 2));
            let v = quiet_catch(move || drop(t)).map_or("panic", |()| "ok");
            (format!("tp,{s}"), v.to_string())
        }
    };
    let events = join(log::take().into_iter());
    (op, format!("{value};{events}"))
}

/// The hash of key `k` in a table script: mode 0 crowds the keys into three tags and 64 home
/// buckets, so that probes are long and tags collide, mode 1 spreads them.
fn table_hash(mode: u64, k: u64) -> u64 {
    if mode == 0 {
        ((k % 3) << 57) | (k / 3 % 64)
    } else {
        k.wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }
}

/// A script of `hashbrown::HashTable<Noisy>` calls (op `nh`), for Std/HashTableOps.lean: the table
/// of `with_capacity(cap)` (`new` for 0, `panic` when that table does not fit), then per step
/// `i` an `insert_unique` whose hasher logs `h<k>` and panics on key `p`, `f` a `find`, `r` a
/// `find_entry` and the `remove` of its
/// entry, whose value is then dropped, each with an `eq` that logs `e<k>`, and `s` the elements in
/// bucket order and the capacity. A panic ends the script with the table as the panic left
/// it, which is not dropped. Else the table is dropped at the end.
fn table_script(mode: u64, cap: usize, p: u64, steps: &[(char, u64)]) -> String {
    let made = quiet_catch(|| {
        if cap == 0 {
            hashbrown::HashTable::new()
        } else {
            hashbrown::HashTable::with_capacity(cap)
        }
    });
    let Some(mut t): Option<hashbrown::HashTable<Noisy>> = made else {
        return "panic".to_string();
    };
    let mut out = Vec::new();
    for &(s, k) in steps {
        let eq = |x: &Noisy| {
            log::note('e', x.0);
            x.0 == k
        };
        match s {
            'i' => {
                let done = quiet_catch(|| {
                    let _ = t.insert_unique(table_hash(mode, k), Noisy(k), |x| {
                        log::note('h', x.0);
                        assert!(x.0 != p, "the hasher panics");
                        table_hash(mode, x.0)
                    });
                });
                if done.is_none() {
                    out.push("panic".to_string());
                    std::mem::forget(t);
                    return join(out.into_iter());
                }
                out.push("ok".to_string());
            }
            'f' => out.push(opt(t.find(table_hash(mode, k), eq).map(|x| x.0))),
            'r' => {
                let got = match t.find_entry(table_hash(mode, k), eq) {
                    Ok(e) => {
                        let (v, _) = e.remove();
                        let x = v.0;
                        drop(v);
                        Some(x)
                    }
                    Err(_) => None,
                };
                out.push(opt(got));
            }
            _ => {
                let items: Vec<String> = t.iter().map(|x| x.0.to_string()).collect();
                let items = if items.is_empty() {
                    ".".to_string()
                } else {
                    items.join("-")
                };
                out.push(format!("{items}/{}", t.capacity()));
            }
        }
    }
    drop(t);
    join(out.into_iter())
}

/// An element whose drop logs `d<v>`, then panics when `.1` is set (op `nb`). Its order is
/// that of its fields, for a `BTreeSet` (op `sd`).
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Bomb(u64, bool);

impl Drop for Bomb {
    fn drop(&mut self) {
        log::note('d', self.0);
        assert!(!self.1, "the drop panics");
    }
}

/// A `hashbrown::HashTable` of the distinct keys `l` in that order, the element of `l[b]` loud,
/// then its drop (op `nb`): `ok` or `panic`. hashbrown drops the elements in bucket order with no
/// guard (`drop_elements`), so the elements after a drop that panics are never dropped.
fn bomb_table_case(mode: u64, l: &[u64], b: usize) -> String {
    let mut t = hashbrown::HashTable::new();
    for (i, &k) in l.iter().enumerate() {
        let _ = t.insert_unique(table_hash(mode, k), Bomb(k, i == b), |x| {
            table_hash(mode, x.0)
        });
    }
    quiet_catch(move || drop(t)).map_or("panic".to_string(), |()| "ok".to_string())
}

/// The drop of a collection of the `Bomb`s 0..n, the one at b loud (b = n: none), op `sd`: a
/// `VecDeque` whose front half sits at the end of its buffer (k = 1), a `BTreeMap` from i to
/// `Bomb(i)` (2), a `BTreeSet` (3), and the `IntoIter` of a `Vec` (4), of a `VecDeque` (5), of
/// a `BTreeMap` (6) and of an array of three (7) after one `next`, whose item is forgotten.
/// Each drops every element as its own stack entry: the ones after a drop that panics still
/// drop. A `Vec` itself is left out: its model is the listed gap instDestructArray of
/// Std/ModelShapesAll.lean.
fn slice_drop_case(k: u32, n: u64, b: u64) -> &'static str {
    let bomb = |i: u64| Bomb(i, i == b);
    let all = || (0..n).map(bomb);
    let done = match k {
        1 => {
            let mut d = std::collections::VecDeque::with_capacity(n as usize);
            for i in n / 2..n {
                d.push_back(bomb(i));
            }
            for i in (0..n / 2).rev() {
                d.push_front(bomb(i));
            }
            quiet_catch(move || drop(d))
        }
        2 => {
            let m: std::collections::BTreeMap<u64, Bomb> = all().map(|x| (x.0, x)).collect();
            quiet_catch(move || drop(m))
        }
        3 => {
            let s: std::collections::BTreeSet<Bomb> = all().collect();
            quiet_catch(move || drop(s))
        }
        4 => {
            let mut it = all().collect::<Vec<_>>().into_iter();
            if let Some(x) = it.next() {
                std::mem::forget(x);
            }
            quiet_catch(move || drop(it))
        }
        5 => {
            let mut it = all().collect::<std::collections::VecDeque<_>>().into_iter();
            if let Some(x) = it.next() {
                std::mem::forget(x);
            }
            quiet_catch(move || drop(it))
        }
        6 => {
            let mut it = all()
                .map(|x| (x.0, x))
                .collect::<std::collections::BTreeMap<_, _>>()
                .into_iter();
            if let Some(x) = it.next() {
                std::mem::forget(x);
            }
            quiet_catch(move || drop(it))
        }
        _ => {
            let mut it = [bomb(0), bomb(1), bomb(2)].into_iter();
            if let Some(x) = it.next() {
                std::mem::forget(x);
            }
            quiet_catch(move || drop(it))
        }
    };
    if done.is_some() { "ok" } else { "panic" }
}

/// The steps of a table script: inserts of distinct keys below 100 (half of the time as many as
/// the capacity), removes of some of them in another order, then inserts of keys below 100 not
/// inserted before and of keys from 100 to 199. A lookup of a key below 200 follows a quarter of
/// the steps, and the state follows each phase.
/// Removes inside a crowded run of 16 or more buckets leave `DELETED` bytes, and a key homed past
/// the run then fills an `EMPTY` one with no growth left: a rehash in place.
fn table_steps(rng: &mut TestRng, cap: usize) -> Vec<(char, u64)> {
    fn shuffle(rng: &mut TestRng, v: &mut [u64]) {
        for i in (1..v.len()).rev() {
            v.swap(i, rng.random_range(0..=i));
        }
    }
    let mut keys: Vec<u64> = (0..100).collect();
    shuffle(rng, &mut keys);
    let n1 = if rng.random_bool(0.5) {
        cap.max(4)
    } else {
        rng.random_range(0..40usize)
    };
    let mut gone = keys[..n1].to_vec();
    shuffle(rng, &mut gone);
    let n2 = rng.random_range(0..=n1);
    let mut phases: Vec<Vec<(char, u64)>> = vec![
        keys[..n1].iter().map(|&k| ('i', k)).collect(),
        gone[..n2].iter().map(|&k| ('r', k)).collect(),
    ];
    let fresh = (0..rng.random_range(0..40usize))
        .map(|_| {
            if rng.random_bool(0.5) {
                keys[rng.random_range(n1..100)]
            } else {
                rng.random_range(100..200u64)
            }
        })
        .map(|k| ('i', k))
        .collect();
    phases.push(fresh);
    let mut steps = Vec::new();
    for phase in phases {
        for (code, k) in phase {
            steps.push((code, k));
            if rng.random_range(0..4u32) == 0 {
                steps.push(('f', rng.random_range(0..200u64)));
            }
        }
        steps.push(('s', 0));
    }
    steps
}

/// The error type of `try_case`: `From<Noisy>` logs `f<v>` and makes `Wrapped(v + 10)`. The
/// `Noisy` it takes drops at the end of `from`.
struct Wrapped(u64);

impl From<Noisy> for Wrapped {
    fn from(n: Noisy) -> Self {
        log::note('f', n.0);
        Wrapped(n.0 + 10)
    }
}

/// `?` on `Result<Noisy, Noisy>` in a function that returns `Result<Noisy, Wrapped>`. The
/// value goes on with a note `k<v>`.
fn try_result(r: Result<Noisy, Noisy>) -> Result<Noisy, Wrapped> {
    let v = r?;
    log::note('k', v.0);
    Ok(v)
}

/// `?` on `Option<Noisy>` in a function that returns `Option<Noisy>`.
fn try_option(o: Option<Noisy>) -> Option<Noisy> {
    let v = o?;
    log::note('k', v.0);
    Some(v)
}

/// `?` on `Ok(Noisy(x))` or `Err(Noisy(y))` (k=0) or on `Some(Noisy(x))` or `None` (k=1), as
/// `some` says: `o<v>` for a value, `e<w>` for a converted error, `-` for `None`, then the
/// drop of the result.
fn try_case(k: u32, some: bool, x: u64, y: u64) -> String {
    if k == 0 {
        let r = if some { Ok(Noisy(x)) } else { Err(Noisy(y)) };
        match try_result(r) {
            Ok(v) => format!("o{}", v.0),
            Err(w) => format!("e{}", w.0),
        }
    } else {
        let o = if some { Some(Noisy(x)) } else { None };
        match try_option(o) {
            Some(v) => format!("o{}", v.0),
            None => "-".to_string(),
        }
    }
}

/// A small integer, one next to the limit of u16, u32 or u64, or any.
fn edge(rng: &mut TestRng) -> u64 {
    let near = |limit: u64, rng: &mut TestRng| {
        limit
            .wrapping_add(rng.random_range(0..3u64))
            .wrapping_sub(1)
    };
    match rng.random_range(0..5u32) {
        0 => rng.random_range(0..3u64),
        1 => near(1 << 16, rng),
        2 => near(1 << 32, rng),
        3 => near(0, rng),
        _ => rng.random::<u64>(),
    }
}

/// `NonZero::<u16>::new(x as u16)` (k=0), `NonZero::<usize>::new(x as usize)` (1),
/// `u32::try_from(x as usize)` (2), `usize::try_from(x as u32)` (3), `usize::try_from(x)` (4):
/// the value, `-` for `None`, the `Debug` text of the error for an error.
fn int_case(k: u32, x: u64) -> String {
    let shown = |r: Option<u64>| r.map_or("-".to_string(), |v| v.to_string());
    let tried = |r: Result<u64, std::num::TryFromIntError>| match r {
        Ok(v) => v.to_string(),
        Err(e) => format!("{e:?}"),
    };
    match k {
        0 => shown(std::num::NonZero::<u16>::new(x as u16).map(|n| n.get() as u64)),
        1 => shown(std::num::NonZero::<usize>::new(x as usize).map(|n| n.get() as u64)),
        2 => tried(u32::try_from(x as usize).map(u64::from)),
        3 => tried(usize::try_from(x as u32).map(|v| v as u64)),
        _ => tried(usize::try_from(x).map(|v| v as u64)),
    }
}

/// One slice method on the list `l`: `len` (k=0), `l[a]` (1), `split_at(a)` (2),
/// `copy_from_slice` of a list of length `a` holding `b, b + 1, ..` (3), `first` (4),
/// `l[a] = b` (5), `is_empty` (6): the value, or `panic`.
fn slice_case(k: u32, l: &[u64], a: usize, b: u64) -> String {
    let mut v = l.to_vec();
    let r = quiet_catch(move || match k {
        0 => v.len().to_string(),
        1 => v[a].to_string(),
        2 => {
            let (x, y) = v.split_at(a);
            format!("{}/{}", list_token(x), list_token(y))
        }
        3 => {
            let src: Vec<u64> = (0..a as u64).map(|i| b + i).collect();
            v.copy_from_slice(&src);
            list_token(&v)
        }
        4 => opt(v.first().copied()),
        5 => {
            v[a] = b;
            list_token(&v)
        }
        _ => v.is_empty().to_string(),
    });
    r.unwrap_or_else(|| "panic".to_string())
}

/// One operation on core data: `?` with a logging `From` (tq), `NonZero` and integer
/// `TryFrom` (nz), slice methods (sl), or on a `FuturesUnordered` (fu). Its code and its
/// result.
/// A bound as `ri` writes it.
fn bound_token(b: std::ops::Bound<&u64>) -> String {
    match b {
        std::ops::Bound::Included(x) => format!("i{x}"),
        std::ops::Bound::Excluded(x) => format!("e{x}"),
        std::ops::Bound::Unbounded => "u".to_string(),
    }
}

/// `ri`: `a..=b` walked by `next` until `None` (k=0), then its bounds and one more `next`,
/// which show where `next` leaves the range; or `any` (k=1) or `all` (k=2) of `a..=b` by value,
/// whose closure logs each item it sees.
fn range_case(k: u32, a: u64, b: u64, t: u64) -> String {
    use std::ops::RangeBounds as _;
    if k == 0 {
        let mut r = a..=b;
        let mut items = Vec::new();
        while let Some(x) = r.next() {
            items.push(x.to_string());
        }
        let (s, e) = (bound_token(r.start_bound()), bound_token(r.end_bound()));
        format!("{};{s};{e};{}", join(items.into_iter()), opt(r.next()))
    } else if k == 1 {
        (a..=b)
            .any(|x| {
                log::note('s', x);
                x == t
            })
            .to_string()
    } else {
        (a..=b)
            .all(|x| {
                log::note('s', x);
                x != t
            })
            .to_string()
    }
}

/// `on`: two `call_once` on one `Once`. Each closure owns a `Noisy`. The first runs, logs
/// `r<x>` and drops its value at its end. The second finds the `Once` done and is dropped unrun,
/// which drops its value.
fn once_case(x: u64, y: u64) -> String {
    let once = std::sync::Once::new();
    let (nx, ny) = (Noisy(x), Noisy(y));
    once.call_once(move || {
        let v = &nx;
        log::note('r', v.0);
    });
    once.call_once(move || {
        let v = &ny;
        log::note('r', v.0);
    });
    "ok".to_string()
}

/// A `bytes::Buf` over `.0` from `.1` whose calls log `r<remaining>`, `k<chunk length>` and
/// `a<n>`.
struct LogBuf(Vec<u8>, usize);

impl bytes::Buf for LogBuf {
    fn remaining(&self) -> usize {
        let n = self.0.len() - self.1;
        log::note('r', n as u64);
        n
    }

    fn chunk(&self) -> &[u8] {
        log::note('k', (self.0.len() - self.1) as u64);
        &self.0[self.1..]
    }

    fn advance(&mut self, n: usize) {
        log::note('a', n as u64);
        self.1 += n;
    }
}

/// Bytes for `const_hex::encode` whose `as_ref` logs `h<length>` and whose drop logs
/// `d<length>`.
struct HexSrc(Vec<u8>);

impl AsRef<[u8]> for HexSrc {
    fn as_ref(&self) -> &[u8] {
        log::note('h', self.0.len() as u64);
        &self.0
    }
}

impl Drop for HexSrc {
    fn drop(&mut self) {
        log::note('d', self.0.len() as u64);
    }
}

/// A `bytes::BufMut` with room for `.0` bytes whose `remaining_mut` logs `m<room>`. The cases
/// put nothing or more than fits, so they never write.
struct LogMut(usize);

// SAFETY: chunk_mut and advance_mut never return, so no memory is handed out or claimed written.
unsafe impl bytes::BufMut for LogMut {
    fn remaining_mut(&self) -> usize {
        log::note('m', self.0 as u64);
        self.0
    }

    unsafe fn advance_mut(&mut self, _: usize) {
        unreachable!("the cases never write")
    }

    fn chunk_mut(&mut self) -> &mut bytes::buf::UninitSlice {
        unreachable!("the cases never write")
    }
}

/// `bm`: `put_slice` of `n` bytes (k = 0), `put_bytes(7, n)` (1) or `put` of a `LogBuf` of
/// `n` bytes (2) into a `LogMut` with room for `room`.
fn put_case(k: u32, room: usize, n: usize) -> String {
    use bytes::BufMut as _;
    let r = quiet_catch(|| {
        let mut b = LogMut(room);
        match k {
            0 => b.put_slice(&vec![7; n]),
            1 => b.put_bytes(7, n),
            _ => b.put(LogBuf(vec![7; n], 0)),
        }
    });
    let events = join(log::take().into_iter());
    format!("{};{events}", if r.is_some() { "ok" } else { "panic" })
}

/// A `bytes::Buf` over `data` from `pos` that claims `claim` bytes, which may differ from what
/// its chunk holds. `remaining` logs `r<claim>`, `chunk` logs `k<length>` and `advance` logs
/// `a<n>`, moves past `n` bytes of the data and lowers the claim by as many, down to 0.
struct ClaimBuf {
    data: Vec<u8>,
    pos: usize,
    claim: usize,
}

impl bytes::Buf for ClaimBuf {
    fn remaining(&self) -> usize {
        log::note('r', self.claim as u64);
        self.claim
    }

    fn chunk(&self) -> &[u8] {
        log::note('k', (self.data.len() - self.pos) as u64);
        &self.data[self.pos..]
    }

    fn advance(&mut self, n: usize) {
        log::note('a', n as u64);
        self.pos = (self.pos + n).min(self.data.len());
        self.claim = self.claim.saturating_sub(n);
    }
}

/// `sp`: `put` of a `ClaimBuf` of the `len` bytes 1, 2, .. that claims `claim` into a
/// `&mut [u8]` of `room` zeros: `ok`, the bytes and the room left, or `panic`, then what the
/// buffer logged. With `len >= claim` every step of the copy moves, so it ends.
fn slice_put_case(room: usize, claim: usize, len: usize) -> String {
    use bytes::BufMut as _;
    let mut arr = vec![0u8; room];
    let r = quiet_catch(|| {
        let mut s: &mut [u8] = &mut arr[..];
        s.put(ClaimBuf {
            data: (1..=len as u8).collect(),
            pos: 0,
            claim,
        });
        s.len()
    });
    let events = join(log::take().into_iter());
    match r {
        Some(left) => format!(
            "ok,{},{left};{events}",
            join(arr.iter().map(|b| b.to_string()))
        ),
        None => format!("panic;{events}"),
    }
}

/// The owner of `yo`: its bytes and its number. Its drop logs `o<id>`.
struct LogOwner {
    data: Vec<u8>,
    id: u64,
}

impl AsRef<[u8]> for LogOwner {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for LogOwner {
    fn drop(&mut self) {
        log::note('o', self.id);
    }
}

/// The bytes of a view joined by `:`, or `.` for none.
fn bytes_token(b: &[u8]) -> String {
    join(b.iter().map(|x| x.to_string()))
}

/// `yo`: steps on views of one `Bytes::from_owner(LogOwner)`: clone the last view (0, `c`),
/// drop it (1, `p`), push `slice(1..)` of the last, or `slice(0..0)` of an empty one (2, `s`),
/// read the last (3, `r`, its bytes go to the reads). Then the views left drop, last first.
fn owner_case(id: u64, data: &[u8], steps: &[u32]) -> String {
    let mut held = vec![bytes::Bytes::from_owner(LogOwner {
        data: data.to_vec(),
        id,
    })];
    let mut out = String::new();
    let mut reads = Vec::new();
    for &s in steps {
        out.push(match (s, held.last()) {
            (_, None) => '-',
            (0, Some(b)) => {
                let c = b.clone();
                held.push(c);
                'c'
            }
            (1, Some(_)) => {
                drop(held.pop());
                'p'
            }
            (2, Some(b)) => {
                let t = if b.is_empty() {
                    b.slice(0..0)
                } else {
                    b.slice(1..)
                };
                held.push(t);
                's'
            }
            (_, Some(b)) => {
                reads.push(bytes_token(b));
                'r'
            }
        });
    }
    while let Some(b) = held.pop() {
        drop(b);
    }
    let events = join(log::take().into_iter());
    let reads = if reads.is_empty() {
        ".".to_string()
    } else {
        reads.join("/")
    };
    format!("{out};{reads};{events}")
}

/// `yv`: `Bytes::from` of a vector of the bytes `l` with capacity `l.len() + extra`.
fn from_vec_case(l: &[u8], extra: usize) -> String {
    let mut v = Vec::with_capacity(l.len() + extra);
    v.extend_from_slice(l);
    let b = bytes::Bytes::from(v);
    let unique = b.is_unique();
    let c = b.clone();
    let after = b.is_unique();
    drop(c);
    format!("{},{},{unique},{after}", b.len(), bytes_token(&b))
}

/// `yf`: `BytesMut::with_capacity(c)`, `extend_from_slice` of each list, its capacity, then
/// the frozen `Bytes`.
fn freeze_case(c: usize, lists: &[Vec<u8>]) -> String {
    let mut m = bytes::BytesMut::with_capacity(c);
    for l in lists {
        m.extend_from_slice(l);
    }
    let cap = m.capacity();
    let b = m.freeze();
    format!("{cap},{},{},{}", b.len(), bytes_token(&b), b.is_unique())
}

/// A `bytes::Buf` over `data` whose `remaining` answers what is left at its first call and 0
/// at every later one. `remaining` logs `r<answer>`, `chunk` `k<length>`, `advance` `a<n>`.
struct FadeBuf {
    data: Vec<u8>,
    pos: usize,
    asked: std::cell::Cell<bool>,
}

impl bytes::Buf for FadeBuf {
    fn remaining(&self) -> usize {
        let n = if self.asked.replace(true) {
            0
        } else {
            self.data.len() - self.pos
        };
        log::note('r', n as u64);
        n
    }

    fn chunk(&self) -> &[u8] {
        log::note('k', (self.data.len() - self.pos) as u64);
        &self.data[self.pos..]
    }

    fn advance(&mut self, n: usize) {
        log::note('a', n as u64);
        self.pos = (self.pos + n).min(self.data.len());
    }
}

/// `yk`: `copy_to_bytes` of all the bytes of a `FadeBuf` over `l`, the default of
/// `bytes::Buf`: `put` sees nothing left, so the `BytesMut` of capacity `len` stays empty.
fn fade_case(l: &[u8]) -> String {
    let mut f = FadeBuf {
        data: l.to_vec(),
        pos: 0,
        asked: std::cell::Cell::new(false),
    };
    let b = f.copy_to_bytes(l.len());
    let events = join(log::take().into_iter());
    format!("{},{},{};{events}", b.len(), bytes_token(&b), b.is_unique())
}

/// The value of `ug`: its `Debug` logs `g<v>` and writes `L<v>`, its drop logs `h<v>`.
struct LoudDebug(u64);

impl Drop for LoudDebug {
    fn drop(&mut self) {
        log::note('h', self.0);
    }
}

impl std::fmt::Debug for LoudDebug {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        log::note('g', self.0);
        write!(f, "L{}", self.0)
    }
}

/// `ug`: the unwrap family on a value whose `Debug` and drop log: `ok` or `panic`, then the log.
/// The panic message formats the value before the panic unwinds, and the unwind drops it.
fn unwrap_case(k: u32, x: u64) -> String {
    let r = quiet_catch(|| match k {
        0 => drop(Err::<u8, LoudDebug>(LoudDebug(x)).unwrap()),
        1 => drop(Err::<u8, LoudDebug>(LoudDebug(x)).expect("m")),
        2 => drop(Ok::<LoudDebug, u8>(LoudDebug(x)).unwrap_err()),
        3 => drop(Ok::<LoudDebug, u8>(LoudDebug(x)).expect_err("m")),
        _ => drop(Ok::<LoudDebug, u8>(LoudDebug(x)).unwrap()),
    });
    let events = join(log::take().into_iter());
    format!("{};{events}", if r.is_some() { "ok" } else { "panic" })
}

/// One operation of `ug`.
fn unwrap_op(rng: &mut TestRng) -> (String, String) {
    assert!(
        log::take().is_empty(),
        "an operation left events in the log"
    );
    let (k, x) = (rng.random_range(0..5u32), rng.random_range(0..9u64));
    (format!("ug,{k},{x}"), unwrap_case(k, x))
}

/// One operation of `yo`, `yv`, `yf` or `yk` on the model of `Bytes` over raw memory.
fn raw_bytes_op(rng: &mut TestRng) -> (String, String) {
    assert!(
        log::take().is_empty(),
        "an operation left events in the log"
    );
    let bytes_of = |rng: &mut TestRng, n: usize| -> Vec<u8> {
        (0..rng.random_range(0..n))
            .map(|_| rng.random_range(0..10u8))
            .collect()
    };
    match rng.random_range(0..4u32) {
        0 => {
            let (id, l) = (rng.random_range(0..9u64), bytes_of(rng, 5));
            let steps: Vec<u32> = (0..rng.random_range(0..7usize))
                .map(|_| rng.random_range(0..4u32))
                .collect();
            let s = if steps.is_empty() {
                ".".to_string()
            } else {
                steps.iter().map(|d| d.to_string()).collect()
            };
            (
                format!("yo,{id},{},{s}", bytes_token(&l)),
                owner_case(id, &l, &steps),
            )
        }
        1 => {
            let (l, extra) = (bytes_of(rng, 4), rng.random_range(0..3usize));
            (
                format!("yv,{extra},{}", bytes_token(&l)),
                from_vec_case(&l, extra),
            )
        }
        2 => {
            let c = rng.random_range(0..12usize);
            let lists: Vec<Vec<u8>> = (0..rng.random_range(0..4usize))
                .map(|_| bytes_of(rng, 6))
                .collect();
            let s = if lists.is_empty() {
                ".".to_string()
            } else {
                lists
                    .iter()
                    .map(|l| bytes_token(l))
                    .collect::<Vec<_>>()
                    .join("/")
            };
            (format!("yf,{c},{s}"), freeze_case(c, &lists))
        }
        _ => {
            let l = bytes_of(rng, 4);
            (format!("yk,{}", bytes_token(&l)), fade_case(&l))
        }
    }
}

/// `<[u64; N]>::try_from(&[u64])`: the values of the array, or `err`.
fn try_from_slice_case<const N: usize>(l: &[u64]) -> String {
    match <[u64; N]>::try_from(l) {
        Ok(a) => join(a.iter().map(|x| x.to_string())),
        Err(_) => "err".to_string(),
    }
}

/// The atomic ordering numbered `o`: Relaxed, Release, Acquire, AcqRel, SeqCst (0..4).
fn ordering(o: u32) -> Ordering {
    [
        Ordering::Relaxed,
        Ordering::Release,
        Ordering::Acquire,
        Ordering::AcqRel,
        Ordering::SeqCst,
    ][o as usize]
}

/// One operation `k` on `AtomicU64::new(x)` at the orderings `o` and `p`: its result and a
/// SeqCst load after it, or `panic` where std refuses the ordering.
fn atomic_case(k: u32, o: u32, p: u32, x: u64, y: u64) -> String {
    let a = AtomicU64::new(x);
    let (o, p) = (ordering(o), ordering(p));
    let cx = |r: Result<u64, u64>| match r {
        Ok(v) => format!("o{v}"),
        Err(v) => format!("e{v}"),
    };
    let r = quiet_catch(|| match k {
        0 => a.load(o).to_string(),
        1 => {
            a.store(y, o);
            "ok".to_string()
        }
        2 => a.swap(y, o).to_string(),
        3 => a.fetch_add(y, o).to_string(),
        4 => a.fetch_sub(y, o).to_string(),
        5 => cx(a.compare_exchange(x, y, o, p)),
        _ => cx(a.compare_exchange(x ^ 1, y, o, p)),
    });
    match r {
        Some(v) => format!("{v};{}", a.load(Ordering::SeqCst)),
        None => "panic".to_string(),
    }
}

/// `Layout::from_size_align(s, a)`: `size/align`, or `err` after the `LayoutError` drops.
fn layout_case(s: usize, a: usize) -> String {
    match std::alloc::Layout::from_size_align(s, a) {
        Ok(l) => format!("{}/{}", l.size(), l.align()),
        Err(e) => {
            drop(e);
            "err".to_string()
        }
    }
}

/// The models that only a reading supported before: crc_fast::checksum, the TryFrom of a slice
/// into an array, the atomics and the drop of a LayoutError.
fn read_row_op(rng: &mut TestRng) -> (String, String) {
    match rng.random_range(0..4u32) {
        0 => {
            let b: Vec<u8> = (0..rng.random_range(0..12usize))
                .map(|_| rng.random::<u8>())
                .collect();
            let c = crc_fast::checksum(crc_fast::CrcAlgorithm::Crc32Iscsi, &b);
            (
                format!("cr,{}", join(b.iter().map(|x| x.to_string()))),
                c.to_string(),
            )
        }
        1 => {
            let (k, l) = (rng.random_range(0..4u32), small_list(rng));
            let shown = match k {
                0 => try_from_slice_case::<0>(&l),
                1 => try_from_slice_case::<1>(&l),
                2 => try_from_slice_case::<2>(&l),
                _ => try_from_slice_case::<3>(&l),
            };
            (format!("ts,{k},{}", list_token(&l)), shown)
        }
        2 => {
            let (k, o, p) = (
                rng.random_range(0..7u32),
                rng.random_range(0..5u32),
                rng.random_range(0..5u32),
            );
            let mut val = || {
                if rng.random_bool(0.3) {
                    u64::MAX - rng.random_range(0..3u64)
                } else {
                    rng.random_range(0..5u64)
                }
            };
            let (x, y) = (val(), val());
            (
                format!("at,{k},{o},{p},{x},{y}"),
                atomic_case(k, o, p, x, y),
            )
        }
        _ => {
            let max = isize::MAX as usize;
            let sizes = [0, 1, 7, max - 6, max, max + 1];
            let aligns = [0, 1, 3, 8, 64, 1 << 62];
            let (s, a) = (
                sizes[rng.random_range(0..6usize)],
                aligns[rng.random_range(0..6usize)],
            );
            let shown = layout_case(s, a);
            let events = join(log::take().into_iter());
            (format!("le,{s},{a}"), format!("{shown};{events}"))
        }
    }
}

fn core_op(rng: &mut TestRng) -> (String, String) {
    assert!(
        log::take().is_empty(),
        "an operation left events in the log"
    );
    match rng.random_range(0..12u32) {
        11 => read_row_op(rng),
        10 => {
            let (k, s) = (rng.random_range(0..11u32), rng.random_range(0..2u32));
            let fail = if rng.random_bool(0.5) {
                1000
            } else {
                rng.random_range(0..30usize)
            };
            let a = if rng.random_bool(0.2) {
                u64::MAX
            } else {
                rng.random_range(0..1000u64)
            };
            let (x, o) = (rng.random::<u8>(), rng.random_range(0..3u32));
            let (n, t) = (rng.random_range(0..4u8), rng.random_range(0..STRS.len()));
            let r = debug_case(k, s == 1, fail, a, x, o, n, t);
            (format!("db,{k},{s},{fail},{a},{x},{o},{n},{t}"), r)
        }
        9 => {
            let s = rng.random_range(0..3u32);
            let x = if rng.random_bool(0.3) {
                u64::MAX - rng.random_range(0..3u64)
            } else {
                rng.random_range(0..1000u64)
            };
            let cap = rng.random_range(0..if x > 1000 { 30usize } else { 12 });
            let r = match s {
                0 => capped_debug(&None::<u64>, cap),
                1 => capped_debug(&Some(x), cap),
                _ => capped_debug(&x, cap),
            };
            (format!("dg,{s},{x},{cap}"), r)
        }
        8 => {
            let b: Vec<u8> = (0..rng.random_range(0..4usize))
                .map(|_| rng.random::<u8>())
                .collect();
            let text = const_hex::encode(HexSrc(b.clone()));
            let events = join(log::take().into_iter());
            let text = if text.is_empty() {
                ".".to_string()
            } else {
                text
            };
            let code = format!("hx,{}", join(b.iter().map(|x| x.to_string())));
            (code, format!("{text};{events}"))
        }
        6 => {
            let b: Vec<u8> = (0..rng.random_range(0..3usize))
                .map(|_| rng.random::<u8>())
                .collect();
            let r = quiet_catch(|| LogBuf(b.clone(), 0).get_u8());
            let events = join(log::take().into_iter());
            let value = r.map_or("panic".to_string(), |v| v.to_string());
            let code = format!("bg,{}", join(b.iter().map(|x| x.to_string())));
            (code, format!("{value};{events}"))
        }
        7 if rng.random_bool(0.5) => {
            let (room, claim) = (rng.random_range(0..6usize), rng.random_range(0..8usize));
            let len = claim + rng.random_range(0..6usize);
            (
                format!("sp,{room},{claim},{len}"),
                slice_put_case(room, claim, len),
            )
        }
        7 => {
            let (k, room) = (rng.random_range(0..3u32), rng.random_range(0..3usize));
            let n = if rng.random_bool(0.3) {
                0
            } else {
                room + rng.random_range(1..3usize)
            };
            (format!("bm,{k},{room},{n}"), put_case(k, room, n))
        }
        4 => {
            let (k, t) = (rng.random_range(0..3u32), rng.random_range(0..8u64));
            let a = if rng.random_bool(0.5) {
                rng.random_range(0..6u64)
            } else {
                u64::MAX - rng.random_range(0..6u64)
            };
            let b = if rng.random_bool(0.2) {
                a.saturating_sub(1)
            } else {
                a.saturating_add(rng.random_range(0..5u64))
            };
            let t = if a > 8 {
                a.wrapping_add(t).wrapping_sub(2)
            } else {
                t
            };
            let value = range_case(k, a, b, t);
            let events = join(log::take().into_iter());
            (format!("ri,{k},{a},{b},{t}"), format!("{value};{events}"))
        }
        5 => {
            let (x, y) = (rng.random_range(0..7u64), rng.random_range(0..7u64));
            let value = once_case(x, y);
            let events = join(log::take().into_iter());
            (format!("on,{x},{y}"), format!("{value};{events}"))
        }
        0 => {
            let (k, s) = (rng.random_range(0..2u32), rng.random_range(0..2u32));
            let (x, y) = (rng.random_range(0..7u64), rng.random_range(0..7u64));
            let value = try_case(k, s == 1, x, y);
            let events = join(log::take().into_iter());
            (format!("tq,{k},{s},{x},{y}"), format!("{value};{events}"))
        }
        1 => {
            let (k, x) = (rng.random_range(0..5u32), edge(rng));
            (format!("nz,{k},{x}"), int_case(k, x))
        }
        2 => {
            let l = small_list(rng);
            let k = rng.random_range(0..7u32);
            let a = rng.random_range(0..=l.len() + 1);
            let b = rng.random_range(0..7u64);
            (
                format!("sl,{k},{},{a},{b}", list_token(&l)),
                slice_case(k, &l, a, b),
            )
        }
        _ => {
            let lefts: Vec<u32> = (0..rng.random_range(0..4usize))
                .map(|_| rng.random_range(0..3u32))
                .collect();
            let steps: Vec<u32> = (0..rng.random_range(0..7usize))
                .map(|_| [0, 0, 0, 0, 1, 2][rng.random_range(0..6usize)])
                .collect();
            let (value, draws) = unordered_case(&lefts, &steps);
            let events = join(log::take().into_iter());
            let code = format!(
                "fu,{},{},{}",
                steps_token(&lefts),
                steps_token(&steps),
                list_token(&draws)
            );
            (code, format!("{value};{events}"))
        }
    }
}

thread_local! {
    /// The ids of the tickers polled since the last `take_polls`.
    static POLLS: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// The ids of the tickers polled since the last call, in order.
fn take_polls() -> Vec<u64> {
    POLLS.with(|p| std::mem::take(&mut *p.borrow_mut()))
}

/// A future that logs `p<id>` at each poll, is pending `left` times (waking itself each
/// time), then is ready with `Noisy(id + 10)`. It holds `Noisy(id)`, so its drop logs `d<id>`.
struct Ticker {
    tag: Noisy,
    left: u32,
}

impl std::future::Future for Ticker {
    type Output = Noisy;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Noisy> {
        log::note('p', self.tag.0);
        POLLS.with(|p| p.borrow_mut().push(self.tag.0));
        if self.left == 0 {
            return std::task::Poll::Ready(Noisy(self.tag.0 + 10));
        }
        self.left -= 1;
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    }
}

/// Steps on one `FuturesUnordered<Ticker>` that starts with a ticker per entry of `lefts`,
/// pushed in order with ids 0, 1, ..: 0 polls the set once (`r<v>` for an output, which then
/// drops, `n` for the end, `p` for pending), 1 pushes a ticker with the next id that is
/// pending once (`u`), 2 clears the set (`c`). Then the set drops.
///
/// Also the oracle answers that make the model poll the futures that Rust polled. The model
/// keeps the set as a list in `head_all` order: a push and a pending poll put a future first,
/// a ready one leaves. One model step takes `1 + i` to poll the future at position i of that
/// list, or 0 to stop with `Pending`.
fn unordered_case(lefts: &[u32], steps: &[u32]) -> (String, Vec<u64>) {
    use futures::StreamExt as _;
    use std::task::Poll;
    let waker = futures::task::noop_waker();
    let mut cx = std::task::Context::from_waker(&waker);
    let mut set = futures::stream::FuturesUnordered::new();
    let mut order: Vec<u64> = Vec::new();
    let mut next = 0u64;
    for &left in lefts {
        set.push(Ticker {
            tag: Noisy(next),
            left,
        });
        order.insert(0, next);
        next += 1;
    }
    let (mut draws, mut out) = (Vec::new(), Vec::new());
    for &s in steps {
        match s {
            0 => {
                let len = order.len();
                let r = set.poll_next_unpin(&mut cx);
                let polled = take_polls();
                for (i, &t) in polled.iter().enumerate() {
                    let pos = order
                        .iter()
                        .position(|&x| x == t)
                        .expect("polled in the set");
                    draws.push(pos as u64 + 1);
                    order.remove(pos);
                    if i + 1 < polled.len() || !matches!(r, Poll::Ready(Some(_))) {
                        order.insert(0, t);
                    }
                }
                out.push(match r {
                    Poll::Ready(Some(v)) => format!("r{}", v.0),
                    Poll::Ready(None) => "n".to_string(),
                    Poll::Pending => {
                        if polled.len() < len {
                            draws.push(0);
                        }
                        "p".to_string()
                    }
                });
            }
            1 => {
                set.push(Ticker {
                    tag: Noisy(next),
                    left: 1,
                });
                order.insert(0, next);
                next += 1;
                out.push("u".to_string());
            }
            _ => {
                set.clear();
                order.clear();
                out.push("c".to_string());
            }
        }
    }
    drop(set);
    (join(out.into_iter()), draws)
}

/// A future of the join cases: logs `p<id>` at each poll, is pending `left` times (waking
/// itself each time), then is ready with `Ok(Noisy(id + 10))`, or `Err(Noisy(id + 20))` when
/// it fails. It holds `Noisy(id)`, so its drop logs `d<id>`.
struct Tick {
    tag: Noisy,
    left: u32,
    fail: bool,
}

impl std::future::Future for Tick {
    type Output = Result<Noisy, Noisy>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let id = self.tag.0;
        log::note('p', id);
        POLLS.with(|p| p.borrow_mut().push(id));
        if self.left == 0 {
            return std::task::Poll::Ready(if self.fail {
                Err(Noisy(id + 20))
            } else {
                Ok(Noisy(id + 10))
            });
        }
        self.left -= 1;
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    }
}

/// An iterator over ticks whose size hint is the one it was given, true or not: the trait
/// allows a wrong hint.
struct Hinted {
    items: std::vec::IntoIter<Tick>,
    lo: usize,
    hi: Option<usize>,
}

impl Iterator for Hinted {
    type Item = Tick;

    fn next(&mut self) -> Option<Tick> {
        self.items.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.lo, self.hi)
    }
}

/// The ticks of a join case: ids 0.., pending `lefts[i]` times, failing where `fails[i]`.
fn ticks(lefts: &[u32], fails: &[bool]) -> Vec<Tick> {
    lefts
        .iter()
        .zip(fails)
        .enumerate()
        .map(|(i, (&left, &fail))| Tick {
            tag: Noisy(i as u64),
            left,
            fail,
        })
        .collect()
}

/// The token of the output of a join: `o` and the values joined by `.`, or `e` and the
/// error. The output drops after its token.
fn join_token(r: Result<Vec<Noisy>, Noisy>) -> String {
    match r {
        Ok(vs) => format!(
            "o{}",
            vs.iter()
                .map(|v| v.0.to_string())
                .collect::<Vec<_>>()
                .join(".")
        ),
        Err(e) => format!("e{}", e.0),
    }
}

/// `futures::future::try_join_all` of the ticks from an iterator whose size hint is
/// `(lo, hi)`: polled `polls` times or until it is ready (`p` for pending, then the token of
/// the output), then dropped. Tokens joined by `:`.
///
/// Also the oracle answers that make the model's set of futures poll what Rust polled, for
/// the big kind (`unordered_case` says how). The model keeps the set as a list whose head is
/// the last future pushed: `push_back` of the futures in order leaves them last first.
fn join_case(
    lefts: &[u32],
    fails: &[bool],
    lo: usize,
    hi: Option<usize>,
    polls: u32,
) -> (String, Vec<u64>) {
    use std::task::Poll;
    let waker = futures::task::noop_waker();
    let mut cx = std::task::Context::from_waker(&waker);
    let n = lefts.len();
    let small = matches!(hi, Some(h) if h <= 30);
    let hinted = Hinted {
        items: ticks(lefts, fails).into_iter(),
        lo,
        hi,
    };
    let mut fut = futures::future::try_join_all(hinted);
    let mut order: Vec<u64> = (0..n as u64).rev().collect();
    let mut left: Vec<u32> = lefts.to_vec();
    let (mut draws, mut out) = (Vec::new(), Vec::new());
    for _ in 0..polls {
        let r = std::future::Future::poll(std::pin::Pin::new(&mut fut), &mut cx);
        let polled = take_polls();
        if !small {
            // Split the polls into the calls of the set's poll_next: a call ends with the
            // future that was ready.
            let mut start_len = order.len();
            let mut in_call = 0usize;
            for &t in &polled {
                let pos = order
                    .iter()
                    .position(|&x| x == t)
                    .expect("polled in the set");
                draws.push(pos as u64 + 1);
                order.remove(pos);
                in_call += 1;
                if left[t as usize] == 0 {
                    start_len = order.len();
                    in_call = 0;
                } else {
                    left[t as usize] -= 1;
                    order.insert(0, t);
                }
            }
            if r.is_pending() && in_call < start_len {
                draws.push(0);
            }
        } else {
            for &t in &polled {
                left[t as usize] = left[t as usize].saturating_sub(1);
            }
        }
        match r {
            Poll::Pending => out.push("p".to_string()),
            Poll::Ready(r) => {
                out.push(join_token(r));
                break;
            }
        }
    }
    drop(fut);
    (join(out.into_iter()), draws)
}

/// `commonware_utils::futures::try_join_all` of the ticks from an iterator whose size hint is
/// `(lo, hi)`: polled `polls` times or until it is ready (`p` for pending, then the token of the
/// output), then dropped. Tokens joined by `:`.
///
/// Also the oracle answers that make the model's `FuturesUnordered` poll what Rust polled, for
/// a batch that upstream's small collector does not take (`Unordered`). `collect` into the set
/// pushes the futures in order, so the model's list starts last first, as in `join_case`.
fn commonware_join_case(
    lefts: &[u32],
    fails: &[bool],
    lo: usize,
    hi: Option<usize>,
    polls: u32,
) -> (String, Vec<u64>) {
    use std::task::Poll;
    let waker = futures::task::noop_waker();
    let mut cx = std::task::Context::from_waker(&waker);
    let n = lefts.len();
    let small = matches!(hi, Some(h) if h <= 30);
    let hinted = Hinted {
        items: ticks(lefts, fails).into_iter(),
        lo,
        hi,
    };
    let mut fut = commonware_utils::futures::try_join_all(hinted);
    let mut order: Vec<u64> = (0..n as u64).rev().collect();
    let mut left: Vec<u32> = lefts.to_vec();
    let (mut draws, mut out) = (Vec::new(), Vec::new());
    for _ in 0..polls {
        let r = std::future::Future::poll(std::pin::Pin::new(&mut fut), &mut cx);
        let polled = take_polls();
        if !small {
            // A call of the set's poll_next ends with the future that was ready.
            let mut start_len = order.len();
            let mut in_call = 0usize;
            for &t in &polled {
                let pos = order
                    .iter()
                    .position(|&x| x == t)
                    .expect("polled in the set");
                draws.push(pos as u64 + 1);
                order.remove(pos);
                in_call += 1;
                if left[t as usize] == 0 {
                    start_len = order.len();
                    in_call = 0;
                } else {
                    left[t as usize] -= 1;
                    order.insert(0, t);
                }
            }
            if r.is_pending() && in_call < start_len {
                draws.push(0);
            }
        }
        match r {
            Poll::Pending => out.push("p".to_string()),
            Poll::Ready(r) => {
                out.push(join_token(r));
                break;
            }
        }
    }
    drop(fut);
    (join(out.into_iter()), draws)
}

/// One operation of the join cases of `join.txt` (`cj`): its code and its result.
fn commonware_join_op(rng: &mut TestRng) -> (String, String) {
    assert!(
        log::take().is_empty(),
        "an operation left events in the log"
    );
    let n = if rng.random_bool(0.3) {
        rng.random_range(29..40usize)
    } else {
        rng.random_range(0..6usize)
    };
    // Futures in front that are pending longest make the values behind them wait in the slot
    // table or the slice, so a failure later drops them.
    let stairs = rng.random_bool(0.3);
    let lefts: Vec<u32> = (0..n)
        .map(|i| {
            if stairs {
                if i < 3 { 2 } else { 0 }
            } else {
                rng.random_range(0..3u32)
            }
        })
        .collect();
    let fails: Vec<u32> = (0..n).map(|_| rng.random_bool(0.15) as u32).collect();
    let (lo, hi) = match rng.random_range(0..4u32) {
        0 => (n, Some(n)),
        1 => (0, None),
        2 => (
            rng.random_range(0..3usize),
            Some(rng.random_range(0..35usize)),
        ),
        _ => (n, Some(30)),
    };
    let polls = rng.random_range(1..8u32);
    let failing: Vec<bool> = fails.iter().map(|&f| f == 1).collect();
    let (value, draws) = commonware_join_case(&lefts, &failing, lo, hi, polls);
    let events = join(log::take().into_iter());
    let hi = hi.map_or("-".to_string(), |h| h.to_string());
    let code = format!(
        "cj,{},{},{lo},{hi},{polls},{}",
        steps_token(&lefts),
        steps_token(&fails),
        list_token(&draws)
    );
    (code, format!("{value};{events}"))
}

/// A size hint as `lo/hi`, `-` for no upper bound.
fn hint_token(h: (usize, Option<usize>)) -> String {
    match h.1 {
        Some(hi) => format!("{}/{hi}", h.0),
        None => format!("{}/-", h.0),
    }
}

/// The size hint of `it`, then after each of `n` calls of `next`, joined by `:`.
fn hints<I: Iterator>(mut it: I, n: usize) -> String {
    let mut out = vec![hint_token(it.size_hint())];
    for _ in 0..n {
        it.next();
        out.push(hint_token(it.size_hint()));
    }
    out.join(":")
}

/// `size_hint` of the std iterator `k` over the lists `l` and `b`, before and after each of
/// `n` calls of `next` (`hints`):
///
/// ```text
///  0 l.into_iter()          7 x..=y               14 l.into_iter().enumerate()  21 set(l).iter()
///  1 l.iter()               8 once(x)             15 l.chunks(t + 1)            22 Some(x).iter()
///  (5 is (l ++ b).into_iter().take(t))
///  2 l.into_iter().map(+1)  9 Some(x).into_iter() 16 l.chunks_exact(t + 1)      23 map(l).extract_if(.., odd)
///  3 l.into_iter().filter   10 map(l).keys()      17 map(l).keys().rev()        24 deque(b).iter_mut()
///  4 l.into_iter().chain(b) 11 map(l).into_iter() 18 l.iter().copied()          25 [x, y].into_iter()
///  5 l.into_iter().take(t)  12 deque(b).iter()    19 l.iter_mut()
///  6 x..y                   13 deque(b).into_iter() 20 map(l).iter()
/// ```
///
/// map(l) maps each element of l to itself, set(l) holds the elements of l, deque(b) holds b.
fn hint_case(k: u32, n: usize, l: &[u64], b: &[u64], t: usize, x: u64, y: u64) -> String {
    let mut v = l.to_vec();
    let mut m: BTreeMap<u64, u64> = l.iter().map(|&e| (e, e)).collect();
    let set: std::collections::BTreeSet<u64> = l.iter().copied().collect();
    let mut q: VecDeque<u64> = b.iter().copied().collect();
    match k {
        0 => hints(v.into_iter(), n),
        1 => hints(l.iter(), n),
        2 => hints(v.into_iter().map(|e| e + 1), n),
        3 => hints(v.into_iter().filter(|e| e % 2 == 0), n),
        4 => hints(v.into_iter().chain(q), n),
        5 => hints(
            l.iter()
                .chain(b)
                .copied()
                .collect::<Vec<_>>()
                .into_iter()
                .take(t),
            n,
        ),
        6 => hints(x..y, n),
        7 => hints(x..=y, n),
        8 => hints(std::iter::once(x), n),
        9 => hints(Some(x).into_iter(), n),
        10 => hints(m.keys(), n),
        11 => hints(m.into_iter(), n),
        12 => hints(q.iter(), n),
        13 => hints(q.into_iter(), n),
        14 => hints(v.into_iter().enumerate(), n),
        15 => hints(l.chunks(t + 1), n),
        16 => hints(l.chunks_exact(t + 1), n),
        17 => hints(m.keys().rev(), n),
        18 => hints(l.iter().copied(), n),
        19 => hints(v.iter_mut(), n),
        20 => hints(m.iter(), n),
        21 => hints(set.iter(), n),
        22 => hints(Some(x).iter(), n),
        23 => hints(m.extract_if(.., |_, v| *v % 2 == 1), n),
        24 => hints(q.iter_mut(), n),
        _ => hints([x, y].into_iter(), n),
    }
}

/// `enumerate_case`: `n` calls of `next` on `noisy(l).into_iter().enumerate()`, each item as
/// `i/v` and dropped, then the drop of the iterator. Items joined by `:`.
fn enumerate_case(l: &[u64], n: usize) -> String {
    let mut it = noisy(l).into_iter().enumerate();
    let mut out = Vec::new();
    for _ in 0..n {
        if let Some((i, v)) = it.next() {
            out.push(format!("{i}/{}", v.0));
        }
    }
    drop(it);
    join(out.into_iter())
}

/// A small value, or one near `u64::MAX`.
fn bound(rng: &mut TestRng) -> u64 {
    if rng.random_bool(0.2) {
        u64::MAX - rng.random_range(0..3u64)
    } else {
        rng.random_range(0..9u64)
    }
}

/// One operation of the size hint and join cases (sh, en, tj): its code and its result.
fn join_op(rng: &mut TestRng) -> (String, String) {
    assert!(
        log::take().is_empty(),
        "an operation left events in the log"
    );
    match rng.random_range(0..3u32) {
        0 => {
            // Take caps the hint of a longer list: drawn more often.
            let k = if rng.random_bool(0.2) {
                5
            } else {
                rng.random_range(0..26u32)
            };
            let (l, b) = (small_list(rng), small_list(rng));
            let n = rng.random_range(0..6usize);
            let t = rng.random_range(0..4usize);
            let (x, y) = (bound(rng), bound(rng));
            let code = format!(
                "sh,{k},{n},{},{},{t},{x},{y}",
                list_token(&l),
                list_token(&b)
            );
            (code, hint_case(k, n, &l, &b, t, x, y))
        }
        1 => {
            let l = small_list(rng);
            let n = rng.random_range(0..6usize);
            let value = enumerate_case(&l, n);
            let events = join(log::take().into_iter());
            (
                format!("en,{n},{}", list_token(&l)),
                format!("{value};{events}"),
            )
        }
        _ => {
            let n = if rng.random_bool(0.3) {
                rng.random_range(29..40usize)
            } else {
                rng.random_range(0..6usize)
            };
            // Futures in front that are pending longest make the outputs behind them wait in
            // the big kind's heap, whose layout after pops decides the order of its drop.
            let stairs = rng.random_bool(0.3);
            let lefts: Vec<u32> = (0..n)
                .map(|i| {
                    if stairs {
                        if i < 3 { 2 } else { 0 }
                    } else {
                        rng.random_range(0..3u32)
                    }
                })
                .collect();
            let fails: Vec<u32> = (0..n).map(|_| rng.random_bool(0.15) as u32).collect();
            let (lo, hi) = match rng.random_range(0..4u32) {
                0 => (n, Some(n)),
                1 => (0, None),
                2 => (
                    rng.random_range(0..3usize),
                    Some(rng.random_range(0..35usize)),
                ),
                _ => (n, Some(30)),
            };
            let polls = rng.random_range(1..8u32);
            let failing: Vec<bool> = fails.iter().map(|&f| f == 1).collect();
            let (value, draws) = join_case(&lefts, &failing, lo, hi, polls);
            let events = join(log::take().into_iter());
            let hi = hi.map_or("-".to_string(), |h| h.to_string());
            let code = format!(
                "tj,{},{},{lo},{hi},{polls},{}",
                steps_token(&lefts),
                steps_token(&fails),
                list_token(&draws)
            );
            (code, format!("{value};{events}"))
        }
    }
}

/// One operation on a `commonware_runtime::Handle` of `Noisy`: `Handle::ready(Ok(Noisy(x)))`
/// dropped unread (k=0), awaited and its value dropped (1), polled once by `now_or_never` on
/// `&mut handle`, its value dropped, then the handle dropped (2), `Handle::ready` of
/// `Err(Error::Closed)` awaited (3), or polled as in 2 and then polled again (4), which panics:
/// the first poll emptied the receiver. The channel owns an unread value, so a drop of the
/// handle drops it. Outside a tokio runtime the receiver's budget check always goes on.
fn handle_case(k: u32, x: u64) -> String {
    use commonware_runtime::{Error, Handle};
    use futures::FutureExt as _;
    match k {
        0 => {
            drop(Handle::ready(Ok(Noisy(x))));
            "x".to_string()
        }
        1 => match futures::executor::block_on(Handle::ready(Ok(Noisy(x)))) {
            Ok(v) => {
                let s = format!("v{}", v.0);
                drop(v);
                s
            }
            Err(_) => "e".to_string(),
        },
        2 => {
            let mut h = Handle::ready(Ok(Noisy(x)));
            let s = match (&mut h).now_or_never() {
                Some(Ok(v)) => {
                    let s = format!("v{}", v.0);
                    drop(v);
                    s
                }
                Some(Err(_)) => "e".to_string(),
                None => "p".to_string(),
            };
            drop(h);
            s
        }
        3 => match futures::executor::block_on(Handle::<Noisy>::ready(Err(Error::Closed))) {
            Ok(v) => {
                drop(v);
                "v".to_string()
            }
            Err(_) => "e".to_string(),
        },
        _ => {
            let mut h = Handle::ready(Ok(Noisy(x)));
            let first = match (&mut h).now_or_never() {
                Some(Ok(v)) => {
                    let s = format!("v{}", v.0);
                    drop(v);
                    s
                }
                Some(Err(_)) => "e".to_string(),
                None => "p".to_string(),
            };
            let second = match quiet_catch(move || (&mut h).now_or_never().map(|r| r.is_ok())) {
                Some(Some(_)) => "again",
                Some(None) => "p",
                None => "panic",
            };
            format!("{first}/{second}")
        }
    }
}

/// One operation on a `Handle` of `Noisy` (nh): its code, and its result, `;` and the log.
fn handle_op(rng: &mut TestRng) -> (String, String) {
    assert!(
        log::take().is_empty(),
        "an operation left events in the log"
    );
    let (k, x) = (rng.random_range(0..5u32), rng.random_range(0..7u64));
    let value = handle_case(k, x);
    let events = join(log::take().into_iter());
    (format!("nh,{k},{x}"), format!("{value};{events}"))
}

/// One random sequence of operations and their results.
/// One operation on a counted `Arc`, a oneshot channel, a lock, or an `Option` or `Result`
/// method: its code and its result. The cases on `Noisy` values end their results with `;`
/// and the log.
fn sync_op(rng: &mut TestRng) -> (String, String) {
    assert!(
        log::take().is_empty(),
        "an operation left events in the log"
    );
    let x = rng.random_range(0..7u64);
    let (op, value) = match rng.random_range(0..5u32) {
        4 => {
            let k = rng.random_range(0..5u32);
            let (s, y) = (rng.random_range(0..2u32), rng.random_range(0..7u64));
            (format!("nk,{k},{s},{x},{y}"), option_case(k, s == 1, x, y))
        }
        0 => {
            let s = steps(rng, 4);
            (format!("nw,{x},{}", steps_token(&s)), arc_case(x, &s))
        }
        1 => {
            let s = steps(rng, 4);
            (format!("nq,{x},{}", steps_token(&s)), oneshot_case(x, &s))
        }
        2 => {
            let s = steps(rng, 4);
            return (format!("ml,{x},{}", steps_token(&s)), mutex_case(x, &s));
        }
        _ => {
            let s = steps(rng, 5);
            return (format!("rw,{x},{}", steps_token(&s)), rwlock_case(x, &s));
        }
    };
    let events = join(log::take().into_iter());
    (op, format!("{value};{events}"))
}

/// One random sequence of `len` operations on the collections, then up to three of
/// `sync_op` drawn from `extra`, a stream of its own, so that adding such operations leaves
/// the collection operations of every sequence as they were. `more`, `joins`, `raw`,
/// `unwraps`, `limits` and `edges` are the streams of `core_op`, `join_op`, `raw_bytes_op`,
/// `unwrap_op`, `limit_op` and `edge_op`.
fn sequence(
    rng: &mut TestRng,
    extra: &mut TestRng,
    more: &mut TestRng,
    joins: &mut TestRng,
    raw: &mut TestRng,
    unwraps: &mut TestRng,
    limits: &mut TestRng,
    edges: &mut TestRng,
    len: usize,
) -> String {
    let mut map: BTreeMap<u64, u64> = BTreeMap::new();
    let mut vec: Vec<u64> = Vec::new();
    let mut deq: VecDeque<u64> = VecDeque::new();
    let mut ops = Vec::new();
    let mut res = Vec::new();
    for _ in 0..len {
        let (op, r) = match rng.random_range(0..41u32) {
            34..38 => noisy_op(rng),
            40 => {
                let n = rng.random_range(0..5u64);
                if rng.random_bool(0.5) {
                    let r = quiet_catch(|| format!("<{}>", Bad(n)));
                    (
                        format!("fp,0,{n}"),
                        r.unwrap_or_else(|| "panic".to_string()),
                    )
                } else {
                    let r = quiet_catch(|| Bad(n).to_string());
                    let r = r.map(|t| if t.is_empty() { ".".to_string() } else { t });
                    (
                        format!("fp,1,{n}"),
                        r.unwrap_or_else(|| "panic".to_string()),
                    )
                }
            }
            39 => {
                let b: Vec<u8> = (0..rng.random_range(0..5usize))
                    .map(|_| rng.random::<u8>())
                    .collect();
                let l = join(b.iter().map(|x| x.to_string()));
                if rng.random_bool(0.5) {
                    let n = rng.random_range(0..=b.len() + 1);
                    let mut s: &[u8] = &b;
                    let r = if n > s.len() {
                        "panic".to_string()
                    } else {
                        let c = s.copy_to_bytes(n);
                        let rest = join(s.iter().map(|x| x.to_string()));
                        format!("{};{rest}", join(c.iter().map(|x| x.to_string())))
                    };
                    (format!("bc,{n},{l}"), r)
                } else {
                    let k = rng.random_range(0..3usize);
                    let s: &[u8] = &b;
                    let mut dst = vec![IoSlice::new(&[]); k];
                    let n = s.chunks_vectored(&mut dst);
                    let slices: Vec<String> = dst
                        .iter()
                        .map(|d| join(d.iter().map(|x| x.to_string())))
                        .collect();
                    (format!("bv,{k},{l}"), format!("{n};{}", slices.join("/")))
                }
            }
            38 => {
                if rng.random_bool(0.5) {
                    let k = rng.random_range(0..8u32);
                    let a = key(rng);
                    let (b, c) = (rng.random_range(0..3usize), rng.random_range(0..3usize));
                    let cap = rng.random_range(0..90usize);
                    let e = codec_error(k, a, b, c);
                    let r = format!("{}/{}", capped(&e, cap), capped_debug(&e, cap));
                    (format!("fx,{k},{a},{b},{c},{cap}"), r)
                } else {
                    let (a, b) = (key(rng), key(rng) as usize);
                    let cap = rng.random_range(0..12usize);
                    (format!("fy,{a},{b},{cap}"), capped(&Framed(a, b), cap))
                }
            }
            0..3 => {
                let (k, v) = (key(rng), rng.random_range(0..100u64));
                (format!("i,{k},{v}"), opt(map.insert(k, v)))
            }
            3 | 4 => {
                let k = key(rng);
                (format!("r,{k}"), opt(map.remove(&k)))
            }
            5 => {
                let k = key(rng);
                (format!("g,{k}"), opt(map.get(&k).copied()))
            }
            6 => ("l".to_string(), map.len().to_string()),
            7 => ("f".to_string(), opt(map.keys().next().copied())),
            8 => ("b".to_string(), opt(map.keys().next_back().copied())),
            9 => (
                "x".to_string(),
                map.last_key_value()
                    .map_or("-".to_string(), |(k, v)| format!("{k}:{v}")),
            ),
            10 => {
                let (k, v) = (key(rng), rng.random_range(0..100u64));
                let r = match map.entry(k) {
                    Entry::Vacant(e) => {
                        e.insert(v);
                        "vac"
                    }
                    Entry::Occupied(_) => "occ",
                };
                (format!("e,{k},{v}"), r.to_string())
            }
            11 => {
                let n = rng.random_range(0..4usize);
                let got: Vec<u64> = map.keys().rev().take(n).copied().collect();
                (
                    format!("t,{n}"),
                    join(got.into_iter().map(|k| k.to_string())),
                )
            }
            12 => {
                let k = key(rng);
                (format!("a,{k}"), map.keys().any(|&b| b > k).to_string())
            }
            13 => (
                "q".to_string(),
                join(
                    map.clone()
                        .into_iter()
                        .flat_map(|(k, v)| [k.to_string(), v.to_string()]),
                ),
            ),
            14 => {
                let x = rng.random_range(0..6u64);
                vec.push(x);
                (format!("p,{x}"), "ok".to_string())
            }
            15 => ("o".to_string(), opt(vec.pop())),
            16 => match rng.random_range(0..4u32) {
                0 => ("n".to_string(), vec.len().to_string()),
                1 => ("y".to_string(), vec.is_empty().to_string()),
                2 => {
                    vec.clear();
                    ("c".to_string(), "ok".to_string())
                }
                _ => {
                    let k = rng.random_range(0..6u64);
                    vec.retain(|&x| x != k);
                    (format!("w,{k}"), "ok".to_string())
                }
            },
            17 => (
                "v".to_string(),
                join(vec.clone().into_iter().map(|x| x.to_string())),
            ),
            19 => {
                let full = rng.random_bool(0.5);
                let (a, b) = (key(rng), key(rng));
                let n = rng.random_range(0..6usize);
                let pred = |k: &u64, v: &mut u64| {
                    *v = (*v + 1) % 100;
                    v.wrapping_add(*k) % 3 == 0
                };
                let taken: Vec<(u64, u64)> = if full {
                    let mut it = map.extract_if(.., pred);
                    (0..n).filter_map(|_| it.next()).collect()
                } else {
                    let mut it = map.extract_if(a..=b, pred);
                    (0..n).filter_map(|_| it.next()).collect()
                };
                let flat = |kv: &[(u64, u64)]| {
                    join(kv.iter().flat_map(|(k, v)| [k.to_string(), v.to_string()]))
                };
                let left: Vec<(u64, u64)> = map.iter().map(|(k, v)| (*k, *v)).collect();
                (
                    format!("z,{},{a},{b},{n}", u8::from(!full)),
                    format!("{};{}", flat(&taken), flat(&left)),
                )
            }
            20 => {
                let items: Vec<(u64, u64)> = (0..2)
                    .map(|_| (key(rng), rng.random_range(0..100u64)))
                    .collect();
                let op = format!(
                    "u,{},{},{},{}",
                    items[0].0, items[0].1, items[1].0, items[1].1
                );
                map.extend(items);
                (
                    op,
                    join(map.iter().flat_map(|(k, v)| [k.to_string(), v.to_string()])),
                )
            }
            22 | 23 => {
                let x = key(rng);
                (format!("db,{x}"), {
                    deq.push_back(x);
                    "ok".to_string()
                })
            }
            24 => match rng.random_range(0..9u32) {
                0 => {
                    // 2^60 elements of 8 bytes pass isize::MAX bytes. A capacity just below
                    // that would ask the allocator for it, and a failed allocation aborts.
                    let c = if rng.random_bool(0.8) {
                        rng.random_range(0..6usize)
                    } else {
                        (1usize << 60) + rng.random_range(0..4usize)
                    };
                    match quiet_catch(|| VecDeque::with_capacity(c)) {
                        Some(d) => {
                            deq = d;
                            (format!("dn,{c}"), "ok".to_string())
                        }
                        None => (format!("dn,{c}"), "panic".to_string()),
                    }
                }
                1 => ("dp".to_string(), opt(deq.pop_front())),
                2 => {
                    let x = key(rng);
                    let old = deq.front_mut().map(|f| std::mem::replace(f, x));
                    let front = opt(deq.front().copied());
                    (format!("dm,{x}"), format!("{}:{front}", opt(old)))
                }
                3 => ("di".to_string(), join(deq.iter().map(|x| x.to_string()))),
                4 => {
                    let mut items = Vec::new();
                    for x in &deq {
                        items.push(x.to_string());
                    }
                    ("dr".to_string(), join(items.into_iter()))
                }
                5 => (
                    "do".to_string(),
                    join(deq.clone().into_iter().map(|x| x.to_string())),
                ),
                // The index runs one past the back, where indexing panics.
                6 => {
                    let i = rng.random_range(0..=deq.len());
                    let r = if i < deq.len() {
                        deq[i].to_string()
                    } else {
                        "panic".to_string()
                    };
                    (format!("dx,{i}"), r)
                }
                7 => {
                    let (i, x) = (rng.random_range(0..=deq.len()), key(rng));
                    let r = if i < deq.len() {
                        deq[i] = x;
                        "ok"
                    } else {
                        "panic"
                    };
                    (format!("dw,{i},{x}"), r.to_string())
                }
                _ => (
                    "ds".to_string(),
                    deq.iter()
                        .map(|&x| x as usize)
                        .fold(0, usize::saturating_add)
                        .to_string(),
                ),
            },
            25 => {
                let (a, b) = (key(rng), key(rng));
                (
                    format!("sa,{a},{b}"),
                    (a as usize).saturating_add(b as usize).to_string(),
                )
            }
            // Indices and range bounds run one past the end of the vector, where get is None.
            27 => {
                let n = vec.len();
                let (k, a, b) = (
                    rng.random_range(0..5u32),
                    rng.random_range(0..=n + 1),
                    rng.random_range(0..=n + 1),
                );
                match rng.random_range(0..5u32) {
                    0 => (format!("vg,{a}"), opt(vec.get(a).copied())),
                    1 => {
                        let x = rng.random_range(0..6u64);
                        let old = vec.get_mut(a).map(|r| std::mem::replace(r, x));
                        let now = opt(vec.get(a).copied());
                        (format!("vm,{a},{x}"), format!("{}:{now}", opt(old)))
                    }
                    2 => {
                        let s = match k {
                            0 => vec.get(a..b),
                            1 => vec.get(..b),
                            2 => vec.get(a..),
                            3 => vec.get(..),
                            _ => vec.get(..=b),
                        };
                        let r =
                            s.map_or("-".to_string(), |s| join(s.iter().map(|x| x.to_string())));
                        (format!("vr,{k},{a},{b}"), r)
                    }
                    3 => {
                        let x = rng.random_range(0..6u64);
                        let s = match k {
                            0 => vec.get_mut(a..b),
                            1 => vec.get_mut(..b),
                            2 => vec.get_mut(a..),
                            3 => vec.get_mut(..),
                            _ => vec.get_mut(..=b),
                        };
                        let r = match s {
                            Some(s) => {
                                s.fill(x);
                                "ok"
                            }
                            None => "-",
                        };
                        let all = join(vec.iter().map(|v| v.to_string()));
                        (format!("vw,{k},{a},{b},{x}"), format!("{r};{all}"))
                    }
                    _ => {
                        let n = rng.random_range(0..3usize);
                        let r = quiet_catch(|| {
                            let mut d = match k {
                                0 => vec.drain(a..b),
                                1 => vec.drain(..b),
                                2 => vec.drain(a..),
                                3 => vec.drain(..),
                                _ => vec.drain(a..=b),
                            };
                            let taken: Vec<u64> = (0..n).filter_map(|_| d.next()).collect();
                            drop(d);
                            taken
                        });
                        let shown = match r {
                            Some(t) => {
                                let all = join(vec.iter().map(|v| v.to_string()));
                                format!("{}/{all}", join(t.iter().map(|v| v.to_string())))
                            }
                            None => "panic".to_string(),
                        };
                        (format!("vd,{k},{a},{b},{n}"), shown)
                    }
                }
            }
            29 => {
                let (a, b) = (key(rng), key(rng) as usize);
                (format!("fw,{a},{b}"), Framed(a, b).to_string())
            }
            31 => {
                let (x, y) = (key(rng), key(rng));
                deq.extend([x, y]);
                (
                    format!("de,{x},{y}"),
                    join(deq.iter().map(|x| x.to_string())),
                )
            }
            32 => {
                let (s, x, n) = (
                    rng.random_range(0..2u32),
                    key(rng),
                    rng.random_range(0..3usize),
                );
                let o = if s == 0 { None } else { Some(x) };
                let mut it = o.into_iter();
                let items = join((0..n).filter_map(|_| it.next()).map(|x| x.to_string()));
                (format!("oi,{s},{x},{n}"), items)
            }
            33 => {
                let b: Vec<u8> = (0..3).map(|_| rng.random::<u8>()).collect();
                let slice = IoSlice::new(&b);
                (
                    format!("io,{},{},{}", b[0], b[1], b[2]),
                    join(slice.iter().map(|x| x.to_string())),
                )
            }
            30 => {
                let k = rng.random_range(0..8u32);
                let a = key(rng);
                let (b, c) = (rng.random_range(0..3usize), rng.random_range(0..3usize));
                let e = codec_error(k, a, b, c);
                let text = format!("{e};{e:?}");
                assert!(
                    !text.contains('_'),
                    "a codec error text with an underscore: {text}"
                );
                (format!("fe,{k},{a},{b},{c}"), text.replace(' ', "_"))
            }
            28 => {
                let (k, n) = (rng.random_range(0..6u32), rng.random_range(0..6usize));
                let r = match k {
                    0 => pinned_take(vec.clone(), n),
                    1 => pinned_take(deq.clone(), n),
                    2 => pinned_take(deq.clone().into_iter().map(|x| x ^ 1), n),
                    3 => pinned_take(vec.clone().into_iter().chain(deq.clone()), n),
                    4 => pinned_take([n as u64, 7], n),
                    _ => pinned_take(vec.clone().into_iter().filter(|x| x % 3 != 0), n),
                };
                (format!("pi,{k},{n}"), r)
            }
            26 => {
                let a = if rng.random_bool(0.5) {
                    key(rng)
                } else {
                    rng.random::<u64>() >> rng.random_range(0..64u32)
                };
                (
                    format!("fd,{a}"),
                    format!("{}|{}|{}|{}|{}", a as u8, a as u16, a as u32, a, a as usize),
                )
            }
            _ => {
                let a = if rng.random_bool(0.5) {
                    rng.random_range(0..20u64)
                } else {
                    u64::MAX - rng.random_range(0..20u64)
                };
                let b = a
                    .saturating_add(rng.random_range(0..8u64))
                    .saturating_sub(2);
                let mut it = a..=b;
                let items = join(it.by_ref().map(|x| x.to_string()));
                (format!("s,{a},{b}"), format!("{items};{}", opt(it.next())))
            }
        };
        ops.push(op);
        res.push(r);
    }
    for _ in 0..extra.random_range(0..4usize) {
        let (op, r) = sync_op(extra);
        ops.push(op);
        res.push(r);
    }
    for _ in 0..more.random_range(0..9usize) {
        let (op, r) = core_op(more);
        ops.push(op);
        res.push(r);
    }
    for _ in 0..joins.random_range(0..3usize) {
        let (op, r) = join_op(joins);
        ops.push(op);
        res.push(r);
    }
    for _ in 0..raw.random_range(0..3usize) {
        let (op, r) = raw_bytes_op(raw);
        ops.push(op);
        res.push(r);
    }
    for _ in 0..unwraps.random_range(0..2usize) {
        let (op, r) = unwrap_op(unwraps);
        ops.push(op);
        res.push(r);
    }
    for _ in 0..limits.random_range(0..4usize) {
        let (op, r) = limit_op(limits);
        ops.push(op);
        res.push(r);
    }
    for _ in 0..edges.random_range(0..3usize) {
        let (op, r) = edge_op(edges);
        ops.push(op);
        res.push(r);
    }
    let mut line = String::from("std");
    for op in &ops {
        write!(line, " {op}").unwrap();
    }
    line.push_str(" =");
    for r in &res {
        write!(line, " {r}").unwrap();
    }
    line
}

/// Write `count` sequences seeded by `seed` to `dir/std.txt`.
pub fn write_std_cases(dir: &Path, seed: u64, count: usize) {
    let mut rng = TestRng::new(seed);
    let mut extra = TestRng::new(seed ^ 0x5eed_5eed);
    let mut more = TestRng::new(seed ^ 0x0c0d_e5ee);
    let mut joins = TestRng::new(seed ^ 0x7e10_a11e);
    let mut raw = TestRng::new(seed ^ 0xb7e5_0b7e);
    let mut unwraps = TestRng::new(seed ^ 0x0d3b_9f0d);
    let mut limits = TestRng::new(seed ^ 0x11b1_7e55);
    let mut edges = TestRng::new(seed ^ 0x3d6e_0ed9);
    let mut out = String::new();
    for _ in 0..count {
        let len = rng.random_range(1..40usize);
        let (r, u, l, e) = (&mut raw, &mut unwraps, &mut limits, &mut edges);
        out.push_str(&sequence(
            &mut rng, &mut extra, &mut more, &mut joins, r, u, l, e, len,
        ));
        out.push('\n');
    }
    std::fs::create_dir_all(dir).expect("create output directory");
    std::fs::write(dir.join("std.txt"), out).expect("write cases");
    write_handle_cases(dir, seed, count);
    write_join_cases(dir, seed, count);
}

/// Write `count` calls of `commonware_utils::futures::try_join_all` seeded by `seed` to
/// `dir/join.txt`, one per line: `join cj,.. = <value>;<log>` (`commonware_join_case`). A
/// file of its own keeps the generated code of `commonware_utils` out of the std replay.
pub fn write_join_cases(dir: &Path, seed: u64, count: usize) {
    let mut rng = TestRng::new(seed ^ 0x0c0f_7e10);
    let mut out = String::new();
    for _ in 0..count {
        let (op, r) = commonware_join_op(&mut rng);
        writeln!(out, "join {op} = {r}").unwrap();
    }
    std::fs::write(dir.join("join.txt"), out).expect("write cases");
}

/// Write `count` operations on a `commonware_runtime::Handle` of `Noisy` seeded by `seed` to
/// `dir/handle.txt`, one per line: `handle nh,<k>,<x> = <value>;<log>` (`handle_case`). A
/// file of its own keeps the model of `Handle`, which imports the generated runtime types, out
/// of the std replay.
pub fn write_handle_cases(dir: &Path, seed: u64, count: usize) {
    let mut rng = TestRng::new(seed ^ 0x4a4d_0e5e);
    let mut out = String::new();
    for _ in 0..count {
        let (op, r) = handle_op(&mut rng);
        writeln!(out, "handle {op} = {r}").unwrap();
    }
    std::fs::write(dir.join("handle.txt"), out).expect("write cases");
}
