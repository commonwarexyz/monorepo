//! Calls whose hand model is exact only for some argument types (Std/README.md).
//!
//! ```text
//!  call                     model                           accepted element types
//!  <[T]>::sort_unstable     stable merge sort under Ord     integers, bool, char, and
//!                                                           tuples and arrays of them
//!  Vec::with_capacity       panics when capacity times the   a type whose Lean type
//!                           MemSize of T reaches 2^63        names one Rust size
//!  Vec::reserve             panics when length plus the      the same
//!                           request, times that MemSize,
//!                           reaches 2^63
//!  VecDeque::with_capacity  as Vec::with_capacity           the same
//!  a model that declares    reads the MemSize of X          the same, and at most 8 bytes
//!  [MemSize X]                                              of alignment for the element
//!                                                           of a hashbrown table
//!  VecDeque::push_back      never panics                    a type rustc lays out here
//!                                                           with a nonzero size
//!  Vec::capacity            one oracle answer per read,     as Vec::with_capacity, read
//!                           within the MemSize of T         once by value
//! ```
//!
//! For those sort types elements that compare equal are identical, so the sorted permutation
//! is unique and the model returns it. For any other type Rust may leave equal elements in
//! another order, and a proof could rely on an order that Rust does not promise.
//!
//! `MemSize` is per Lean type. A Lean type that stands for Rust types of different sizes
//! would give them one panic condition: `Box<u8>` and `u8` are both `U8`, so the model would
//! let `Vec::<Box<u8>>::with_capacity(1 << 62)` succeed where Rust panics. So the element
//! type may not contain a type that the translation erases or merges (references, pointers,
//! `Box`, `Pin`, `Arc`, `Rc`, arrays, slices, `Vec`, strings), nor an associated type, which
//! a generic definition translated once gives every caller's type. Where the element type is no
//! integer, the head of the call binds MemSize to the size rustc lays the type out with
//! (bound_sizes), so the model's panic condition is Rust's. A type that names one size up to the
//! type parameters of the definition is a binder of the definition instead, which each caller
//! binds the same way (size_need). Any other call is a hard error. The calls whose model reads a
//! size are those listed above and those whose hand model declares [MemSize X] for a type
//! parameter X (sized_args): the size of X's argument at the call.
//!
//! hashbrown aligns the control bytes of a table to the larger of the element's alignment and
//! its group width W, 8 or 16 by target. The models of its table take that alignment to be W,
//! which holds on every 64-bit target for an element aligned to at most 8 bytes (ALIGNED): an
//! element aligned to more is refused.
//!
//! Rust's VecDeque::push_back panics when the length would pass usize::MAX, which only a
//! zero-sized element can reach. The model does not panic, so a zero-sized element type, and a
//! type parameter that a caller could make zero-sized, are refused.

use crate::{cx::Cx, ir::*};
use rustc_hir::{def::DefKind, def_id::DefId};
use rustc_middle::{
    mir::{
        ConstValue, Local, Operand, Rvalue,
        interpret::{GlobalAlloc, Scalar},
    },
    ty::{self, Ty},
};
use rustc_span::{Span, Symbol, sym};

/// The name of a method of an inherent impl of core or alloc whose self type satisfies is_self,
/// told by the impl's definition rather than by a path.
fn std_method<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    is_self: impl Fn(Ty<'tcx>) -> bool,
) -> Option<Symbol> {
    let tcx = cx.tcx;
    let imp = tcx.impl_of_assoc(def)?;
    if !crate::drops::is_std_item(tcx, imp)
        || !matches!(tcx.def_kind(imp), DefKind::Impl { of_trait: false })
    {
        return None;
    }
    is_self(tcx.type_of(imp).instantiate_identity().skip_normalization())
        .then(|| tcx.item_name(def))
}

/// The name of a method of Vec, None for any other function.
fn vec_method(cx: &Cx<'_, '_>, def: DefId) -> Option<Symbol> {
    std_method(
        cx,
        def,
        |t| matches!(t.kind(), ty::Adt(adt, _) if cx.tcx.is_diagnostic_item(sym::Vec, adt.did())),
    )
}

/// The name of a method of VecDeque, None for any other function.
fn deque_method(cx: &Cx<'_, '_>, def: DefId) -> Option<Symbol> {
    let deque = cx.tcx.get_diagnostic_item(Symbol::intern("VecDeque"))?;
    std_method(
        cx,
        def,
        |t| matches!(t.kind(), ty::Adt(adt, _) if adt.did() == deque),
    )
}

/// True for the calls whose model takes [MemSize T] for the element type T, the first type
/// argument, in every models directory: Vec::with_capacity, Vec::reserve, Vec::capacity and
/// VecDeque::with_capacity.
fn listed_sized(cx: &Cx<'_, '_>, def: DefId) -> bool {
    vec_method(cx, def)
        .is_some_and(|m| matches!(m.as_str(), "with_capacity" | "reserve" | "capacity"))
        || deque_method(cx, def).is_some_and(|m| m.as_str() == "with_capacity")
}

/// The type arguments of a call whose size its model reads: the element type of a call that
/// listed_sized names, and the argument of each type parameter X of def for which the hand model
/// of def declares [Commonware.Std.MemSize X] (stubs.rs def_sizes). A model may also take the
/// size of a tuple of type parameters, [MemSize (K × V)], as the table of a map of (K, V)
/// entries does: the argument is then the Rust tuple (K', V') of the call's arguments, which
/// rustc lays out as one type and which Lean names K' × V'. A model that takes the size of any
/// other type is refused: no call could bind it.
pub fn sized_args<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    gargs: ty::GenericArgs<'tcx>,
    span: Span,
) -> Res<Vec<Ty<'tcx>>> {
    let tcx = cx.tcx;
    let mut out = Vec::new();
    if listed_sized(cx, def) {
        out.push(gargs.type_at(0));
    }
    // Only a hand model reads a size from a binder of its own. A generated callee takes its sizes
    // through size_need.
    if !tcx.def_kind(def).is_fn_like()
        || !cx.class(def).is_ok_and(|c| c == crate::cx::Class::External)
    {
        return Ok(out);
    }
    let Some(sizes) = cx
        .lean_name(def)
        .ok()
        .and_then(|name| cx.def_sizes.get(&name))
    else {
        return Ok(out);
    };
    let generics = tcx.generics_of(def);
    for x in sizes {
        // (K × V): the parts of a flat product, each a type parameter.
        let parts: Vec<&str> = match x.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
            Some(inner) if inner.contains('\u{d7}') => {
                inner.split('\u{d7}').map(str::trim).collect()
            }
            _ => vec![x.as_str()],
        };
        let mut args = Vec::new();
        for part in &parts {
            let found = (0..generics.count())
                .map(|i| generics.param_at(i, tcx))
                .find(|p| crate::types::param_ident(p.name.as_str(), p.index) == *part);
            let Some(param) = found else {
                return cx.err(span, format!("{}: its hand model takes the size of {x}, which is no type parameter of the function nor a tuple of them, so no call can bind it", tcx.def_path_str(def)));
            };
            args.push(gargs.get(param.index as usize).and_then(|a| a.as_type()));
        }
        let Some(args) = args.into_iter().collect::<Option<Vec<_>>>() else {
            continue;
        };
        let t = if args.len() == 1 {
            args[0]
        } else {
            Ty::new_tup(tcx, &args)
        };
        if !out.contains(&t) {
            out.push(t);
        }
    }
    Ok(out)
}

/// A call as the messages of this file name it: Type::method for a method of an inherent impl.
fn call_name(cx: &Cx<'_, '_>, def: DefId) -> String {
    let tcx = cx.tcx;
    if let Some(imp) = tcx
        .impl_of_assoc(def)
        .filter(|i| matches!(tcx.def_kind(*i), DefKind::Impl { of_trait: false }))
    {
        if let ty::Adt(adt, _) = tcx
            .type_of(imp)
            .instantiate_identity()
            .skip_normalization()
            .kind()
        {
            return format!("{}::{}", tcx.item_name(adt.did()), tcx.item_name(def));
        }
    }
    tcx.def_path_str(def)
}

/// The type arguments of a call of sized_args with their sizes in bytes as rustc lays them out:
/// those whose Lean type names one Rust size and whose layout rustc computes here. The head of
/// the call binds MemSize to each size (Emit::callee_head), so the model's panic condition is
/// rustc's. Any other argument is a binder of the definition (size_need), Self in the default
/// body of a class field included (Cx::default_sized), or run refuses it.
pub fn bound_sizes<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    def: DefId,
    gargs: ty::GenericArgs<'tcx>,
    span: Span,
) -> Res<Vec<(Ty<'tcx>, u64)>> {
    let mut out = Vec::new();
    for elem in sized_args(cx, def, gargs, span)? {
        if !one_size(cx, tenv, elem) {
            continue;
        }
        if let Ok(layout) = cx.tcx.layout_of(tenv.as_query_input(elem)) {
            out.push((elem, layout.size.bytes()));
        }
    }
    Ok(out)
}

/// The types whose models compute the layout of a table from the size of its element and take
/// the alignment of its control bytes to be a constant of their own: the largest alignment of
/// an element for which that holds.
///
/// ```text
///  impl of                       alignment   why
///  hashbrown::table::HashTable   8           control bytes align to max(align of T, W), with
///                                            W, the group width, 8 or 16 on 64-bit targets
/// ```
const ALIGNED: &[(&str, u64)] = &[("hashbrown::table::HashTable", 8)];

/// The largest element alignment that the model of a method of an impl of ALIGNED takes, None
/// for any other function.
fn align_limit(cx: &Cx<'_, '_>, def: DefId) -> Option<u64> {
    let tcx = cx.tcx;
    let imp = tcx.impl_of_assoc(def)?;
    let ty::Adt(adt, _) = tcx
        .type_of(imp)
        .instantiate_identity()
        .skip_normalization()
        .kind()
    else {
        return None;
    };
    let path = crate::names::rust_path(&crate::names::path(tcx, adt.did()).ok()?);
    ALIGNED.iter().find(|(p, _)| *p == path).map(|(_, a)| *a)
}

/// The size in bytes of t as rustc lays it out here, when t's Lean type names one Rust size
/// (the rule of run). None for any other type.
pub fn layout_size<'tcx>(cx: &Cx<'_, 'tcx>, tenv: ty::TypingEnv<'tcx>, t: Ty<'tcx>) -> Option<u64> {
    if !one_size(cx, tenv, t) {
        return None;
    }
    Some(cx.tcx.layout_of(tenv.as_query_input(t)).ok()?.size.bytes())
}

/// True for Vec::capacity.
pub fn is_capacity(cx: &Cx<'_, '_>, def: DefId) -> bool {
    vec_method(cx, def).is_some_and(|m| m.as_str() == "capacity")
}

/// Refuses a function item used as a value when a rule of its own decides its calls: the
/// calls of this file, the calls on an Arc, an Rc or a Weak (arcs.rs) and the atomic
/// operations of the weak switch (weak.rs item_use). Such a value reaches Lean as the bare
/// function, and every call through it would skip the rule.
///
/// ```text
///  twice(Vec::<u8>::capacity, &v)     refused: each call draws a new capacity answer
///  xs.iter().map(Arc::clone)          refused: the clone of a shared pointer is a row
/// ```
pub fn item_value<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: DefId,
    def: DefId,
    gargs: ty::GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    let tcx = cx.tcx;
    let exact = deque_method(cx, def).is_some_and(|m| m.as_str() == "push_back")
        || std_method(cx, def, |t| matches!(t.kind(), ty::Slice(_)))
            .is_some_and(|m| m.as_str() == "sort_unstable")
        || !sized_args(cx, def, gargs, span)?.is_empty();
    if exact {
        return cx.err(span, format!("{} is used as a value: its calls follow a rule of their own (exact.rs), which a call through the value would skip", call_name(cx, def)));
    }
    // The impl that runs for a trait method, else the inherent impl of the method.
    let tenv = ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(body));
    let imp = match ty::Instance::try_resolve(tcx, tenv, def, gargs) {
        Ok(Some(found)) => tcx.impl_of_assoc(found.def_id()),
        _ => tcx.impl_of_assoc(def),
    };
    let on_shared = imp.is_some_and(|i| {
        let self_ty = tcx.type_of(i).instantiate_identity().skip_normalization();
        matches!(self_ty.kind(), ty::Adt(adt, _) if [sym::Arc, sym::Rc, sym::ArcWeak, sym::RcWeak].iter().any(|s| tcx.is_diagnostic_item(*s, adt.did())))
    });
    let trait_self_shared = tcx.trait_of_assoc(def).is_some() && gargs.types().next().is_some_and(|t| matches!(t.kind(), ty::Adt(adt, _) if [sym::Arc, sym::Rc, sym::ArcWeak, sym::RcWeak].iter().any(|s| tcx.is_diagnostic_item(*s, adt.did()))));
    if on_shared || trait_self_shared {
        return cx.err(span, format!("{} is used as a value: a call on an Arc, an Rc or a Weak follows a rule of its own (arcs.rs), which a call through the value would skip", tcx.def_path_str(def)));
    }
    // A call of a row of the memory model is the row, which a call through the value would skip.
    if cx.cfg.raw() && crate::raw_rows::row(cx, def, gargs, span)?.is_some() {
        return cx.err(span, format!("{} is used as a value: its calls are rows of the memory model (raw_rows.rs), which a call through the value would skip", tcx.def_path_str(def)));
    }
    // The rules that read the arguments of a call cannot see the calls through a value.
    let path = crate::raw_rows::path(cx, def);
    if crate::drops::is_std_item(tcx, def)
        && (path.starts_with("core::fmt::Arguments::new") || path == "core::fmt::write")
    {
        return cx.err(span, format!("{path} is used as a value: its calls follow a rule that reads their arguments (exact.rs template, cells.rs check_writer), which a call through the value would skip"));
    }
    call_rules(cx, tenv, body, def, gargs, span)
}

/// The rules that the callee and the type arguments of a call decide. They run at every call
/// of every generated body and at every function item used as a value (item_value), whose
/// calls in Lean are calls of the bare function at the item's type arguments. So a helper, a
/// closure, a trait method that forwards or a function item cannot hide a call from them.
///
/// Each rule decides at the types as rustc normalizes them in the body, an impl Trait type at
/// the type it hides (revealed). A generic definition is translated once for all its callers,
/// so where a rule meets a type its caller chooses (a type parameter, an associated type that
/// does not normalize here, a trait object) it decides for every instantiation at once:
///
/// ```text
///  rule             at a type the caller chooses
///  evidence         accepted when a bound of this definition states it: every caller is
///                   checked at its own type. Refused when the bound comes from anywhere else
///                   (an associated type's own bound, an equality that names it)
///  range_walk       refused when the walked iterator may be a RangeInclusive
///  flat_map_inner   refused when the inner type of Iterator::flat_map names one
///  check_closures   refused unless a Copy bound says the callable's drop runs nothing
///  by_value_drops   refused unless the model of the function takes the destructor of the
///                   type parameter whose value the function owns
///  check_call       refused (cells.rs keep): a generic definition has no Cell instance
///  one_size, push_back, sort_unstable    refused (run)
///  value_region     refused when the buffer may be a Vec, a BytesMut or a &mut [u8]
/// ```
pub fn call_rules<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    body: DefId,
    def: DefId,
    gargs: ty::GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    use rustc_middle::ty::TypeFoldable;
    // An impl Trait type is decided at the type it hides (revealed).
    let mut folder = ty::BottomUpFolder {
        tcx: cx.tcx,
        ty_op: |t| revealed(cx, tenv, t),
        lt_op: |r| r,
        ct_op: |c| c,
    };
    let gargs = gargs.fold_with(&mut folder);
    evidence(cx, tenv, def, gargs, span)?;
    range_walk(cx, tenv, def, gargs, span)?;
    flat_map_inner(cx, tenv, def, gargs, span)?;
    crate::raw_bytes::value_region_at(cx, tenv, def, gargs, span)?;
    crate::cells::check_call(cx, def, gargs, span)?;
    crate::discards::check_closures(cx, tenv, body, def, gargs, span)?;
    crate::discards::by_value_drops(cx, tenv, def, gargs, span)
}

/// Refuses a future that is a data type where generated code needs a computation. A type
/// parameter bounded by Future is written as the computation Future T (types.rs), so a generated
/// poll of a type of this crate whose impl takes such a parameter has that state type. Every type
/// that fty holds and whose poll is generated is checked.
///
/// ```text
///  impl<A: Future<Output = u64>> Future for Race<A>    poll : Race (Future U64) -> ..
///  Race { a: HungOnce { .. } }.await                    refused: HungOnce is a data type
///  Race { a: async { .. } }.await                       accepted: an async block is a computation
/// ```
pub fn data_future_poll<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    fty: Ty<'tcx>,
    span: Span,
) -> Res<()> {
    for t in fty.walk().filter_map(|g| g.as_type()) {
        if !matches!(t.kind(), ty::Adt(..)) {
            continue;
        }
        let Some((imp, args)) = crate::poll::rule_impl(cx, tenv, t)? else {
            continue;
        };
        if let Some((_, p, x)) = data_futures(cx, imp, args).into_iter().next() {
            return cx.err(span, format!("{x}, a future that is a data type, fills the type parameter {p} of the generated poll of {t}, which the translation writes as a computation (Future T): await it in an async block, which is one"));
        }
    }
    Ok(())
}

/// Refuses a call of a hand model that takes a future of a type of this crate with a generated
/// poll as a parameter of a future type parameter that the model awaits through its Awaitable
/// instance: such a type has none (Emit::call turns the parameters the model takes as
/// computations, shaped, into the await of the data type).
pub fn data_future_to_model<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    def: DefId,
    gargs: ty::GenericArgs<'tcx>,
    shaped: &[(u32, bool)],
    span: Span,
) -> Res<()> {
    let tcx = cx.tcx;
    if !tcx.def_kind(def).is_fn_like() {
        return Ok(());
    }
    let inputs = tcx.fn_sig(def).skip_binder().skip_binder().inputs();
    for (i, p, x) in data_futures(cx, def, gargs) {
        let passed = inputs
            .iter()
            .any(|t| matches!(t.kind(), ty::Param(q) if q.index == i));
        if passed && !shaped.contains(&(i, true)) && crate::poll::rule_impl(cx, tenv, x)?.is_some()
        {
            return cx.err(span, format!("{x}, a future that is a data type, is given to {} as its future {p}, which its model awaits through an Awaitable instance that the type has not: await it in an async block, which is a computation", tcx.def_path_str(def)));
        }
    }
    Ok(())
}

/// The type parameters of def with a Future bound that args fill with a type the translation
/// does not write as a computation (Future T): their index, name and that type.
fn data_futures<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    args: ty::GenericArgs<'tcx>,
) -> Vec<(u32, String, Ty<'tcx>)> {
    let tcx = cx.tcx;
    let Some(future) = tcx.lang_items().future_trait() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for clause in tcx.clauses_of(def).instantiate_identity(tcx).clauses {
        let Some(tr) = clause.skip_normalization().as_trait_clause() else {
            continue;
        };
        let tr = tr.skip_binder();
        let ty::Param(p) = tr.self_ty().kind() else {
            continue;
        };
        if tr.def_id() != future {
            continue;
        }
        let Some(x) = args.get(p.index as usize).and_then(|g| g.as_type()) else {
            continue;
        };
        if cx.future_output(x).is_none() {
            out.push((p.index, p.name.to_string(), x));
        }
    }
    out
}

/// True when rustc proves that t implements the trait tr where the body is, from its bounds and
/// the impls in scope. A type parameter implements what its bounds say, an associated type also
/// what the bounds of its trait item say.
pub fn implements<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    t: Ty<'tcx>,
    tr: DefId,
) -> bool {
    use rustc_infer::infer::TyCtxtInferExt;
    use rustc_trait_selection::infer::InferCtxtExt;
    let (infcx, param_env) = cx.tcx.infer_ctxt().build_with_typing_env(tenv);
    infcx
        .type_implements_trait(tr, [t], param_env)
        .must_apply_modulo_regions()
}

/// True for a type that a caller of the body chooses: a type parameter, an associated type
/// that rustc does not normalize here, an opaque type whose hidden type type checking does not
/// know, or a trait object.
pub fn open_type<'tcx>(cx: &Cx<'_, 'tcx>, tenv: ty::TypingEnv<'tcx>, t: Ty<'tcx>) -> bool {
    matches!(
        revealed(cx, tenv, t).kind(),
        ty::Param(_) | ty::Alias(..) | ty::Dynamic(..)
    )
}

/// t as rustc normalizes it where the body is, an impl Trait type replaced by the type it
/// hides. That type is one type for every caller of the function that returns it, so a rule
/// decides at it.
pub fn revealed<'tcx>(cx: &Cx<'_, 'tcx>, tenv: ty::TypingEnv<'tcx>, t: Ty<'tcx>) -> Ty<'tcx> {
    let tcx = cx.tcx;
    let norm = |t: Ty<'tcx>| {
        tcx.try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(t))
            .unwrap_or(t)
    };
    let mut t = norm(t);
    // An impl Trait type may hide another one: a bounded number of steps, then it stays open.
    for _ in 0..8 {
        let ty::Alias(_, alias) = t.kind() else { break };
        let ty::AliasTyKind::Opaque { def_id } = alias.kind else {
            break;
        };
        let hidden = match def_id.as_local() {
            None => tcx
                .type_of(def_id)
                .instantiate(tcx, alias.args)
                .skip_normalization(),
            Some(local) => {
                // type_of would run the borrow check of the owner, which steals the MIR the
                // extraction reads. Type checking alone knows the hidden type, up to regions.
                let owner = tcx.parent(def_id);
                if !matches!(
                    tcx.def_kind(owner),
                    rustc_hir::def::DefKind::Fn | rustc_hir::def::DefKind::AssocFn
                ) {
                    break;
                }
                let Some(h) = tcx.typeck(owner.expect_local()).hidden_types.get(&local) else {
                    break;
                };
                h.ty.instantiate(tcx, alias.args).skip_normalization()
            }
        };
        t = norm(hidden);
    }
    t
}

pub fn run<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>) -> Res<()> {
    for blk in &body.blocks {
        for s in &blk.stmts {
            let StmtKind::Call {
                func: Callee::Fn(def, gargs),
                args,
                ..
            } = &s.kind
            else {
                continue;
            };
            let tenv =
                ty::TypingEnv::non_body_analysis(cx.tcx, cx.tcx.typeck_root_def_id(body.def_id));
            // A call in the expansion of a std macro (write!, format!) is reported where the
            // macro is called.
            let at = s.span.source_callsite();
            call_rules(cx, tenv, body.def_id, *def, *gargs, at)?;
            template(cx, body, tenv, *def, args, at)?;
            crate::cells::check_writer(cx, body, *def, args, at)?;
            let slice = std_method(cx, *def, |t| matches!(t.kind(), ty::Slice(_)));
            if slice.is_some_and(|m| m.as_str() == "sort_unstable") {
                let elem = gargs.type_at(0);
                if !equal_is_identical(elem) {
                    return cx.err(s.span, format!("sort_unstable of {elem}: equal elements can differ, and the model sorts them stably"));
                }
            }
            for elem in sized_args(cx, *def, *gargs, s.span)? {
                // In the default body of a class field (Cx::provided_default) the size of Self
                // is a binder that each instance binds to the size of its own type.
                if cx.default_body.borrow().is_some() && elem == cx.tcx.types.self_param {
                    cx.default_sized.set(true);
                    continue;
                }
                let call = call_name(cx, *def);
                if let Err(why) = size_need(cx, tenv, body.def_id, elem) {
                    return cx.err(s.span, format!("{call} of {elem}: {why}, and the model takes the size of the element from the Lean type"));
                }
                if let Some(max) = align_limit(cx, *def) {
                    let align = cx
                        .tcx
                        .layout_of(tenv.as_query_input(elem))
                        .map(|l| l.align.bytes());
                    if !align.is_ok_and(|a| a <= max) {
                        let have = align
                            .map(|a| format!("aligns it to {a} bytes"))
                            .unwrap_or_else(|_| "gives it no layout here".to_string());
                        return cx.err(s.span, format!("{call} of {elem}: rustc {have}, and the model takes the control bytes of the table to align to the group width, which holds for an element aligned to at most {max} bytes"));
                    }
                }
            }
            if deque_method(cx, *def).is_some_and(|m| m.as_str() == "push_back") {
                let elem = gargs.type_at(0);
                if !sized_elements(cx, tenv, elem) {
                    return cx.err(s.span, format!("VecDeque::push_back of {elem}: a zero-sized element reaches a length of usize::MAX, where Rust panics and the model does not, and the element type may be zero-sized"));
                }
            }
        }
    }
    capacity_reads(cx, body)
}

/// Checks that each Vec::capacity read the body keeps is the only read of its vector.
///
/// ```text
///  model of v.capacity()   one oracle answer between the length and isize::MAX bytes
///  accepted                r = &v; c = Vec::capacity(r), where v is a whole local of type Vec
///                          that the body holds by value, the only such read of v in the body,
///                          on no cycle, and every use of v after it is a shared borrow, the
///                          drop of v, or the move of v into a parameter that takes c instead
///                          of reading again (raw_cap.rs)
///  rejected                a read through a reference or of a field, a second read of v, a
///                          read inside a loop, a read of a vector that moves on or is lent
///                          mutably afterwards
/// ```
///
/// A vector held by value in a local is reachable only through that local. After an accepted
/// read nothing reaches the vector except a callee that takes this answer, so no later read
/// of it exists. Every accepted read ends its vector so, hence no earlier read exists either.
/// Each vector gets one answer, which can be any value Rust reports, so the read is exact
/// wherever and however often its function runs. A capture of a closure body is a field of
/// the closure, which a closure called twice reads twice, so it is no such local. A capture
/// of a coroutine body is: the body runs once per coroutine.
fn capacity_reads<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>) -> Res<()> {
    let succs = crate::cfg::succs(body);
    let cycle = crate::cfg::on_cycle(&succs);
    let defs = crate::raw::defs(body);
    let root = move_roots(body, &defs);
    let mut reads = Vec::new();
    for (b, blk) in body.blocks.iter().enumerate() {
        for (i, s) in blk.stmts.iter().enumerate() {
            let StmtKind::Call {
                func: Callee::Fn(def, _),
                args,
                ..
            } = &s.kind
            else {
                continue;
            };
            if is_capacity(cx, *def) {
                reads.push((b, i, owned_vector(cx, body, &defs, &args[0])));
            }
        }
    }
    let vector = |v: Option<Local>| v.map(|v| root[v.as_usize()]);
    for &(b, i, v) in &reads {
        let span = body.blocks[b].stmts[i].span;
        let Some(v) = v else {
            return cx.err(span, "Vec::capacity of a vector that this body does not hold by value in a local (a read through a reference, of a field or of a closure capture): another read of the same vector can follow, and each read draws a new answer where Rust's agree");
        };
        if cycle[b]
            || reads
                .iter()
                .filter(|r| vector(r.2) == vector(Some(v)))
                .count()
                > 1
        {
            return cx.err(span, "Vec::capacity read more than once in one run of this body (a second read, or a read inside a loop): each read draws a new answer, where Rust's agree");
        }
        if let Some(at) = used_after(cx, body, &succs, &defs, v, b, i) {
            return cx.err(at, format!("the vector whose capacity is read at {} is used afterwards other than by a shared borrow, its drop or the move into a parameter that takes the answer: a later read of it would draw a new answer where Rust's agree", cx.loc(span)));
        }
    }
    Ok(())
}

/// The vector each local holds, as the first local that held it: a whole local t that is
/// assigned once, by a move of a whole local v, holds the vector of v. Reads of capacity are
/// counted per vector, so a move to another local does not make a second read look like a
/// first one.
///
/// ```text
///  c1 = Vec::capacity(&v)     vector v
///  t = move v                 t holds vector v
///  c2 = Vec::capacity(&t)     vector v again: a second read, refused
/// ```
fn move_roots(body: &Body<'_>, defs: &crate::raw_cap::Defs) -> Vec<Local> {
    let mut parent: Vec<Local> = (0..body.locals.len()).map(Local::from_usize).collect();
    for blk in &body.blocks {
        for s in &blk.stmts {
            let StmtKind::Assign(
                t,
                Rv::Mir(Rvalue::Use(Operand::Move(v), _)) | Rv::Use(Operand::Move(v)),
            ) = &s.kind
            else {
                continue;
            };
            let (Some(t), Some(v)) = (t.as_local(), v.as_local()) else {
                continue;
            };
            if defs.get(&t).map_or(0, Vec::len) == 1 {
                parent[t.as_usize()] = v;
            }
        }
    }
    (0..body.locals.len())
        .map(|l| {
            // A chain of moves is no longer than the number of locals. A cycle cannot occur
            // in a valid body, and the bound ends the walk if it did.
            let mut at = Local::from_usize(l);
            for _ in 0..body.locals.len() {
                if parent[at.as_usize()] == at {
                    break;
                }
                at = parent[at.as_usize()];
            }
            at
        })
        .collect()
}

/// The local a Vec::capacity argument borrows when it is r = &v of a whole local v of type
/// Vec that the body holds by value (no reference, no field, no capture of a closure body).
fn owned_vector<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    defs: &crate::raw_cap::Defs,
    arg: &Operand<'tcx>,
) -> Option<Local> {
    let r = arg.place()?.as_local()?;
    let [(b, i)] = defs.get(&r)?.as_slice() else {
        return None;
    };
    let StmtKind::Assign(_, Rv::Mir(Rvalue::Ref(_, kind, p))) = &body.blocks[*b].stmts[*i].kind
    else {
        return None;
    };
    let v = p.as_local()?;
    let is_vec = matches!(body.locals[v.as_usize()].ty.kind(), ty::Adt(adt, _) if cx.tcx.is_diagnostic_item(sym::Vec, adt.did()));
    let closure_capture = body.caps.contains(&v) && !cx.tcx.is_coroutine(body.def_id);
    (!kind.mutability().is_mut() && is_vec && !closure_capture).then_some(v)
}

/// The first statement or terminator after the read at (b, i) that uses v other than by a
/// shared borrow, a drop, or a move into a parameter that takes the capacity from its caller.
#[allow(clippy::too_many_arguments)]
fn used_after<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    succs: &[Vec<usize>],
    defs: &crate::raw_cap::Defs,
    v: Local,
    b: usize,
    i: usize,
) -> Option<Span> {
    // The rest of the block of the read, then every block reachable from it. The read lies on
    // no cycle, so its own block is not reached again.
    let mut seen = vec![false; body.blocks.len()];
    let mut stack = vec![b];
    let mut first = i + 1;
    while let Some(x) = stack.pop() {
        let blk = &body.blocks[x];
        for s in &blk.stmts[first.min(blk.stmts.len())..] {
            if !matches!(s.kind, StmtKind::Drop(_) | StmtKind::StorageDead(_))
                && crate::visit::stmt_reads(cx.tcx, &mut s.clone()).contains(&v)
                && !passes_on(cx, body, defs, s, v)
            {
                return Some(s.span);
            }
        }
        if crate::visit::term_reads(cx.tcx, &mut blk.term.clone()).contains(&v) {
            return Some(blk.term_span);
        }
        first = 0;
        for &n in &succs[x] {
            if !std::mem::replace(&mut seen[n], true) {
                stack.push(n);
            }
        }
    }
    None
}

/// True when the statement only borrows l shared, or moves it whole into a parameter that
/// takes the capacity from the caller, directly or through temporaries that only move it on.
fn passes_on<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    defs: &crate::raw_cap::Defs,
    s: &Stmt<'tcx>,
    l: Local,
) -> bool {
    let moves_l = |op: &Operand<'tcx>| matches!(op, Operand::Move(p) if p.as_local() == Some(l));
    match &s.kind {
        StmtKind::Assign(_, Rv::Mir(Rvalue::Ref(_, kind, p))) if p.local == l => {
            !kind.mutability().is_mut()
        }
        StmtKind::Call {
            func: Callee::Fn(def, _),
            args,
            ..
        } if cx.cfg.raw() => {
            let kept = crate::raw_cap::kept(cx, *def).unwrap_or_default();
            args.iter().enumerate().all(|(j, a)| {
                !a.place().is_some_and(|p| p.local == l) || (moves_l(a) && kept.contains(&(j + 1)))
            })
        }
        StmtKind::Assign(t, Rv::Mir(Rvalue::Use(op, _)) | Rv::Use(op)) if moves_l(op) => {
            let Some(t) = t.as_local() else { return false };
            if defs.get(&t).map_or(0, Vec::len) != 1 {
                return false;
            }
            body.blocks.iter().all(|blk| {
                blk.stmts.iter().all(|s2| {
                    matches!(s2.kind, StmtKind::Drop(_) | StmtKind::StorageDead(_))
                        || !crate::visit::stmt_reads(cx.tcx, &mut s2.clone()).contains(&t)
                        || passes_on(cx, body, defs, s2, t)
                }) && !crate::visit::term_reads(cx.tcx, &mut blk.term.clone()).contains(&t)
            })
        }
        _ => false,
    }
}

/// True when the Lean type of t stands for t alone among types of other sizes: an integer
/// whose size the model states, or a type with no erased or merged part among t and its type
/// arguments, at any depth.
///
/// ```text
///  merged by the translation             Lean type
///  &T, Box<T>, Pin<T>, Arc<T>, Rc<T>     the Lean type of T
///  [T; N], [T], Vec<T>, String, str      an Array
///  closure, fn item, fn pointer          a function type
///  coroutine, impl Trait, dyn Trait      Future T, or one opaque type per trait
///  type parameter, associated type       the Lean type of the argument of each caller
/// ```
///
/// A generic definition is translated once, so a type parameter stands for every type a
/// caller gives it, Box<u8> and u8 alike. It is accepted only inside a data type whose layout
/// rustc computes without knowing it, which happens when the parameter sits behind a pointer:
/// then every instantiation has the size of that layout. Any other type that names one size up
/// to the parameters becomes a binder of the definition instead (size_need).
///
/// ```text
///  Vec::<T>::with_capacity                    the size of T, a binder of the definition
///  Vec::<Sealed<E::Blob>>::with_capacity      accepted when Sealed holds E::Blob behind an
///                                             Arc: rustc gives Sealed one layout for all
/// ```
///
/// The fields of a data type need no walk: a data type is one Lean type per list of type
/// arguments, so only a merged type argument can make it stand for two Rust types.
fn one_size<'tcx>(cx: &Cx<'_, 'tcx>, tenv: ty::TypingEnv<'tcx>, t: Ty<'tcx>) -> bool {
    if matches!(t.kind(), ty::Int(_) | ty::Uint(_)) {
        return true;
    }
    let generic_layout =
        matches!(t.kind(), ty::Adt(..)) && cx.tcx.layout_of(tenv.as_query_input(t)).is_ok();
    !t.walk()
        .filter_map(|a| a.as_type())
        .any(|p| match p.kind() {
            ty::Param(_) | ty::Alias(..) if generic_layout && p != t => false,
            ty::Param(_) | ty::Alias(..) => true,
            _ => merged(cx, p),
        })
}

/// True for a type that the translation erases or merges with others (one_size), other than a
/// type parameter or an associated type.
fn merged<'tcx>(cx: &Cx<'_, 'tcx>, p: Ty<'tcx>) -> bool {
    match p.kind() {
        ty::Ref(..) | ty::RawPtr(..) | ty::Array(..) | ty::Slice(_) | ty::Str => true,
        ty::Closure(..)
        | ty::FnDef(..)
        | ty::FnPtr(..)
        | ty::Coroutine(..)
        | ty::CoroutineClosure(..)
        | ty::Dynamic(..) => true,
        ty::Adt(adt, _) => {
            let shared = [
                rustc_span::sym::Arc,
                rustc_span::sym::Rc,
                rustc_span::sym::Vec,
                rustc_span::sym::String,
            ];
            adt.is_box()
                || adt.is_pin()
                || shared
                    .iter()
                    .any(|s| cx.tcx.is_diagnostic_item(*s, adt.did()))
        }
        _ => false,
    }
}

/// True when t names one Rust size up to the type parameters of the definition: a type
/// parameter is its only part that one_size refuses. At every instantiation the caller knows the
/// type, or takes its size as a binder of its own.
fn param_sized<'tcx>(cx: &Cx<'_, 'tcx>, t: Ty<'tcx>) -> bool {
    let parts: Vec<Ty<'tcx>> = t.walk().filter_map(|a| a.as_type()).collect();
    parts.iter().any(|p| matches!(p.kind(), ty::Param(_)))
        && !parts
            .iter()
            .any(|p| matches!(p.kind(), ty::Alias(..)) || merged(cx, *p))
}

/// True for a definition whose callers bind the binders it takes: a function or a method of an
/// inherent impl, outside the default body of a class field, and a closure or the body of an
/// async fn or block made in one. Those of a method of a trait would be the instance's, which no
/// call binds. A closure value is its body applied to its captures where its maker makes it
/// (emit_expr.rs, AggregateKind::Closure), and that application binds the closure's binders
/// from the maker's (callee_sizes), as a call does.
///
/// ```text
///  async fn read<A>(n) { Vec::<A>::with_capacity(n) }   def read.closure_0 {A} [MemSize A] ..
///                                                       def read {A} [MemSize A] .. :=
///                                                         read.closure_0 (A := A) ..
/// ```
fn takes_size_binders(cx: &Cx<'_, '_>, def: DefId) -> bool {
    let tcx = cx.tcx;
    cx.default_body.borrow().is_none()
        && match tcx.def_kind(def) {
            DefKind::Fn => true,
            DefKind::AssocFn => {
                tcx.trait_of_assoc(def).is_none() && tcx.trait_impl_of_assoc(def).is_none()
            }
            DefKind::Closure => {
                let maker = tcx.parent(def);
                maker != def && takes_size_binders(cx, maker)
            }
            _ => false,
        }
}

/// How a call in the body of def gets the size of t that its callee takes.
pub enum Size {
    /// rustc's size of t here, which the head of the call binds (Emit::callee_head).
    Bytes(u64),
    /// The binder of def for t, which each caller of def binds in turn (Cx::size_needs).
    Binder,
}

/// The size of t for a call in the body of def, as Size says, or the reason none is: t names
/// one Rust size (one_size), or names one up to the type parameters of def (param_sized), which
/// then takes it as a binder. Every other type would give its Rust types one size in Lean.
///
/// ```text
///  fn alloc<T>(n) { Vec::<Pair<T>>::with_capacity(n) }   def alloc {T} [MemSize (Pair T)] ..
///  alloc::<u64>(3)                                          letI : MemSize (Pair U64) := 16
///  alloc::<Box<u8>>(3)                                      refused: Pair<Box<u8>> is Pair U8
/// ```
pub fn size_need<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    def: DefId,
    t: Ty<'tcx>,
) -> Result<Size, String> {
    if one_size(cx, tenv, t) {
        if let Ok(layout) = cx.tcx.layout_of(tenv.as_query_input(t)) {
            return Ok(Size::Bytes(layout.size.bytes()));
        }
    }
    if !param_sized(cx, t) {
        return Err("its Lean type stands for Rust types of other sizes".to_string());
    }
    if !takes_size_binders(cx, def) {
        return Err("a type parameter decides its size, which only a function or a method of an inherent impl, or a closure or async body made in one, takes as a binder for its callers to bind".to_string());
    }
    let mut needs = cx.size_needs.borrow_mut();
    if !needs.contains(&t) {
        needs.push(t);
    }
    Ok(Size::Binder)
}

/// True when rustc gives t a layout here and that layout is not zero-sized. A type parameter
/// has no layout until a caller names its type.
fn sized_elements<'tcx>(cx: &Cx<'_, 'tcx>, tenv: ty::TypingEnv<'tcx>, t: Ty<'tcx>) -> bool {
    cx.tcx
        .layout_of(tenv.as_query_input(t))
        .is_ok_and(|l| l.size.bytes() > 0)
}

/// True for a type whose `Ord` calls two values equal only when they are the same value.
fn equal_is_identical(t: Ty<'_>) -> bool {
    match t.kind() {
        ty::Int(_) | ty::Uint(_) | ty::Bool | ty::Char => true,
        ty::Tuple(ts) => ts.iter().all(equal_is_identical),
        ty::Array(e, _) => equal_is_identical(*e),
        _ => false,
    }
}

/// Checks the types at which a call needs a Lean instance that stands for a Rust impl: the
/// Lean Ord and DecidableEq binders of a generated definition (assemble.rs evidence_binder),
/// and the bounds of a model of a std collection, which compares keys with Lean's Ord
/// (BTreeMap, BTreeSet), finds them with Lean's DecidableEq and never hashes (HashMap).
///
/// ```text
///  bound         accepted types
///  Ord           integers, bool, char, str, String, references to them
///  Eq, Hash      the same, tuples, arrays, slices, Vec and Option of them, and a local data
///                type whose impls are derived over plain data (emit_types.rs plain_eq)
///  BuildHasher   std's RandomState and ahash's, which hash without other effects
///  any           a type its caller chooses, when a bound of this definition states it
/// ```
///
/// For those types the Rust impl is std's or derived from std's, a pure total function that
/// the Lean instance computes. Any other type would run an impl of its own, which the model
/// does not call.
///
/// The bounds checked are those of the item and every supertrait they name, all four at
/// every callee, generated or a collection: a generated definition hands its bounds on to the
/// collections it calls. A type the caller chooses passes only through a bound that this body
/// states (its where clauses and those of its impl, with their supertraits), since then the
/// caller of this body is checked at its own type, by this rule, at its call:
///
/// ```text
///  fn put<K: Eq + Hash>(m: &mut HashMap<K, u8>, k: K)     K passes here, each caller of put
///                                                          is checked at its K
///  fn put<T: Assoc>(m: &mut HashMap<T::Key, u8>, ..)      refused: Key: Hash is the bound of
///                                                          the trait item, which no caller
///                                                          of put is checked against
/// ```
fn evidence<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    def: DefId,
    gargs: ty::GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    let tcx = cx.tcx;
    // The item that runs: for a trait method, the impl item rustc resolves, whose impl
    // states the bounds of the collection (Extend for BTreeMap needs K: Ord).
    let (item, args) = match ty::Instance::try_resolve(tcx, tenv, def, gargs) {
        Ok(Some(found)) if matches!(found.def, ty::InstanceKind::Item(_)) => {
            (found.def_id(), found.args)
        }
        _ => (def, gargs),
    };
    let generated = item.is_local() && matches!(cx.class(item), Ok(crate::cx::Class::Extract));
    let collection = crate::drops::is_std_item(tcx, item) && {
        let p = crate::raw_rows::path(cx, item);
        p.starts_with("alloc::collections::btree::") || p.starts_with("std::collections::hash::")
    };
    if !generated && !collection {
        return Ok(());
    }
    let mut asked = Vec::new();
    for clause in tcx.clauses_of(item).instantiate(tcx, args).clauses {
        let Some(pred) = clause
            .skip_normalization()
            .as_trait_clause()
            .and_then(|t| t.no_bound_vars())
        else {
            continue;
        };
        asked.push(pred.trait_ref);
        asked.extend(cx.supertraits(pred.trait_ref));
    }
    for tr in asked {
        let Some(bound) = Bound::of(tcx, tr.def_id) else {
            continue;
        };
        let t = tcx
            .try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(tr.self_ty()))
            .unwrap_or(tr.self_ty());
        if let Some(why) = disagrees(cx, tenv, t, bound) {
            return cx.err(span, format!("{} of {t} at this call: the model uses a Lean instance in its place, which agrees with the Rust impl only for std's impls and impls derived over plain data (exact.rs evidence), and {why}", bound.name()));
        }
    }
    Ok(())
}

/// evidence at an impl of this crate that rustc selects for a goal of generated code: its where
/// clauses are bounds of a generated definition, which hands them on to the collections its
/// methods call. need_impl (cx.rs) runs this at every impl it selects, so a trait binder of a
/// generic body cannot hide the type that reaches such a bound.
///
/// ```text
///  impl<K: Eq + Hash> Put for W<K> { .. HashMap<K, u8> .. }
///  fn g<X: Put>(x: X) { x.put() }      g(W(Bad(7)))   refused here: W<Bad>: Put selects the
///                                                     impl at K = Bad, whose Hash runs code
/// ```
pub fn impl_evidence<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    imp: DefId,
    args: ty::GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    let tcx = cx.tcx;
    let mut asked = Vec::new();
    for clause in tcx.clauses_of(imp).instantiate(tcx, args).clauses {
        let Some(pred) = clause
            .skip_normalization()
            .as_trait_clause()
            .and_then(|t| t.no_bound_vars())
        else {
            continue;
        };
        asked.push(pred.trait_ref);
        asked.extend(cx.supertraits(pred.trait_ref));
    }
    for tr in asked {
        let Some(bound) = Bound::of(tcx, tr.def_id) else {
            continue;
        };
        let t = tcx
            .try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(tr.self_ty()))
            .unwrap_or(tr.self_ty());
        if let Some(why) = disagrees(cx, tenv, t, bound) {
            return cx.err(span, format!("{} of {t}, a where clause of {} that rustc selects here: the model uses a Lean instance in its place, which agrees with the Rust impl only for std's impls and impls derived over plain data (exact.rs evidence), and {why}", bound.name(), tcx.def_path_str(imp)));
        }
    }
    Ok(())
}

/// Refuses an impl of another crate of a trait that a format placeholder calls (core::fmt Debug,
/// Display and the others) when no hand model has its instance. Generated code runs such an
/// impl where Rust does: in a panic message (lower.rs message_runs_code), in unwrap and expect,
/// in format! and write!. A declared instance would leave its fmt uninterpreted, which claims
/// any effect or none. need_impl (cx.rs) runs this at every impl of another crate it selects,
/// so the refusal is at the use. An impl of an imported extracted crate is generated there.
///
/// ```text
///  s.parse::<u32>().unwrap()     Debug of ParseIntError: no hand instance, refused
///  panic!("{x:?}")   x: E        Debug of E, a type of this crate: generated, not here
///  assert_eq!(a, b)  a: [u8]     Debug of [T]: the hand instance of Std/Formatter.lean
///  derive(Debug), a field        Debug of a trait object through its vtable: unknown code,
///  Box<dyn Error>                the uninterpreted fmt
/// ```
pub fn fmt_model<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tr: ty::TraitRef<'tcx>,
    imp: DefId,
    span: Span,
) -> Res<()> {
    const FMT: [&str; 9] = [
        "core::fmt::Debug",
        "core::fmt::Display",
        "core::fmt::LowerHex",
        "core::fmt::UpperHex",
        "core::fmt::Octal",
        "core::fmt::Binary",
        "core::fmt::Pointer",
        "core::fmt::LowerExp",
        "core::fmt::UpperExp",
    ];
    let tcx = cx.tcx;
    let path = crate::raw_rows::path(cx, tr.def_id);
    if !FMT.contains(&path.as_str()) {
        return Ok(());
    }
    if !imp.is_local()
        && cx
            .imported_impl_reqs
            .contains_key(&crate::xreqs::impl_key(tcx, imp))
    {
        return Ok(());
    }
    // The impls of std for &T, &mut T and Box<T> format the pointee (all but Pointer, which
    // prints the address). A trait object whose fmt rustc resolves to its vtable runs the impl
    // of the type behind it, chosen at run time: no code is fixed here, and the uninterpreted
    // fmt of the class is its model, as unknown_drop is for the drop of one. An impl of std for
    // a trait object itself is code, checked below.
    //
    //  Debug of &Box<dyn Error>   <&T as Debug>, <Box<T> as Debug>, the vtable: uninterpreted
    //  Debug of &dyn Any          <&T as Debug>, impl Debug for dyn Any: refused unless modelled
    let mut pointee = tr.self_ty();
    while path != "core::fmt::Pointer" {
        match pointee.kind() {
            ty::Ref(_, inner, _) => pointee = *inner,
            ty::Adt(adt, args) if adt.is_box() => pointee = args.type_at(0),
            _ => break,
        }
    }
    // Such an impl only calls the impl of the pointee, a where clause of it that need_impl
    // resolves next and checks here: a generated impl, a hand instance, the vtable, or a refusal.
    if pointee != tr.self_ty() {
        return Ok(());
    }
    if matches!(pointee.kind(), ty::Dynamic(..)) {
        let fmt = tcx
            .associated_item_def_ids(tr.def_id)
            .iter()
            .copied()
            .find(|d| tcx.item_name(*d).as_str() == "fmt");
        let args = tcx.erase_and_anonymize_regions(tcx.mk_args(&[pointee.into()]));
        let tenv = ty::TypingEnv::fully_monomorphized();
        let virt = |d: DefId| matches!(ty::Instance::try_resolve(tcx, tenv, d, args), Ok(Some(i)) if matches!(i.def, ty::InstanceKind::Virtual(..)));
        if fmt.is_some_and(virt) {
            return Ok(());
        }
    }
    let class = cx.lean_name(tr.def_id)?;
    let head = cx.ty_in(tr.self_ty(), span)?;
    let name = head
        .trim_start_matches('(')
        .split([' ', ')'])
        .next()
        .unwrap_or_default();
    if cx.has_instance(&class, name) {
        return Ok(());
    }
    // A head that an abbreviation of the models unfolds to (Vec<T> is Array T) meets an instance
    // of the unfolded head, as Lean's search finds it.
    if !crate::overlap::hand_matches(cx, &crate::assemble::instance_binder(cx, tr, span)?)
        .is_empty()
    {
        return Ok(());
    }
    cx.err(span, format!("{} of {}: rustc chose {}, which no hand model has an instance of: a declared instance would leave its fmt uninterpreted, where Rust runs it (a panic message, unwrap, expect, format!) (exact.rs fmt_model)", tcx.def_path_str(tr.def_id), tr.self_ty(), tcx.def_path_str(imp)))
}

/// A std trait whose impl a collection model replaces by a Lean instance or by nothing.
#[derive(Clone, Copy, PartialEq)]
enum Bound {
    Ord,
    Eq,
    Hash,
    BuildHasher,
}

impl Bound {
    fn of(tcx: ty::TyCtxt<'_>, tr: DefId) -> Option<Bound> {
        let is = |s: Symbol| tcx.is_diagnostic_item(s, tr);
        [
            (sym::Ord, Bound::Ord),
            (sym::Eq, Bound::Eq),
            (sym::Hash, Bound::Hash),
            (sym::BuildHasher, Bound::BuildHasher),
        ]
        .into_iter()
        .find(|(s, _)| is(*s))
        .map(|(_, b)| b)
    }

    fn name(self) -> &'static str {
        match self {
            Bound::Ord => "Ord",
            Bound::Eq => "Eq",
            Bound::Hash => "Hash",
            Bound::BuildHasher => "BuildHasher",
        }
    }

    fn symbol(self) -> Symbol {
        match self {
            Bound::Ord => sym::Ord,
            Bound::Eq => sym::Eq,
            Bound::Hash => sym::Hash,
            Bound::BuildHasher => sym::BuildHasher,
        }
    }
}

/// Why the Rust impl of bound at t may differ from what the model does in its place (the table
/// of evidence), None when it agrees.
fn disagrees<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    t: Ty<'tcx>,
    bound: Bound,
) -> Option<String> {
    let tcx = cx.tcx;
    let path = |did: DefId| crate::raw_rows::path(cx, did);
    let all = |ts: Vec<Ty<'tcx>>| ts.into_iter().find_map(|e| disagrees(cx, tenv, e, bound));
    let own = || Some(format!("{t} would run an impl of its own"));
    match t.kind() {
        ty::Param(_) | ty::Alias(..) | ty::Dynamic(..) => {
            if stated(cx, tenv, t, bound) {
                None
            } else {
                Some(format!(
                    "{t} is a type its caller chooses, whose {} no bound of this definition states: a caller of this body is checked only against the bounds the body states",
                    bound.name()
                ))
            }
        }
        _ if bound == Bound::BuildHasher => {
            let std = matches!(t.kind(), ty::Adt(adt, _) if matches!(path(adt.did()).as_str(), "std::hash::random::RandomState" | "ahash::random_state::RandomState"));
            if std { None } else { own() }
        }
        ty::Int(_) | ty::Uint(_) | ty::Bool | ty::Char | ty::Str => None,
        ty::Ref(_, inner, _) => disagrees(cx, tenv, *inner, bound),
        ty::Adt(adt, _) if path(adt.did()) == "alloc::string::String" => None,
        _ if bound == Bound::Ord => own(),
        ty::Tuple(ts) => all(ts.iter().collect()),
        ty::Array(e, _) | ty::Slice(e) => disagrees(cx, tenv, *e, bound),
        ty::Adt(adt, args)
            if matches!(
                path(adt.did()).as_str(),
                "alloc::vec::Vec" | "core::option::Option"
            ) =>
        {
            disagrees(cx, tenv, args.type_at(0), bound)
        }
        ty::Adt(adt, _)
            if crate::emit_types::plain_eq(cx, adt.did(), 0)
                && (bound != Bound::Hash || derived(tcx, sym::Hash, t)) =>
        {
            None
        }
        _ => own(),
    }
}

/// True when a bound of the body, or of the impl it belongs to, states bound at t, directly
/// or as a supertrait of a bound it states. rustc's environment of the body holds both.
fn stated<'tcx>(cx: &Cx<'_, 'tcx>, tenv: ty::TypingEnv<'tcx>, t: Ty<'tcx>, bound: Bound) -> bool {
    use ty::CallerBoundsIterator as _;
    let tcx = cx.tcx;
    let Some(tr) = tcx.get_diagnostic_item(bound.symbol()) else {
        return false;
    };
    tenv.param_env
        .caller_bounds()
        .trait_clauses(tcx)
        .iter()
        .any(|c| {
            let c = c.skip_binder();
            c.def_id() == tr
                && tcx
                    .try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(c.self_ty()))
                    .unwrap_or(c.self_ty())
                    == t
        })
}

/// True when the impl of the trait with this diagnostic name for t is derived.
fn derived<'tcx>(tcx: ty::TyCtxt<'tcx>, name: Symbol, t: Ty<'tcx>) -> bool {
    tcx.get_diagnostic_item(name).is_some_and(|tr| {
        tcx.non_blanket_impls_for_ty(tr, t)
            .any(|i| tcx.is_automatically_derived(i))
    })
}

/// Refuses a RangeInclusive walked by an iterator method other than next, next_back,
/// size_hint and into_iter where its state can be read afterwards: given by a mutable borrow
/// inside a type argument of a call (an adapter over &mut r, a generic walk), or borrowed
/// mutably by an iterator method (any, all, find, position, try_fold, nth, by_ref).
///
/// ```text
///  core (iter/range.rs)      RangeInclusive's try_fold ends a walk at start = end, exhausted
///  model (Std/Iter.lean)     every method walks with next, which ends at end + 1
///  accepted                  for v in a..=b, r.next(), (a..=b).rev().map(f).collect()
///  refused                   r.any(p), (&mut r).map(f).any(p), walk(&mut r)
/// ```
///
/// A range walked by value is consumed: its final state is never read. An iterator its caller
/// chooses may be a RangeInclusive (call_rules), so a walk of one, in a generic body or through
/// a mutable borrow in a type argument, is refused as well.
fn range_walk<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    def: DefId,
    gargs: ty::GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    let tcx = cx.tcx;
    let Some(range) = tcx.lang_items().range_inclusive_struct() else {
        return Ok(());
    };
    let iterator = tcx.get_diagnostic_item(sym::Iterator);
    let may_be_range = |t: Ty<'tcx>| {
        let t = revealed(cx, tenv, t);
        matches!(t.kind(), ty::Adt(adt, _) if adt.did() == range)
            || (open_type(cx, tenv, t) && iterator.is_some_and(|it| implements(cx, tenv, t, it)))
    };
    let iter_trait = tcx.trait_of_assoc(def).is_some_and(|tr| {
        ["Iterator", "DoubleEndedIterator", "IntoIterator"]
            .iter()
            .any(|n| tcx.is_diagnostic_item(Symbol::intern(n), tr))
    });
    let name = tcx.item_name(def);
    if iter_trait
        && matches!(
            name.as_str(),
            "next" | "next_back" | "size_hint" | "into_iter"
        )
    {
        return Ok(());
    }
    let lent = gargs.types().any(|t| {
        t.walk().filter_map(|a| a.as_type()).any(
            |p| matches!(p.kind(), ty::Ref(_, inner, ty::Mutability::Mut) if may_be_range(*inner)),
        )
    });
    let borrows = iter_trait && gargs.types().next().is_some_and(may_be_range) && {
        let inputs = tcx.fn_sig(def).skip_binder().inputs().skip_binder();
        inputs.first().is_some_and(
            |i| matches!(i.kind(), ty::Ref(_, s, ty::Mutability::Mut) if s.is_param(0)),
        )
    };
    if lent || borrows {
        return cx.err(span, format!("a RangeInclusive, or an iterator its caller chooses that may be one, walked by {name}: core walks a RangeInclusive with RangeInclusive::try_fold, which ends it at start = end with exhausted set, where the model walks with next (exact.rs range_walk)"));
    }
    Ok(())
}

/// Refuses Iterator::flat_map where the model of FlatMap (Std/Flatten.lean) is not exact.
/// FlattenCompat keeps <U as IntoIterator>::IntoIter as its inner iterator and runs a next that
/// core specializes when that iterator is OneShot (core/src/iter/adapters/flatten.rs 770-860).
/// The model keeps the value the closure returns and runs the generic next. So the inner type U
/// must be an iterator that IntoIterator gives back as it is, and no OneShot type. rustc picks
/// both at the caller's type, so a U that names a type the caller chooses (a type parameter, an
/// associated type that does not normalize here, a trait object) is refused, except inside a
/// closure or function type, which neither choice looks into.
///
/// ```text
///  U                                              rule
///  slice::ChunksExact<'_, u8>                     accepted
///  Map<Range<usize>, {closure}>                   accepted, also when the closure names one
///  Vec<u8>, Option<T>, [u8; 4]                    refused: IntoIter is another type
///  Once<T>, option::IntoIter<T>, Map<Once<T>, F>  refused: OneShot
///  U, Map<I, F> with I a type parameter           refused
/// ```
fn flat_map_inner<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    def: DefId,
    gargs: ty::GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    let tcx = cx.tcx;
    let flat_map = tcx.item_name(def).as_str() == "flat_map"
        && tcx
            .trait_of_assoc(def)
            .is_some_and(|tr| tcx.is_diagnostic_item(sym::Iterator, tr));
    if !flat_map {
        return Ok(());
    }
    let Some(u) = gargs.types().nth(1) else {
        return Ok(());
    };
    inner_iterator(cx, tenv, u, "Iterator::flat_map", span)
}

/// The rule of flat_map_inner for the inner type u of a FlatMap, at a call or an impl.
pub fn inner_iterator<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    u: Ty<'tcx>,
    at: &str,
    span: Span,
) -> Res<()> {
    use rustc_middle::ty::TypeFoldable;
    let tcx = cx.tcx;
    // An impl Trait type is decided at the type it hides (revealed), wherever it sits in u.
    let mut folder = ty::BottomUpFolder {
        tcx,
        ty_op: |t| revealed(cx, tenv, t),
        lt_op: |r| r,
        ct_op: |c| c,
    };
    let u = u.fold_with(&mut folder);
    let refuse = |why: &str| {
        cx.err(span, format!("{at} with the inner type {u}: {why}, where the model of FlatMap (Std/Flatten.lean) keeps the value the closure returns as the inner iterator and runs core's generic next (exact.rs flat_map_inner)"))
    };
    let mut parts = u.walk();
    while let Some(a) = parts.next() {
        let Some(p) = a.as_type() else { continue };
        match p.kind() {
            ty::Closure(..)
            | ty::FnDef(..)
            | ty::FnPtr(..)
            | ty::Coroutine(..)
            | ty::CoroutineClosure(..) => parts.skip_current_subtree(),
            ty::Param(_) | ty::Alias(..) | ty::Dynamic(..) => {
                return refuse(
                    "it names a type that its caller chooses, at which rustc picks the impls per caller",
                );
            }
            _ => {}
        }
    }
    let into_iter = tcx.get_diagnostic_item(Symbol::intern("IntoIterator"));
    let item = into_iter.and_then(|tr| crate::overlap::assoc_of(tcx, tr, "IntoIter"));
    let Some(item) = item else {
        return refuse("IntoIterator::IntoIter is missing");
    };
    let proj = Ty::new_projection(tcx, ty::IsRigid::No, item, [u]);
    let norm = tcx.try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(proj));
    let own = tcx.try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(u));
    match (norm, own) {
        (Ok(a), Ok(b)) if a == b => {}
        _ => return refuse("its IntoIterator gives another iterator type"),
    }
    let Some(os) = one_shot(tcx) else {
        return refuse(
            "core's trait OneShot is not found, so whether core specializes next is not known",
        );
    };
    if implements(cx, tenv, u, os) {
        return refuse("it is OneShot, for which core specializes next");
    }
    Ok(())
}

/// core's private trait OneShot (core/src/iter/adapters/flatten.rs), which the impls of
/// FlattenCompat specialize on.
fn one_shot(tcx: rustc_middle::ty::TyCtxt<'_>) -> Option<DefId> {
    let core = tcx
        .crates(())
        .iter()
        .copied()
        .find(|c| tcx.crate_name(*c) == sym::core)?;
    tcx.traits(core).iter().copied().find(|t| {
        tcx.item_name(*t).as_str() == "OneShot"
            && tcx.item_name(tcx.parent(*t)).as_str() == "flatten"
    })
}

/// The rule of flat_map_inner where rustc selects an impl of core for a FlatMap (Iterator, Clone,
/// Debug): a generic definition that takes a FlatMap from its caller runs the model at the inner
/// type of that FlatMap.
pub fn flat_map_impl<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    imp: DefId,
    args: ty::GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    let tcx = cx.tcx;
    let self_ty = tcx
        .impl_trait_ref(imp)
        .instantiate(tcx, args)
        .skip_normalization()
        .self_ty();
    let ty::Adt(adt, targs) = self_ty.kind() else {
        return Ok(());
    };
    let flat_map = tcx.item_name(adt.did()).as_str() == "FlatMap"
        && tcx.crate_name(adt.did().krate) == sym::core;
    match targs.types().nth(1) {
        Some(u) if flat_map => inner_iterator(
            cx,
            tenv,
            u,
            &format!("{} at {self_ty}", tcx.def_path_str(imp)),
            span,
        ),
        _ => Ok(()),
    }
}

/// Refuses a format template with a placeholder that has options (flags, width, precision or
/// an argument index) or that does not decode. The Formatter model has default options only
/// (Std/Formatter.lean), and Std/Format.lean interprets a template of literal pieces and
/// default placeholders (core/src/fmt/mod.rs, the comment on Arguments).
///
/// ```text
///  byte n, 0 < n < 0x80     a literal piece of n bytes          accepted
///  0x80, len (u16 LE)       a literal piece of len bytes        accepted
///  0xC0                     a placeholder with default options  accepted
///  0                        the end of the template             accepted
///  any other byte           a placeholder with options          refused
/// ```
fn template<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    def: DefId,
    args: &[Operand<'tcx>],
    span: Span,
) -> Res<()> {
    let tcx = cx.tcx;
    if !crate::drops::is_std_item(tcx, def) {
        return Ok(());
    }
    let path = crate::raw_rows::path(cx, def);
    if !path.starts_with("core::fmt::Arguments::new") {
        return Ok(());
    }
    let Some(bytes) = args
        .first()
        .and_then(|op| template_bytes(cx, body, tenv, op, span))
    else {
        return cx.err(
            span,
            format!("the template of {path} is no constant byte array this pass can read"),
        );
    };
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            0 => return Ok(()),
            n @ 1..=0x7f => i += 1 + n as usize,
            0x80 if i + 2 < bytes.len() => {
                i += 3 + u16::from_le_bytes([bytes[i + 1], bytes[i + 2]]) as usize
            }
            0xc0 => i += 1,
            b => {
                return cx.err(span, format!("a format placeholder with options (template byte {b:#04x}): the Formatter model has default options only (Std/Formatter.lean), where Rust pads, signs or picks another argument (exact.rs template)"));
            }
        }
    }
    Ok(())
}

/// The bytes of the constant &[u8; N] that op holds, through the locals that copy or reborrow
/// it.
fn template_bytes<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    op: &Operand<'tcx>,
    span: Span,
) -> Option<Vec<u8>> {
    let tcx = cx.tcx;
    let mut op = op.clone();
    for _ in 0..8 {
        let local = match &op {
            Operand::Constant(c) => {
                let ty::Ref(_, inner, _) = c.const_.ty().kind() else {
                    return None;
                };
                let ty::Array(elem, len) = inner.kind() else {
                    return None;
                };
                if *elem != tcx.types.u8 {
                    return None;
                }
                let len = len.try_to_target_usize(tcx)? as usize;
                let Ok(ConstValue::Scalar(Scalar::Ptr(ptr, _))) = c.const_.eval(tcx, tenv, span)
                else {
                    return None;
                };
                let (alloc_id, offset) = ptr.into_raw_parts();
                let GlobalAlloc::Memory(alloc) = tcx.global_alloc(alloc_id.alloc_id()) else {
                    return None;
                };
                let start = offset.bytes_usize();
                return Some(
                    alloc
                        .inner()
                        .inspect_with_uninit_and_ptr_outside_interpreter(start..start + len)
                        .to_vec(),
                );
            }
            Operand::Copy(p) | Operand::Move(p) => p.local,
            _ => return None,
        };
        let rv = body
            .blocks
            .iter()
            .flat_map(|b| b.stmts.iter())
            .find_map(|s| match &s.kind {
                StmtKind::Assign(d, rv) if d.as_local() == Some(local) => Some(rv.clone()),
                _ => None,
            })?;
        op = match rv {
            Rv::Use(o) | Rv::Mir(Rvalue::Use(o, _)) => o,
            Rv::Mir(Rvalue::Ref(_, _, q)) | Rv::Mir(Rvalue::CopyForDeref(q)) => Operand::Copy(q),
            _ => return None,
        };
    }
    None
}
