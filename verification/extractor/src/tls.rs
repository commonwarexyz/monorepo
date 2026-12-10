//! Thread locals and RefCell (DESIGN.md section 6.3, Std/ThreadLocal.lean).
//!
//! thread_local!'s const form declares a const item whose body is one call of the unsafe
//! LocalKey::new, over a #[thread_local] static that the nested const __RUST_STD_INTERNAL_INIT
//! initializes (std/src/sys/thread_local/native/mod.rs 57-81 of nightly-2026-11-12). Such an
//! item is written as the key of its path and of that constant:
//!
//! ```text
//!  Rust                                     Lean
//!  thread_local! {                          def m.K : M (std.thread.«local».LocalKey T) := do
//!      static K: T = const { e };             pure (std.thread.«local».LocalKey.ofConst "m::K"
//!  }                                            m.K.__RUST_STD_INTERNAL_INIT)
//!                                           def m.K.__RUST_STD_INTERNAL_INIT : M T := .. e ..
//! ```
//!
//! The value of a key lives in the thread's store of the world, which holds first-order data
//! only, so T needs a Cell instance. The lazy form is refused at the declaration: its
//! initializer runs at the first access, where it can panic or reach the key again. Any other
//! call of LocalKey::new stays an unsafe call without a model (lower.rs unsafe_call).
//!
//! The models cover the items of MODELLED. A call of any other method of LocalKey, RefCell, Ref
//! or RefMut, inherent or of a trait, is refused by name (check_call). REFUSED lists those of
//! std for the trust page.

use crate::{cx::Cx, emit_fn::FnOut, ir::Res};
use rustc_hir::{def::DefKind, def_id::DefId};
use rustc_middle::{
    mir::TerminatorKind,
    ty::{self, GenericArgs},
};
use rustc_span::Span;

/// The type of the key of a thread local.
const LOCAL_KEY: &str = "std::thread::local::LocalKey";

/// The nested const of thread_local!'s const form and the nested fn of its lazy form.
const INIT_CONST: &str = "__RUST_STD_INTERNAL_INIT";
const INIT_FN: &str = "__rust_std_internal_init_fn";

/// The types whose methods the models cover one by one.
const TYPES: &[&str] = &[
    LOCAL_KEY,
    "core::cell::RefCell",
    "core::cell::Ref",
    "core::cell::RefMut",
];

/// The methods of TYPES that Std/ThreadLocal.lean models. Deref and DerefMut are its instances
/// for Ref and RefMut. The drops run through core.marker.Destruct, which no call names.
pub const MODELLED: &[&str] = &[
    "std::thread::local::LocalKey::with",
    "core::cell::RefCell::new",
    "core::cell::RefCell::borrow",
    "core::cell::RefCell::borrow_mut",
    "core::ops::deref::Deref::deref",
    "core::ops::deref::DerefMut::deref_mut",
];

/// The public methods of TYPES in std without a model, with what the model would miss. check_call
/// refuses each by name, and any other method of these types too.
pub const REFUSED: &[(&str, &str)] = &[
    (
        "LocalKey::try_with",
        "its AccessError needs a thread that exits (T2)",
    ),
    (
        "LocalKey<Cell<T>>::set, get, take, replace, update",
        "no model of Cell",
    ),
    (
        "LocalKey<RefCell<T>>::with_borrow, with_borrow_mut, set, take, replace",
        "not modelled",
    ),
    (
        "RefCell::into_inner, replace, replace_with, swap, take",
        "not modelled",
    ),
    (
        "RefCell::try_borrow, try_borrow_mut",
        "not modelled: no model of BorrowError",
    ),
    (
        "RefCell::as_ptr, get_mut, undo_leak, try_borrow_unguarded",
        "they reach the value past the borrow flag, which the guard model keeps until the guard's drop",
    ),
    (
        "Ref::clone, map, filter_map, try_map, map_split, leak",
        "not modelled: a guard of a part, a second guard of one hold or a leaked hold",
    ),
    (
        "RefMut::map, filter_map, try_map, map_split, leak",
        "not modelled: a guard of a part or a leaked hold",
    ),
    (
        "Clone, Default, From, PartialEq, PartialOrd, Ord, Debug and Display of these types",
        "not modelled",
    ),
];

/// The const item def when thread_local!'s const form declares it: its definition, the key of
/// its path and constant. None for any other item. The lazy form is refused.
pub fn key<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId) -> Res<Option<FnOut<'tcx>>> {
    let tcx = cx.tcx;
    if !matches!(tcx.def_kind(def), DefKind::Const) || !def.is_local() {
        return Ok(None);
    }
    let ty = tcx.type_of(def).instantiate_identity().skip_normalization();
    let ty::Adt(adt, args) = ty.kind() else {
        return Ok(None);
    };
    if crate::raw_rows::path(cx, adt.did()) != LOCAL_KEY {
        return Ok(None);
    }
    // The static as the program declares it, not inside the expansion of thread_local!.
    let span = tcx.def_span(def).source_callsite();
    let child = |name: &str| -> Option<DefId> {
        tcx.hir_crate_items(())
            .definitions()
            .map(|l| l.to_def_id())
            .find(|d| {
                tcx.opt_parent(*d) == Some(def)
                    && tcx.opt_item_name(*d).is_some_and(|n| n.as_str() == name)
            })
    };
    if child(INIT_FN).is_some() {
        return cx.err(span, "a thread_local! static with a lazy initializer: it runs at the first access, where it can panic (Rust then drops the callable of with uncalled and runs the initializer again at the next access) or reach the key again (the first value is dropped), which Std/ThreadLocal.lean does not model. Only the const form (= const { .. }) is modelled");
    }
    let Some(init) = child(INIT_CONST).filter(|d| matches!(tcx.def_kind(*d), DefKind::Const))
    else {
        return cx.err(span, "a const item of type LocalKey that thread_local!'s const form does not declare: no model");
    };
    let steal = tcx.mir_built(def.expect_local());
    if steal.is_stolen() {
        return cx.err(span, "mir_built was already stolen");
    }
    let new_only = {
        let body = steal.borrow();
        let calls: Vec<Option<DefId>> = body
            .basic_blocks
            .iter()
            .filter_map(|b| match &b.terminator().kind {
                TerminatorKind::Call { func, .. } => Some(func.const_fn_def().map(|(d, _)| d)),
                _ => None,
            })
            .collect();
        matches!(calls.as_slice(), [Some(d)] if crate::raw_rows::path(cx, *d) == format!("{LOCAL_KEY}::new"))
    };
    if !new_only {
        return cx.err(span, "a const item of type LocalKey whose body is not the one call of LocalKey::new that thread_local! writes: no model");
    }
    let value = args.type_at(0);
    if let Some(why) = crate::cells::blocker_of(cx, value) {
        return cx.err(span, format!("the value of a thread local lives in the thread's store of the world, which holds first-order data only: {why}"));
    }
    let path = crate::names::rust_path(&crate::names::path(tcx, def)?);
    let init_name = cx.lean_name(init)?;
    cx.want_fn(init);
    Ok(Some(FnOut {
        def,
        name: cx.lean_name(def)?,
        generics: String::new(),
        params: String::new(),
        ret: cx.ty(ty, span)?,
        lines: vec![(
            1,
            format!("pure (std.thread.\u{ab}local\u{bb}.LocalKey.ofConst {path:?} {init_name})"),
        )],
        deps: vec![(init, GenericArgs::identity_for_item(tcx, init))],
        reqs: Vec::new(),
        impl_deps: Vec::new(),
        pins: Vec::new(),
        pin_binders: Vec::new(),
        pin_reqs: Vec::new(),
        sizes: Vec::new(),
        cells: Vec::new(),
    }))
}

/// The type of TYPES that a call of def acts on: the self type of a trait method, or the type
/// of the impl of an inherent method. None for any other call.
fn owner<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId, args: GenericArgs<'tcx>) -> Option<&'static str> {
    let tcx = cx.tcx;
    let own = if tcx.trait_of_assoc(def).is_some() {
        args.types().next()?
    } else {
        let imp = tcx.impl_of_assoc(def)?;
        tcx.type_of(imp).instantiate(tcx, args).skip_normalization()
    };
    let ty::Adt(adt, _) = own.peel_refs().kind() else {
        return None;
    };
    let path = crate::raw_rows::path(cx, adt.did());
    TYPES.iter().find(|t| **t == path).copied()
}

/// Refuses a call of a method of LocalKey, RefCell, Ref or RefMut that MODELLED does not list.
pub fn check_call<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    args: GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    let Some(ty) = owner(cx, def, args) else {
        return Ok(());
    };
    let callee = crate::raw_rows::path(cx, def);
    if MODELLED.contains(&callee.as_str()) {
        return Ok(());
    }
    cx.err(span, format!("{callee} at {ty}: no model. Std/ThreadLocal.lean models LocalKey::with, RefCell::new, borrow and borrow_mut, Deref of Ref and RefMut and DerefMut of RefMut, and the drops (tls.rs, REFUSED)"))
}
