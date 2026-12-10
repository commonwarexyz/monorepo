//! Cell instances of extracted data types (DESIGN.md section 6.1).
//!
//! A lock or an atomic is a handle to a cell of the world. The cell holds its value through
//! an instance of Commonware.Cell (Core/Cells.lean). This pass writes that instance for every
//! extracted data type whose values can live in a cell, for this crate and for the crates that
//! import the type, after the pattern of Core/CellExample.lean:
//!
//! ```text
//!  enc   constructor i with fields f1 .. fn  ->  Val.ctor i [Cell.enc f1, .., Cell.enc fn]
//!  dec   match v.unctor with
//!        | some (i, [a1, .., an]) => decode each field in order, then apply constructor i
//!        | _ => none
//!  law   dec_enc := by cell_dec_enc
//! ```
//!
//! A value can live in a cell when it is first-order data: integers, bool, char, strings,
//! tuples, arrays, Vec, Option, Result, the handles of other cells, hand models that have an
//! instance, and extracted data types made of these. A closure, a future, a float, a mutable
//! reference and a type that contains itself cannot. Calling a method of a lock or an atomic
//! whose value cannot is a hard error.
//!
//! An instance asks for the Cell instance of a type parameter only when a field stores a
//! value of it. Under the handle of another cell a field stores the index of that cell:
//!
//! ```text
//!  struct Inner<F> { clones: AtomicUsize, state: Mutex<State<F>> }
//!  struct Shared<F> { inner: Arc<Inner<F>>, key: Option<usize> }
//!
//!  instance {F : Type} : Commonware.Cell (Inner F)     F only under a lock
//!  instance {F : Type} : Commonware.Cell (Shared F)    Arc (Inner F) asks for Inner F only
//! ```
//!
//! So a Shared of a future can live in a cell. reqs.txt lists the parameters that each instance
//! asks for ("cell" lines), and a crate that names the type checks those arguments only.
//!
//! A generic definition whose model calls keep a value of a type parameter in a cell takes the
//! Cell instance of that parameter as a binder. Lean's search fills it at each use: from the
//! instance of the argument, or from a binder of a generic user, which takes it in turn. A call
//! of the definition, the value of a closure made in it and a drop that runs its Drop impl are
//! such uses, and each checks its arguments here.
//!
//! ```text
//!  fn take<T>(k: &LocalKey<RefCell<(bool, Option<T>)>>)    def take {T} [Commonware.Cell T] ..
//!    k.with(|c| c.borrow_mut() ..)                            RefCell.borrow_mut needs
//!                                                             Cell (Bool x Option T)
//!  take::<Vec<u8>>(..)                                      Cell (Array U8): an instance
//!  take::<F>(..), F a closure                               refused here, at the call
//! ```
//!
//! Only a function, a method of an inherent impl or of a Drop impl, and a closure or async body
//! made in one take such a binder (takes_binders). A Drop impl gives its binders to the
//! destructor of its type, and reqs.txt lists those of every function ("keep" lines) and
//! destructor ("dropkeep" lines) for the crates that import them.

use crate::{
    cx::{Class, Cx},
    emit_types::TypeOut,
    ir::Res,
    names::ident,
};
use rustc_hir::def_id::DefId;
use rustc_middle::ty::{self, Ty};
use rustc_span::Span;

/// The handle types of Std/Sync.lean and Std/ThreadLocal.lean. The value of the cell is their
/// last type argument.
const HOLDERS: &[&str] = &[
    "lock_api::mutex::Mutex",
    "lock_api::rwlock::RwLock",
    "core::sync::atomic::Atomic",
    "core::cell::RefCell",
];

/// The raw lock the model of each lock_api type follows (Std/Sync.lean). A lock_api lock over
/// another raw lock runs that lock's own lock and try_lock, which the model does not.
const RAW_LOCKS: &[(&str, &str)] = &[
    ("lock_api::mutex::Mutex", "parking_lot::raw_mutex::RawMutex"),
    (
        "lock_api::rwlock::RwLock",
        "parking_lot::raw_rwlock::RawRwLock",
    ),
];

/// Calls whose model keeps a value of a type argument in a cell of the world, with the index
/// of that type argument.
///
/// ```text
///  tokio::sync::oneshot::channel::<T>    T    the state of the channel (Std/AsyncDeps.lean)
///  <W as fmt::Write>::write_fmt          W    the writer of its formatter (Std/Formatter.lean,
///                                             Formatter.ofWriter)
/// ```
const CELL_ARGS: &[(&str, usize)] = &[
    ("tokio::sync::oneshot::channel", 0),
    ("core::fmt::Write::write_fmt", 0),
];

/// Calls whose model keeps the referent of an argument in a cell of the world, with the index
/// of that argument, where no type argument names its type.
///
/// ```text
///  core::fmt::write(w, args)    w, a &mut dyn Write: the formatter keeps its writer in a cell,
///                               as at write_fmt
/// ```
const CELL_OPERANDS: &[(&str, usize)] = &[("core::fmt::write", 0)];

/// The value type of the cell when ty is a handle type of a lock or an atomic.
pub fn content<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> Option<Ty<'tcx>> {
    let ty::Adt(adt, args) = ty.kind() else {
        return None;
    };
    let path = crate::names::rust_path(&crate::names::path(cx.tcx, adt.did()).ok()?);
    if !HOLDERS.contains(&path.as_str()) && !crate::config::any_glob(&cx.cfg.holders, &path) {
        return None;
    }
    args.types().last()
}

/// A call of a method of a lock or an atomic stores or reads its value through the Cell
/// instance of the value type, so that type must have one. A trait method whose Self is the
/// lock counts too (Default, From). A lock_api lock must be over parking_lot's raw lock. A
/// call of CELL_ARGS keeps its value in a cell the same way.
pub fn check_call<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    args: ty::GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    let tcx = cx.tcx;
    let callee = crate::raw_rows::path(cx, def);
    if let Some((_, i)) = CELL_ARGS.iter().find(|(p, _)| *p == callee) {
        return keep(
            cx,
            args.type_at(*i),
            span,
            &format!("the value {callee} keeps"),
        );
    }
    let own = if tcx.trait_of_assoc(def).is_some() {
        args.type_at(0)
    } else {
        let Some(imp) = tcx.impl_of_assoc(def) else {
            return Ok(());
        };
        // The parameters of the impl come first in the arguments of its method.
        tcx.type_of(imp).instantiate(tcx, args).skip_normalization()
    };
    let Some(value) = content(cx, own) else {
        return Ok(());
    };
    if let ty::Adt(adt, own_args) = own.kind() {
        let path = crate::raw_rows::path(cx, adt.did());
        if let Some((_, raw)) = RAW_LOCKS.iter().find(|(p, _)| *p == path) {
            let given = own_args.type_at(0);
            let ok =
                matches!(given.kind(), ty::Adt(r, _) if crate::raw_rows::path(cx, r.did()) == *raw);
            if !ok {
                return cx.err(span, format!("{path} over the raw lock {given}: the model of the lock follows {raw} (Std/Sync.lean), and another raw lock runs a lock and try_lock of its own"));
            }
        }
    }
    keep(cx, value, span, "the value under this lock or atomic")
}

/// check_call for a call of CELL_OPERANDS: the value is the referent of the argument as the
/// body made it, before rustc turned the reference into a trait object. A referent whose type
/// this pass cannot see is refused.
pub fn check_writer<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &crate::ir::Body<'tcx>,
    def: DefId,
    args: &[rustc_middle::mir::Operand<'tcx>],
    span: Span,
) -> Res<()> {
    let callee = crate::raw_rows::path(cx, def);
    let Some((_, i)) = CELL_OPERANDS.iter().find(|(p, _)| *p == callee) else {
        return Ok(());
    };
    let what = format!("the value {callee} keeps");
    match args.get(*i).and_then(|op| referent(cx, body, op)) {
        Some(t) => keep(cx, t, span, &what),
        None => cx.err(span, format!("{what} is behind a trait object whose type this body does not show: it cannot be checked to live in a cell of the world, which holds first-order data only")),
    }
}

/// The type of what the reference op points to, through the copies, moves and unsizing casts
/// that made op in the body.
fn referent<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &crate::ir::Body<'tcx>,
    op: &rustc_middle::mir::Operand<'tcx>,
) -> Option<Ty<'tcx>> {
    use crate::ir::{Rv, StmtKind};
    use rustc_middle::mir::{Operand, Rvalue};
    let tcx = cx.tcx;
    let mut op = op.clone();
    // A chain of copies is no longer than the number of locals of a body this pass reads.
    for _ in 0..16 {
        if let ty::Ref(_, inner, _) = body.operand_ty(tcx, &op).kind() {
            if !matches!(inner.kind(), ty::Dynamic(..)) {
                return Some(*inner);
            }
        }
        let local = op.place()?.as_local()?;
        let rv = body
            .blocks
            .iter()
            .flat_map(|b| b.stmts.iter())
            .find_map(|s| match &s.kind {
                StmtKind::Assign(d, rv) if d.as_local() == Some(local) => Some(rv.clone()),
                _ => None,
            })?;
        op = match rv {
            Rv::Use(o) | Rv::Mir(Rvalue::Use(o, _)) | Rv::Mir(Rvalue::Cast(_, o, _)) => o,
            Rv::Mir(Rvalue::Ref(_, _, q)) | Rv::Mir(Rvalue::Reborrow(_, _, q)) => {
                return Some(body.place_ty(tcx, q).ty)
                    .filter(|t| !matches!(t.kind(), ty::Dynamic(..)));
            }
            Rv::Mir(Rvalue::CopyForDeref(q)) => Operand::Copy(q),
            _ => return None,
        };
    }
    None
}

/// A type parameter whose Cell instance the definition or destructor being emitted needs:
/// where, and the value that needs it.
#[derive(Clone)]
pub struct Need<'tcx> {
    pub param: Ty<'tcx>,
    pub span: Span,
    pub what: String,
}

/// Refuses a value that cannot live in a cell. The type parameters whose values the cell would
/// store become needs of the definition being emitted (settle). what names the value.
fn keep<'tcx>(cx: &Cx<'_, 'tcx>, value: Ty<'tcx>, span: Span, what: &str) -> Res<()> {
    let mut params = Vec::new();
    if let Some(why) = blocker(cx, value, &mut Vec::new(), &mut Vec::new(), &mut params) {
        return cx.err(span, format!("{what} cannot live in a cell of the world, which holds first-order data only: {why}"));
    }
    let mut needs = cx.cell_needs.borrow_mut();
    for param in params {
        if !needs.iter().any(|n| n.param == param) {
            needs.push(Need {
                param,
                span,
                what: what.to_string(),
            });
        }
    }
    Ok(())
}

/// A value of ty lives in a cell of raw memory (Box::into_raw, a reference made from a raw
/// pointer), so it needs a Cell instance.
pub fn require<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>, span: Span) -> Res<()> {
    if let Some(why) = blocker(cx, ty, &mut Vec::new(), &mut Vec::new(), &mut Vec::new()) {
        return cx.err(span, format!("a value behind a raw pointer cannot live in a cell of the world, which holds first-order data only: {why}"));
    }
    Ok(())
}

/// True for a definition that takes the Cell instances of type parameters as binders, which its
/// users give: a function, a method of an inherent impl or of a Drop impl, and a closure or the
/// body of an async fn or block made in one, outside the default body of a class field. A
/// method of any other trait impl would take them as binders of its instance, which the use of
/// a trait method does not give.
pub fn takes_binders(cx: &Cx<'_, '_>, def: DefId) -> bool {
    use rustc_hir::def::DefKind;
    let tcx = cx.tcx;
    cx.default_body.borrow().is_none()
        && match tcx.def_kind(def) {
            DefKind::Fn => true,
            DefKind::AssocFn => match (tcx.trait_of_assoc(def), tcx.trait_impl_of_assoc(def)) {
                (None, None) => true,
                (None, Some(imp)) => {
                    Some(
                        tcx.impl_trait_ref(imp)
                            .instantiate_identity()
                            .skip_normalization()
                            .def_id,
                    ) == tcx.lang_items().drop_trait()
                }
                _ => false,
            },
            DefKind::Closure => {
                let maker = tcx.parent(def);
                maker != def && takes_binders(cx, maker)
            }
            _ => false,
        }
}

/// The type parameters whose Cell instances the body of def takes as binders, from the needs it
/// collected, in their order. A definition that takes no such binder is refused at its first
/// need.
pub fn settle<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId, needs: Vec<Need<'tcx>>) -> Res<Vec<Ty<'tcx>>> {
    if let Some(n) = needs.first() {
        if !takes_binders(cx, def) {
            return cx.err(n.span, format!("{} lives in a cell of the world, and {} is a type parameter: only a function, a method of an inherent impl or of a Drop impl, or a closure or async body made in one takes its Cell instance as a binder for its users to give", n.what, n.param));
        }
    }
    Ok(needs.into_iter().map(|n| n.param).collect())
}

/// Runs f with an empty list of needs and returns its result with the needs it collected. The
/// needs of the definition around it are kept aside meanwhile.
pub fn collect<'tcx, T>(
    cx: &Cx<'_, 'tcx>,
    f: impl FnOnce() -> Res<T>,
) -> Res<(T, Vec<Need<'tcx>>)> {
    let outer = std::mem::take(&mut *cx.cell_needs.borrow_mut());
    let result = f();
    let inner = std::mem::replace(&mut *cx.cell_needs.borrow_mut(), outer);
    Ok((result?, inner))
}

/// The Cell instances that a use of the generated function def at args needs: each type
/// parameter it takes one for, at its argument. The function is extracted first when needed.
pub fn callee<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    args: ty::GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    let tcx = cx.tcx;
    let path = tcx.def_path_str(def);
    for p in crate::extract::cells_of(cx, def, span)? {
        let t = ty::EarlyBinder::bind(tcx, p)
            .instantiate(tcx, args)
            .skip_normalization();
        keep(
            cx,
            t,
            span,
            &format!("the value of type {t} that {path} keeps"),
        )?;
    }
    Ok(())
}

/// The generic indices of the parameters of the data type def whose Cell instances its
/// destructor takes as binders: those of the methods of its Drop impl, or those an imported
/// crate wrote. Empty for a type without a generated Drop impl.
pub fn destructor_keeps<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId) -> Res<Vec<u32>> {
    let tcx = cx.tcx;
    if !def.is_local() {
        return Ok(cx
            .imported_drop_keeps
            .get(&cx.lean_name(def)?)
            .cloned()
            .unwrap_or_default());
    }
    let Some(imp) = crate::emit_types::wired_impl(cx, def)? else {
        return Ok(Vec::new());
    };
    if !cx.impls.borrow().contains(&imp) {
        return Ok(Vec::new());
    }
    // An always applicable Drop impl names each parameter of the type once in its self type.
    let ty::Adt(_, own) = tcx
        .type_of(imp)
        .instantiate_identity()
        .skip_normalization()
        .kind()
    else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in tcx
        .associated_items(imp)
        .in_definition_order()
        .filter(|a| a.is_fn())
    {
        if !matches!(cx.class(item.def_id), Ok(crate::cx::Class::Extract)) {
            continue;
        }
        for p in crate::extract::cells_of(cx, item.def_id, tcx.def_span(item.def_id))? {
            let at = own
                .iter()
                .position(|a| a.as_type() == Some(p))
                .map(|k| k as u32);
            let Some(k) = at else {
                return cx.err(tcx.def_span(imp), format!("the Drop impl of {} keeps a value of {p} in a cell, which its self type does not name", tcx.def_path_str(def)));
            };
            if !out.contains(&k) {
                out.push(k);
            }
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// The Cell instances that a use of the destructor of the data type def at args needs
/// (destructor_keeps), each at its argument. ty is the dropped type, for the message.
pub fn destructor<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    args: ty::GenericArgs<'tcx>,
    ty: Ty<'tcx>,
    span: Span,
) -> Res<()> {
    for k in destructor_keeps(cx, def)? {
        let t = args.type_at(k as usize);
        keep(
            cx,
            t,
            span,
            &format!("the value of type {t} that the destructor of {ty} keeps"),
        )?;
    }
    Ok(())
}

/// True when a hand model or an imported extracted crate has a Cell instance for the type
/// with this Lean name.
fn has_instance(cx: &Cx<'_, '_>, name: &str) -> bool {
    let class = "Commonware.Cell ";
    cx.hand_instances
        .iter()
        .chain(cx.imported_instances.iter())
        .filter_map(|h| h.strip_prefix(class))
        .any(|rest| {
            let rest = rest.strip_prefix('(').unwrap_or(rest);
            rest.strip_prefix(name)
                .is_some_and(|after| after.is_empty() || after.starts_with([' ', ')']))
        })
}

/// Why a value of ty cannot live in a cell, or None when it can.
pub(crate) fn blocker_of<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> Option<String> {
    blocker(cx, ty, &mut Vec::new(), &mut Vec::new(), &mut Vec::new())
}

/// The local data types found to live in a cell, each with the generic indices of the type
/// parameters whose values it stores, so its Cell instance asks for theirs.
type Stored = Vec<(DefId, Vec<u32>)>;

/// Why a value of ty cannot live in a cell, or None when it can. The local data types it
/// reaches are added to stored, and the type parameters whose values it stores to params.
/// stack holds the data types being looked into.
fn blocker<'tcx>(
    cx: &Cx<'_, 'tcx>,
    ty: Ty<'tcx>,
    stack: &mut Vec<DefId>,
    stored: &mut Stored,
    params: &mut Vec<Ty<'tcx>>,
) -> Option<String> {
    let tcx = cx.tcx;
    // With raw memory on, an address and a layout are plain data (Core/RawPtr.lean).
    if crate::raw_rows::first_order(cx, ty) {
        return None;
    }
    match ty.kind() {
        ty::Bool | ty::Char | ty::Int(_) | ty::Uint(_) | ty::Str => None,
        ty::Tuple(ts) => ts
            .iter()
            .find_map(|t| blocker(cx, t, stack, stored, params)),
        ty::Array(t, _) | ty::Slice(t) => blocker(cx, *t, stack, stored, params),
        ty::Ref(_, t, m) if !m.is_mut() => blocker(cx, *t, stack, stored, params),
        // A parameter gets the instance of its argument, except one that is a future or a
        // callable by its bounds.
        ty::Param(_) if cx.future_output(ty).is_some() || cx.fn_param(ty).is_some() => {
            Some(format!("{ty} is a future or a closure"))
        }
        ty::Param(_) => {
            if !params.contains(&ty) {
                params.push(ty);
            }
            None
        }
        ty::Adt(adt, args) => {
            if let Some(inner) = crate::types::wrapper_content(tcx, ty) {
                return blocker(cx, inner, stack, stored, params);
            }
            // The handle of another cell is its index.
            if content(cx, ty).is_some() {
                return None;
            }
            // The arguments at these generic indices, and all of them.
            let at = |index: &[u32],
                      stack: &mut Vec<DefId>,
                      stored: &mut Stored,
                      params: &mut Vec<Ty<'tcx>>| {
                index
                    .iter()
                    .find_map(|i| blocker(cx, args.type_at(*i as usize), stack, stored, params))
            };
            let of_args =
                |stack: &mut Vec<DefId>, stored: &mut Stored, params: &mut Vec<Ty<'tcx>>| {
                    args.types()
                        .find_map(|t| blocker(cx, t, stack, stored, params))
                };
            let def = adt.did();
            let path = crate::names::path(tcx, def)
                .map(|p| crate::names::rust_path(&p))
                .unwrap_or_else(|_| tcx.def_path_str(def));
            if matches!(
                path.as_str(),
                "core::option::Option" | "core::result::Result" | "alloc::string::String"
            ) {
                return of_args(stack, stored, params);
            }
            // A Vec is the Array of its elements. The allocator is not part of the Lean type.
            if path == "alloc::vec::Vec" {
                return blocker(cx, args.type_at(0), stack, stored, params);
            }
            if def.is_local() && matches!(cx.class(def), Ok(Class::Extract)) {
                if let Some((_, own)) = stored.iter().find(|(d, _)| *d == def) {
                    let own = own.clone();
                    return at(&own, stack, stored, params);
                }
                if stack.contains(&def) {
                    return Some(format!("{path} contains itself"));
                }
                if adt.variants().is_empty() {
                    return Some(format!("{path} has no values"));
                }
                // The fields name the parameters of the type itself.
                stack.push(def);
                let outer = cx.enter(def);
                let mut own_params = Vec::new();
                let found = adt.all_fields().find_map(|f| {
                    let fty = tcx
                        .type_of(f.did)
                        .instantiate_identity()
                        .skip_normalization();
                    blocker(cx, fty, stack, stored, &mut own_params)
                        .map(|why| format!("field {} of {path}: {why}", f.name))
                });
                *cx.env.borrow_mut() = outer;
                stack.pop();
                if found.is_some() {
                    return found;
                }
                let mut own: Vec<u32> = own_params
                    .iter()
                    .filter_map(|t| match t.kind() {
                        ty::Param(p) => Some(p.index),
                        _ => None,
                    })
                    .collect();
                own.sort_unstable();
                stored.push((def, own.clone()));
                return at(&own, stack, stored, params);
            }
            match cx.lean_name(def) {
                // An imported crate wrote the instance, and says which arguments it asks for.
                Ok(name) if cx.imported_cells.contains_key(&name) => {
                    let own = cx.imported_cells[&name].clone();
                    at(&own, stack, stored, params)
                }
                Ok(name) if has_instance(cx, &name) => of_args(stack, stored, params),
                _ => Some(format!("{path} has no Commonware.Cell instance")),
            }
        }
        // A crate that makes stored futures keeps a dyn future as data (Core/DynFut.lean).
        ty::Dynamic(..) if cx.future_output(ty).is_some() && !cx.cfg.dyn_futures.is_empty() => None,
        // A fn pointer is the code of the function it points to (fnptr.rs).
        ty::FnPtr(..) => cx.ty_in(ty, rustc_span::DUMMY_SP).err(),
        _ => Some(format!("{ty} is not first-order data")),
    }
}

/// Appends the Cell instance to the text of each extracted data type whose values can live in
/// a cell, and records the parameters it asks for, for reqs.txt. A type that cannot gets none:
/// a call that locks a value of it is rejected by check_call.
pub fn instances<'tcx>(cx: &Cx<'_, 'tcx>, types: &mut [TypeOut]) -> Res<()> {
    let mut stored: Stored = Vec::new();
    for t in types.iter() {
        let own = cx
            .tcx
            .type_of(t.def)
            .instantiate_identity()
            .skip_normalization();
        let mut found = stored.clone();
        if blocker(cx, own, &mut Vec::new(), &mut found, &mut Vec::new()).is_none() {
            stored = found;
        }
    }
    for t in types.iter_mut() {
        if let Some((_, own)) = stored.iter().find(|(d, _)| *d == t.def) {
            t.text.push_str(&instance(cx, t.def, own)?);
            cx.cell_params
                .borrow_mut()
                .push((cx.lean_name(t.def)?, own.clone()));
        }
    }
    Ok(())
}

/// The Cell instance of one local data type, which asks for the Cell instances of the type
/// parameters at the generic indices asks.
///
/// ```text
///  struct Window<T> { start: u64, items: Vec<T> }
///
///  instance {T : Type} [Commonware.Cell T] : Commonware.Cell (Window T) where
///    enc
///      | ⟨a0, a1⟩ => Commonware.Val.ctor 0 [Commonware.Cell.enc a0, Commonware.Cell.enc a1]
///    dec v :=
///      match Commonware.Val.unctor v with
///      | some (0, [a0, a1]) => do
///        let f0 ← Commonware.Cell.dec a0
///        let f1 ← Commonware.Cell.dec a1
///        pure ⟨f0, f1⟩
///      | _ => none
///    dec_enc := by cell_dec_enc
/// ```
fn instance<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId, asks: &[u32]) -> Res<String> {
    let tcx = cx.tcx;
    let adt = tcx.adt_def(def);
    let span = tcx.def_span(def);
    let own = tcx.type_of(def).instantiate_identity().skip_normalization();
    let outer = cx.enter(def);
    let result = (|| -> Res<String> {
        let generics = tcx.generics_of(def);
        let mut vars = Vec::new();
        let mut binders = crate::emit_fn::generic_binders(cx, def, '{', '}')?;
        for i in 0..generics.count() {
            let p = generics.param_at(i, tcx);
            if let ty::GenericParamDefKind::Type { .. } = p.kind {
                let v = crate::types::param_ident(p.name.as_str(), p.index);
                if asks.contains(&p.index) {
                    binders.push_str(&format!(" [Commonware.Cell {v}]"));
                }
                vars.push(v);
            }
        }
        let (insts, _) = crate::assemble::binder_closure(cx, cx.adt_reqs(def)?, span)?;
        binders.extend(insts.iter().map(|b| format!(" [{b}]")));
        let head = format!("Commonware.Cell {}", cx.ty_in(own, span)?);
        cx.instance_heads
            .borrow_mut()
            .push(crate::stubs::head_shape(&head, &vars));
        let names = |n: usize, p: &str| (0..n).map(|i| format!("{p}{i}")).collect::<Vec<_>>();
        let mut enc = String::new();
        let mut dec = String::new();
        for (tag, v) in adt.variants().iter().enumerate() {
            let n = v.fields.len();
            let (a, f) = (names(n, "a"), names(n, "f"));
            let encoded: Vec<String> = a
                .iter()
                .map(|x| format!("Commonware.Cell.enc {x}"))
                .collect();
            let (pat, build) = if adt.is_struct() {
                (format!("⟨{}⟩", a.join(", ")), format!("⟨{}⟩", f.join(", ")))
            } else {
                let ctor = format!(".{}", ident(v.name.as_str()));
                let args: String = a.iter().map(|x| format!(" {x}")).collect();
                let built: String = f.iter().map(|x| format!(" {x}")).collect();
                (
                    format!("{ctor}{args}"),
                    if n == 0 {
                        ctor
                    } else {
                        format!("({ctor}{built})")
                    },
                )
            };
            enc.push_str(&format!(
                "    | {pat} => Commonware.Val.ctor {tag} [{}]\n",
                encoded.join(", ")
            ));
            dec.push_str(&format!("    | some ({tag}, [{}]) => do\n", a.join(", ")));
            for (x, y) in f.iter().zip(&a) {
                dec.push_str(&format!("      let {x} ← Commonware.Cell.dec {y}\n"));
            }
            dec.push_str(&format!("      pure {build}\n"));
        }
        Ok(format!(
            "\ninstance{binders} : {head} where\n  enc\n{enc}  dec v :=\n    match Commonware.Val.unctor v with\n{dec}    | _ => none\n  dec_enc := by cell_dec_enc\n"
        ))
    })();
    *cx.env.borrow_mut() = outer;
    result
}
