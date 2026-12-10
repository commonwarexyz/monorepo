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

/// Refuses a value that cannot live in a cell. A generic definition has no Cell instance for
/// a type parameter whose value the cell would store. what names the value in the message.
fn keep<'tcx>(cx: &Cx<'_, 'tcx>, value: Ty<'tcx>, span: Span, what: &str) -> Res<()> {
    let mut params = Vec::new();
    let why = blocker(cx, value, &mut Vec::new(), &mut Vec::new(), &mut params).or_else(|| {
        params.first().map(|t| {
            format!("{t} is a type parameter, for which a generic definition has no Cell instance")
        })
    });
    if let Some(why) = why {
        return cx.err(span, format!("{what} cannot live in a cell of the world, which holds first-order data only: {why}"));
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
