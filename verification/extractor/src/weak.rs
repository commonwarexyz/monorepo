//! Weak atomics (the memory switch "weak"): each operation of core::sync::atomic is the weak
//! operation of Core/WeakSync.lean, with its orderings read from the MIR, or a hard error.
//!
//! ```text
//!  Rust                              Lean
//!  Atomic::new(v)                    Commonware.Sync.Weak.new v
//!  a.load(o)                         Commonware.Sync.Weak.load a o'
//!  a.store(v, o)                     Commonware.Sync.Weak.store a v o'
//!  a.swap, fetch_add, fetch_sub      Commonware.Sync.Weak.swap, fetch_add, fetch_sub a v o'
//!  a.compare_exchange(c, n, s, f)    Commonware.Sync.Weak.compare_exchange a c n s' f'
//!  fence(o)                          Commonware.Sync.Weak.fence o'
//!  a.get_mut() (&mut self)           Commonware.Sync.Weak.get_mut a   (a write-back model: a
//!                                    non-atomic read, a non-atomic write per write through it)
//! ```
//!
//! The methods are those of the atomics of bool and of the integers up to 64 bits, fetch_add
//! and fetch_sub of the integers only.
//!
//! Operations are found by DefId, never by path. The module is the parent of the struct Atomic
//! (diagnostic item "Atomic"). Its operations are its free functions and the methods of every
//! impl whose self type is an Atomic, inherent or of a trait. A trait method is first resolved
//! to the impl item that runs. The fences are the diagnostic items "fence" and
//! "compiler_fence". Default deny: an operation the table does not map is a hard error that
//! names it, and so are a function item of one used as a value and an atomic intrinsic. The
//! impls of the ordering enum are no operations: an ordering is a value.
//!
//! The switch is chosen function by function: an access in a function that the list weak of
//! targets.toml names is a weak operation, one in a function that atomic_cells names stays an
//! operation on a cell (Core/Sync.lean), and one in a function under neither or both is a hard
//! error. A location made by one kind of operation and accessed by the other is undefined in
//! Core, so a proof over such a pair fails.
//!
//! AtomicPtr is refused. Rust compares pointers by address in compare_exchange, and the weak
//! model compares whole values (Core/Weak.lean, Op.cas), which carry the provenance too.
//!
//! o' is the variant of core::sync::atomic::Ordering that the argument holds, as a
//! Commonware.Weak.Ord. The argument must be a local that one statement of the body sets to a
//! variant of the enum, directly or through copies: the variant index of that aggregate is the
//! ordering. A parameter, a computed value and a named constant are hard errors with the
//! location of the call.
//!
//! SeqCst is refused by default. Core/Weak.lean runs a SeqCst access at its place in one
//! order along program order and reads-from (sb + rf + psc acyclic), which forbids outcomes
//! RC11 allows where SeqCst accesses meet weaker ones (verification/rc11/README.md). So a proof
//! over such an access could miss a behaviour. A function listed under seqcst_sites, with its
//! reason on TRUSTED-RULES.md, emits the access with Commonware.Weak.Ord.sc. A SeqCst fence
//! is undefined in the model, so a listed one makes every proof over it fail.

use crate::{
    cx::Cx,
    ir::{Body, Res, Rv, StmtKind},
};
use rustc_hir::{def::DefKind, def_id::DefId};
use rustc_middle::{
    mir::{AggregateKind, Local, Operand, Rvalue},
    ty::{self, GenericArgs, Ty, TyCtxt},
};
use rustc_span::{Span, Symbol};

/// The variants of core::sync::atomic::Ordering by index, with the Commonware.Weak.Ord each
/// one is. The name only checks that the enum still has this shape.
const ORDERINGS: &[(&str, Option<&str>)] = &[
    ("Relaxed", Some("Commonware.Weak.Ord.rlx")),
    ("Release", Some("Commonware.Weak.Ord.rel")),
    ("Acquire", Some("Commonware.Weak.Ord.acq")),
    ("AcqRel", Some("Commonware.Weak.Ord.acqRel")),
    ("SeqCst", None),
];

/// What the switch makes of an operation of core::sync::atomic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Emit {
    /// The weak operation of this name and the positions of its ordering arguments.
    Weak(&'static str, &'static [usize]),
    /// Commonware.Sync.Weak.new of this value, which the call does not pass.
    New(String),
    /// A hard error with this message.
    Refuse(String),
}

/// The items that identify the module: the struct Atomic, its module, the ordering enum and
/// the two fences.
struct Ids {
    atomic: DefId,
    module: DefId,
    ordering: DefId,
    fence: DefId,
    compiler_fence: DefId,
}

/// The items of core::sync::atomic by their diagnostic names.
fn ids(tcx: TyCtxt<'_>) -> Option<Ids> {
    let item = |name: &str| tcx.get_diagnostic_item(Symbol::intern(name));
    let atomic = item("Atomic")?;
    let module = tcx.parent(atomic);
    let ids = Ids {
        atomic,
        module,
        ordering: item("Ordering")?,
        fence: item("fence")?,
        compiler_fence: item("compiler_fence")?,
    };
    [ids.ordering, ids.fence, ids.compiler_fence]
        .iter()
        .all(|d| tcx.parent(*d) == module)
        .then_some(ids)
}

/// def is an item of the module, or an item inside one.
fn in_module(tcx: TyCtxt<'_>, module: DefId, mut def: DefId) -> bool {
    while let Some(p) = tcx.opt_parent(def) {
        if p == module {
            return true;
        }
        def = p;
    }
    false
}

/// The item that a call of def runs: a trait method resolved to its impl item, when the
/// arguments decide it.
fn resolved<'tcx>(tcx: TyCtxt<'tcx>, body: DefId, def: DefId, gargs: GenericArgs<'tcx>) -> DefId {
    if tcx.trait_of_assoc(def).is_none() {
        return def;
    }
    let tenv = ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(body));
    match ty::Instance::try_resolve(tcx, tenv, def, gargs) {
        Ok(Some(inst)) => inst.def_id(),
        _ => def,
    }
}

/// The self type of the impl that holds an associated item.
fn impl_self<'tcx>(tcx: TyCtxt<'tcx>, def: DefId) -> Option<Ty<'tcx>> {
    let imp = tcx.impl_of_assoc(def)?;
    Some(tcx.type_of(imp).instantiate_identity().skip_normalization())
}

/// What the switch makes of item def of the module, or None for the impls of the ordering
/// enum, which are no operations.
fn classify(cx: &Cx<'_, '_>, ids: &Ids, def: DefId) -> Option<Emit> {
    let tcx = cx.tcx;
    let p = crate::raw_rows::path(cx, def);
    if def == ids.fence {
        return Some(Emit::Weak("fence", &[0]));
    }
    if def == ids.compiler_fence {
        return Some(Emit::Refuse(format!(
            "{p} has no weak operation: it orders one thread against its signal handlers, which the model does not have"
        )));
    }
    let Some(self_ty) = impl_self(tcx, def) else {
        return Some(Emit::Refuse(format!(
            "{p} is an item of core::sync::atomic without a weak operation"
        )));
    };
    let ty::Adt(adt, args) = self_ty.kind() else {
        return Some(Emit::Refuse(format!(
            "{p} is an item of core::sync::atomic without a weak operation"
        )));
    };
    if adt.did() == ids.ordering {
        return None;
    }
    if adt.did() != ids.atomic {
        return Some(Emit::Refuse(format!(
            "{p} is an item of core::sync::atomic without a weak operation"
        )));
    }
    let (int, why) = match args.type_at(0).kind() {
        ty::Bool => (false, None),
        ty::Int(ty::IntTy::I128) | ty::Uint(ty::UintTy::U128) => {
            (true, Some("128-bit atomics have no weak operation"))
        }
        ty::Int(_) | ty::Uint(_) => (true, None),
        ty::RawPtr(..) => (
            false,
            Some(
                "AtomicPtr has no weak operation: Rust compares pointers by address in compare_exchange, the weak model compares whole values (Core/Weak.lean, Op.cas)",
            ),
        ),
        _ => (
            false,
            Some("an atomic of this value type has no weak operation"),
        ),
    };
    if let Some(why) = why {
        return Some(Emit::Refuse(format!("atomic method {p}: {why}")));
    }
    // The constructors through a trait (core/src/sync/atomic.rs): default() is
    // Self::new(Default::default()) for the integers and Self::new(false) for bool, and
    // From<T>::from(v) is Self::new(v). Every other trait method is refused.
    if let Some(imp) = tcx.trait_impl_of_assoc(def) {
        let tr_id = tcx.impl_trait_id(imp);
        let item = tcx.item_name(def);
        if tcx.is_diagnostic_item(rustc_span::sym::Default, tr_id) && item.as_str() == "default" {
            let ty = args.type_at(0);
            let zero = match crate::types::int_name(ty) {
                Some(name) if int => format!("(0 : {name})"),
                _ => "false".to_string(),
            };
            return Some(Emit::New(zero));
        }
        if tcx.is_diagnostic_item(rustc_span::sym::From, tr_id) && item.as_str() == "from" {
            return Some(Emit::Weak("new", &[]));
        }
        let tr = tcx.def_path_str(tr_id);
        return Some(Emit::Refuse(format!(
            "atomic method {p} of the trait {tr} has no weak operation"
        )));
    }
    Some(match tcx.item_name(def).as_str() {
        "new" => Emit::Weak("new", &[]),
        "load" => Emit::Weak("load", &[1]),
        "store" => Emit::Weak("store", &[2]),
        "swap" => Emit::Weak("swap", &[2]),
        "fetch_add" if int => Emit::Weak("fetch_add", &[2]),
        "fetch_sub" if int => Emit::Weak("fetch_sub", &[2]),
        "compare_exchange" => Emit::Weak("compare_exchange", &[3, 4]),
        // &mut self: no other task can reach the atomic, so its value is read and written
        // as a plain value through the returned reference (a write-back model).
        "get_mut" => Emit::Weak("get_mut", &[]),
        _ => Emit::Refuse(format!("atomic method {p} has no weak operation")),
    })
}

/// The ids, or the error that the switch cannot find the module.
fn need_ids(cx: &Cx<'_, '_>, span: Span) -> Res<Ids> {
    match ids(cx.tcx) {
        Some(ids) => Ok(ids),
        None => cx.err(span, "the weak switch cannot find core::sync::atomic: the diagnostic items Atomic, Ordering, fence and compiler_fence"),
    }
}

/// What the switch makes of a call of def, or None when def is no operation of the module.
fn emit_of<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: DefId,
    def: DefId,
    gargs: GenericArgs<'tcx>,
    span: Span,
) -> Res<Option<Emit>> {
    let tcx = cx.tcx;
    if let Some(i) = tcx.intrinsic(def) {
        if i.name.as_str().starts_with("atomic_") {
            return Ok(Some(Emit::Refuse(format!(
                "the atomic intrinsic {} has no weak operation",
                tcx.def_path_str(def)
            ))));
        }
    }
    let ids = need_ids(cx, span)?;
    let target = resolved(tcx, body, def, gargs);
    if !in_module(tcx, ids.module, target) {
        return Ok(None);
    }
    Ok(classify(cx, &ids, target))
}

/// The weak operation that a call of def is, or None when def is no atomic operation.
pub fn call<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    def: DefId,
    gargs: GenericArgs<'tcx>,
    args: &[Operand<'tcx>],
    argv: &[String],
    span: Span,
) -> Res<Option<String>> {
    if !cx.cfg.weak() {
        return Ok(None);
    }
    dump_table(cx);
    let Some(emit) = emit_of(cx, body.def_id, def, gargs, span)? else {
        return Ok(None);
    };
    if !weak_site(cx, body, span)? {
        return Ok(None);
    }
    let (name, ords) = match emit {
        Emit::Refuse(msg) => return cx.err(span, msg),
        Emit::New(value) => return Ok(Some(format!("Commonware.Sync.Weak.new {value}"))),
        Emit::Weak(name, ords) => (name, ords),
    };
    let mut out = format!("Commonware.Sync.Weak.{name}");
    for (i, a) in argv.iter().enumerate() {
        out.push(' ');
        if ords.contains(&i) {
            out.push_str(ordering(cx, body, &args[i], span)?);
        } else {
            out.push_str(a);
        }
    }
    Ok(Some(out))
}

/// Refuses a use of a generic item that gives a type parameter a type holding an atomic, when
/// the item bounds that parameter by a trait with methods. The generic body is translated
/// once, and a method of such a bound may run an operation of the atomic there, which the
/// switch translates only at a call that names it.
///
/// ```text
///  fn mk<T: Default>() -> T { T::default() }   mk::<AtomicUsize>()      refused
///  Arc::new::<AtomicU64>(a)                     no bound on T            accepted
/// ```
pub fn instantiation<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    gargs: GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    let tcx = cx.tcx;
    if !cx.cfg.weak() || gargs.is_empty() {
        return Ok(());
    }
    let Some(ids) = ids(tcx) else { return Ok(()) };
    let holds_atomic = |t: Ty<'tcx>| {
        t.walk()
            .filter_map(|a| a.as_type())
            .any(|p| matches!(p.kind(), ty::Adt(adt, _) if adt.did() == ids.atomic))
    };
    // The bounds of the item and of the items it is nested in (the impl of a method).
    let mut clauses = Vec::new();
    let mut owner = Some(def);
    while let Some(d) = owner {
        let own = tcx.clauses_of(d);
        clauses.extend(own.clauses.iter().map(|(c, _)| *c));
        owner = own.parent;
    }
    // Every type of a bound that depends on the parameters, as rustc resolves it at this use:
    // the bound's own type, its other arguments (usize: Into<T>) and the projections it names
    // (A::Out: Default), normalised.
    use rustc_middle::ty::TypeVisitableExt;
    for clause in clauses {
        // A higher-ranked bound (for<'a> T: Make<'a>) counts with its regions erased.
        let Some(tr) = clause
            .as_trait_clause()
            .map(|c| tcx.instantiate_bound_regions_with_erased(c))
        else {
            continue;
        };
        if cx.is_marker(tr.def_id())
            || cx.is_destruct(tr.def_id())
            || !tr.trait_ref.args.has_param()
        {
            continue;
        }
        let at = ty::EarlyBinder::bind(tcx, tr.trait_ref)
            .instantiate(tcx, gargs)
            .skip_normalization();
        let at = tcx
            .try_normalize_erasing_regions(
                ty::TypingEnv::fully_monomorphized(),
                ty::Unnormalized::new_wip(at),
            )
            .unwrap_or(at);
        let atomic = at.args.types().find(|t| holds_atomic(*t));
        if let Some(arg) = atomic {
            return cx.err(span, format!("{} is used at a type that holds an atomic ({arg}) in its bound {at}: a method of the bound may run an operation of the atomic inside the generic body, where the weak switch does not see it", tcx.def_path_str(def)));
        }
    }
    Ok(())
}

/// A function item used as a value: an atomic operation is refused, since its ordering
/// arguments are not constants of the body that names it.
pub fn item_use<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    def: DefId,
    gargs: GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    if !cx.cfg.weak() {
        return Ok(());
    }
    let emit = emit_of(cx, body.def_id, def, gargs, span)?;
    if emit.is_none() || !weak_site(cx, body, span)? {
        return Ok(());
    }
    match emit {
        None => Ok(()),
        Some(Emit::Refuse(msg)) => cx.err(span, msg),
        Some(Emit::Weak(..) | Emit::New(_)) => cx.err(span, format!("the atomic operation {} is used as a value: the weak switch emits atomic operations at their calls only", crate::raw_rows::path(cx, def))),
    }
}

/// Whether the atomic accesses of this body are weak operations (true) or cell operations
/// (false). Its function must match exactly one of the lists weak and atomic_cells: an access
/// is never put on one memory by default.
fn weak_site(cx: &Cx<'_, '_>, body: &Body<'_>, span: Span) -> Res<bool> {
    let site = crate::raw_rows::path(cx, cx.tcx.typeck_root_def_id(body.def_id));
    let weak = crate::config::any_glob(&cx.cfg.weak_sites, &site);
    let cell = crate::config::any_glob(&cx.cfg.atomic_cells, &site);
    match (weak, cell) {
        (true, false) => Ok(true),
        (false, true) => Ok(false),
        (true, true) => cx.err(span, format!("{site} is listed under both weak and atomic_cells: its atomic accesses must go to one memory")),
        (false, false) => cx.err(span, format!("an atomic access in {site}, in a crate with the memory switch weak: list the function under weak (weak operations) or under atomic_cells (operations on cells), with the reason")),
    }
}

/// The Commonware.Weak.Ord of an ordering argument.
fn ordering<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    arg: &Operand<'tcx>,
    span: Span,
) -> Res<&'static str> {
    let local = match arg {
        Operand::Copy(p) | Operand::Move(p) if p.projection.is_empty() => Some(p.local),
        _ => None,
    };
    let Some(index) = local.and_then(|l| variant(cx, body, l, 8)) else {
        return cx.err(
            span,
            "the ordering of this atomic access is not a compile-time constant",
        );
    };
    match ORDERINGS.get(index) {
        Some((_, Some(lean))) => Ok(lean),
        Some((_, None)) => {
            let site = crate::raw_rows::path(cx, cx.tcx.typeck_root_def_id(body.def_id));
            if crate::config::any_glob(&cx.cfg.seqcst_sites, &site) {
                return Ok("Commonware.Weak.Ord.sc");
            }
            cx.err(
                span,
                format!(
                    "a SeqCst atomic access in a crate with weak atomics: the model forbids outcomes RC11 allows where SeqCst accesses meet weaker ones (verification/rc11/README.md). List {site} under seqcst_sites with a reason to emit it"
                ),
            )
        }
        None => cx.err(span, format!("atomic ordering variant {index} is unknown")),
    }
}

/// The variant index of core::sync::atomic::Ordering that local holds: its one assignment is
/// that variant, or a copy of a local that holds one (at most depth copies).
fn variant<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    local: Local,
    depth: usize,
) -> Option<usize> {
    let mut found = None;
    for s in body.blocks.iter().flat_map(|b| b.stmts.iter()) {
        if let StmtKind::Assign(place, rv) = &s.kind {
            if place.local == local {
                if found.is_some() || !place.projection.is_empty() {
                    return None;
                }
                found = Some(rv);
            }
        }
    }
    let source = match found? {
        Rv::Mir(Rvalue::Aggregate(kind, ops)) if ops.is_empty() => match &**kind {
            AggregateKind::Adt(def, v, _, _, None) => {
                let adt = cx.tcx.adt_def(*def);
                let index = v.as_usize();
                let named = ORDERINGS.get(index).map(|(n, _)| *n);
                let ok = ids(cx.tcx).is_some_and(|ids| ids.ordering == *def)
                    && adt.is_enum()
                    && adt.variants().len() == ORDERINGS.len()
                    && named == Some(adt.variant(*v).name.as_str());
                return ok.then_some(index);
            }
            _ => return None,
        },
        Rv::Use(Operand::Copy(p) | Operand::Move(p))
        | Rv::Mir(Rvalue::Use(Operand::Copy(p) | Operand::Move(p), _)) => *p,
        _ => return None,
    };
    if depth == 0 || !source.projection.is_empty() {
        return None;
    }
    variant(cx, body, source.local, depth - 1)
}

/// Every operation of core::sync::atomic with what the switch makes of it, one line each:
/// path, the impl it belongs to, and the weak operation or the refusal. The free functions
/// come from the module, the methods from the inherent impls of Atomic and from the trait
/// impls of core whose self type is an Atomic.
pub fn table(cx: &Cx<'_, '_>) -> Vec<String> {
    let tcx = cx.tcx;
    let Some(ids) = ids(tcx) else {
        return vec!["no diagnostic item Atomic".into()];
    };
    let mut items: Vec<(DefId, String)> = Vec::new();
    for child in tcx.module_children(ids.module) {
        // A re-export is a child too: only the functions defined here are items.
        if let rustc_hir::def::Res::Def(DefKind::Fn, d) = child.res {
            if tcx.parent(d) == ids.module {
                items.push((d, "free function".into()));
            }
        }
    }
    let mut impls: Vec<DefId> = tcx.inherent_impls(ids.atomic).to_vec();
    impls.extend(tcx.trait_impls_in_crate(ids.atomic.krate).iter().copied().filter(|imp| {
        matches!(tcx.type_of(*imp).instantiate_identity().skip_normalization().kind(), ty::Adt(adt, _) if adt.did() == ids.atomic)
    }));
    for imp in impls {
        let head = match tcx.impl_opt_trait_id(imp) {
            Some(tr) => format!(
                "impl {} for {}",
                tcx.def_path_str(tr),
                tcx.type_of(imp).instantiate_identity().skip_normalization()
            ),
            None => format!(
                "impl {}",
                tcx.type_of(imp).instantiate_identity().skip_normalization()
            ),
        };
        for d in tcx.associated_item_def_ids(imp) {
            if tcx.def_kind(*d) == DefKind::AssocFn {
                items.push((*d, head.clone()));
            }
        }
    }
    items
        .into_iter()
        .map(|(d, head)| {
            let what = match classify(cx, &ids, d) {
                None => "no operation (a value)".to_string(),
                Some(Emit::Weak(name, ords)) => {
                    format!("Commonware.Sync.Weak.{name}, orderings at {ords:?}")
                }
                Some(Emit::New(value)) => format!("Commonware.Sync.Weak.new {value}"),
                Some(Emit::Refuse(msg)) => format!("refused: {msg}"),
            };
            format!("{} | {head} | {what}", tcx.def_path_str(d))
        })
        .collect()
}

/// Writes the table to the file that COMMONWARE_EXTRACT_WEAK_TABLE names, once.
fn dump_table(cx: &Cx<'_, '_>) {
    static DONE: std::sync::Once = std::sync::Once::new();
    let Ok(out) = std::env::var("COMMONWARE_EXTRACT_WEAK_TABLE") else {
        return;
    };
    DONE.call_once(|| {
        let _ = std::fs::write(out, table(cx).join("\n") + "\n");
    });
}
