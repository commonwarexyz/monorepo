//! What a drop runs (DESIGN.md section 5). Whether and where a drop runs is rustc's own drop
//! elaboration (drops_gen.rs). This module answers the questions about types that drops_gen.rs
//! and the type and destructor passes ask:
//!
//! ```text
//!  runs_code, drop_code    can dropping a value of this type run code the model observes
//!  finishes_empty          does a future an await ran to its end own nothing then
//!  drop_impls, drop_leaves the Drop impls and the type parameters a drop reaches
//!  refuse                  the drops the model cannot state (hard errors)
//!  returned_coroutine,     how futures are made, for the lent of a future
//!  coroutine_borrows
//! ```
//!
//! Invariant: a drop is left out only when it runs no code that the model could observe. A
//! type parameter, a trait object, a future and a data type with a Drop impl outside the quiet
//! list can run any code, so their drop stays as an uninterpreted effect.

use crate::{cx::Cx, ir::*};
use rustc_middle::{
    mir::{Operand, Place},
    ty::{self, Ty},
};

/// True when dropping a value of this type can run code the model does not know. A drop
/// that drop_code refuses counts as code here. Only a drop site reports the refusal.
pub fn runs_code<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    ty: Ty<'tcx>,
    depth: usize,
) -> Res<bool> {
    Ok(drop_code(cx, tenv, ty, depth)? != DropCode::None)
}

/// A reference that a value of this type holds and whose referent drops with code in Lean. Lean
/// writes a shared or mutable reference as its referent, and the Lean destructor of a tuple, an
/// array or a data type drops each of its parts, so it would run the destructor of that
/// referent, which Rust never runs for a reference:
///
/// ```text
///  Rust   (Bomb, &Bomb)      drops one Bomb
///  Lean   Bomb × Bomb        drops two
/// ```
///
/// The walk follows the type arguments of a data type, as its Lean destructor does through its
/// binders. A type parameter, an associated type, a closure and a future end it. Too deep a type
/// counts as holding one.
pub fn held_referent<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    ty: Ty<'tcx>,
    depth: usize,
) -> Res<Option<Ty<'tcx>>> {
    if depth > 16 {
        return Ok(Some(ty));
    }
    let first = |tys: Vec<Ty<'tcx>>| -> Res<Option<Ty<'tcx>>> {
        for t in tys {
            if let Some(r) = held_referent(cx, tenv, t, depth + 1)? {
                return Ok(Some(r));
            }
        }
        Ok(None)
    };
    match ty.kind() {
        ty::Ref(_, inner, _) => {
            let drops = runs_code(cx, tenv, *inner, depth + 1)?
                || held_referent(cx, tenv, *inner, depth + 1)?.is_some();
            Ok(drops.then_some(ty))
        }
        ty::Tuple(parts) => first(parts.iter().collect()),
        ty::Array(elem, _) | ty::Slice(elem) => first(vec![*elem]),
        ty::Adt(_, args) => first(args.types().collect()),
        _ => Ok(None),
    }
}

/// What dropping a value runs, as far as the model can tell.
#[derive(Clone, PartialEq, Eq)]
pub enum DropCode {
    /// Nothing the model could observe.
    None,
    /// Code: an uninterpreted effect, or a drop with a model of its own.
    Code,
    /// A destructor that the model would skip or could not give. The text says why.
    Refused(String),
}

/// The types of core, alloc and std whose destructor only releases memory and drops the values
/// of its type arguments, each with the reason. Any other type of these crates is followed into
/// its fields, and one with a Drop impl of its own is refused.
pub const STD_QUIET: &[(&str, &str)] = &[
    (
        "alloc::boxed::Box",
        "frees its allocation after dropping its content",
    ),
    ("alloc::vec::Vec", "drops its elements, frees its buffer"),
    (
        "alloc::vec::into_iter::IntoIter",
        "drops the elements not yet taken, frees the buffer",
    ),
    (
        "alloc::vec::drain::Drain",
        "drops the elements not yet taken, moves the tail back",
    ),
    ("alloc::string::String", "frees its buffer"),
    (
        "alloc::collections::vec_deque::VecDeque",
        "drops its elements, frees its buffer",
    ),
    (
        "alloc::collections::btree::map::BTreeMap",
        "drops its keys and values, frees its nodes",
    ),
    (
        "alloc::collections::btree::map::IntoIter",
        "drops the entries not yet taken, frees the nodes",
    ),
    (
        "alloc::collections::btree::set::BTreeSet",
        "a BTreeMap of its elements",
    ),
    (
        "std::collections::hash::map::HashMap",
        "drops its keys and values, frees its table",
    ),
    (
        "std::collections::hash::set::HashSet",
        "a HashMap of its elements",
    ),
    (
        "core::array::iter::IntoIter",
        "drops the elements not yet taken",
    ),
    ("core::option::Option", "drops its payload"),
    ("core::result::Result", "drops its payload"),
    ("core::task::poll::Poll", "drops its payload"),
    ("core::ops::control_flow::ControlFlow", "drops its payload"),
    ("core::pin::Pin", "drops the pointer it wraps"),
    ("core::cell::UnsafeCell", "drops its content"),
    (
        "core::iter::adapters::map::Map",
        "drops its iterator and its closure",
    ),
    (
        "core::iter::adapters::chain::Chain",
        "drops its two iterators",
    ),
    (
        "core::iter::adapters::flatten::FlatMap",
        "drops its iterators and its closure",
    ),
    // The last Arc drops the value. Its count is observable only through the calls that
    // arcs.rs models or rejects.
    (
        "alloc::rcs::arc::Arc",
        "decrements its count, the last one drops the content",
    ),
    // Wakers are not modelled (DESIGN.md 6.1). A waker of the runtimes counts references to
    // a task.
    (
        "core::task::wake::Waker",
        "calls the drop of its executor's waker, assumed to release a reference only",
    ),
    // The os and simple kinds own nothing. A custom error owns a Box<dyn Error + Send + Sync>.
    // Every payload generated code puts into one is checked (error_payloads).
    (
        IO_ERROR,
        "frees a boxed custom error. A payload that generated code puts in is checked to run no code at its drop. Assumed: one made outside the extraction releases memory only",
    ),
];

/// True for an item of core, alloc or std. The crates are told by the definitions of their
/// lang and diagnostic items, not by a name another crate could take.
pub fn is_std_item(tcx: ty::TyCtxt<'_>, def: rustc_hir::def_id::DefId) -> bool {
    let anchors = [
        tcx.lang_items().sized_trait(),
        tcx.lang_items().owned_box(),
        tcx.get_diagnostic_item(rustc_span::sym::HashMap),
    ];
    anchors.iter().flatten().any(|a| a.krate == def.krate)
}

/// The entry of quiet_drop that names this path exactly and gives a reason.
fn named_quiet(cx: &Cx<'_, '_>, path: &str) -> bool {
    cx.cfg
        .quiet_drop
        .iter()
        .zip(&cx.cfg.quiet_drop_reasons)
        .any(|(p, r)| p == path && !r.is_empty())
}

/// What dropping a value of this type runs.
///
/// ```text
///  drop_models     its model                         Code
///  unknown_drops   the uninterpreted destructor      Code
///  no_drop         nothing, but what it holds runs   Refused when that is code
///  STD_QUIET       its type arguments                as they are
///  quiet_drop      its type arguments                Refused when its own Drop or its
///                                                    fields run code and no entry names it
///  other std       its fields                        Refused when it has a Drop impl
///  other           its Drop impl, else its fields    Code, else as they are
/// ```
///
/// A no_drop ticket holds tickets (peephole.rs ticket_sources), so a future it holds counts by
/// its output, which a finished ticket keeps.
pub fn drop_code<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    ty: Ty<'tcx>,
    depth: usize,
) -> Res<DropCode> {
    let tcx = cx.tcx;
    if !ty.needs_drop(tcx, tenv) || cx.is_erased_ty(ty)? {
        return Ok(DropCode::None);
    }
    if depth > 16 {
        // A deeply nested or recursive type. Unknown is the safe answer.
        return Ok(DropCode::Code);
    }
    // A refusal wins over code, and code over nothing.
    let any = |tys: Vec<Ty<'tcx>>| -> Res<DropCode> {
        let mut out = DropCode::None;
        for t in tys {
            match drop_code(cx, tenv, t, depth + 1)? {
                DropCode::None => {}
                DropCode::Code => out = DropCode::Code,
                refused => return Ok(refused),
            }
        }
        Ok(out)
    };
    if let Some(hidden) = revealed(cx, ty)? {
        return drop_code(cx, tenv, hidden, depth + 1);
    }
    match ty.kind() {
        ty::Param(_) | ty::Alias(..) | ty::Dynamic(..) => Ok(DropCode::Code),
        // Elements, captures, and the locals a coroutine polled part way keeps (walk.rs). A
        // coroutine body that cannot be read counts as code.
        ty::Tuple(..)
        | ty::Array(..)
        | ty::Slice(..)
        | ty::Closure(..)
        | ty::Coroutine(..)
        | ty::CoroutineClosure(..) => match crate::walk::parts(cx, ty)? {
            Some(parts) => any(parts),
            None => Ok(DropCode::Code),
        },
        ty::Adt(adt, args) => {
            let path = crate::names::rust_path(&crate::names::path(tcx, adt.did())?);
            let fields = || {
                adt.all_fields()
                    .map(|f| {
                        tcx.type_of(f.did)
                            .instantiate(tcx, *args)
                            .skip_normalization()
                    })
                    .collect::<Vec<_>>()
            };
            if crate::config::any_glob(&cx.cfg.drop_models, &path)
                || crate::config::any_glob(&cx.cfg.unknown_drops, &path)
            {
                return Ok(DropCode::Code);
            }
            if crate::config::any_glob(&cx.cfg.no_drop, &path) {
                // The drop of a generated type follows from its fields, which the walk below
                // the entry would skip. Only a hand-modelled type can say that its own drop
                // runs no code.
                let generated = (adt.did().is_local()
                    && cx.class(adt.did())? == crate::cx::Class::Extract)
                    || cx.is_imported_type(adt.did())?;
                if generated {
                    return Ok(DropCode::Refused(format!(
                        "{path} is listed under no_drop, but its definition is generated: its drop follows from its fields, and no entry can replace that"
                    )));
                }
                let ticket = crate::config::any_glob(&cx.cfg.tickets, &path);
                let held: Vec<Ty<'tcx>> = args
                    .types()
                    .map(|t| {
                        if ticket {
                            cx.future_output(t).unwrap_or(t)
                        } else {
                            t
                        }
                    })
                    .collect();
                return Ok(match any(held)? {
                    DropCode::Code => DropCode::Refused(format!(
                        "{path} is listed under no_drop, but a value it holds has a destructor that runs code"
                    )),
                    other => other,
                });
            }
            // A Weak only gives back its count. The last Arc drops the value.
            if is_weak(tcx, adt.did()) {
                return any(args.types().skip(1).collect());
            }
            let std = is_std_item(tcx, adt.did());
            if std && STD_QUIET.iter().any(|(p, _)| *p == path) {
                return any(args.types().collect());
            }
            if std {
                if adt.destructor(tcx).is_some() {
                    return Ok(DropCode::Refused(format!(
                        "the destructor of {path} has no model: list the type under drop_models with a model of its drop"
                    )));
                }
                return any(fields());
            }
            if crate::config::any_glob(&cx.cfg.quiet_drop, &path) {
                let skipped = adt.destructor(tcx).is_some() || any(fields())? != DropCode::None;
                if skipped && !named_quiet(cx, &path) {
                    return Ok(DropCode::Refused(format!(
                        "{path} matches quiet_drop by a pattern, and its own destructor or a field runs code: name the type under quiet_drop with the reason its drop releases memory only"
                    )));
                }
                return any(args.types().collect());
            }
            if adt.destructor(tcx).is_some() {
                return Ok(DropCode::Code);
            }
            any(fields())
        }
        // The type needs a drop and is none of the kinds above. Unknown is the safe answer.
        _ => Ok(DropCode::Code),
    }
}

/// The Destruct instance of a type whose content the model does not have: an external type
/// without a model, a trait object, the hidden result of a declared function, a data type an
/// unknown_drops entry names. Generated files erase the fallback instance, so every such type
/// gets one of these. Its drop runs nothing when drop_code says so, else it is uninterpreted.
pub fn opaque_destruct(binders: &str, head: &str, runs: bool) -> String {
    let body = if runs {
        "Commonware.Std.unknown_drop"
    } else {
        "fun _ => pure ()"
    };
    format!("instance{binders} : core.marker.Destruct {head} where\n  drop_glue := {body}\n")
}

/// The hidden type of an impl Trait result when the function that defines it is generated.
/// Lean infers that type from the generated body, so dropping the result runs the drop of
/// the hidden type, as in Rust. The result of a declared function is an opaque Lean type
/// whose drop stays uninterpreted.
fn revealed<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> Res<Option<Ty<'tcx>>> {
    if cx.future_output(ty).is_some() {
        return Ok(None);
    }
    hidden_type(cx, ty)
}

/// The hidden type of an impl Trait type whose defining function is generated, futures
/// included.
pub(crate) fn hidden_type<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> Res<Option<Ty<'tcx>>> {
    let tcx = cx.tcx;
    let ty::Alias(_, alias) = ty.kind() else {
        return Ok(None);
    };
    let ty::AliasTyKind::Opaque { def_id } = alias.kind else {
        return Ok(None);
    };
    let owner = tcx.parent(def_id);
    if !cx.is_generated(owner)? {
        return Ok(None);
    }
    let Some(local) = def_id.as_local() else {
        return Ok(Some(
            tcx.type_of(def_id)
                .instantiate(tcx, alias.args)
                .skip_normalization(),
        ));
    };
    // type_of would run the borrow check of the owner, which steals the MIR its extraction
    // reads. Type checking alone knows the hidden type, up to regions.
    let Some(hidden) = tcx.typeck(owner.expect_local()).hidden_types.get(&local) else {
        return Ok(None);
    };
    Ok(Some(
        hidden.ty.instantiate(tcx, alias.args).skip_normalization(),
    ))
}

/// True for the Weak pointers of alloc. Dropping one never drops the value it points to.
pub fn is_weak(tcx: ty::TyCtxt<'_>, def: rustc_hir::def_id::DefId) -> bool {
    [rustc_span::sym::ArcWeak, rustc_span::sym::RcWeak]
        .iter()
        .any(|s| tcx.is_diagnostic_item(*s, def))
}

/// The local data types with a Drop impl that a drop of a value of this type reaches, each
/// with that impl. The destructor of such a type is wired to its generated Drop::drop after
/// the impl's instance (assemble.rs), so a definition that drops one has to follow it.
pub fn drop_impls<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    ty: Ty<'tcx>,
    depth: usize,
    out: &mut Vec<(rustc_hir::def_id::DefId, Ty<'tcx>)>,
) -> Res<()> {
    let tcx = cx.tcx;
    if depth > 16 || !ty.needs_drop(tcx, tenv) || cx.is_erased_ty(ty)? {
        return Ok(());
    }
    let each =
        |tys: Vec<Ty<'tcx>>, out: &mut Vec<(rustc_hir::def_id::DefId, Ty<'tcx>)>| -> Res<()> {
            for t in tys {
                drop_impls(cx, tenv, t, depth + 1, out)?;
            }
            Ok(())
        };
    if let Some(hidden) = revealed(cx, ty)? {
        return each(vec![hidden], out);
    }
    match ty.kind() {
        ty::Tuple(..)
        | ty::Array(..)
        | ty::Slice(..)
        | ty::Closure(..)
        | ty::Coroutine(..)
        | ty::CoroutineClosure(..) => each(crate::walk::parts(cx, ty)?.unwrap_or_default(), out),
        ty::Adt(adt, args) => {
            let path = crate::names::rust_path(&crate::names::path(tcx, adt.did())?);
            let unknown = crate::config::any_glob(&cx.cfg.unknown_drops, &path);
            if unknown || crate::config::any_glob(&cx.cfg.no_drop, &path) || is_weak(tcx, adt.did())
            {
                return Ok(());
            }
            let std = is_std_item(tcx, adt.did());
            if std || !adt.did().is_local() || crate::config::any_glob(&cx.cfg.quiet_drop, &path) {
                return each(args.types().collect(), out);
            }
            if let Some(d) = adt.destructor(tcx) {
                let imp = tcx.parent(d.did);
                if !out.iter().any(|(i, t)| *i == imp && *t == ty) {
                    out.push((imp, ty));
                }
            }
            each(
                adt.all_fields()
                    .map(|f| {
                        tcx.type_of(f.did)
                            .instantiate(tcx, *args)
                            .skip_normalization()
                    })
                    .collect(),
                out,
            )
        }
        _ => Ok(()),
    }
}

/// True when a future of this type owns nothing with an unknown destructor once an await
/// has run it to the end. That holds for a future the translation knows. It is assumed
/// for a quiet data type around such futures, which may keep their outputs.
///
/// A ticket owned by the await (not through a reference) holds the same: its await hands out
/// the one reply it reads, and it is made only from ticket futures (peephole.rs
/// ticket_sources), which the await ran to their end too. Its Lean value is the ticket before
/// its first poll, whose drop model would run what it owed then.
///
/// ```text
///  let r = h.await;  (h a Handle, moved into the await)
///  Rust:  poll h until Ready, then drop the finished h       nothing left to run
///  Lean:  Handle.await h, and no drop of h afterwards
/// ```
pub(crate) fn finishes_empty<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    ty: Ty<'tcx>,
) -> Res<bool> {
    if cx.future_output(ty).is_some() {
        return Ok(true);
    }
    if owns_content(ty) && crate::peephole::is_ticket(cx, ty) {
        return Ok(true);
    }
    // A data type whose poll is generated: its await drops the state the last poll left
    // (poll.rs, Core Future.ofPoll).
    if crate::poll::rule_impl(cx, tenv, ty)?.is_some() {
        return Ok(true);
    }
    let ty::Adt(adt, args) = ty.kind() else {
        return Ok(false);
    };
    let path = crate::names::rust_path(&crate::names::path(cx.tcx, adt.did())?);
    if !crate::config::any_glob(&cx.cfg.quiet_drop, &path) {
        return Ok(false);
    }
    for arg in args.types() {
        if runs_code(cx, tenv, cx.future_output(arg).unwrap_or(arg), 0)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// True when no reference is on the way from a value of this type to the content of its Box
/// and Pin wrappers: dropping the value drops that content.
fn owns_content(ty: Ty<'_>) -> bool {
    match ty.kind() {
        ty::Ref(..) => false,
        ty::Adt(adt, args) if adt.is_box() || adt.is_pin() => owns_content(args.type_at(0)),
        _ => true,
    }
}

/// The type parameters and associated types whose destructor runs when a value of this
/// type is dropped. It follows the same structure as runs_code.
///
/// ```text
///  Inner<E, K, V> { context: E, map: BTreeMap<K, V>, state: State<E::Blob, K>, .. }
///  leaves: E, K, V, <E as Storage>::Blob
/// ```
///
/// A data type of another crate that holds values of a type parameter is followed even when
/// a bound says that its drop runs no code (RangeInclusive<T> with T: Copy), and the
/// parameter is then a leaf. Lean finds the destructor of such a type through the instance
/// of its model, which asks for the destructor of T, and inside a generic definition only a
/// binder can supply that. PhantomData holds no value and is left out.
pub fn drop_leaves<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    ty: Ty<'tcx>,
    depth: usize,
    out: &mut Vec<Ty<'tcx>>,
) -> Res<()> {
    let tcx = cx.tcx;
    let leaf = |t: Ty<'tcx>| {
        matches!(
            t.kind(),
            ty::Param(_)
                | ty::Alias(
                    _,
                    ty::AliasTy {
                        kind: ty::AliasTyKind::Projection { .. },
                        ..
                    }
                )
        )
    };
    if let ty::Adt(adt, args) = ty.kind() {
        let holds = !adt.did().is_local()
            && !adt.is_phantom_data()
            && adt.destructor(tcx).is_none()
            && args.types().any(leaf);
        if holds && depth <= 16 && !ty.needs_drop(tcx, tenv) && !cx.is_erased_ty(ty)? {
            let path = crate::names::rust_path(&crate::names::path(tcx, adt.did())?);
            if !crate::config::any_glob(&cx.cfg.no_drop, &path) {
                for t in args.types() {
                    if leaf(t) && cx.future_output(t).is_none() && cx.fn_param(t).is_none() {
                        if !out.contains(&t) {
                            out.push(t);
                        }
                    } else {
                        drop_leaves(cx, tenv, t, depth + 1, out)?;
                    }
                }
                return Ok(());
            }
        }
    }
    if depth > 16 || !ty.needs_drop(tcx, tenv) || cx.is_erased_ty(ty)? {
        return Ok(());
    }
    let each = |tys: Vec<Ty<'tcx>>, out: &mut Vec<Ty<'tcx>>| -> Res<()> {
        for t in tys {
            drop_leaves(cx, tenv, t, depth + 1, out)?;
        }
        Ok(())
    };
    match ty.kind() {
        // A parameter that is a future or a callable by its bounds is not a Lean type
        // variable. Its value is a Lean future or function, which has the instance for
        // types without one of their own.
        ty::Param(_) if cx.future_output(ty).is_some() || cx.fn_param(ty).is_some() => Ok(()),
        ty::Param(_)
        | ty::Alias(
            _,
            ty::AliasTy {
                kind: ty::AliasTyKind::Projection { .. },
                ..
            },
        ) => {
            if !out.contains(&ty) {
                out.push(ty);
            }
            Ok(())
        }
        ty::Tuple(parts) => each(parts.iter().collect(), out),
        ty::Array(elem, _) | ty::Slice(elem) => each(vec![*elem], out),
        ty::Closure(_, args) => each(args.as_closure().upvar_tys().to_vec(), out),
        ty::Coroutine(_, args) => each(args.as_coroutine().upvar_tys().to_vec(), out),
        ty::Adt(adt, args) => {
            let path = crate::names::rust_path(&crate::names::path(tcx, adt.did())?);
            if crate::config::any_glob(&cx.cfg.no_drop, &path) {
                return Ok(());
            }
            let std = is_std_item(tcx, adt.did());
            if std || !adt.did().is_local() || crate::config::any_glob(&cx.cfg.quiet_drop, &path) {
                // The fields of such a type are not ours to read. It drops what its type
                // arguments say it holds.
                return each(args.types().collect(), out);
            }
            let fields = adt.all_fields().map(|f| {
                tcx.type_of(f.did)
                    .instantiate(tcx, *args)
                    .skip_normalization()
            });
            each(fields.collect(), out)
        }
        _ => Ok(()),
    }
}

/// Code whose body is not generated, to which generated code gives a value.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Taker {
    /// A model of a function of core, alloc or std. Such a model drops a value it does not
    /// keep where Rust drops it, through core.marker.Destruct (discards.rs).
    Std,
    /// Any other code, and code that keeps the value in a closure, a future or a trait
    /// object: its model may hold the value where no drop runs.
    Other,
}

/// The first part of a value of type ty whose drop has a model that the taker can lose.
///
/// ```text
///  part with a drop model                             Std     Other
///  a ticket                                           kept    kept    its drop runs nothing
///  its Destruct instance is its drop model            kept    lost
///  any other, such as a lock guard                    lost    lost
/// ```
///
/// A ticket is made only from ticket futures (peephole.rs ticket_sources). Such a future
/// holds nothing across an await but tickets and values whose drop runs no code
/// (reads_tickets_only). The futures of the
/// tickets that hand models make own no cleanup either. So the future of a ticket has no
/// cleanup, and the drop of a ticket, M.cancel of that future, runs nothing wherever it is
/// lost. The type arguments of a kept part are walked in turn: the reply a ticket waits for
/// is one of them, and the drop of the part does not drop it.
fn lost_drop<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    ty: Ty<'tcx>,
    taker: Taker,
    depth: usize,
) -> Res<Option<Ty<'tcx>>> {
    if depth > 8 {
        return Ok(Some(ty));
    }
    let mut lost = None;
    let found = crate::walk::find(cx, tenv, ty, false, &mut |part| {
        let ty::Adt(adt, args) = part.kind() else {
            return Ok(crate::walk::Step::Descend);
        };
        if !is_drop_model(cx, adt.did()) {
            return Ok(crate::walk::Step::Descend);
        }
        let by_instance = taker == Taker::Std && destruct_is_model(cx, adt.did())?;
        if !by_instance && !crate::peephole::is_ticket(cx, part) {
            return Ok(crate::walk::Step::Found);
        }
        for a in args.types() {
            if let Some(inner) =
                lost_drop(cx, tenv, cx.future_output(a).unwrap_or(a), taker, depth + 1)?
            {
                lost = Some(inner);
                return Ok(crate::walk::Step::Found);
            }
        }
        if by_instance {
            cx.destruct_models.borrow_mut().insert(adt.did());
        }
        Ok(crate::walk::Step::Skip)
    })?;
    Ok(lost.or(found))
}

/// True when the hand models define the std function def: a function of Std, or a method of a
/// hand-written class that is a field of it. The generated file declares any other one opaque
/// (stubgen.rs), mem::forget, ManuallyDrop::new and Box::leak among them.
fn std_model(cx: &Cx<'_, '_>, def: rustc_hir::def_id::DefId) -> Res<bool> {
    let tcx = cx.tcx;
    if let Some(tr) = tcx.trait_of_assoc(def) {
        let class = cx.lean_name(tr)?;
        let field = crate::names::ident(tcx.item_name(def).as_str());
        if cx.provided.contains(&class)
            && cx
                .hand_classes
                .get(&class)
                .is_none_or(|fs| fs.iter().any(|(f, _)| *f == field))
        {
            return Ok(true);
        }
    }
    // A model may define the function only in a variant that threads a borrow ('lend, 'mut).
    let name = cx.lean_name(def)?;
    let stem = name.strip_suffix('\u{bb}').unwrap_or(&name);
    Ok(cx.provided.iter().any(|p| {
        *p == name
            || p.strip_prefix(stem)
                .is_some_and(|rest| rest.starts_with('\''))
    }))
}

/// True for a data type that drop_models names.
fn is_drop_model(cx: &Cx<'_, '_>, def: rustc_hir::def_id::DefId) -> bool {
    crate::names::path(cx.tcx, def)
        .is_ok_and(|p| crate::config::any_glob(&cx.cfg.drop_models, &crate::names::rust_path(&p)))
}

/// True when the hand models declare, at default priority, the instance of
/// core.marker.Destruct for the type of this definition, and its drop model Type.drop. The
/// file that relies on it states that the instance runs the model (assemble.rs drop_checks),
/// and Lean checks that equation.
fn destruct_is_model(cx: &Cx<'_, '_>, def: rustc_hir::def_id::DefId) -> Res<bool> {
    let name = cx.lean_name(def)?;
    let declared = cx
        .hand_instances
        .iter()
        .filter(|h| !cx.hand_low.contains(*h))
        .filter_map(|h| h.strip_prefix("core.marker.Destruct "))
        .any(|rest| {
            let rest = rest.strip_prefix('(').unwrap_or(rest);
            rest.strip_prefix(name.as_str())
                .is_some_and(|after| after.is_empty() || after.starts_with([' ', ')']))
        });
    Ok(declared && cx.provided.contains(&format!("{name}.drop")))
}

/// The captures of the coroutine def at the generic arguments args that are mutable
/// references, in upvar order: the values its lent takes.
pub(crate) fn coroutine_borrows<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: rustc_hir::def_id::DefId,
    args: ty::GenericArgs<'tcx>,
) -> Vec<Ty<'tcx>> {
    args.as_coroutine()
        .upvar_tys()
        .iter()
        .filter(|t| {
            crate::types::mut_pointee(*t)
                .is_some_and(|p| !crate::captures::callable_param(cx.tcx, def, p))
        })
        .collect()
}

/// The coroutine that the local function def returns as its future: the coroutine value that
/// its body moves into its result, as an async fn does.
pub fn returned_coroutine<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: rustc_hir::def_id::DefId,
) -> Option<(rustc_hir::def_id::DefId, ty::GenericArgs<'tcx>)> {
    use rustc_middle::mir::{AggregateKind, Rvalue, StatementKind};
    let local = def.as_local()?;
    if !matches!(
        cx.tcx.def_kind(def),
        rustc_hir::def::DefKind::Fn | rustc_hir::def::DefKind::AssocFn
    ) || cx.tcx.hir_maybe_body_owned_by(local).is_none()
    {
        return None;
    }
    let steal = cx.tcx.mir_built(local);
    if steal.is_stolen() {
        return None;
    }
    let mir = steal.borrow();
    let mut target = rustc_middle::mir::RETURN_PLACE;
    // Whole moves into the result lead back to the value.
    for _ in 0..8 {
        let mut next = None;
        for bb in mir.basic_blocks.iter() {
            for s in &bb.statements {
                let StatementKind::Assign(assign) = &s.kind else {
                    continue;
                };
                if assign.0.as_local() != Some(target) {
                    continue;
                }
                match &assign.1 {
                    Rvalue::Aggregate(kind, _) => {
                        if let AggregateKind::Coroutine(c, args) = **kind {
                            return Some((c, args));
                        }
                    }
                    Rvalue::Use(Operand::Move(src), ..) if src.projection.is_empty() => {
                        next = Some(src.local)
                    }
                    _ => {}
                }
            }
        }
        target = next?;
    }
    None
}

/// True when the body of the callee is generated, here or in an imported crate, so its own
/// moves and drops are checked as these are: a function, or a closure called directly or
/// through a trait of Fn.
pub fn generated_callee<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    func: &Callee<'tcx>,
) -> Res<bool> {
    let tcx = cx.tcx;
    let of = |t: Ty<'tcx>| -> Res<bool> {
        match crate::types::peel(t).kind() {
            ty::Closure(d, _) | ty::Coroutine(d, _) => Ok(d.is_local()),
            ty::FnDef(d, _) => cx.is_generated(*d),
            ty::FnPtr(..) => crate::fnptr::all_generated(cx, crate::types::peel(t)),
            _ => Ok(false),
        }
    };
    match func {
        Callee::Value(op) => of(body.operand_ty(tcx, op)),
        Callee::Fn(def, gargs) if tcx.trait_of_assoc(*def).is_some_and(|t| tcx.is_fn_trait(t)) => {
            of(gargs.type_at(0))
        }
        Callee::Fn(def, _) => cx.is_generated(*def),
    }
}

/// True when a generated function can hand a value whose type holds its type parameter number
/// param to a callee whose body is not generated, directly, through a closure, or through
/// generated callees it passes the value to. Unknown counts as true.
fn param_escapes<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: rustc_hir::def_id::DefId,
    param: u32,
    depth: usize,
    seen: &mut Vec<(rustc_hir::def_id::DefId, u32)>,
) -> Res<bool> {
    use rustc_middle::mir::TerminatorKind;
    let tcx = cx.tcx;
    if depth > 8 {
        return Ok(true);
    }
    if seen.contains(&(def, param)) {
        return Ok(false);
    }
    seen.push((def, param));
    let Some(local) = def.as_local() else {
        return Ok(true);
    };
    if tcx.hir_maybe_body_owned_by(local).is_none() {
        return Ok(true);
    }
    let steal = tcx.mir_built(local);
    if steal.is_stolen() {
        return Ok(true);
    }
    let mir = steal.borrow().clone();
    let mentions = |t: Ty<'tcx>| {
        t.walk()
            .filter_map(|g| g.as_type())
            .any(|p| matches!(p.kind(), ty::Param(pt) if pt.index == param))
    };
    for bb in mir.basic_blocks.iter() {
        // An async body that captures such a value shares the generics of this function, and
        // its body is checked in turn. A closure that captures one, or a coercion of one to a
        // trait object, keeps it in code whose drop the translation does not run.
        for s in &bb.statements {
            use rustc_middle::{
                mir::{AggregateKind, CastKind, Rvalue, StatementKind},
                ty::adjustment::PointerCoercion,
            };
            let StatementKind::Assign(assign) = &s.kind else {
                continue;
            };
            match &assign.1 {
                Rvalue::Aggregate(kind, ops)
                    if ops.iter().any(|o| mentions(o.ty(&mir.local_decls, tcx))) =>
                {
                    match **kind {
                        AggregateKind::Coroutine(c, _) if c.is_local() => {
                            if param_escapes(cx, c, param, depth + 1, seen)? {
                                return Ok(true);
                            }
                        }
                        AggregateKind::Closure(..)
                        | AggregateKind::Coroutine(..)
                        | AggregateKind::CoroutineClosure(..) => return Ok(true),
                        _ => {}
                    }
                }
                Rvalue::Cast(CastKind::PointerCoercion(PointerCoercion::Unsize, _), op, _)
                    if mentions(op.ty(&mir.local_decls, tcx)) =>
                {
                    return Ok(true);
                }
                _ => {}
            }
        }
        let TerminatorKind::Call { func, args, .. } = &bb.terminator().kind else {
            continue;
        };
        let moved = args.iter().any(|a| {
            matches!(a.node, Operand::Move(_)) && mentions(a.node.ty(&mir.local_decls, tcx))
        });
        if !moved {
            continue;
        }
        let ty::FnDef(callee, gargs) = func.ty(&mir.local_decls, tcx).kind() else {
            return Ok(true);
        };
        let gargs = gargs.skip_binder();
        let fn_trait = tcx
            .trait_of_assoc(*callee)
            .is_some_and(|t| tcx.is_fn_trait(t));
        if fn_trait {
            // A closure shares the generics of the function that makes it.
            let ty::Closure(c, _) = gargs.type_at(0).kind() else {
                return Ok(true);
            };
            if !c.is_local() || param_escapes(cx, *c, param, depth + 1, seen)? {
                return Ok(true);
            }
            continue;
        }
        if !cx.is_generated(*callee)? {
            return Ok(true);
        }
        for (j, ga) in gargs.iter().enumerate() {
            let Some(gt) = ga.as_type() else { continue };
            if mentions(gt) && param_escapes(cx, *callee, j as u32, depth + 1, seen)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Checks that a value whose drop has a model ends in that drop.
///
/// ```text
///  drop(guard), end of scope         the drop runs                        accepted
///  g(guard), g generated             g is checked the same way            accepted
///  forget(Wrap(guard))               a callee whose body is not           rejected
///  MaybeUninit::new(Some(guard))     generated gets a value that holds
///  MutexGuard::map(guard, f)         a guard
///  sink(guard), sink<T> forgets T    a generated generic callee hands     rejected
///                                    its parameter on to such a callee
///  deque.push_back(holder)           a std model gets a value whose       accepted
///                                    Destruct instance is its drop model
///  ticket.boxed().shared()           the drop of a ticket runs nothing    accepted
/// ```
///
/// Invariant behind the model of a lock: what was written through a guard reaches the
/// lock at the drop of that guard, so every guard must end in its drop. A generated body
/// hands its values to its own drops or to callees checked the same way. Nothing shows that
/// a callee without a generated body runs the drop of what it takes, and mem::forget,
/// ManuallyDrop::new, MaybeUninit::new and Box::leak do not. Whether a value holds a guard is
/// decided on its type, through fields, variants, tuples, closures and type arguments.
/// Two kinds of value with a drop model may still go to such code (lost_drop). A std model
/// drops what it does not keep through core.marker.Destruct, so it runs the drop of a value
/// whose Destruct instance is its drop model, where Rust runs it. The drop of a ticket runs
/// nothing, so any code may lose it.
pub(crate) fn guards_end_in_a_drop<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    body: &Body<'tcx>,
) -> Res<()> {
    if cx.cfg.drop_models.is_empty() {
        return Ok(());
    }
    let tcx = cx.tcx;
    for blk in &body.blocks {
        for s in &blk.stmts {
            // A closure that captures such a value, and a coercion of one to a trait object,
            // keep it in code whose drop the translation does not run. An async body is
            // followed: it owes the drops of what it captured (drops_gen.rs entry drops).
            use rustc_middle::{
                mir::{AggregateKind, CastKind, Rvalue},
                ty::adjustment::PointerCoercion,
            };
            let kept = match &s.kind {
                StmtKind::Assign(_, Rv::Mir(Rvalue::Aggregate(kind, ops)))
                    if matches!(
                        **kind,
                        AggregateKind::Closure(..) | AggregateKind::CoroutineClosure(..)
                    ) =>
                {
                    ops.iter().collect::<Vec<_>>()
                }
                StmtKind::Assign(
                    _,
                    Rv::Mir(Rvalue::Cast(
                        CastKind::PointerCoercion(PointerCoercion::Unsize, _),
                        op,
                        _,
                    )),
                ) => vec![op],
                _ => vec![],
            };
            for op in kept {
                let Operand::Move(p) = op else { continue };
                let ty = body.place_ty(tcx, *p).ty;
                if lost_drop(cx, tenv, ty, Taker::Other, 0)?.is_some() {
                    return cx.err(s.span, format!("a value of type {ty} holds a value whose drop has a model and goes into a closure or a trait object, whose drop the translation does not run"));
                }
            }
            let StmtKind::Call {
                func, args, dest, ..
            } = &s.kind
            else {
                continue;
            };
            // A call of the ? operator or of an await hands back in its result what it takes
            // (peephole.rs GIVE_BACK), and this body drops it there.
            if matches!(func, Callee::Fn(d, _) if crate::peephole::gives_back(tcx, *d)) {
                continue;
            }
            // A callee whose body is not generated and whose result holds code that runs later
            // (a closure, a future, an opaque or trait object type) can keep the guard in it,
            // and what that code does with it is not followed. A generated callee is checked
            // in its own body: a closure or trait object it makes is refused there (below).
            let deferred = if generated_callee(cx, body, func)? {
                None
            } else {
                deferred_code(cx, tenv, body.place_ty(tcx, *dest).ty)?
            };
            if let Some(code) = deferred {
                for a in args {
                    let Operand::Move(p) = a else { continue };
                    let ty = body.place_ty(tcx, *p).ty;
                    if lost_drop(cx, tenv, ty, Taker::Other, 0)?.is_some() {
                        return cx.err(s.span, format!("a value of type {ty} holds a value whose drop has a model and is passed to a call whose result holds code that runs later (a value of type {code}): nothing shows that its drop runs"));
                    }
                }
            }
            // A generated generic callee gets such a value through a type argument. Its body
            // must not hand a value of that parameter to code whose body is not generated.
            if let Callee::Fn(def, gargs) = func {
                let target = if tcx.trait_of_assoc(*def).is_some_and(|t| tcx.is_fn_trait(t)) {
                    match gargs.type_at(0).kind() {
                        ty::Closure(c, _) => Some(*c),
                        _ => None,
                    }
                } else {
                    Some(*def)
                };
                if let Some(target) = target.filter(|t| t.is_local()) {
                    for (j, ga) in gargs.iter().enumerate() {
                        let Some(gt) = ga.as_type() else { continue };
                        if lost_drop(cx, tenv, gt, Taker::Other, 0)?.is_some()
                            && generated_callee(cx, body, func)?
                            && param_escapes(cx, target, j as u32, 0, &mut Vec::new())?
                        {
                            return cx.err(s.span, format!("a value of type {gt} holds a value whose drop has a model and is passed to {}, which can hand it to code whose body is not generated: nothing shows that its drop runs", tcx.def_path_str(*def)));
                        }
                    }
                }
            }
            // A std model drops what it does not keep through core.marker.Destruct. A std
            // function without a model is an opaque declaration, which runs no drop.
            let taker = match func {
                Callee::Fn(def, _) if is_std_item(tcx, *def) && std_model(cx, *def)? => Taker::Std,
                _ => Taker::Other,
            };
            for a in args {
                let Operand::Move(p) = a else { continue };
                let ty = body.place_ty(tcx, *p).ty;
                if generated_callee(cx, body, func)? || lost_drop(cx, tenv, ty, taker, 0)?.is_none()
                {
                    continue;
                }
                let name = match func {
                    Callee::Fn(def, _) => tcx.def_path_str(*def),
                    Callee::Value(op) => format!("a callable of type {}", body.operand_ty(tcx, op)),
                };
                return cx.err(s.span, format!("a value of type {ty} holds a value whose drop has a model and is passed to {name}, whose body is not generated: nothing shows that it runs that drop, and the model stores what was written through the value at that drop"));
            }
        }
    }
    Ok(())
}

/// The first part of a value of type t that holds code which runs later and may keep what it
/// was given: a closure, a coroutine, an opaque type, a trait object or a type parameter.
/// A coroutine whose body is generated, or an opaque type whose hidden type is one, is not
/// such code: its body is checked as this one is. Nor are the fields of a type with a drop
/// model: its hand model stands for them, and its drop is that model. Its type arguments
/// are walked.
fn deferred_code<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    t: Ty<'tcx>,
) -> Res<Option<Ty<'tcx>>> {
    let mut inner = None;
    let found = crate::walk::find(cx, tenv, t, false, &mut |p| {
        if generated_coroutine(cx, p)? {
            return Ok(crate::walk::Step::Skip);
        }
        if let ty::Adt(adt, args) = p.kind() {
            if is_drop_model(cx, adt.did()) {
                for a in args.types() {
                    if let Some(code) = deferred_code(cx, tenv, a)? {
                        inner = Some(code);
                        return Ok(crate::walk::Step::Found);
                    }
                }
                return Ok(crate::walk::Step::Skip);
            }
        }
        let code = matches!(
            p.kind(),
            ty::Closure(..)
                | ty::Coroutine(..)
                | ty::CoroutineClosure(..)
                | ty::Alias(..)
                | ty::Dynamic(..)
                | ty::Param(_)
        );
        Ok(if code {
            crate::walk::Step::Found
        } else {
            crate::walk::Step::Descend
        })
    })?;
    Ok(inner.or(found))
}

/// True for a coroutine whose body is generated, or an impl Future type whose hidden type is
/// one: the body of an async fn or block that the extraction translates.
fn generated_coroutine<'tcx>(cx: &Cx<'_, 'tcx>, t: Ty<'tcx>) -> Res<bool> {
    let t = match hidden_type(cx, t)? {
        Some(hidden) => hidden,
        None => t,
    };
    match t.kind() {
        ty::Coroutine(d, _) => Ok(d.is_local() && cx.is_generated(*d)?),
        _ => Ok(false),
    }
}

/// True for std::io::Error, told by the crate that defines it and its path there.
fn is_io_error<'tcx>(cx: &Cx<'_, 'tcx>, t: Ty<'tcx>) -> bool {
    let ty::Adt(adt, _) = t.kind() else {
        return false;
    };
    is_std_item(cx.tcx, adt.did())
        && crate::names::path(cx.tcx, adt.did())
            .is_ok_and(|p| crate::names::rust_path(&p) == IO_ERROR)
}

const IO_ERROR: &str = "core::io::error::Error";

/// The parts of t that are values of core, alloc and std containers, tuples and arrays, and
/// t itself. A data type of another crate is a leaf: its own code builds what is inside.
fn std_parts<'tcx>(cx: &Cx<'_, 'tcx>, t: Ty<'tcx>, depth: usize, out: &mut Vec<Ty<'tcx>>) {
    if depth > 16 || out.contains(&t) {
        return;
    }
    out.push(t);
    match t.kind() {
        ty::Adt(adt, args) if is_std_item(cx.tcx, adt.did()) && !is_io_error(cx, t) => {
            args.types().for_each(|a| std_parts(cx, a, depth + 1, out))
        }
        ty::Tuple(parts) => parts.iter().for_each(|a| std_parts(cx, a, depth + 1, out)),
        ty::Array(e, _) | ty::Slice(e) => std_parts(cx, *e, depth + 1, out),
        _ => {}
    }
}

/// True when a value of type t keeps a payload as a dyn Error: t holds an io::Error or a
/// trait object of Error among its std_parts.
fn error_slot<'tcx>(cx: &Cx<'_, 'tcx>, t: Ty<'tcx>) -> bool {
    let error = cx
        .tcx
        .get_diagnostic_item(rustc_span::Symbol::intern("Error"));
    let mut parts = Vec::new();
    std_parts(cx, t, 0, &mut parts);
    parts.iter().any(|p| is_io_error(cx, *p) || matches!(p.kind(), ty::Dynamic(preds, ..) if error.is_some() && preds.principal_def_id() == error))
}

/// Checks every place where generated code puts a value into a std::io::Error or a trait
/// object of Error.
///
/// ```text
///  io::Error::other(Bomb(a))            a call whose body is not generated and whose
///  Box::<dyn Error>::from(e), e.into()  result holds an io::Error or a dyn Error in a
///  r? into Result<_, Box<dyn Error>>    std container: each type in its type arguments
///                                       is a payload it may keep, whatever traits it
///                                       implements (the body that converts is not seen)
///  Box::new(e) as Box<dyn Error>        an unsize coercion to a dyn Error: the source
/// ```
///
/// Dropping an io::Error or a dyn Error runs the drop of the payload inside, which the model
/// does not see: io::Error is in STD_QUIET, and quiet_drop entries such as the codec Error
/// hold a Box<dyn Error>. So a payload that generated code puts there must have a drop that
/// runs no code (the drop half of gate.rs). A payload that code outside the extraction puts
/// there (an error of the OS, of std or of a runtime backend) is assumed to release memory
/// only: that part is trusted.
pub(crate) fn error_payloads<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    body: &Body<'tcx>,
) -> Res<()> {
    use rustc_middle::{
        mir::{CastKind, Rvalue},
        ty::adjustment::PointerCoercion,
    };
    let tcx = cx.tcx;
    for blk in &body.blocks {
        for s in &blk.stmts {
            let (payloads, into): (Vec<Ty<'tcx>>, Ty<'tcx>) = match &s.kind {
                StmtKind::Call {
                    dest,
                    func: func @ Callee::Fn(_, gargs),
                    ..
                } => {
                    let made = body.place_ty(tcx, *dest).ty;
                    if generated_callee(cx, body, func)? || !error_slot(cx, made) {
                        continue;
                    }
                    // The callee's body is not seen, so any value of its type arguments may
                    // become a payload, whatever traits its type implements.
                    let mut parts = Vec::new();
                    gargs.types().for_each(|t| std_parts(cx, t, 0, &mut parts));
                    (
                        parts.into_iter().filter(|t| !is_io_error(cx, *t)).collect(),
                        made,
                    )
                }
                StmtKind::Assign(
                    _,
                    Rv::Mir(Rvalue::Cast(
                        CastKind::PointerCoercion(PointerCoercion::Unsize, _),
                        op,
                        target,
                    )),
                ) => {
                    if !error_slot(cx, *target) {
                        continue;
                    }
                    let source = body.operand_ty(tcx, op);
                    (
                        vec![
                            source
                                .builtin_deref(true)
                                .or_else(|| source.boxed_ty())
                                .unwrap_or(source),
                        ],
                        *target,
                    )
                }
                _ => continue,
            };
            for p in payloads {
                if runs_code(cx, tenv, p, 0)? {
                    return cx.err(s.span, format!("a value of type {p}, whose drop runs code, goes into a {into}: the drop of an io::Error or a dyn Error runs the drop of its payload, which the model does not see"));
                }
            }
        }
    }
    Ok(())
}

/// Stops at a drop whose destructor drop_code refuses.
pub(crate) fn refuse<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    body: &Body<'tcx>,
    places: &[Place<'tcx>],
    span: rustc_span::Span,
) -> Res<()> {
    for p in places {
        let ty = body.place_ty(cx.tcx, *p).ty;
        if let DropCode::Refused(why) = drop_code(cx, tenv, ty, 0)? {
            return cx.err(span, format!("a value of type {ty} is dropped here: {why}"));
        }
    }
    Ok(())
}
