//! Rewrites that run at the end of lowering.

use crate::{
    cx::Cx,
    ir::*,
    visit::{Use, body_places},
};
use rustc_middle::{
    mir::{Local, Operand, Place, PlaceElem, Rvalue},
    ty::{self, TypeVisitableExt},
};
use std::collections::BTreeMap;

/// Redirects reads of the value half of a WithOverflow pair to the checked result.
///
/// Invariant: the pair local is written once, its flag feeds only the removed Assert, and
/// every other use reads field 0. Any other use is an error.
pub fn checked_results<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &mut Body<'tcx>,
    map: &BTreeMap<Local, Local>,
) -> Res<()> {
    let tcx = cx.tcx;
    let mut bad = false;
    body_places(tcx, body, &mut |place: &mut Place<'tcx>, usage: Use| {
        let Some(fresh) = map.get(&place.local) else {
            return;
        };
        match place.projection.first() {
            Some(PlaceElem::Field(f, _)) if f.as_usize() == 0 && usage == Use::Read => {
                *place = Place {
                    local: *fresh,
                    projection: tcx.mk_place_elems(&place.projection[1..]),
                };
            }
            _ => bad = true,
        }
    });
    if bad {
        return cx.err(
            body.span,
            "overflow pair is used outside its overflow check",
        );
    }
    for b in &mut body.blocks {
        b.stmts
            .retain(|s| !matches!(&s.kind, StmtKind::StorageDead(l) if map.contains_key(l)));
    }
    Ok(())
}

/// Turns the length read of a slice into a call of the length helper.
///
/// MIR building reads the length of a slice behind a reference through a raw pointer that it
/// takes for this purpose only: p = &raw const (fake) place, then len = PtrMetadata(p).
/// Invariant: both statements sit in one block and nothing between them assigns the local
/// that place starts from, so the length is that of place at the read. The pointer itself
/// never becomes a Lean value. Any other raw pointer is rejected when its type is needed.
pub fn slice_lengths<'tcx>(body: &mut Body<'tcx>) {
    use rustc_middle::mir::{RawPtrKind, UnOp};
    for blk in &mut body.blocks {
        let mut fake: BTreeMap<Local, Place<'tcx>> = BTreeMap::new();
        for s in &mut blk.stmts {
            let written = crate::visit::stmt_defs(s);
            match &s.kind {
                StmtKind::Assign(
                    dest,
                    Rv::Mir(Rvalue::RawPtr(RawPtrKind::FakeForPtrMetadata, place)),
                ) => {
                    if let Some(p) = dest.as_local() {
                        fake.insert(p, *place);
                        continue;
                    }
                }
                StmtKind::Assign(
                    dest,
                    Rv::Mir(Rvalue::UnaryOp(
                        UnOp::PtrMetadata,
                        Operand::Copy(p) | Operand::Move(p),
                    )),
                ) => {
                    if let Some(place) = p.as_local().and_then(|l| fake.get(&l)) {
                        s.kind = StmtKind::Assign(
                            *dest,
                            Rv::Model("core.slice.raw_len", vec![Operand::Copy(*place)]),
                        );
                    }
                }
                _ => {}
            }
            // A write to the root of a remembered place ends its validity.
            fake.retain(|_, place| !written.contains(&place.local));
        }
    }
}

/// Turns a call of the intrinsic discriminant_value on a reference to an enum into a read of
/// the discriminant of the referent. Derived PartialEq, PartialOrd and Hash of an enum make
/// this call.
///
/// ```text
///  d = discriminant_value::<T>(move r)      r: &T, T an enum      d = discriminant(*r)
/// ```
///
/// Invariant: the intrinsic returns the discriminant that rustc gives the variant of its
/// referent, of type <T as DiscriminantKind>::Discriminant, which is what the read gives. A
/// shared reference is a frozen copy, so the referent is the value at the call.
pub fn discriminant_values<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) {
    let tcx = cx.tcx;
    for blk in &mut body.blocks {
        for s in &mut blk.stmts {
            let StmtKind::Call {
                dest,
                func: Callee::Fn(def, gargs),
                args,
                ..
            } = &s.kind
            else {
                continue;
            };
            if tcx
                .intrinsic(*def)
                .is_none_or(|i| i.name.as_str() != "discriminant_value")
            {
                continue;
            }
            let [Operand::Copy(r) | Operand::Move(r)] = &args[..] else {
                continue;
            };
            if !matches!(gargs.type_at(0).kind(), ty::Adt(adt, _) if adt.is_enum()) {
                continue;
            }
            let referent = tcx.mk_place_deref(*r);
            s.kind = StmtKind::Assign(*dest, Rv::Mir(Rvalue::Discriminant(referent)));
        }
    }
}

/// Turns a discriminant read that feeds the switch of its block into a match on the
/// variants of p.
///
/// Invariant: the discriminant read is the last statement of the block, so p is unchanged
/// between the read and the branch. Switch values are mapped from discriminants to variants.
pub fn enum_switches<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    let tcx = cx.tcx;
    for i in 0..body.blocks.len() {
        let Term::Switch {
            discr: Operand::Move(d) | Operand::Copy(d),
            values,
            targets,
        } = &body.blocks[i].term
        else {
            continue;
        };
        let Some(Stmt {
            kind: StmtKind::Assign(lhs, Rv::Mir(Rvalue::Discriminant(p))),
            span,
        }) = body.blocks[i].stmts.last()
        else {
            continue;
        };
        if d.as_local().is_none() || lhs.as_local() != d.as_local() {
            continue;
        }
        let (p, span) = (*p, *span);
        let pty = body.place_ty(tcx, p).ty;
        let ty::Adt(adt, _) = pty.kind() else {
            return cx.err(span, format!("discriminant of non-enum type {pty}"));
        };
        let mut arms = Vec::new();
        for v in values {
            let Some((idx, _)) = adt.discriminants(tcx).find(|(_, dv)| dv.val == *v) else {
                return cx.err(
                    span,
                    format!("switch value {v} is not a discriminant of {pty}"),
                );
            };
            arms.push((idx.as_u32(), targets[arms.len()]));
        }
        // A match that names every variant needs no default arm.
        let otherwise =
            (arms.len() < adt.variants().len()).then(|| *targets.last().expect("otherwise"));
        body.blocks[i].stmts.pop();
        body.blocks[i].term = Term::Match {
            place: p,
            arms,
            otherwise,
        };
    }
    Ok(())
}

/// Turns a call that only looks through a wrapper into a copy of its argument.
///
/// ```text
///  <Arc<T> as Clone>::clone(&a)        a    a clone shares the value. Also Rc and &T
///  <W<T> as Deref>::deref(&w)          w    W is Arc, Rc, Box, a reference, or a Pin
///                                           over a reference or a Box (types.rs unpinned)
///  <W<T> as AsRef<T>>::as_ref(&w)      w    W is Arc, Rc or Box
///  <W<T> as Borrow<T>>::borrow(&w)     w
/// ```
///
/// Invariant: the Lean value of such a wrapper is its content, and each of these calls
/// returns its argument with the wrapper looked through. So the result has the Lean value
/// of the argument.
pub fn wrapper_calls<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) {
    use crate::types::{is_shared_pointer, wrapper_content};
    use rustc_span::sym;
    let tcx = cx.tcx;
    for blk in &mut body.blocks {
        for s in &mut blk.stmts {
            let StmtKind::Call {
                dest,
                func: Callee::Fn(def, gargs),
                args,
                ..
            } = &s.kind
            else {
                continue;
            };
            let Some(tr) = tcx.trait_of_assoc(*def) else {
                continue;
            };
            let self_ty = gargs.type_at(0);
            let Some(content) = wrapper_content(tcx, self_ty).filter(|_| args.len() == 1) else {
                continue;
            };
            // A counted Arc is not its content (arcs.rs).
            if matches!(crate::arcs::counted(cx, self_ty), Ok(Some(_))) {
                continue;
            }
            let shared_ref = matches!(self_ty.kind(), ty::Ref(_, _, m) if m.is_not());
            let through = if Some(tr) == tcx.lang_items().clone_trait() {
                tcx.item_name(*def) == sym::clone && (shared_ref || is_shared_pointer(tcx, self_ty))
            } else if Some(tr) == tcx.lang_items().deref_trait() {
                true
            } else if tcx.is_diagnostic_item(sym::AsRef, tr)
                || tcx.is_diagnostic_item(sym::Borrow, tr)
            {
                !self_ty.is_ref() && gargs.type_at(1) == content
            } else {
                false
            };
            if through {
                s.kind = StmtKind::Assign(*dest, Rv::Use(args[0].clone()));
            }
        }
    }
}

/// Turns the call of a callable that is passed by value, or of a callable type parameter
/// through a reference, into a call with its arguments one by one, when one of them is a
/// mutable reference.
///
/// ```text
///  t = (move r,)                          r: &mut V
///  FnOnce::call_once(move f, move t)      becomes   (f)(move r)
///  FnMut::call_mut(move g, move t)        becomes   (g)(move r)     g: &mut F, F: FnMut
/// ```
///
/// A reference to a callable type parameter is the function value (DESIGN.md 4.4), so the
/// call through it is the call of that value.
///
/// Invariant: MIR building makes the tuple for this call only, in the same block, and
/// nothing else reads it. No statement between the tuple and the call writes, drops or ends
/// a local that an operand reads, so the operands have the same values at the call. Any
/// other shape is left alone, and a mutable reference in it is a hard error later. With the
/// arguments in the open, the borrows pass passes the referent of r and writes the new value
/// back, as for every other call.
pub fn closure_arguments<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) {
    use rustc_middle::mir::AggregateKind;
    let tcx = cx.tcx;
    for b in 0..body.blocks.len() {
        let mut i = 0;
        while i < body.blocks[b].stmts.len() {
            let found = match &body.blocks[b].stmts[i].kind {
                StmtKind::Call {
                    func: Callee::Fn(def, _),
                    args,
                    ..
                } if tcx.trait_of_assoc(*def).is_some_and(|t| tcx.is_fn_trait(t)) => {
                    match &args[..] {
                        [f, Operand::Move(t)]
                            if t.projection.is_empty()
                                && callable_value(cx, body.operand_ty(tcx, f)) =>
                        {
                            Some((f.clone(), t.local))
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            let made = found.as_ref().and_then(|(_, t)| {
                body.blocks[b].stmts[..i].iter().rposition(
                    |s| matches!(&s.kind, StmtKind::Assign(p, _) if p.as_local() == Some(*t)),
                )
            });
            let (Some((f, _)), Some(j)) = (found, made) else {
                i += 1;
                continue;
            };
            let ops = match &body.blocks[b].stmts[j].kind {
                StmtKind::Assign(_, Rv::Mir(Rvalue::Aggregate(kind, ops)))
                    if matches!(**kind, AggregateKind::Tuple) =>
                {
                    let ops: Vec<Operand<'tcx>> = ops.iter().cloned().collect();
                    ops.iter()
                        .any(|o| crate::types::mut_pointee(body.operand_ty(tcx, o)).is_some())
                        .then_some(ops)
                }
                _ => None,
            };
            let read: Vec<Local> = ops
                .iter()
                .flatten()
                .filter_map(|o| o.place().map(|p| p.local))
                .collect();
            let touched = body.blocks[b].stmts[j + 1..i].iter().any(|s| {
                let mut out = crate::visit::stmt_defs(s);
                match &s.kind {
                    StmtKind::Assign(d, _)
                    | StmtKind::Call { dest: d, .. }
                    | StmtKind::Await { dest: d, .. }
                    | StmtKind::Drop(d) => out.push(d.local),
                    StmtKind::StorageDead(l) => out.push(*l),
                    StmtKind::Assert { .. } => {}
                    StmtKind::Unwind(..) => {
                        unreachable!("unwind markers come after this pass (drops_gen.rs)")
                    }
                }
                out.iter().any(|l| read.contains(l))
            });
            let (Some(ops), false) = (ops, touched) else {
                i += 1;
                continue;
            };
            if let StmtKind::Call { func, args, .. } = &mut body.blocks[b].stmts[i].kind {
                *func = Callee::Value(f);
                *args = ops;
            }
            body.blocks[b].stmts.remove(j);
        }
    }
}

/// A callable passed by value, or a reference to a type parameter that its bounds make a
/// callable.
fn callable_value<'tcx>(cx: &Cx<'_, 'tcx>, ty: rustc_middle::ty::Ty<'tcx>) -> bool {
    match ty.kind() {
        rustc_middle::ty::Ref(_, inner, _) => cx.fn_param(*inner).is_some(),
        _ => true,
    }
}

/// Turns core::mem::drop(x) into the drop of x.
///
/// Invariant: mem::drop takes its argument by value and does nothing else, so the value is
/// dropped where the call stands. The drops pass then treats it like every other drop.
pub fn explicit_drops<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) {
    let tcx = cx.tcx;
    for blk in &mut body.blocks {
        for s in std::mem::take(&mut blk.stmts) {
            let hit = match &s.kind {
                StmtKind::Call {
                    dest,
                    func: Callee::Fn(def, _),
                    args,
                    ..
                } if tcx.is_diagnostic_item(rustc_span::sym::mem_drop, *def) => match &args[..] {
                    [Operand::Move(p)] if p.projection.is_empty() => Some((*dest, *p)),
                    _ => None,
                },
                _ => None,
            };
            let Some((dest, place)) = hit else {
                blk.stmts.push(s);
                continue;
            };
            // A reference owns nothing, so dropping one runs no code.
            if !body.locals[place.local.as_usize()].ty.is_ref() {
                blk.stmts.push(Stmt {
                    kind: StmtKind::Drop(place),
                    span: s.span,
                });
            }
            blk.stmts.push(Stmt {
                kind: StmtKind::Assign(dest, Rv::Model("Unit.unit", vec![])),
                span: s.span,
            });
        }
    }
}

/// Turns the conversion of a slice or a vector into an array into a call of its length check.
///
/// ```text
///  <&[T] as TryInto<[T; 4]>>::try_into(s)       core.array.try_from_slice 4 s
///  <[T; 4] as TryFrom<&[T]>>::try_from(s)       core.array.try_from_slice 4 s
///  <Vec<T> as TryInto<[T; N]>>::try_into(v)     core.array.try_from_vec N v
///  <[T; N] as TryFrom<Vec<T>>>::try_from(v)     core.array.try_from_vec N v
/// ```
///
/// Invariant: an array, a slice and a vector have the same Lean value, and the conversion
/// succeeds exactly when the source has the length of the array type. The Lean type does not
/// carry that length, so the model takes it as an argument: a number, or the const parameter
/// that stands for it. Any other length stays a call of the trait method.
pub fn array_conversions<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) {
    use rustc_middle::mir::{Const, ConstOperand};
    use rustc_span::sym;
    let tcx = cx.tcx;
    for blk in &mut body.blocks {
        for s in &mut blk.stmts {
            let StmtKind::Call {
                dest,
                func: Callee::Fn(def, gargs),
                args,
                ..
            } = &s.kind
            else {
                continue;
            };
            let Some(tr) = tcx.trait_of_assoc(*def) else {
                continue;
            };
            let (from, to) = if tcx.is_diagnostic_item(sym::TryInto, tr) {
                (gargs.type_at(0), gargs.type_at(1))
            } else if tcx.is_diagnostic_item(sym::TryFrom, tr) {
                (gargs.type_at(1), gargs.type_at(0))
            } else {
                continue;
            };
            let ty::Array(elem, len) = crate::types::peel(to).kind() else {
                continue;
            };
            let (model, item) = match from.kind() {
                ty::Ref(_, slice, _) => match slice.kind() {
                    ty::Slice(item) => ("core.array.try_from_slice", *item),
                    _ => continue,
                },
                ty::Adt(adt, vargs) if tcx.is_diagnostic_item(sym::Vec, adt.did()) => {
                    ("core.array.try_from_vec", vargs.type_at(0))
                }
                _ => continue,
            };
            let n = match len.try_to_target_usize(tcx) {
                Some(n) => Const::from_usize(tcx, n),
                None if matches!(len.kind(), ty::ConstKind::Param(_)) => {
                    Const::Ty(tcx.types.usize, *len)
                }
                None => continue,
            };
            if item != *elem || args.len() != 1 {
                continue;
            }
            let n = Operand::Constant(Box::new(ConstOperand {
                span: s.span,
                user_ty: None,
                const_: n,
            }));
            s.kind = StmtKind::Assign(*dest, Rv::Model(model, vec![n, args[0].clone()]));
        }
    }
}

/// The provided method of commonware_codec that moves its argument out through `dyn Any`:
/// Ok with the argument when its type is Self, Err with the argument otherwise.
const CLAIM: &str = "commonware_codec::buf::OwnedBytes::claim";

/// Decides each call of [CLAIM] that runs the provided body, from the two types at the call.
///
/// ```text
///  call                 types at the call                 becomes
///  T::claim::<V>(v)     V and T concrete, V == T          t := pure (Result.Ok v)
///                       V and T concrete, V != T          t := pure (Result.Err v)
///                       V or T mentions a type parameter  hard error
///  X::claim::<V>(v)     the impl for X overrides claim    the call of that method
/// ```
///
/// Trusted: rustc's equality of the two types is the TypeId equality that downcast_mut
/// compares. Both types are 'static (OwnedBytes: 'static, V: Any), so lifetimes play no
/// part. Lean cannot decide it at the call: two Rust types can have one Lean type (an Arc
/// that is its content), and a type parameter has no identity before instantiation.
pub fn owned_claims<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    let tcx = cx.tcx;
    for blk in &mut body.blocks {
        for s in &mut blk.stmts {
            let StmtKind::Call {
                dest,
                func: Callee::Fn(def, gargs),
                args,
                ..
            } = &s.kind
            else {
                continue;
            };
            if crate::names::path(tcx, *def)
                .map(|p| crate::names::rust_path(&p))
                .ok()
                .as_deref()
                != Some(CLAIM)
            {
                continue;
            }
            let (owner, view) = (gargs.type_at(0), gargs.type_at(1));
            let generic = |t: ty::Ty<'tcx>| t.has_param() || t.has_aliases();
            if generic(owner) || generic(view) || args.len() != 1 {
                return cx.err(s.span, format!("OwnedBytes::claim of {view} as {owner}: the answer depends on a type parameter, and Lean has no type identity to decide it"));
            }
            let tenv = ty::TypingEnv::fully_monomorphized();
            if !matches!(ty::Instance::try_resolve(tcx, tenv, *def, *gargs), Ok(Some(i)) if i.def_id() == *def)
            {
                continue;
            }
            let same =
                tcx.erase_and_anonymize_regions(owner) == tcx.erase_and_anonymize_regions(view);
            let text = if same {
                "pure (core.result.Result.Ok {0})"
            } else {
                "pure (core.result.Result.Err {0})"
            };
            s.kind = StmtKind::Assign(*dest, Rv::Row(text.into(), vec![args[0].clone()]));
        }
    }
    Ok(())
}

/// Joins of futures. A join of tickets reads only stored replies, so it is a ticket too.
pub const JOINS: &[&str] = &[
    "futures_util::future::join::Join",
    "futures_util::future::try_join::TryJoin",
];

/// True for a type that is a ticket: a type listed under tickets, or a join of tickets.
pub(crate) fn is_ticket<'tcx>(cx: &Cx<'_, 'tcx>, t: ty::Ty<'tcx>) -> bool {
    let ty::Adt(adt, args) = crate::types::peel(t).kind() else {
        return false;
    };
    let Ok(path) = crate::names::path(cx.tcx, adt.did()) else {
        return false;
    };
    let path = crate::names::rust_path(&path);
    crate::config::any_glob(&cx.cfg.tickets, &path)
        || (JOINS.contains(&path.as_str()) && args.types().all(|a| is_ticket(cx, a)))
}

/// True for a future whose run only reads tickets: a ticket, or an async block or function
/// whose body reads tickets only (reads_tickets_only). An impl Future of a generated function
/// is its hidden type.
fn ticket_future<'tcx>(cx: &Cx<'_, 'tcx>, t: ty::Ty<'tcx>) -> Res<bool> {
    if is_ticket(cx, t) {
        return Ok(true);
    }
    let peeled = crate::types::peel(t);
    if let ty::Coroutine(def, _) = peeled.kind() {
        return reads_tickets_only(cx, *def);
    }
    match crate::drops::hidden_type(cx, peeled)? {
        Some(hidden) => ticket_future(cx, hidden),
        None => Ok(false),
    }
}

/// The first part of a value of type t that is a future other than a ticket future, looked
/// for through fields, variants, tuples, captures, type arguments and references (walk.rs).
/// A ticket is not looked into: what it holds was checked where it was made. A trait object
/// of Future and a type parameter that is a future count as such a part.
fn non_ticket_future<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    t: ty::Ty<'tcx>,
) -> Res<Option<ty::Ty<'tcx>>> {
    let tcx = cx.tcx;
    let tenv = ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(body.def_id));
    let future = tcx.lang_items().future_trait();
    crate::walk::find(cx, tenv, t, true, &mut |p| {
        if is_ticket(cx, p) && !matches!(p.kind(), ty::Ref(..)) {
            return Ok(crate::walk::Step::Skip);
        }
        // The value under a lock or an atomic lives in a cell of the world, and the Lean value of
        // the handle is the index of that cell: every copy of the handle reaches the one future
        // there (cells.rs).
        if crate::cells::content(cx, p).is_some() {
            return Ok(crate::walk::Step::Skip);
        }
        let dyn_future = matches!(p.kind(), ty::Dynamic(preds, ..) if preds.principal_def_id().is_some() && preds.principal_def_id() == future);
        let is_future = dyn_future
            || (!matches!(p.kind(), ty::Ref(..)) && crate::await_::is_future(cx, body, p));
        if !is_future {
            return Ok(crate::walk::Step::Descend);
        }
        Ok(if !dyn_future && ticket_future(cx, p)? {
            crate::walk::Step::Skip
        } else {
            crate::walk::Step::Found
        })
    })
}

/// Calls that a block which only reads tickets may make, each with the reason it is pure: it
/// computes its result from its arguments and touches no cell, lock, atomic or oracle.
pub const PURE_IN_TICKETS: &[(&str, &str)] = &[
    (
        "core::ops::try_trait::Try::branch",
        "the ? operator: splits a Result or an Option",
    ),
    (
        "core::ops::try_trait::FromResidual::from_residual",
        "the ? operator: rebuilds the residual, when no From conversion runs",
    ),
];

/// Calls of an await and of the ? operator, by lang item. Each returns what its arguments
/// hold, or what the future it runs returns, and makes nothing else.
pub const GIVE_BACK: &[(&str, &str)] = &[
    (
        "into_future",
        "IntoFuture::into_future of an await: a future is its own IntoFuture",
    ),
    (
        "poll",
        "Future::poll of an await: returns what the future it polls returns",
    ),
    (
        "branch",
        "Try::branch of the ? operator: splits a Result or an Option",
    ),
    (
        "from_residual",
        "FromResidual::from_residual of the ? operator: rebuilds the residual",
    ),
];

/// True for a call of GIVE_BACK.
pub(crate) fn gives_back(tcx: ty::TyCtxt<'_>, def: rustc_hir::def_id::DefId) -> bool {
    let items = tcx.lang_items();
    [
        items.into_future_fn(),
        items.future_poll_fn(),
        items.branch_fn(),
        items.from_residual_fn(),
    ]
    .contains(&Some(def))
}

/// Calls that box a ticket. The box hides its type behind a trait object of Future.
pub const BOXES: &[&str] = &[
    "futures_util::future::future::FutureExt::boxed",
    "alloc::boxed::Box::pin",
];

/// Calls that make a ticket from tickets (JOINS).
pub const RELAYS: &[&str] = &[
    "futures_util::future::join::join",
    "futures_util::future::try_join::try_join",
];

/// True when running the body of an async block only reads tickets: every await is on a
/// ticket future, every call is listed in PURE_IN_TICKETS or makes a ticket from tickets
/// (RELAYS), and every local is a ticket future or has a destructor that runs no code. Such
/// a block waits for stored replies and computes from them, so a copy of it gives the same
/// result and issues nothing. A future the block makes and never awaits is a local too: its
/// drop runs the drops of what it captured.
///
/// ```text
///  join(a, b).await           ticket in, ticket out, awaited   accepted
///  r?                         Try::branch on a Result          accepted
///  a.now_or_never()           ticket in, Option out            rejected: a poll
///  n.fetch_add(1, ..)         a call of std not listed         rejected: an effect
///  call(|| a.peek())          a closure can hide a poll        rejected
/// ```
///
/// A poll is rejected because it tells whether the reply is stored yet. Two copies of the
/// block that run at different times would see different answers, and Rust runs it once.
/// Any other call can have an effect that each copy would repeat. A local whose drop runs
/// code would be dropped once per copy.
fn reads_tickets_only<'tcx>(cx: &Cx<'_, 'tcx>, def: rustc_hir::def_id::DefId) -> Res<bool> {
    let tcx = cx.tcx;
    if let Some(done) = cx.ticket_blocks.borrow().get(&def) {
        return Ok(*done);
    }
    // A block that reaches itself again is refused.
    cx.ticket_blocks.borrow_mut().insert(def, false);
    let Some(local) = def.as_local() else {
        return Ok(false);
    };
    let steal = tcx.mir_built(local);
    if steal.is_stolen() {
        return Ok(false);
    }
    let mir = steal.borrow().clone();
    let outer = cx.enter(def);
    let lowered = crate::lower::lower(cx, &mir).and_then(|mut body| {
        crate::erase::run(cx, &mut body)?;
        crate::await_::run(cx, &mut body)?;
        Ok(body)
    });
    *cx.env.borrow_mut() = outer;
    let body = lowered?;
    let tenv = ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(def));
    let mut ok = true;
    for (i, l) in body.locals.iter().enumerate() {
        // The environment is the block itself, whose captures are locals of their own.
        if body.env.is_some_and(|e| e.as_usize() == i) {
            continue;
        }
        let t = l.ty;
        ok &= !crate::drops::runs_code(cx, tenv, t, 0)? || ticket_future(cx, t)?;
    }
    for b in crate::cfg::rpo(&body) {
        for s in &body.blocks[b].stmts {
            ok &= match &s.kind {
                StmtKind::Await { fut, .. } => ticket_future(cx, body.place_ty(tcx, *fut).ty)?,
                StmtKind::Call {
                    dest,
                    func: Callee::Fn(d, gargs),
                    args,
                    ..
                } => {
                    let path = crate::names::rust_path(&crate::names::path(tcx, *d)?);
                    let tys: Vec<ty::Ty<'tcx>> =
                        args.iter().map(|a| body.operand_ty(tcx, a)).collect();
                    let relays = RELAYS.contains(&path.as_str())
                        && is_ticket(cx, body.place_ty(tcx, *dest).ty)
                        && tys.iter().all(|t| is_ticket(cx, *t));
                    relays
                        || (PURE_IN_TICKETS.iter().any(|(p, _)| *p == path)
                            && pure_try(tcx, &path, *gargs))
                }
                StmtKind::Call { .. } => false,
                // An oracle answer: each copy of the block would draw its own.
                StmtKind::Assign(_, Rv::Row(..)) => false,
                _ => true,
            };
        }
    }
    cx.ticket_blocks.borrow_mut().insert(def, ok);
    Ok(ok)
}

/// True when a call of the ? operator runs no code of its own: Try::branch of a Result or an
/// Option, and FromResidual::from_residual of a Result from a residual with the same error
/// type, where the From conversion is the identity.
fn pure_try<'tcx>(tcx: ty::TyCtxt<'tcx>, path: &str, gargs: ty::GenericArgs<'tcx>) -> bool {
    let adt = |t: ty::Ty<'tcx>| match t.kind() {
        ty::Adt(a, args) => Some((tcx.def_path_str(a.did()), *args)),
        _ => None,
    };
    let Some((own, own_args)) = adt(gargs.type_at(0)) else {
        return false;
    };
    let result = own == "std::result::Result" || own == "core::result::Result";
    let option = own == "std::option::Option" || own == "core::option::Option";
    if path.ends_with("Try::branch") {
        return result || option;
    }
    let Some((res, res_args)) = gargs.types().nth(1).and_then(adt) else {
        return false;
    };
    let same_kind = (result && (res == "std::result::Result" || res == "core::result::Result"))
        || (option && res == own);
    same_kind && (option || own_args.type_at(1) == res_args.type_at(1))
}

/// Checks that a ticket is only made from ticket futures.
///
/// A ticket is a future whose await reads one reply that the world stores (tickets in
/// targets.toml). Its Lean value is a plain future, and a clone is a copy of that value.
/// That is right for a ticket: a read issues nothing, and every copy reads the same stored
/// reply. A future that issues a request of its own would issue it once per copy in Lean
/// and once in Rust. So every future a ticket is made from must be a ticket future (a ticket,
/// or an async block that only reads tickets), and a future behind a trait object must be a
/// ticket that was just boxed.
///
/// ```text
///  handle.boxed().shared()                    Handle is a ticket             accepted
///  Handle::from_future(async { a.await })     a is a ticket                  accepted
///  async { blob.sync().await }.shared()       the block issues a request     error
///  Ticket(fut), Ticket::from(Some(fut))       fut issues a request           error
/// ```
///
/// A ticket is made by a call of a function whose body is not generated, when its result
/// holds a ticket that no future of an argument returns, or by a struct or variant literal of
/// a ticket type. A generated callee is checked in its own body. Each
/// argument or field is searched for futures through its fields, variants, tuples, captures,
/// type arguments and references (walk.rs), so wrapping the future does not hide it. A ticket
/// type that names a future in its type arguments must name a ticket future, wherever it is
/// made.
pub fn ticket_sources<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>) -> Res<()> {
    let tcx = cx.tcx;
    if cx.cfg.tickets.is_empty() {
        return Ok(());
    }
    let tenv = ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(body.def_id));
    // The ticket types a value of type t holds, through fields, variants, tuples, captures,
    // type arguments and references. With given set, the tickets an argument gives back as
    // they are: those it holds outside any future, and those the outputs of its futures hold.
    // A ticket captured by a future is not given back: the future is.
    let tickets_in = |t: ty::Ty<'tcx>, given: bool, out: &mut Vec<ty::Ty<'tcx>>| -> Res<()> {
        let mut roots = vec![t];
        if given {
            roots.clear();
            crate::walk::find(cx, tenv, t, true, &mut |p| {
                if is_ticket(cx, p) && !matches!(p.kind(), ty::Ref(..)) {
                    out.push(crate::types::peel(p));
                    return Ok(crate::walk::Step::Skip);
                }
                if let Some(o) = cx.future_output(p) {
                    roots.push(o);
                    return Ok(crate::walk::Step::Skip);
                }
                Ok(crate::walk::Step::Descend)
            })?;
        }
        for r in roots {
            crate::walk::find(cx, tenv, r, true, &mut |p| {
                if is_ticket(cx, p) && !matches!(p.kind(), ty::Ref(..)) {
                    out.push(crate::types::peel(p));
                    return Ok(crate::walk::Step::Skip);
                }
                Ok(crate::walk::Step::Descend)
            })?;
        }
        Ok(())
    };
    // The statement that defines a local, when there is exactly one.
    let def_of = |l: Local| -> Option<&Stmt<'tcx>> {
        let mut defs = body
            .blocks
            .iter()
            .flat_map(|b| b.stmts.iter())
            .filter(|s| crate::visit::stmt_defs(s).contains(&l));
        let first = defs.next()?;
        defs.next().is_none().then_some(first)
    };
    for blk in &body.blocks {
        for s in &blk.stmts {
            let (made, parts): (ty::Ty<'tcx>, Vec<&Operand<'tcx>>) = match &s.kind {
                StmtKind::Call {
                    dest, args, func, ..
                } => {
                    let made = body.place_ty(tcx, *dest).ty;
                    let mut out = Vec::new();
                    tickets_in(made, false, &mut out)?;
                    // A ticket type names the futures it holds in its type arguments.
                    for t in &out {
                        let ty::Adt(_, targs) = crate::types::peel(*t).kind() else {
                            continue;
                        };
                        for a in targs.types() {
                            let bad = non_ticket_future(cx, body, a)?;
                            if let Some(bad) = bad.filter(|b| {
                                !matches!(crate::types::peel(*b).kind(), ty::Dynamic(..))
                            }) {
                                return cx.err(s.span, format!("a {t} holds a future that is not a ticket ({bad}): its copies would each run the future (tickets in targets.toml)"));
                            }
                        }
                    }
                    // A generated callee makes its tickets in its own body, which is checked.
                    if crate::drops::generated_callee(cx, body, func)? {
                        continue;
                    }
                    // A ticket that an argument holds outside a future comes back as it is,
                    // and one that a future of an argument returns comes from running that
                    // future, only when the callee cannot make a ticket of its own: it is a call
                    // of an await or of the ? operator (GIVE_BACK, by lang item), or its declared
                    // result holds tickets only through its type parameters (parametric), so it
                    // can only hand back values of them that its arguments hold. A callee whose
                    // declared result names a ticket type or an impl Trait type makes the ticket,
                    // and so does one given a callable that returns a ticket. Then the futures
                    // of its arguments are checked.
                    let gives = match func {
                        Callee::Fn(d, _) if gives_back(tcx, *d) => true,
                        Callee::Fn(d, _) => {
                            let declared = tcx
                                .fn_sig(*d)
                                .instantiate_identity()
                                .skip_normalization()
                                .skip_binder()
                                .output();
                            let mut named = Vec::new();
                            tickets_in(declared, false, &mut named)?;
                            let opaque = crate::walk::holds(cx, tenv, declared, true, &mut |p| {
                                Ok(
                                    matches!(p.kind(), ty::Alias(_, a) if matches!(a.kind, ty::AliasTyKind::Opaque { .. })),
                                )
                            })?;
                            named.is_empty() && opaque.is_none()
                        }
                        Callee::Value(_) => false,
                    };
                    let mut given = Vec::new();
                    let mut callable = false;
                    for a in args {
                        let at = body.operand_ty(tcx, a);
                        // The callables it holds whose bodies are not generated and whose results
                        // hold a ticket. A generated closure or function is checked in its body.
                        let mut outputs = Vec::new();
                        crate::walk::find(cx, tenv, at, true, &mut |p| {
                            let output = match p.kind() {
                                ty::FnDef(d, _) if cx.is_generated(*d)? => None,
                                ty::FnDef(..) | ty::FnPtr(..) => {
                                    Some(p.fn_sig(tcx).skip_binder().output())
                                }
                                ty::Closure(..) => None,
                                _ => cx.fn_param(p).map(|(_, o)| o),
                            };
                            outputs.extend(output);
                            Ok(crate::walk::Step::Descend)
                        })?;
                        for o in outputs {
                            let mut made_by = Vec::new();
                            tickets_in(o, false, &mut made_by)?;
                            callable |= !made_by.is_empty();
                        }
                        tickets_in(at, true, &mut given)?;
                    }
                    if out.is_empty()
                        || (gives && !callable && out.iter().all(|t| given.contains(t)))
                    {
                        continue;
                    }
                    (made, args.iter().collect())
                }
                StmtKind::Assign(dest, Rv::Mir(Rvalue::Aggregate(_, ops))) => {
                    let made = body.place_ty(tcx, *dest).ty;
                    if !is_ticket(cx, made) || matches!(made.kind(), ty::Ref(..)) {
                        continue;
                    }
                    (made, ops.iter().collect())
                }
                _ => continue,
            };
            for arg in parts {
                let ty = body.operand_ty(tcx, arg);
                // An argument of the result's own type, under references, Box or Pin, comes
                // back as itself (IntoFuture::into_future of an await, Pin::new_unchecked).
                if crate::types::peel(ty) == crate::types::peel(made) {
                    continue;
                }
                let Some(bad) = non_ticket_future(cx, body, ty)? else {
                    continue;
                };
                // The future may be a ticket behind a box that hides its type. Follow the
                // argument back through moves to the call that boxed it.
                let mut source = arg.place().and_then(|p| p.as_local());
                let mut boxed_ticket = false;
                for _ in 0..8 {
                    let Some(def) = source.and_then(def_of) else {
                        break;
                    };
                    match &def.kind {
                        StmtKind::Assign(
                            _,
                            Rv::Mir(Rvalue::Use(Operand::Move(p), _)) | Rv::Use(Operand::Move(p)),
                        ) => source = p.as_local(),
                        StmtKind::Call {
                            func: Callee::Fn(d, _),
                            args,
                            ..
                        } => {
                            let path = crate::names::rust_path(&crate::names::path(tcx, *d)?);
                            boxed_ticket = BOXES.contains(&path.as_str())
                                && args
                                    .first()
                                    .is_some_and(|a| is_ticket(cx, body.operand_ty(tcx, a)));
                            break;
                        }
                        _ => break,
                    }
                }
                if !boxed_ticket || !matches!(crate::types::peel(ty).kind(), ty::Dynamic(..)) {
                    return cx.err(s.span, format!("a {made} is made from a future that is not a ticket ({bad}): its copies would each run the future (tickets in targets.toml)"));
                }
            }
        }
    }
    Ok(())
}
