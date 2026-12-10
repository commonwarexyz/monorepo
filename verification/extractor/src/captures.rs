//! Captured variables of closure and coroutine bodies, and which mutable borrows a function
//! result keeps alive.

use crate::{
    cx::Cx,
    ir::*,
    types::{mut_pointee, peel},
    visit::{Use, body_places},
};
use rustc_hir::def_id::DefId;
use rustc_middle::{
    mir::{self, Local, Place, PlaceElem, VarDebugInfoContents},
    ty::{self, GenericArgKind, Ty, TyCtxt},
};

/// Skips a leading deref and returns the captured field index of an environment place.
fn capture_index(proj: &[PlaceElem<'_>]) -> Option<(usize, usize)> {
    match proj {
        [PlaceElem::Deref, PlaceElem::Field(f, _), ..] => Some((f.as_usize(), 2)),
        [PlaceElem::Field(f, _), ..] => Some((f.as_usize(), 1)),
        _ => None,
    }
}

/// Replaces the fields of the environment local by one capture parameter each.
///
/// Invariant: a closure or coroutine body reaches its captures only through fields of
/// local 1. After the rewrite local 1 is unused, and a capture of type &mut T is handled
/// like a &mut parameter. Any other use of the environment is an error.
pub fn rewrite<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>, mir: &mir::Body<'tcx>) -> Res<()> {
    let tcx = cx.tcx;
    if !tcx.is_closure_like(body.def_id) {
        return Ok(());
    }
    let env = Local::from_usize(1);
    let upvars: Vec<Ty<'tcx>> = match peel(body.locals[1].ty).kind() {
        ty::Closure(_, args) => args.as_closure().upvar_tys().to_vec(),
        ty::Coroutine(_, args) => {
            body.resume = Some(Local::from_usize(2));
            args.as_coroutine().upvar_tys().to_vec()
        }
        other => {
            return cx.err(
                body.span,
                format!("unsupported closure environment {other:?}"),
            );
        }
    };
    // The environment of an FnMut closure is behind a reference: each call sees what the
    // call before left in it. In Lean the closure value is its body applied to the captures
    // as they were when it was made, so a change to a capture held by value would be lost
    // between calls.
    if body.locals[1].ty.is_ref() {
        use mir::{BorrowKind, Rvalue};
        let held = |p: &Place<'tcx>| {
            p.local == env
                && capture_index(p.projection.as_slice()).is_some_and(|(i, _)| !upvars[i].is_ref())
        };
        for blk in &body.blocks {
            for s in &blk.stmts {
                let written = match &s.kind {
                    StmtKind::Assign(_, Rv::Mir(Rvalue::Ref(_, BorrowKind::Mut { .. }, p)))
                        if held(p) =>
                    {
                        true
                    }
                    StmtKind::Assign(_, Rv::Mir(Rvalue::Reborrow(_, m, p)))
                        if m.is_mut() && held(p) =>
                    {
                        true
                    }
                    StmtKind::Assign(d, _)
                    | StmtKind::Call { dest: d, .. }
                    | StmtKind::Await { dest: d, .. } => held(d),
                    _ => false,
                };
                if written {
                    cx.borrow_log.borrow_mut().push(format!(
                        "6 an FnMut closure changes a capture it holds by value\t{}\t{}",
                        tcx.def_path_str(body.def_id),
                        cx.loc(s.span)
                    ));
                    return cx.err(s.span, "a closure that can be called more than once changes a variable it captured by value: its state between calls is not modelled");
                }
            }
        }
    }
    let caps: Vec<Local> = upvars.iter().map(|t| body.fresh(*t)).collect();
    for info in &mir.var_debug_info {
        let VarDebugInfoContents::Place(p) = info.value else {
            continue;
        };
        if p.local != env {
            continue;
        }
        if let Some((i, _)) = capture_index(p.projection.as_slice()) {
            body.locals[caps[i].as_usize()].name = Some(info.name.to_string());
        }
    }
    let mut bad = false;
    body_places(tcx, body, &mut |place: &mut Place<'tcx>, usage: Use| {
        if place.local != env {
            return;
        }
        match capture_index(place.projection.as_slice()) {
            Some((i, skip)) => {
                *place = Place {
                    local: caps[i],
                    projection: tcx.mk_place_elems(&place.projection[skip..]),
                };
            }
            None if usage == Use::Drop => {}
            None => bad = true,
        }
    });
    if bad {
        return cx.err(body.span, "the closure environment is used as a whole");
    }
    body.caps = caps;
    body.env = Some(env);
    Ok(())
}

/// For each input of a function: true when it is a mutable reference whose lifetime the
/// result type mentions. Such a borrow stays alive in the result.
pub fn kept_borrows<'tcx>(tcx: TyCtxt<'tcx>, def: DefId) -> Vec<bool> {
    let sig = tcx.fn_sig(def).skip_binder().skip_binder();
    let output = held_parts(sig.output());
    sig.inputs()
        .iter()
        .map(|input| {
            let region = match input.kind() {
                ty::Ref(r, _, m) if m.is_mut() => *r,
                ty::Adt(adt, args) if adt.is_pin() => match args.type_at(0).kind() {
                    ty::Ref(r, _, m) if m.is_mut() => *r,
                    _ => return false,
                },
                _ => return false,
            };
            output
                .iter()
                .any(|a| matches!(a.kind(), GenericArgKind::Lifetime(r) if r == region))
        })
        .collect()
}

/// The parts of a result type that can hold a borrow: all of them, except a reference that
/// is a value (types.rs value_ref), whose writes go to memory and not to the borrowed place.
fn held_parts<'tcx>(output: Ty<'tcx>) -> Vec<ty::GenericArg<'tcx>> {
    let mut out = Vec::new();
    let mut walk = output.walk();
    while let Some(a) = walk.next() {
        if let Some(ty::Ref(_, inner, m)) = a.as_type().map(|t| t.kind()) {
            if m.is_mut() && crate::types::value_ref(*inner) {
                walk.skip_current_subtree();
                continue;
            }
        }
        out.push(a);
    }
    out
}

/// For each input of a function: true when the result type mentions a lifetime or a type
/// parameter of that input. A handle passed there may live on in the result.
pub fn handle_flows<'tcx>(tcx: TyCtxt<'tcx>, def: DefId) -> Vec<bool> {
    let sig = tcx.fn_sig(def).skip_binder().skip_binder();
    // Lifetimes and type parameters named anywhere in a type.
    let names = |t: Ty<'tcx>| -> Vec<String> {
        let mut out = Vec::new();
        for a in held_parts(t) {
            match a.kind() {
                GenericArgKind::Lifetime(r) if !r.is_static() => out.push(format!("{r:?}")),
                GenericArgKind::Type(t) => {
                    if let ty::Param(p) = t.kind() {
                        out.push(format!("param {}", p.index));
                    }
                }
                _ => {}
            }
        }
        out
    };
    let output = names(sig.output());
    sig.inputs()
        .iter()
        .map(|i| names(*i).iter().any(|n| output.contains(n)))
        .collect()
}

/// True for a type parameter that the bounds of the item make a callable (F: FnMut(A) -> R).
pub fn callable_param<'tcx>(tcx: TyCtxt<'tcx>, def: DefId, ty: Ty<'tcx>) -> bool {
    if !matches!(ty.kind(), ty::Param(_)) {
        return false;
    }
    let root = tcx.typeck_root_def_id(def);
    tcx.clauses_of(root)
        .instantiate_identity(tcx)
        .clauses
        .into_iter()
        .any(|clause| {
            let Some(t) = clause.skip_normalization().as_trait_clause() else {
                return false;
            };
            t.skip_binder().self_ty() == ty && tcx.is_fn_trait(t.skip_binder().trait_ref.def_id)
        })
}

/// True for a callable whose state the extraction does not see: a type parameter of the item
/// bounded by FnMut or Fn, or a trait object of either. An Fn can keep state in a cell, so a
/// call of it can see what an earlier one changed as well.
pub(crate) fn stateful_callable<'tcx>(tcx: TyCtxt<'tcx>, def: DefId, ty: Ty<'tcx>) -> bool {
    let repeatable = |k: Option<ty::ClosureKind>| {
        matches!(k, Some(ty::ClosureKind::FnMut | ty::ClosureKind::Fn))
    };
    match ty.kind() {
        ty::Param(_) => {
            let root = tcx.typeck_root_def_id(def);
            tcx.clauses_of(root)
                .instantiate_identity(tcx)
                .clauses
                .into_iter()
                .any(|clause| {
                    let Some(t) = clause.skip_normalization().as_trait_clause() else {
                        return false;
                    };
                    t.skip_binder().self_ty() == ty
                        && repeatable(
                            tcx.fn_trait_kind_from_def_id(t.skip_binder().trait_ref.def_id),
                        )
                })
        }
        ty::Dynamic(preds, ..) => preds
            .principal_def_id()
            .is_some_and(|d| repeatable(tcx.fn_trait_kind_from_def_id(d))),
        _ => false,
    }
}

/// Checks that a callable of a root whose state the extraction does not see is called at most
/// once in a run of the root, and is not handed to other code.
///
/// ```text
///  w.0(x)                         one call, on no cycle           accepted
///  w.0(x); w.0(y)                 two calls                       rejected
///  loop { d(x) }                  a call inside a loop            rejected
///  map.retain(|k, v| d(k, v))     a closure holds d               rejected
///  g(&mut d), g(Wrap(f))          another function gets it        rejected
/// ```
///
/// Such a callable is a type parameter bounded by FnMut or Fn, or a dyn FnMut or dyn Fn: an Fn
/// can keep state in a cell. Its Lean value is a function without state (DESIGN.md 4.4), so a
/// second call would not see what the first one changed. Inside the extraction that is right:
/// a closure that changes a capture it owns is a hard error, and one that keeps a mutable
/// borrow goes to a variant 'lend that threads its state (fnstate.rs). A root is also called by
/// code that is not extracted, which can pass any FnMut. A call is counted by the type it
/// calls, so a callable inside a field counts too, and a value passed on counts when its type
/// holds such a callable anywhere: in a field, a variant, a tuple, a capture, a type argument
/// or behind a reference (walk.rs).
///
/// The parameter that root_lend_param names (lend, its index) is not such a callable: its Lean
/// value is an FnSt that threads its state (fnstate.rs), so its type is skipped here.
pub fn fn_mut_params<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>, lend: Option<usize>) -> Res<()> {
    let tcx = cx.tcx;
    let tenv = ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(body.def_id));
    let threaded = lend.map(|i| body.locals[i + 1].ty);
    let hidden = |t: Ty<'tcx>| stateful_callable(tcx, body.def_id, t) && Some(t) != threaded;
    let stateful = |t: Ty<'tcx>| hidden(peel(t));
    let holds = |t: Ty<'tcx>| -> Res<bool> {
        Ok(crate::walk::holds(cx, tenv, t, true, &mut |p| Ok(hidden(p)))?.is_some())
    };
    let cycle = crate::cfg::on_cycle(&crate::cfg::succs(body));
    let mut calls = 0;
    for (b, blk) in body.blocks.iter().enumerate() {
        for s in &blk.stmts {
            let (called, args): (bool, Vec<&mir::Operand<'tcx>>) = match &s.kind {
                StmtKind::Call {
                    func: Callee::Fn(def, gargs),
                    args,
                    ..
                } => {
                    let call = tcx.trait_of_assoc(*def).is_some_and(|t| tcx.is_fn_trait(t))
                        && stateful(gargs.type_at(0));
                    (call, args.iter().skip(usize::from(call)).collect())
                }
                StmtKind::Call {
                    func: Callee::Value(f),
                    args,
                    ..
                } => (stateful(body.operand_ty(tcx, f)), args.iter().collect()),
                StmtKind::Assign(_, Rv::Mir(mir::Rvalue::Aggregate(_, ops))) => {
                    (false, ops.iter().collect())
                }
                _ => (false, vec![]),
            };
            for a in &args {
                let t = body.operand_ty(tcx, a);
                if holds(t)? {
                    return cx.err(s.span, format!("a value of type {t} holds a callable bounded by FnMut and is passed on or captured here, where the callable can be called more than once: its Lean value is a function without state"));
                }
            }
            if called {
                calls += 1;
                if calls > 1 || cycle[b] {
                    return cx.err(s.span, "a callable bounded by FnMut is called more than once in one run of this body: its Lean value is a function without state, so a call would not see what an earlier one changed".to_string());
                }
            }
        }
    }
    Ok(())
}

/// The parameter of a root whose Lean value is a callable with state (fnstate.rs): its type is
/// a type parameter of the root bounded by FnMut or Fn. Such a root is written in the form of a
/// variant 'lend under its own name, so its caller picks the state and the destructor of the
/// callable, and a statement about the root holds for every such callable. One variant threads
/// one callable, so a root with two is a hard error.
pub fn root_lend_param<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId) -> Res<Option<usize>> {
    let tcx = cx.tcx;
    // A method of a trait or of a trait impl keeps the signature of the class field, so it
    // stays under fn_mut_params.
    if !tcx.def_kind(def).is_fn_like()
        || tcx.is_closure_like(def)
        || tcx.trait_of_assoc(def).is_some()
        || tcx.trait_impl_of_assoc(def).is_some()
    {
        return Ok(None);
    }
    let Ok(path) = crate::names::path(tcx, def) else {
        return Ok(None);
    };
    if !crate::config::any_glob(&cx.cfg.roots, &crate::names::rust_path(&path)) {
        return Ok(None);
    }
    let inputs = tcx.fn_sig(def).skip_binder().skip_binder().inputs();
    let found: Vec<usize> = (0..inputs.len())
        .filter(|i| {
            matches!(inputs[*i].kind(), ty::Param(_)) && stateful_callable(tcx, def, inputs[*i])
        })
        .collect();
    match found[..] {
        [] => Ok(None),
        [i] => Ok(Some(i)),
        _ => cx.err(
            tcx.def_span(def),
            "a root takes more than one callable with state, and one variant 'lend threads one",
        ),
    }
}

/// root_lend_param for a function of this crate or of an imported extracted crate: that crate
/// lists its roots in that form in reqs.txt ("lend" lines). A call of such a root passes an
/// FnSt and gets it back after its result, under the root's own name.
pub fn lend_param_of<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId) -> Res<Option<usize>> {
    if def.is_local() {
        return root_lend_param(cx, def);
    }
    if cx.imported_lends.is_empty() || !cx.tcx.def_kind(def).is_fn_like() {
        return Ok(None);
    }
    Ok(cx.imported_lends.get(&cx.lean_name(def)?).copied())
}

/// The locals whose final value a body returns after its result: the &mut captures of a
/// coroutine, then the &mut parameters that the result does not keep borrowed.
pub fn returned_muts<'tcx>(tcx: TyCtxt<'tcx>, body: &Body<'tcx>) -> Vec<Local> {
    // A reference to a callable is the function value. It has no new value to return.
    // The task context of a poll is no Lean value (poll.rs).
    let is_mut = |l: &Local| {
        let ty = body.locals[l.as_usize()].ty;
        mut_pointee(ty).is_some_and(|p| !callable_param(tcx, body.def_id, p))
            && !crate::poll::is_context(tcx, ty)
    };
    // The capture that is the callable of a closure's variant 'lend comes back with its final
    // state (fnstate.rs).
    let mut out: Vec<Local> = body
        .caps
        .iter()
        .copied()
        .filter(|c| is_mut(c) || body.lend_param == Some(*c))
        .collect();
    if body.env.is_some() && body.resume.is_none() {
        // A closure returns the new value of each &mut parameter after its result.
        out.extend((2..=body.arg_count).map(Local::from_usize).filter(is_mut));
    }
    if body.env.is_none() && tcx.def_kind(body.def_id).is_fn_like() {
        let kept = kept_borrows(tcx, body.def_id);
        // A result that holds a mutable reference comes with a write-back function, and the
        // parameter it borrows is returned as it is at the return as well: the body may
        // have changed other parts of it, which the caller sees at once.
        let lends = crate::types::mut_refs(body.locals[0].ty) > 0;
        for i in 1..=body.arg_count {
            let l = Local::from_usize(i);
            // The callable of a variant 'lend comes back in its place, with its final state.
            if (is_mut(&l) && (lends || !kept.get(i - 1).copied().unwrap_or(false)))
                || body.lend_param == Some(l)
            {
                out.push(l);
            }
        }
    }
    out
}
