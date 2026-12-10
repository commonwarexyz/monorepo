//! Pass 3b: select (DESIGN.md section 5).
//!
//! commonware_macros::select! expands to a biased tokio::select!. In the IR after the await
//! pass that expansion has one shape:
//!
//! ```text
//!  disabled = Default::default()             a mask of branches that are switched off
//!  if !true { disabled |= 1 << i }           one per branch: the macro passes no condition
//!  init = (fut0, fut1, ..)                   the branch futures, written by the user
//!  futs = (into_future(init.0), ..)
//!  c    = closure { &mut disabled, &mut futs }      polls the futures in order
//!  pf   = poll_fn(c)
//!  out  = await pf                           Out::_i(v) when future i finished first
//!  match out { _0(p0) => body0, .., Disabled => panic }
//! ```
//!
//! The pass removes everything between the futures tuple and the await, and the await then
//! polls the tuple:
//!
//! ```text
//!  out = await futs                          Core: Future.selectAll over the fields of futs,
//!                                            first branch preferred (Body::selects)
//! ```
//!
//! and leaves the match with the user's branch bodies as it is. The await keeps rustc's drop
//! path of the suspension, so a drop of the frame while the select waits drops the frame's
//! values, and the tuple is the awaited future, which the frame does not drop again.
//!
//! Invariant: the removed closure does nothing but poll the futures in order and return the
//! first output, wrapped in the variant of its branch. That is what the tokio macro writes
//! when it is biased, no branch has a condition and every pattern always matches. The first
//! two hold for every expansion of the commonware macro. The pass checks the rest: the
//! shape above, and that no branch pattern can fail. The tuple of futures drops when the
//! select ends, the winner with it, one stack entry per branch in field order, as Core's
//! Future.selectAll does: a branch that lost drops where its last poll left it.

use crate::{cx::Cx, ir::*};
use rustc_hir::def_id::DefId;
use rustc_middle::{
    mir::{Local, Operand, Place, PlaceElem, Rvalue},
    ty,
};
use rustc_span::Span;
use std::collections::BTreeSet;

/// The macros in the expansion that produced span, innermost first, as crate::name.
fn macros_of(cx: &Cx<'_, '_>, span: Span) -> Vec<String> {
    let name = |def: DefId| {
        format!(
            "{}::{}",
            cx.tcx.crate_name(def.krate),
            cx.tcx.item_name(def)
        )
    };
    span.macro_backtrace()
        .filter_map(|e| e.macro_def_id)
        .map(name)
        .collect()
}

/// The statement that defines local l as a whole, when there is exactly one.
fn def_of<'b, 'tcx>(body: &'b Body<'tcx>, l: Local) -> Option<&'b Stmt<'tcx>> {
    let mut defs = body
        .blocks
        .iter()
        .flat_map(|b| b.stmts.iter())
        .filter(|s| crate::visit::stmt_defs(s).contains(&l));
    let first = defs.next()?;
    defs.next().is_none().then_some(first)
}

/// The local a value was moved from, when l is defined by a plain move of a whole local.
fn moved_from<'tcx>(body: &Body<'tcx>, l: Local) -> Option<Local> {
    match &def_of(body, l)?.kind {
        StmtKind::Assign(
            _,
            Rv::Use(Operand::Move(p)) | Rv::Mir(Rvalue::Use(Operand::Move(p), _)),
        ) => p.as_local(),
        _ => None,
    }
}

/// The local that a chain of mutable borrows starting at reference local l points at.
fn borrowed<'tcx>(body: &Body<'tcx>, l: Local, seen: &mut Vec<Local>) -> Option<Local> {
    use rustc_middle::mir::BorrowKind;
    seen.push(l);
    let StmtKind::Assign(_, Rv::Mir(Rvalue::Ref(_, BorrowKind::Mut { .. }, p))) =
        &def_of(body, l)?.kind
    else {
        return None;
    };
    match p.projection.as_slice() {
        [] => Some(p.local),
        [PlaceElem::Deref] => borrowed(body, p.local, seen),
        _ => None,
    }
}

/// One select in a body: where its poll_fn call is and what it names.
struct Site {
    closure: Local,
    poll_fn: Local,
    span: Span,
}

/// The first select of the body that is still in its expanded form.
fn find<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>) -> Res<Option<Site>> {
    let tcx = cx.tcx;
    for b in crate::cfg::rpo(body) {
        for s in &body.blocks[b].stmts {
            let StmtKind::Call {
                dest,
                func: Callee::Fn(def, _),
                args,
                ..
            } = &s.kind
            else {
                continue;
            };
            if crate::names::rust_path(&crate::names::path(tcx, *def)?)
                != "core::future::poll_fn::poll_fn"
            {
                continue;
            }
            let Some(closure) = args
                .first()
                .and_then(|a| a.place())
                .and_then(|p| p.as_local())
            else {
                continue;
            };
            let ty::Closure(cdef, _) = body.locals[closure.as_usize()].ty.kind() else {
                continue;
            };
            let macros = macros_of(cx, tcx.def_span(*cdef));
            if !macros.iter().any(|m| m == "tokio::select") {
                continue;
            }
            // Only the commonware macro is known to pass no condition, no else branch and
            // a fixed polling order.
            if !macros.iter().any(|m| m == "commonware_macros_impl::select") {
                return cx.err(
                    s.span,
                    "a select that is not written as commonware_macros::select! is not recognised",
                );
            }
            let Some(poll_fn) = dest.as_local() else {
                return cx.err(
                    s.span,
                    "select! expansion has an unexpected shape: the poll_fn result is not a local",
                );
            };
            return Ok(Some(Site {
                closure,
                poll_fn,
                span: s.span,
            }));
        }
    }
    Ok(None)
}

pub fn run<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    while let Some(site) = find(cx, body)? {
        rewrite(cx, body, site)?;
    }
    Ok(())
}

fn rewrite<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>, site: Site) -> Res<()> {
    let tcx = cx.tcx;
    let span = site.span;
    let shape = |what: &str| {
        cx.err::<()>(
            span,
            format!("select! expansion has an unexpected shape: {what}"),
        )
        .unwrap_err()
    };
    // The closure captures a reference to the mask and one to the tuple of futures.
    let Some(Stmt {
        kind: StmtKind::Assign(_, Rv::Mir(Rvalue::Aggregate(_, captures))),
        ..
    }) = def_of(body, site.closure)
    else {
        return Err(shape("the polling closure is not built in one place"));
    };
    let mut gone: Vec<Local> = vec![site.closure, site.poll_fn];
    let (mut futs, mut disabled) = (None, None);
    for op in captures.iter() {
        let target = op
            .place()
            .and_then(|p| p.as_local())
            .and_then(|l| borrowed(body, l, &mut gone));
        let Some(target) = target else {
            return Err(shape(
                "a capture of the polling closure is not a mutable borrow of a local",
            ));
        };
        match body.locals[target.as_usize()].ty.kind() {
            ty::Tuple(_) if futs.is_none() => futs = Some(target),
            _ if disabled.is_none() => disabled = Some(target),
            _ => {
                return Err(shape(
                    "the polling closure captures more than the mask and the futures",
                ));
            }
        }
    }
    let (Some(futs), Some(disabled)) = (futs, disabled) else {
        return Err(shape("the mask or the tuple of futures is missing"));
    };
    let ty::Tuple(branches) = body.locals[futs.as_usize()].ty.kind() else {
        unreachable!("checked")
    };
    if !matches!(
        def_of(body, futs).map(|s| &s.kind),
        Some(StmtKind::Assign(_, Rv::Mir(Rvalue::Aggregate(..))))
    ) {
        return Err(shape("the tuple of futures is not built in one place"));
    }
    // The poll_fn value moves, maybe through temporaries, into the await.
    loop {
        let next = (0..body.locals.len()).map(Local::from_usize).find(|l| {
            !gone.contains(l)
                && moved_from(body, *l)
                    .is_some_and(|src| gone.contains(&src) && src != site.closure)
        });
        match next {
            Some(l) => gone.push(l),
            None => break,
        }
    }
    // The await of the poll_fn stays, with the tuple as its future: the select owns the tuple
    // from here on, as Core's Future.selectAll does, and the await keeps rustc's drop path of
    // its suspension. drops_gen.rs then leaves the tuple out of the cleanups of the frame.
    let mut out: Option<(Place<'tcx>, DefId)> = None;
    for blk in &mut body.blocks {
        for s in &mut blk.stmts {
            let StmtKind::Await { dest, fut, .. } = &mut s.kind else {
                continue;
            };
            if !fut.as_local().is_some_and(|l| gone.contains(&l)) {
                continue;
            }
            if out.is_some() {
                return Err(shape("the select is awaited more than once"));
            }
            let ty::Adt(adt, _) = body.locals[dest.local.as_usize()].ty.kind() else {
                return Err(shape("the awaited result is not the output enum"));
            };
            if !dest.projection.is_empty()
                || !adt.did().is_local()
                || adt.variants().len() != branches.len() + 1
            {
                return Err(shape(
                    "the awaited result is not the output enum of this select",
                ));
            }
            *fut = Place::from(futs);
            out = Some((*dest, adt.did()));
        }
    }
    let Some((out, adt)) = out else {
        return Err(shape("the select is not awaited"));
    };
    if body.selects.insert(futs, adt).is_some() {
        return Err(shape("the tuple of futures is awaited by two selects"));
    }
    // A branch condition is the constant true: the macro passes none. The block that
    // switches a branch off is therefore never entered.
    for blk in &mut body.blocks {
        let Term::Switch {
            discr,
            values,
            targets,
        } = &blk.term
        else {
            continue;
        };
        let from_select = macros_of(cx, blk.term_span)
            .iter()
            .any(|m| m == "tokio::select");
        let Some(l) = discr
            .place()
            .and_then(|p| p.as_local())
            .filter(|_| from_select && values[..] == [0])
        else {
            continue;
        };
        let constant = blk.stmts.iter().rev().find_map(|s| match &s.kind {
            StmtKind::Assign(
                d,
                Rv::Mir(Rvalue::Use(Operand::Constant(c), _)) | Rv::Use(Operand::Constant(c)),
            ) if d.as_local() == Some(l) => Some(c.const_.try_to_bool()),
            _ => None,
        });
        match constant {
            Some(Some(true)) => blk.term = Term::Goto(targets[1]),
            Some(_) => {
                return cx.err(
                    blk.term_span,
                    "a select! branch with a condition is not recognised",
                );
            }
            None => {}
        }
    }
    // What is left of the expansion goes: the mask, the closure, the references, the
    // poll_fn value, and every drop or storage marker of them.
    gone.push(disabled);
    let tracked: BTreeSet<Local> = gone.into_iter().collect();
    let reach = crate::cfg::rpo(body);
    for &b in &reach {
        let mut keep = Vec::new();
        for mut s in std::mem::take(&mut body.blocks[b].stmts) {
            let mut mentions = matches!(&s.kind, StmtKind::StorageDead(l) if tracked.contains(l));
            crate::visit::stmt_places(tcx, &mut s, &mut |p, _| {
                mentions |= tracked.contains(&p.local)
            });
            if !mentions {
                keep.push(s);
            }
        }
        body.blocks[b].stmts = keep;
    }
    // A pattern that can fail would switch its branch off and keep polling the others. A
    // pattern shows as a test of the payload of the output.
    let mut outputs = vec![out.local];
    loop {
        let next = (0..body.locals.len()).map(Local::from_usize).find(|l| {
            !outputs.contains(l) && moved_from(body, *l).is_some_and(|src| outputs.contains(&src))
        });
        match next {
            Some(l) => outputs.push(l),
            None => break,
        }
    }
    for &b in &reach {
        let tested = match &body.blocks[b].term {
            Term::Match { place, .. } => Some(*place),
            Term::Switch { discr, .. } => discr.place(),
            _ => None,
        };
        if tested.is_some_and(|p| outputs.contains(&p.local) && !p.projection.is_empty()) {
            return cx.err(
                body.blocks[b].term_span,
                "a select! branch with a pattern that can fail is not recognised",
            );
        }
    }
    Ok(())
}
