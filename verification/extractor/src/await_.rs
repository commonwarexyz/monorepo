//! Pass 3: the await rewrite (DESIGN.md sections 2 and 5).
//!
//! ```text
//!  H:  pin = Pin::new_unchecked(&mut fut)          H:  aw = Future.await fut
//!      cx  = get_context(resume)                       goto R
//!      p   = Future::poll(pin, cx)          =>
//!      match p { Ready -> R, Pending -> P }       R:  reads of (p as Ready).0 become aw
//!  P:  resume = yield (), goto H                  P:  unreachable
//! ```
//!
//! Invariant: between the loop head H and the poll there is only the plumbing that builds
//! the pin and the context, and the Pending arm does nothing but yield and jump back to H.
//! The loop then polls one fixed future until it is ready and has no other effect, which is
//! the meaning of Future.await. Every part of the shape is checked. A poll that does not
//! fit, a Yield that is still reachable afterwards, and a use of the resume argument are
//! errors.

use crate::{cx::Cx, ir::*, visit::Use};
use rustc_middle::{
    mir::{Local, Operand, Place, PlaceElem, Rvalue},
    ty,
};
use rustc_span::Span;
use std::collections::BTreeMap;

pub fn run<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    let tcx = cx.tcx;
    let poll_fn = tcx.lang_items().future_poll_fn();
    let is_poll = |s: &Stmt<'tcx>| matches!(&s.kind, StmtKind::Call { func: Callee::Fn(d, _), .. } if Some(*d) == poll_fn);
    // into_future on a future is the identity: the blanket impl is the only one a type that
    // implements Future can have.
    let into_future = tcx.lang_items().into_future_fn();
    for b in 0..body.blocks.len() {
        for i in 0..body.blocks[b].stmts.len() {
            let StmtKind::Call {
                dest,
                func: Callee::Fn(d, _),
                args,
                ..
            } = &body.blocks[b].stmts[i].kind
            else {
                continue;
            };
            if Some(*d) == into_future && is_future(cx, body, body.operand_ty(tcx, &args[0])) {
                body.blocks[b].stmts[i].kind = StmtKind::Assign(*dest, Rv::Use(args[0].clone()));
            }
        }
    }
    // Outside a coroutine a poll is one poll step of the pinned future (poll.rs), not an await.
    if body.resume.is_none() {
        return Ok(());
    }
    loop {
        let reach = crate::cfg::rpo(body);
        let site = reach
            .iter()
            .copied()
            .find(|b| body.blocks[*b].stmts.last().is_some_and(is_poll));
        let Some(bp) = site else { break };
        rewrite_one(cx, body, bp)?;
    }
    for b in crate::cfg::rpo(body) {
        let blk = &mut body.blocks[b];
        if let Term::Yield { .. } = blk.term {
            return cx.err(blk.term_span, "reachable Yield outside an await");
        }
        if let Some(s) = blk.stmts.iter().find(|s| is_poll(s)) {
            return cx.err(s.span, "Future::poll outside an await");
        }
        let Some(resume) = body.resume else { continue };
        for s in &mut blk.stmts {
            if crate::visit::stmt_reads(tcx, s).contains(&resume) {
                return cx.err(s.span, "the resume argument is used outside an await");
            }
        }
    }
    Ok(())
}

/// True when rustc proves that ty implements Future. Such a type cannot have an IntoFuture
/// impl of its own, so into_future on it is the blanket identity.
pub fn is_future<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>, ty: ty::Ty<'tcx>) -> bool {
    let tcx = cx.tcx;
    if cx.future_output(ty).is_some() {
        return true;
    }
    let Some(future) = tcx.lang_items().future_trait() else {
        return false;
    };
    let tenv = ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(body.def_id));
    let tr = ty::TraitRef::new(tcx, future, [ty]);
    match tcx.try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(tr)) {
        Ok(tr) => tcx
            .codegen_select_candidate(tenv.as_query_input(tr))
            .is_ok(),
        Err(_) => false,
    }
}

/// A statement with no effect in the model: a unit assignment, a drop or a storage marker.
fn trivial(s: &Stmt<'_>) -> bool {
    match &s.kind {
        StmtKind::Drop(_) | StmtKind::StorageDead(_) => true,
        StmtKind::Assign(p, Rv::Mir(Rvalue::Use(Operand::Constant(c), _))) => {
            p.projection.is_empty() && c.const_.ty().is_unit()
        }
        StmtKind::Assign(p, Rv::Mir(Rvalue::Aggregate(_, ops))) => {
            p.projection.is_empty() && ops.is_empty()
        }
        _ => false,
    }
}

/// The plumbing between the loop head and the poll. Returns the place of the future.
fn future_place<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    chain: &[usize],
    pin: Local,
    span: Span,
) -> Res<Place<'tcx>> {
    let tcx = cx.tcx;
    let (new_unchecked, get_context) = (
        tcx.lang_items().new_unchecked_fn(),
        tcx.lang_items().get_context_fn(),
    );
    let mut refs: BTreeMap<Local, Place<'tcx>> = BTreeMap::new();
    let mut pins: BTreeMap<Local, Local> = BTreeMap::new();
    let last = *chain.last().expect("chain");
    for &b in chain {
        let stmts = &body.blocks[b].stmts;
        let n = if b == last {
            stmts.len() - 1
        } else {
            stmts.len()
        };
        for s in &stmts[..n] {
            let ok = match &s.kind {
                StmtKind::StorageDead(_) => true,
                StmtKind::Assign(
                    d,
                    Rv::Mir(Rvalue::Ref(_, _, src) | Rvalue::Reborrow(_, _, src)),
                ) => d.as_local().map(|l| refs.insert(l, *src)).is_some(),
                StmtKind::Assign(
                    d,
                    Rv::Mir(Rvalue::Use(Operand::Copy(src) | Operand::Move(src), _)),
                ) => d.projection.is_empty() && src.as_local() == body.resume,
                StmtKind::Call {
                    dest,
                    func: Callee::Fn(def, _),
                    args,
                    ..
                } if Some(*def) == new_unchecked => {
                    match (dest.as_local(), args[0].place().and_then(|p| p.as_local())) {
                        (Some(d), Some(a)) => pins.insert(d, a).is_none(),
                        _ => false,
                    }
                }
                StmtKind::Call {
                    func: Callee::Fn(def, _),
                    ..
                } => Some(*def) == get_context,
                _ => false,
            };
            if !ok {
                return cx.err(
                    s.span,
                    "a statement inside the poll loop is not await plumbing",
                );
            }
        }
    }
    // pin = Pin::new_unchecked(a), a = &mut *b, b = &mut fut.
    let bad = || {
        cx.err::<Place<'tcx>>(span, "the pinned future of the poll cannot be traced")
            .unwrap_err()
    };
    let a = pins.get(&pin).ok_or_else(bad)?;
    let mut place = *refs.get(a).ok_or_else(bad)?;
    if let [PlaceElem::Deref] = place.projection.as_slice() {
        place = *refs.get(&place.local).ok_or_else(bad)?;
    }
    if refs.contains_key(&place.local) || pins.contains_key(&place.local) {
        return Err(bad());
    }
    Ok(place)
}

fn rewrite_one<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>, bp: usize) -> Res<()> {
    let tcx = cx.tcx;
    let Some(Stmt {
        kind: StmtKind::Call { dest, args, .. },
        span,
    }) = body.blocks[bp].stmts.last()
    else {
        unreachable!()
    };
    let (span, dest) = (*span, *dest);
    let shape = |why: &str| {
        cx.err::<()>(span, format!("Future::poll outside the await shape: {why}"))
            .unwrap_err()
    };
    if body.resume.is_none() {
        return Err(shape("the body is not a coroutine"));
    }
    let p = dest
        .as_local()
        .ok_or_else(|| shape("the poll result is not a local"))?;
    let pin = args[0]
        .place()
        .and_then(|a| a.as_local())
        .ok_or_else(|| shape("the pinned future is not a local"))?;
    let ty::Adt(poll, poll_args) = body.locals[p.as_usize()].ty.kind() else {
        return Err(shape("the result is not a Poll"));
    };
    // The branch on the poll result: Ready continues, Pending yields. The call returns into
    // its own block, which holds nothing but the branch.
    let preds = crate::cfg::preds(body);
    let branch = match body.blocks[bp].term {
        Term::Goto(t) if preds[t].len() == 1 && body.blocks[t].stmts.iter().all(trivial) => t,
        _ => bp,
    };
    let Term::Match {
        place,
        arms,
        otherwise: None,
    } = &body.blocks[branch].term
    else {
        return Err(shape("the poll result is not matched at once"));
    };
    let target = |name: &str| {
        arms.iter()
            .find(|(v, _)| {
                poll.variant(rustc_abi::VariantIdx::from_u32(*v))
                    .name
                    .as_str()
                    == name
            })
            .map(|a| a.1)
    };
    let (Some(ready), Some(pending), true) = (
        target("Ready"),
        target("Pending"),
        place.as_local() == Some(p),
    ) else {
        return Err(shape("the match does not branch on Ready and Pending"));
    };
    // Walk up to the loop head through blocks that only fall through.
    let mut chain = vec![bp];
    let mut head = bp;
    while let [q] = preds[head][..] {
        if !matches!(body.blocks[q].term, Term::Goto(_)) {
            break;
        }
        head = q;
        chain.push(q);
    }
    chain.reverse();
    let fut = future_place(cx, body, &chain, pin, span)?;
    // The Pending arm: trivial statements up to the Yield, then back to the head.
    let mut cur = pending;
    let (resume_block, resume_arg, path) = loop {
        let blk = &body.blocks[cur];
        if preds[cur].len() != 1 || !blk.stmts.iter().all(trivial) {
            return Err(shape("the Pending arm does more than yield"));
        }
        match &blk.term {
            Term::Goto(t) => cur = *t,
            Term::Yield {
                resume,
                resume_arg,
                path,
                ..
            } => break (*resume, *resume_arg, path.clone()),
            _ => return Err(shape("the Pending arm does not reach a Yield")),
        }
    };
    let mut cur = resume_block;
    loop {
        let blk = &body.blocks[cur];
        let stores_resume = |s: &Stmt<'tcx>| {
            matches!(&s.kind, StmtKind::Assign(d, Rv::Mir(Rvalue::Use(Operand::Move(src), _)))
                if d.as_local() == body.resume && *src == resume_arg)
        };
        if preds[cur].len() != 1 || !blk.stmts.iter().all(|s| trivial(s) || stores_resume(s)) {
            return Err(shape(
                "the resume path does more than store the resume argument",
            ));
        }
        match blk.term {
            Term::Goto(t) if t == head => break,
            Term::Goto(t) => cur = t,
            _ => return Err(shape("the resume path does not return to the loop head")),
        }
    }
    // Rewrite. The chain keeps only the await, and Ready payload reads go to its result.
    let aw = body.fresh(poll_args.type_at(0));
    for &b in &chain {
        body.blocks[b].stmts.clear();
    }
    body.blocks[bp].stmts.push(Stmt {
        kind: StmtKind::Await {
            dest: Place::from(aw),
            fut,
            outs: vec![],
            path,
            drops: vec![],
            views: vec![],
        },
        span,
    });
    body.blocks[bp].term = Term::Goto(ready);
    let mut bad = false;
    let mut redirect = |place: &mut Place<'tcx>, usage: Use| {
        if place.local != p || usage == Use::Drop {
            return;
        }
        match place.projection.as_slice() {
            [PlaceElem::Downcast(..), PlaceElem::Field(f, _), rest @ ..]
                if f.as_usize() == 0 && usage == Use::Read =>
            {
                *place = Place {
                    local: aw,
                    projection: tcx.mk_place_elems(rest),
                };
            }
            _ => bad = true,
        }
    };
    // Only what is still reachable counts: the old branch and the Pending arm are gone.
    for b in crate::cfg::rpo(body) {
        let blk = &mut body.blocks[b];
        for s in &mut blk.stmts {
            crate::visit::stmt_places(tcx, s, &mut redirect);
        }
        crate::visit::term_places(tcx, &mut blk.term, &mut redirect);
    }
    if bad {
        return Err(shape("the poll result is used beyond its Ready payload"));
    }
    Ok(())
}
