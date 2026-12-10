//! Kept vector capacities (DESIGN.md 4.7, hard error 10).
//!
//! The value model of a vector holds no capacity: Vec::capacity draws one oracle answer
//! (Std/WriteBack.lean). Two reads of one vector would draw two answers that can differ where
//! Rust's are equal. So a vector gets one read, and a function that adopts a vector parameter
//! takes the answer of its caller's read as an extra argument instead of reading again:
//!
//! ```text
//!  Rust                                         Lean
//!  fn from(vec: Vec<u8>) -> Self {
//!      if vec.capacity() == 0 { .. }            let t2 <- alloc.vec.Vec.capacity vec     draw
//!      adopt_vec(vec)                           adopt_vec vec t2                     passed on
//!  }
//!  fn adopt_vec(vec: Vec<u8>) {                 def adopt_vec (vec : ..) (vec_cap : Usize)
//!      let mut vec = ManuallyDrop::new(vec);
//!      let cap = vec.capacity();                let cap : Usize := vec_cap            no draw
//!      .. vec.as_mut_ptr() ..                   Commonware.Raw.adoptVec vec_2_ cap
//!  }
//! ```
//!
//! Callee: the adopt pattern of raw.rs on a parameter that is moved whole into
//! ManuallyDrop::new and used for nothing else, in a function whose callers all name it
//! directly (no trait method, closure or coroutine). Caller: the vector is a local that is
//! assigned at most once and never mutably borrowed, its one capacity read dominates the
//! call, and its only other uses are moves into such calls and its drop. A call of such a
//! function without a read before it is hard error 10. Whether a read that stays a draw is
//! the last read of its vector is checked by exact.rs.

use crate::{cx::Cx, ir::*, raw_rows::path};
use rustc_hir::def_id::DefId;
use rustc_middle::{
    mir::{Local, Operand, Place, Rvalue},
    ty,
};
use std::collections::BTreeMap;

pub type Defs = BTreeMap<Local, Vec<(usize, usize)>>;

const ERR: &str = "Vec::capacity outside the adopt pattern";

/// True when every caller of the function names it directly, so it may take extra arguments.
pub fn plain_fn(cx: &Cx<'_, '_>, body: &Body<'_>) -> bool {
    let tcx = cx.tcx;
    let def = body.def_id;
    body.env.is_none()
        && body.resume.is_none()
        && !tcx.is_closure_like(def)
        && tcx.trait_of_assoc(def).is_none()
        && tcx.trait_impl_of_assoc(def).is_none()
        && !tcx.asyncness(def).is_async()
}

/// The local a moved operand comes from, through temporaries that only move it on, with the
/// statements that move it.
fn moved_from<'tcx>(
    body: &Body<'tcx>,
    defs: &Defs,
    op: &Operand<'tcx>,
) -> Option<(Local, Vec<(usize, usize)>)> {
    let Operand::Move(p) = op else { return None };
    let mut l = p.as_local()?;
    let mut moves = Vec::new();
    loop {
        let Some([(b, i)]) = defs.get(&l).map(Vec::as_slice) else {
            return Some((l, moves));
        };
        match &body.blocks[*b].stmts[*i].kind {
            StmtKind::Assign(
                _,
                Rv::Mir(Rvalue::Use(Operand::Move(q), _)) | Rv::Use(Operand::Move(q)),
            ) if q.as_local().is_some() => {
                moves.push((*b, *i));
                l = q.as_local()?;
            }
            _ => return Some((l, moves)),
        }
    }
}

/// The parameter moved whole into ManuallyDrop::new, when the function may keep its capacity:
/// a plain function, a parameter that is never assigned and that is only moved there.
pub fn kept_param<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    defs: &Defs,
    src: &Operand<'tcx>,
) -> Option<Local> {
    let (l, moves) = moved_from(body, defs, src)?;
    if l.as_usize() == 0
        || l.as_usize() > body.arg_count
        || defs.contains_key(&l)
        || !plain_fn(cx, body)
    {
        return None;
    }
    let first = moves.last().copied();
    (uses(cx, body, l).len() == 1 && first.is_none_or(|m| uses(cx, body, l) == [m])).then_some(l)
}

/// Every statement and terminator that reads a local, other than its drop.
fn uses<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>, l: Local) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for (b, blk) in body.blocks.iter().enumerate() {
        for (i, s) in blk.stmts.iter().enumerate() {
            if matches!(s.kind, StmtKind::Drop(_) | StmtKind::StorageDead(_)) {
                continue;
            }
            if crate::visit::stmt_reads(cx.tcx, &mut s.clone()).contains(&l) {
                out.push((b, i));
            }
        }
        if crate::visit::term_reads(cx.tcx, &mut blk.term.clone()).contains(&l) {
            out.push((b, usize::MAX));
        }
    }
    out
}

/// The functions with kept parameters that a statement names as a value, not as a callee.
fn named_as_value<'tcx>(cx: &Cx<'_, 'tcx>, s: &Stmt<'tcx>) -> Option<DefId> {
    let ops: Vec<&Operand<'tcx>> = match &s.kind {
        StmtKind::Call {
            func: Callee::Value(op),
            args,
            ..
        } => std::iter::once(op).chain(args).collect(),
        StmtKind::Call { args, .. } => args.iter().collect(),
        StmtKind::Assign(_, Rv::Mir(Rvalue::Use(op, _)) | Rv::Use(op)) => vec![op],
        _ => vec![],
    };
    ops.into_iter().find_map(|op| match op {
        Operand::Constant(c) => match c.const_.ty().kind() {
            ty::FnDef(d, _) if kept(cx, *d).is_some() => Some(*d),
            _ => None,
        },
        _ => None,
    })
}

/// The kept parameter list of a local function, extracting it first.
pub(crate) fn kept(cx: &Cx<'_, '_>, def: DefId) -> Option<Vec<usize>> {
    if !def.is_local() || !cx.tcx.def_kind(def).is_fn_like() || cx.tcx.is_closure_like(def) {
        return None;
    }
    // An opaque callee is declared, so its body is never translated.
    let extracted = matches!(cx.class(def), Ok(crate::cx::Class::Extract));
    if extracted && cx.tcx.hir_maybe_body_owned_by(def.expect_local()).is_some() {
        let _ = crate::extract::ensure(cx, def);
    }
    cx.kept_caps
        .borrow()
        .get(&def)
        .filter(|k| !k.is_empty())
        .cloned()
}

/// The vector local whose capacity a Vec::capacity call reads: its argument is a shared
/// reference to the whole local, made by the one statement that assigns it.
fn read_target<'tcx>(
    body: &Body<'tcx>,
    defs: &Defs,
    arg: &Operand<'tcx>,
) -> Option<(Local, (usize, usize))> {
    let r = arg.place()?.as_local()?;
    let [(b, i)] = defs.get(&r)?.as_slice() else {
        return None;
    };
    match &body.blocks[*b].stmts[*i].kind {
        StmtKind::Assign(_, Rv::Mir(Rvalue::Ref(_, k, p))) if !k.mutability().is_mut() => {
            Some((p.as_local()?, (*b, *i)))
        }
        _ => None,
    }
}

fn dominates(idom: &[usize], a: usize, mut b: usize) -> bool {
    loop {
        if a == b {
            return true;
        }
        if idom[b] == b {
            return false;
        }
        b = idom[b];
    }
}

/// The caller side: for each call of a function with kept parameters, the capacity read of
/// each such argument and the operand to append. Returns the appends.
pub fn callers<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    defs: &Defs,
) -> Res<Vec<(usize, usize, Operand<'tcx>)>> {
    // Every capacity read, by the vector it reads.
    let mut reads: BTreeMap<Local, Vec<(usize, usize, Local, (usize, usize))>> = BTreeMap::new();
    for (b, blk) in body.blocks.iter().enumerate() {
        for (i, s) in blk.stmts.iter().enumerate() {
            if let Some(d) = named_as_value(cx, s) {
                return cx.err(s.span, format!("{ERR}: {} takes the capacity of a vector from its caller, so it can only be called directly", path(cx, d)));
            }
            let StmtKind::Call {
                func: Callee::Fn(def, _),
                args,
                dest,
                ..
            } = &s.kind
            else {
                continue;
            };
            if path(cx, *def) != "alloc::vec::Vec::capacity" {
                continue;
            }
            if let (Some((v, at)), Some(c)) = (read_target(body, defs, &args[0]), dest.as_local()) {
                reads.entry(v).or_default().push((b, i, c, at));
            }
        }
    }
    let idom = crate::cfg::idoms(body);
    let mut appends = Vec::new();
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
            let Some(ks) = kept(cx, *def) else { continue };
            let callee = path(cx, *def);
            for k in ks {
                let span = s.span;
                let fail = |why: &str| {
                    cx.err::<()>(span, format!("{ERR}: the vector passed to {callee}, which takes its capacity from the caller, {why}"))
                };
                let Some((v, moves)) = args.get(k - 1).and_then(|a| moved_from(body, defs, a))
                else {
                    fail("is not moved whole")?;
                    continue;
                };
                let [(rb, ri, c, at)] = reads.get(&v).map(Vec::as_slice).unwrap_or_default() else {
                    fail("needs exactly one capacity read")?;
                    continue;
                };
                let before = if *rb == b {
                    *ri < i
                } else {
                    dominates(&idom, *rb, b)
                };
                if !before {
                    fail("needs its capacity read before the call on every path")?;
                }
                if defs.get(&v).is_some_and(|d| d.len() > 1)
                    || defs.get(c).is_some_and(|d| d.len() > 1)
                {
                    fail("or its capacity is assigned more than once")?;
                }
                // The vector is read only by the reference of its capacity read and by the
                // moves that bring it to this call.
                let first = moves.last().copied().unwrap_or((b, i));
                for (ub, ui) in uses(cx, body, v) {
                    let fine = (ub, ui) == *at || (ub, ui) == first;
                    if !fine {
                        let at_span = if ui == usize::MAX {
                            body.blocks[ub].term_span
                        } else {
                            body.blocks[ub].stmts[ui].span
                        };
                        return cx.err(at_span, format!("{ERR}: a vector whose capacity is passed to {callee} is used other than by that call"));
                    }
                }
                appends.push((b, i, Operand::Copy(Place::from(*c))));
            }
        }
    }
    Ok(appends)
}

/// Applies the appends of `callers` to the call statements.
pub fn apply<'tcx>(body: &mut Body<'tcx>, appends: Vec<(usize, usize, Operand<'tcx>)>) {
    for (b, i, op) in appends {
        if let StmtKind::Call { args, .. } = &mut body.blocks[b].stmts[i].kind {
            args.push(op);
        }
    }
}
