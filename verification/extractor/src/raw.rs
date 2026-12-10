//! Pass: raw memory (DESIGN.md section 4.7). Runs after lowering in a crate whose section of
//! targets.toml has memory = ["raw", ..].
//!
//! Invariant after this pass: every raw pointer operation left in the body is a call of a
//! row of raw_rows.rs, which the emitter renders, or a statement this pass wrote (Rv::Row,
//! Rv::RefProj). Any other operation on raw memory is a hard error here, with its location.
//!
//! ```text
//!  Rust                                       after this pass            Lean
//!  p as *const U, p.cast(), cast_mut()        Use p                      p
//!  p as usize                                 Row addrOf                 Commonware.Raw.addrOf p
//!  &*p                                        Row ofPtr, dest tagged R   Commonware.Raw.Ref.ofPtr (R := R) tag p
//!  &(*r).f, &((*r) as V).k                    RefProj                    r.field (fun v => v.f), r.variant ..
//!  (*r).f read, *r matched, r passed to call  kept, the emitter reads    (<- Commonware.Raw.Ref.get r).f
//!  copy_nonoverlapping(s.as_ptr(), p, n)      Row copyFromValue          Commonware.Raw.copyFromValue s p n
//!  copy_nonoverlapping(p, d.as_mut_ptr(), n)  *d = Row copyToValue       Commonware.Raw.copyToValue p d n
//!  md = ManuallyDrop::new(v), md.capacity(),
//!    md.as_mut_ptr()                          Row adoptVec               Commonware.Raw.adoptVec v cap
//! ```
//!
//! A local is tagged with root R when it holds references made from a raw pointer to an R.
//! Every reference at the top of its type (not behind another reference) is then a
//! Commonware.Raw.Ref R T, a pointer with a projection that reads nothing. Each use reads
//! the value behind it with Ref.get, which is undefined behaviour unless the R is still live
//! (Core/RawUninit.lean). A local that one path fills with such a reference and another with
//! an ordinary one is a hard error.

use crate::{
    cx::Cx,
    ir::*,
    raw_rows::{Row, path, pointee, row},
};
use rustc_hir::def_id::DefId;
use rustc_middle::{
    mir::{CastKind, Local, Operand, Place, PlaceElem, Rvalue},
    ty::{self, Ty},
};
use rustc_span::Span;
use std::collections::BTreeMap;

pub fn run<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    crate::dump::maybe(cx, body, "before raw");
    // Hard error 16 at every shared owner a local holds, wherever the translation erases it.
    for info in &body.locals {
        for t in info.ty.walk().filter_map(|a| a.as_type()) {
            crate::raw_rows::shared_owner(cx, t, body.span)?;
        }
    }
    sites(cx, body)?;
    crate::views::run(cx, body)?;
    let roots = tags(cx, body)?;
    rewrite(cx, body, &roots)?;
    for (l, r) in &roots {
        let ty = body.locals[l.as_usize()].ty;
        body.locals[l.as_usize()].lean_ty = Some(tagged_ty(cx, ty, *r, body.span)?);
    }
    if let Some(r) = roots.get(&Local::from_usize(0)) {
        cx.raw_returns.borrow_mut().insert(body.def_id, *r);
    }
    body.raw_roots = roots;
    Ok(())
}

/// Where each local is assigned, as (block, statement).
pub(crate) fn defs(body: &Body<'_>) -> BTreeMap<Local, Vec<(usize, usize)>> {
    let mut out: BTreeMap<Local, Vec<(usize, usize)>> = BTreeMap::new();
    for (b, blk) in body.blocks.iter().enumerate() {
        for (i, s) in blk.stmts.iter().enumerate() {
            for l in crate::visit::stmt_defs(s) {
                out.entry(l).or_default().push((b, i));
            }
        }
    }
    out
}

/// How many statements and terminators read each local.
fn reads<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> BTreeMap<Local, usize> {
    let mut out: BTreeMap<Local, usize> = BTreeMap::new();
    for blk in &mut body.blocks {
        for s in &mut blk.stmts {
            for l in crate::visit::stmt_reads(cx.tcx, s) {
                *out.entry(l).or_default() += 1;
            }
        }
        for l in crate::visit::term_reads(cx.tcx, &mut blk.term) {
            *out.entry(l).or_default() += 1;
        }
    }
    out
}

/// The single call that assigns a local, with its callee path and arguments.
fn def_call<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    defs: &BTreeMap<Local, Vec<(usize, usize)>>,
    l: Local,
) -> Option<(usize, usize, String, Vec<Operand<'tcx>>)> {
    let [(b, i)] = defs.get(&l)?.as_slice() else {
        return None;
    };
    match &body.blocks[*b].stmts[*i].kind {
        StmtKind::Call {
            func: Callee::Fn(def, _),
            args,
            dest,
            ..
        } if dest.as_local() == Some(l) => Some((*b, *i, path(cx, *def), args.clone())),
        _ => None,
    }
}

/// The single statement that assigns a local, when it is a copy, a move or a shared
/// reborrow of another whole local.
pub(crate) fn def_alias(
    body: &Body<'_>,
    defs: &BTreeMap<Local, Vec<(usize, usize)>>,
    l: Local,
) -> Option<Local> {
    let [(b, i)] = defs.get(&l)?.as_slice() else {
        return None;
    };
    match &body.blocks[*b].stmts[*i].kind {
        StmtKind::Assign(
            _,
            Rv::Mir(Rvalue::Use(Operand::Copy(p) | Operand::Move(p), _))
            | Rv::Use(Operand::Copy(p) | Operand::Move(p)),
        ) => p.as_local(),
        StmtKind::Assign(_, Rv::Mir(Rvalue::Ref(_, _, p) | Rvalue::Reborrow(_, _, p)))
            if p.projection.as_slice() == [PlaceElem::Deref] =>
        {
            Some(p.local)
        }
        _ => None,
    }
}

pub(crate) fn op_local(op: &Operand<'_>) -> Option<Local> {
    op.place().and_then(|p| p.as_local())
}

/// The rows that need the statements around their call: the copy patterns of
/// copy_nonoverlapping (rule 8), the adopt pattern of a vector in ManuallyDrop (3.10), the
/// as_ptr of a 'static slice, and the Box::new behind Box::into_raw.
fn sites<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    let tcx = cx.tcx;
    let defs = defs(body);
    let reads = reads(cx, body);
    // Statements to delete once the rewrite is done, and the rewrites themselves.
    let mut delete: Vec<(usize, usize)> = Vec::new();
    let mut set: Vec<(usize, usize, StmtKind<'tcx>)> = Vec::new();
    let mut consumed: Vec<(usize, usize)> = Vec::new();
    // Capacity reads passed on to a function that adopts the vector (raw_cap.rs), and the
    // adopt patterns whose vector is a parameter that keeps the caller's read.
    let appends = crate::raw_cap::callers(cx, body, &defs)?;
    let mut keeps: Vec<(Local, Vec<(usize, usize)>, Local)> = Vec::new();
    for b in 0..body.blocks.len() {
        for i in 0..body.blocks[b].stmts.len() {
            let s = &body.blocks[b].stmts[i];
            let span = s.span;
            let StmtKind::Call {
                dest,
                func: Callee::Fn(def, gargs),
                args,
                ..
            } = &s.kind
            else {
                continue;
            };
            let p = path(cx, *def);
            match p.as_str() {
                "core::ptr::copy_nonoverlapping" => {
                    let is_u8 = gargs
                        .types()
                        .next()
                        .is_some_and(|t| matches!(t.kind(), ty::Uint(ty::UintTy::U8)));
                    if !is_u8 {
                        return cx.err(span, "typed raw read or write: copy_nonoverlapping of a pointee that is not u8 has no row");
                    }
                    let from_slice = |op: &Operand<'tcx>,
                                      method: &str|
                     -> Option<(usize, usize, Operand<'tcx>)> {
                        let l = op_local(op)?;
                        let (cb, ci, cp, cargs) = def_call(cx, body, &defs, l)?;
                        (cp == method && reads.get(&l) == Some(&1))
                            .then(|| (cb, ci, cargs[0].clone()))
                    };
                    if let Some((cb, ci, src)) = from_slice(&args[0], "core::slice::Slice::as_ptr")
                    {
                        // copyFromValue: the slice value is the source.
                        set.push((
                            b,
                            i,
                            StmtKind::Assign(
                                *dest,
                                Rv::Row(
                                    "Commonware.Raw.copyFromValue {0} {1} {2n}".into(),
                                    vec![src, args[1].clone(), args[2].clone()],
                                ),
                            ),
                        ));
                        delete.push((cb, ci));
                        consumed.push((cb, ci));
                    } else if let Some((cb, ci, dst)) =
                        from_slice(&args[1], "core::slice::Slice::as_mut_ptr")
                    {
                        // copyToValue: the new value of the slice goes through its &mut.
                        // The write goes through the reference the reborrow was made from,
                        // which is still live where the copy runs.
                        let Some(mut d) = op_local(&dst) else {
                            return cx.err(span, "copy into a slice that is not a local");
                        };
                        while let Some(next) = def_alias(body, &defs, d) {
                            d = next;
                        }
                        let target = Place::from(d).project_deeper(&[PlaceElem::Deref], tcx);
                        let rv = Rv::Row(
                            "Commonware.Raw.copyToValue {0} {1} {2n}".into(),
                            vec![args[0].clone(), Operand::Copy(target), args[2].clone()],
                        );
                        set.push((b, i, StmtKind::Assign(target, rv)));
                        delete.push((cb, ci));
                        consumed.push((cb, ci));
                    } else {
                        return cx.err(span, "copy between two raw regions: copy_nonoverlapping needs a slice value on one side (src.as_ptr() or dst.as_mut_ptr() used once)");
                    }
                }
                "alloc::boxed::Box_Global::into_raw" => {
                    let made = op_local(&args[0])
                        .and_then(|l| def_call(cx, body, &defs, l))
                        .is_some_and(|(_, _, cp, _)| cp == "alloc::boxed::Box_Global::new");
                    if !made {
                        return cx.err(span, "Box::into_raw of a box that is not made by Box::new just before has no row");
                    }
                    let t = gargs.type_at(0);
                    crate::cells::require(cx, t, span)?;
                }
                // UninitSlice::new(&mut []) of an empty temporary: an empty region. Its end
                // would write the slice back, but nothing reads the temporary again. Any
                // other slice is lent to the region until its borrow ends (views.rs).
                "bytes::buf::uninit_slice::UninitSlice::new" => {
                    let Some(chain) = empty_temporary(body, &defs, &reads, &args[0]) else {
                        continue;
                    };
                    set.push((
                        b,
                        i,
                        StmtKind::Assign(
                            *dest,
                            Rv::Row(
                                "(fun r => r.1) <$> Commonware.Raw.UninitSlice.ofMutSlice #[]"
                                    .into(),
                                vec![],
                            ),
                        ),
                    ));
                    delete.extend(chain);
                }
                // A vector in ManuallyDrop is adopted. Any other value in ManuallyDrop is only
                // read through Deref (me.ptr), which the row of Deref::deref gives.
                "core::mem::manually_drop::ManuallyDrop::new" if matches!(gargs.type_at(0).kind(), ty::Adt(adt, _) if path(cx, adt.did()) == "alloc::vec::Vec") =>
                {
                    let Some(md) = dest.as_local() else { continue };
                    let kept = crate::raw_cap::kept_param(cx, body, &defs, &args[0]);
                    if let Some((chain, cap)) =
                        adopt(cx, body, &defs, md, span, &mut set, &mut delete)?
                    {
                        if let Some(p) = kept {
                            keeps.push((p, chain, cap));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // Every other pointer of a vector or slice value is rejected here. A capacity read that
    // stays a draw is judged by exact.rs.
    for b in 0..body.blocks.len() {
        for i in 0..body.blocks[b].stmts.len() {
            let s = &body.blocks[b].stmts[i];
            let StmtKind::Call {
                func: Callee::Fn(def, _),
                args,
                ..
            } = &s.kind
            else {
                continue;
            };
            let p = path(cx, *def);
            let span = s.span;
            if consumed.contains(&(b, i))
                || delete.contains(&(b, i))
                || set.iter().any(|(sb, si, _)| (*sb, *si) == (b, i))
            {
                continue;
            }
            match p.as_str() {
                "core::slice::Slice::as_ptr" => {
                    if let Some((chain, inner)) = bytes_deref(cx, body, &defs, &reads, &args[0]) {
                        let Some(dest) = (match &s.kind { StmtKind::Call { dest, .. } => Some(*dest), _ => None }) else { continue };
                        set.push((b, i, StmtKind::Assign(dest, Rv::Row("pure (Commonware.RawBytes.Bytes.asPtr {0})".into(), vec![inner]))));
                        delete.extend(chain);
                    } else if static_slice(cx, body, &defs, &args[0]) {
                        let Some(dest) = (match &s.kind { StmtKind::Call { dest, .. } => Some(*dest), _ => None }) else { continue };
                        set.push((b, i, StmtKind::Assign(dest, Rv::Row("Commonware.Raw.staticSlice {0}".into(), vec![args[0].clone()]))));
                    } else {
                        return cx.err(span, "as_ptr of a slice value: the model gives a slice value no address (allowed: a &'static [u8] of the signature, the deref of a Bytes, or the source of one copy_nonoverlapping)");
                    }
                }
                "core::slice::Slice::as_mut_ptr" => return cx.err(span, "as_mut_ptr of a slice value: the model gives a slice value no address (allowed: the destination of one copy_nonoverlapping)"),
                "alloc::vec::Vec::as_mut_ptr" | "alloc::vec::Vec::as_ptr" => return cx.err(span, "as_mut_ptr of a vector outside the adopt pattern (ManuallyDrop::new, one capacity read, as_mut_ptr)"),
                "core::ops::deref::DerefMut::deref_mut" if crate::raw_rows::is_manually_drop(cx, match &s.kind { StmtKind::Call { func: Callee::Fn(_, g), .. } => g.types().next(), _ => None }) => {
                    return cx.err(span, "a mutable borrow of a ManuallyDrop value outside the adopt pattern has no row");
                }
                _ => {}
            }
        }
    }
    // A kept parameter: its capacity read becomes the extra parameter that holds the caller's.
    for (p, chain, cap) in keeps {
        let k = body.fresh(tcx.types.usize);
        let name = body.locals[p.as_usize()]
            .name
            .clone()
            .unwrap_or_else(|| "vec".into());
        body.locals[k.as_usize()].name = Some(format!("{name}_cap"));
        body.kept_caps.push((p, k));
        let (cb, ci) = *chain.last().expect("the chain ends at the capacity call");
        set.push((
            cb,
            ci,
            StmtKind::Assign(Place::from(cap), Rv::Use(Operand::Copy(Place::from(k)))),
        ));
        delete.extend(chain[..chain.len() - 1].iter().copied());
    }
    for (b, i, kind) in set {
        body.blocks[b].stmts[i].kind = kind;
    }
    crate::raw_cap::apply(body, appends);
    cx.kept_caps.borrow_mut().insert(
        body.def_id,
        body.kept_caps.iter().map(|(p, _)| p.as_usize()).collect(),
    );
    delete.sort();
    for (b, i) in delete.into_iter().rev() {
        body.blocks[b].stmts.remove(i);
    }
    Ok(())
}

/// The statements that make a mutable slice of an empty array temporary, when the operand is
/// one: t = []; r = &mut t; reborrows; the unsizing cast. Each is read once.
fn empty_temporary<'tcx>(
    body: &Body<'tcx>,
    defs: &BTreeMap<Local, Vec<(usize, usize)>>,
    reads: &BTreeMap<Local, usize>,
    op: &Operand<'tcx>,
) -> Option<Vec<(usize, usize)>> {
    let mut l = op_local(op)?;
    let mut chain = Vec::new();
    for _ in 0..8 {
        if reads.get(&l) != Some(&1) {
            return None;
        }
        let [(b, i)] = defs.get(&l)?.as_slice() else {
            return None;
        };
        let StmtKind::Assign(_, Rv::Mir(rv)) = &body.blocks[*b].stmts[*i].kind else {
            return None;
        };
        chain.push((*b, *i));
        l = match rv {
            Rvalue::Cast(CastKind::PointerCoercion(..), o, _) => op_local(o)?,
            Rvalue::Ref(_, _, p) if p.projection.is_empty() => p.local,
            Rvalue::Ref(_, _, p) | Rvalue::Reborrow(_, _, p)
                if p.projection.as_slice() == [PlaceElem::Deref] =>
            {
                p.local
            }
            Rvalue::Aggregate(k, ops)
                if matches!(**k, rustc_middle::mir::AggregateKind::Array(_)) && ops.is_empty() =>
            {
                chain.pop();
                return Some(chain);
            }
            _ => return None,
        };
    }
    None
}

/// The deref of a Bytes whose slice only feeds this as_ptr: the statements from the deref
/// to the operand (deleted with it, so the slice is never read) and the Bytes operand.
fn bytes_deref<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    defs: &BTreeMap<Local, Vec<(usize, usize)>>,
    reads: &BTreeMap<Local, usize>,
    op: &Operand<'tcx>,
) -> Option<(Vec<(usize, usize)>, Operand<'tcx>)> {
    if !cx.cfg.raw_bytes() {
        return None;
    }
    let mut l = op_local(op)?;
    let mut chain = Vec::new();
    loop {
        if reads.get(&l) != Some(&1) {
            return None;
        }
        if let Some((b, i, p, args)) = def_call(cx, body, defs, l) {
            let bytes = matches!(crate::types::peel(body.operand_ty(cx.tcx, &args[0])).kind(), ty::Adt(adt, _) if path(cx, adt.did()) == "bytes::bytes::Bytes");
            if p != "core::ops::deref::Deref::deref" || !bytes {
                return None;
            }
            chain.push((b, i));
            return Some((chain, args[0].clone()));
        }
        let next = def_alias(body, defs, l)?;
        chain.push(defs.get(&l)?[0]);
        l = next;
    }
}

/// True when the operand is a &'static [u8] parameter of the signature, or a copy or a
/// reborrow of one.
fn static_slice<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    defs: &BTreeMap<Local, Vec<(usize, usize)>>,
    op: &Operand<'tcx>,
) -> bool {
    let Some(mut l) = op_local(op) else {
        return false;
    };
    for _ in 0..4 {
        let i = l.as_usize();
        if i >= 1 && i <= body.arg_count {
            let sig = cx.tcx.fn_sig(body.def_id).skip_binder().skip_binder();
            let Some(t) = sig.inputs().get(i - 1) else {
                return false;
            };
            return matches!(t.kind(), ty::Ref(r, inner, m) if r.is_static() && !m.is_mut()
                && matches!(inner.kind(), ty::Slice(e) if matches!(e.kind(), ty::Uint(ty::UintTy::U8))));
        }
        match def_alias(body, defs, l) {
            Some(next) => l = next,
            None => return false,
        }
    }
    false
}

/// The adopt pattern of 3.10 for the ManuallyDrop local md made at (b, i):
///
/// ```text
///  md = ManuallyDrop::new(v)
///  t = &md; r = Deref::deref(t); Vec::len(r)                any number
///  t = &md; r = Deref::deref(t); cap = Vec::capacity(r)     exactly one
///  t = &mut md; m = DerefMut::deref_mut(t); p = Vec::as_mut_ptr(m)
///                                    ->  p = Commonware.Raw.adoptVec md cap
/// ```
/// Returns the statements of the capacity read, ending with the call, and the local it
/// assigns, when the pattern matched.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn adopt<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    defs: &BTreeMap<Local, Vec<(usize, usize)>>,
    md: Local,
    span: Span,
    set: &mut Vec<(usize, usize, StmtKind<'tcx>)>,
    delete: &mut Vec<(usize, usize)>,
) -> Res<Option<(Vec<(usize, usize)>, Local)>> {
    // Each use of md: a shared or mutable reference to it, the deref call on it, reborrows,
    // then the one call that takes the result. reborrows lists the statements to delete with
    // the deref of the adopt row.
    let mut caps = Vec::new();
    let mut ptrs = Vec::new();
    let users = |l: Local| -> Vec<(usize, usize, String, Local)> {
        let mut out = Vec::new();
        for (b2, blk2) in body.blocks.iter().enumerate() {
            for (i2, s2) in blk2.stmts.iter().enumerate() {
                match &s2.kind {
                    StmtKind::Call {
                        func: Callee::Fn(d, _),
                        args,
                        dest,
                        ..
                    } if args.iter().any(|a| op_local(a) == Some(l)) => {
                        out.push((b2, i2, path(cx, *d), dest.local));
                    }
                    StmtKind::Assign(
                        d,
                        Rv::Mir(Rvalue::Ref(_, _, p) | Rvalue::Reborrow(_, _, p)),
                    ) if p.local == l => {
                        let whole = p.projection.as_slice() == [PlaceElem::Deref];
                        out.push((
                            b2,
                            i2,
                            if whole {
                                "reborrow".into()
                            } else {
                                "part".into()
                            },
                            d.local,
                        ));
                    }
                    StmtKind::Assign(d, rv)
                        if crate::visit::stmt_reads(cx.tcx, &mut s2.clone()).contains(&l) =>
                    {
                        let _ = rv;
                        out.push((b2, i2, "read".into(), d.local));
                    }
                    _ => {}
                }
            }
        }
        out
    };
    let misuse = |span: Span| {
        cx.err::<Option<(Vec<(usize, usize)>, Local)>>(
            span,
            "a vector in ManuallyDrop is used other than by len, capacity and as_mut_ptr",
        )
    };
    for (b, blk) in body.blocks.iter().enumerate() {
        for (i, s) in blk.stmts.iter().enumerate() {
            let reads_md = match &s.kind {
                StmtKind::Assign(_, Rv::Mir(Rvalue::Ref(_, _, p))) if p.as_local() == Some(md) => {
                    false
                }
                StmtKind::StorageDead(_) | StmtKind::Drop(_) => false,
                _ => crate::visit::stmt_reads(cx.tcx, &mut s.clone()).contains(&md),
            };
            if reads_md {
                return misuse(s.span);
            }
            let StmtKind::Assign(t, Rv::Mir(Rvalue::Ref(_, kind, p))) = &s.kind else {
                continue;
            };
            if p.as_local() != Some(md) {
                continue;
            }
            let Some(t) = t.as_local() else {
                return misuse(s.span);
            };
            let first = users(t);
            let [(db, di, dp, r)] = first.as_slice() else {
                return misuse(s.span);
            };
            // Follow reborrows of the deref result to the call that takes it.
            let mut chain = vec![(b, i), (*db, *di)];
            let mut r = *r;
            let (ub, ui, up, out) = loop {
                let next = users(r);
                let [(nb, ni, np, nd)] = next.as_slice() else {
                    return misuse(s.span);
                };
                if np == "reborrow" {
                    chain.push((*nb, *ni));
                    r = *nd;
                    continue;
                }
                break (*nb, *ni, np.clone(), *nd);
            };
            match (kind.mutability().is_mut(), dp.as_str(), up.as_str()) {
                (false, "core::ops::deref::Deref::deref", "alloc::vec::Vec::len") => {}
                (false, "core::ops::deref::Deref::deref", "alloc::vec::Vec::capacity") => {
                    let mut chain = chain.clone();
                    chain.push((ub, ui));
                    caps.push((ub, ui, out, chain));
                }
                (true, "core::ops::deref::DerefMut::deref_mut", "alloc::vec::Vec::as_mut_ptr") => {
                    ptrs.push((chain, ub, ui, out))
                }
                _ => return misuse(s.span),
            }
        }
    }
    let _ = defs;
    match (caps.as_slice(), ptrs.as_slice()) {
        ([(_, _, cap, cap_chain)], [(chain, ub, ui, p)]) => {
            let rv = Rv::Row("Commonware.Raw.adoptVec {0} {1n}".into(), vec![Operand::Copy(Place::from(md)), Operand::Copy(Place::from(*cap))]);
            set.push((*ub, *ui, StmtKind::Assign(Place::from(*p), rv)));
            delete.extend(chain.iter().copied());
            Ok(Some((cap_chain.clone(), *cap)))
        }
        ([], []) => Ok(None),
        _ => cx.err(span, "Vec::capacity outside the adopt pattern: a vector in ManuallyDrop needs exactly one capacity read and one as_mut_ptr"),
    }
}

/// True when the type holds a reference that is not behind another one.
fn has_ref(ty: Ty<'_>) -> bool {
    match ty.kind() {
        ty::Ref(..) => true,
        ty::Tuple(ts) => ts.iter().any(has_ref),
        ty::Adt(_, args) => args.types().any(has_ref),
        ty::Array(t, _) | ty::Slice(t) => has_ref(*t),
        _ => false,
    }
}

/// The local and projection prefix of the first Deref in a place, with the type it derefs.
fn first_deref<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    p: Place<'tcx>,
) -> Option<(usize, Ty<'tcx>)> {
    let mut pty = rustc_middle::mir::PlaceTy::from_ty(body.locals[p.local.as_usize()].ty);
    for (k, e) in p.projection.iter().enumerate() {
        if e == PlaceElem::Deref {
            return Some((k, pty.ty));
        }
        pty = pty.projection_ty(cx.tcx, e);
    }
    None
}

/// Locals that hold references made from raw pointers, with the type the pointer points to.
fn tags<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<BTreeMap<Local, Ty<'tcx>>> {
    let mut roots: BTreeMap<Local, Ty<'tcx>> = BTreeMap::new();
    let mut plain: BTreeMap<Local, Span> = BTreeMap::new();
    for l in 1..=body.arg_count {
        plain.insert(Local::from_usize(l), body.span);
    }
    loop {
        let before = (roots.len(), plain.len());
        for blk in &body.blocks {
            for s in &blk.stmts {
                let (d, src): (Place<'tcx>, Vec<Option<Ty<'tcx>>>) = match &s.kind {
                    StmtKind::Assign(d, rv) => (*d, source(cx, body, rv, &roots)),
                    StmtKind::Call {
                        dest,
                        func: Callee::Fn(def, gargs),
                        ..
                    } => {
                        let p = path(cx, *def);
                        let r = if p == "core::ptr::non_null::NonNull::as_ref" {
                            Some(gargs.type_at(0))
                        } else if def.is_local() && cx.tcx.def_kind(*def).is_fn_like() {
                            // An opaque callee is declared, so its body is never translated.
                            let extracted = matches!(cx.class(*def), Ok(crate::cx::Class::Extract));
                            if extracted
                                && cx.tcx.hir_maybe_body_owned_by(def.expect_local()).is_some()
                                && !cx.tcx.is_closure_like(*def)
                            {
                                let _ = crate::extract::ensure(cx, *def);
                            }
                            cx.raw_returns.borrow().get(def).copied()
                        } else {
                            None
                        };
                        (*dest, vec![r])
                    }
                    StmtKind::Call { dest, .. } | StmtKind::Await { dest, .. } => {
                        (*dest, vec![None])
                    }
                    _ => continue,
                };
                let Some(dl) = d.as_local() else { continue };
                if !has_ref(body.locals[dl.as_usize()].ty) {
                    continue;
                }
                for r in src {
                    match r {
                        Some(r) => match roots.get(&dl) {
                            Some(old) if *old != r => return cx.err(s.span, format!("references made from raw pointers to {old} and to {r} meet at one place")),
                            _ => {
                                roots.insert(dl, r);
                            }
                        },
                        None => {
                            plain.entry(dl).or_insert(s.span);
                        }
                    }
                }
            }
        }
        if (roots.len(), plain.len()) == before {
            break;
        }
    }
    for (l, span) in &plain {
        if roots.contains_key(l) {
            return cx.err(
                *span,
                "a reference from a raw pointer and an ordinary one meet at one place",
            );
        }
    }
    Ok(roots)
}

/// Where the references of an assigned value come from: a raw root, or None for an ordinary
/// reference. Empty when the value holds no reference.
fn source<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    rv: &Rv<'tcx>,
    roots: &BTreeMap<Local, Ty<'tcx>>,
) -> Vec<Option<Ty<'tcx>>> {
    let tcx = cx.tcx;
    let of_op = |op: &Operand<'tcx>| -> Vec<Option<Ty<'tcx>>> {
        match op.place() {
            Some(p) if !has_ref(body.place_ty(tcx, p).ty) => vec![],
            Some(p) => match (roots.get(&p.local), first_deref(cx, body, p)) {
                (Some(r), None) => vec![Some(*r)],
                (None, Some((_, t))) if t.is_raw_ptr() => vec![],
                _ => vec![None],
            },
            None => vec![],
        }
    };
    match rv {
        Rv::Mir(Rvalue::Ref(_, _, p) | Rvalue::Reborrow(_, _, p)) => {
            match first_deref(cx, body, *p) {
                Some((_, t)) if pointee(cx, t).is_some() => vec![pointee(cx, t)],
                Some((k, _))
                    if roots.contains_key(&p.local)
                        && !p.projection[..k].contains(&PlaceElem::Deref) =>
                {
                    vec![roots.get(&p.local).copied()]
                }
                _ => vec![None],
            }
        }
        Rv::Mir(Rvalue::Use(op, _)) | Rv::Use(op) => of_op(op),
        Rv::Mir(Rvalue::Aggregate(_, ops)) => ops.iter().flat_map(of_op).collect(),
        _ => vec![None],
    }
}

/// The Lean type of a tagged local: each reference at the top of the type is a Ref.
fn tagged_ty<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>, root: Ty<'tcx>, span: Span) -> Res<String> {
    match ty.kind() {
        ty::Ref(_, inner, m) if !m.is_mut() => Ok(format!("(Commonware.Raw.Ref {} {})", cx.ty_in(root, span)?, cx.ty_in(*inner, span)?)),
        ty::Tuple(ts) if !ts.is_empty() => {
            let parts: Res<Vec<String>> = ts.iter().map(|t| if has_ref(t) { tagged_ty(cx, t, root, span) } else { cx.ty_in(t, span) }).collect();
            Ok(format!("({})", parts?.join(" \u{d7} ")))
        }
        ty::Adt(adt, args) if path(cx, adt.did()) == "core::option::Option" => Ok(format!("(Option {})", tagged_ty(cx, args.type_at(0), root, span)?)),
        _ => cx.err(span, format!("a value of type {ty} holds a reference made from a raw pointer in a place the model does not follow")),
    }
}

/// Rewrites casts and references, and rejects every other operation on raw memory.
fn rewrite<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &mut Body<'tcx>,
    roots: &BTreeMap<Local, Ty<'tcx>>,
) -> Res<()> {
    let tcx = cx.tcx;
    for b in 0..body.blocks.len() {
        for i in 0..body.blocks[b].stmts.len() {
            let s = body.blocks[b].stmts[i].clone();
            let span = s.span;
            let new = match &s.kind {
                StmtKind::Assign(d, Rv::Mir(rv)) => match rv {
                    Rvalue::Cast(kind, op, to) => {
                        let from = body.operand_ty(tcx, op);
                        match (kind, pointee(cx, from).is_some(), pointee(cx, *to).is_some()) {
                            (CastKind::PointerExposeProvenance, true, _) => Some(Rv::Row("pure (Commonware.Raw.addrOf {0})".into(), vec![op.clone()])),
                            (CastKind::PointerWithExposedProvenance, _, _) => return cx.err(span, format!("int-to-pointer cast with provenance from {from} to {to}")),
                            (CastKind::Transmute, _, _) if crate::raw_rows::mentions_raw(cx, from) || crate::raw_rows::mentions_raw(cx, *to) => {
                                return cx.err(span, "transmute has no row")
                            }
                            (CastKind::PtrToPtr | CastKind::PointerCoercion(..), true, true) => {
                                let (Some(a), Some(c)) = (pointee(cx, from), pointee(cx, *to)) else { unreachable!() };
                                if a.is_sized(tcx, ty::TypingEnv::fully_monomorphized()) != c.is_sized(tcx, ty::TypingEnv::fully_monomorphized()) {
                                    return cx.err(span, format!("a pointer cast that adds or drops metadata ({from} to {to}) has no row"));
                                }
                                Some(Rv::Use(op.clone()))
                            }
                            (_, true, _) | (_, _, true) => return cx.err(span, format!("pointer cast {kind:?} from {from} to {to} has no row")),
                            _ => None,
                        }
                    }
                    // The pointer MIR building takes only to read a slice length: the peephole
                    // turned that read into raw_len, and the pointer is never used.
                    Rvalue::RawPtr(rustc_middle::mir::RawPtrKind::FakeForPtrMetadata, _) => None,
                    Rvalue::RawPtr(..) => return cx.err(span, "raw pointer to a field or a place (&raw, addr_of!) has no row"),
                    Rvalue::Ref(_, _, p) | Rvalue::Reborrow(_, _, p) => match first_deref(cx, body, *p) {
                        Some((k, t)) if pointee(cx, t).is_some() => {
                            if k + 1 != p.projection.len() {
                                return cx.err(span, "raw pointer to a field: a reference to a part of a value made directly from a raw pointer (a typed deref at a non-zero offset) has no row");
                            }
                            let r = pointee(cx, t).expect("checked");
                            let tag = crate::raw_rows::tag(cx, r, span)?;
                            crate::cells::require(cx, r, span)?;
                            let base = Place { local: p.local, projection: tcx.mk_place_elems(&p.projection[..k]) };
                            Some(Rv::Row(format!("pure (Commonware.Raw.Ref.ofPtr (R := {}) {tag} {{0}})", cx.ty_in(r, span)?), vec![Operand::Copy(base)]))
                        }
                        Some((k, _)) if roots.contains_key(&p.local) => {
                            let base = Place { local: p.local, projection: tcx.mk_place_elems(&p.projection[..k]) };
                            if k + 1 == p.projection.len() {
                                Some(Rv::Use(Operand::Copy(base)))
                            } else {
                                if p.projection[k + 1..].iter().any(|e| !matches!(e, PlaceElem::Field(..) | PlaceElem::Downcast(..))) {
                                    return cx.err(span, "a reference into a value behind a reference made from a raw pointer, through an index or a second deref, has no row");
                                }
                                Some(Rv::RefProj(*p, k))
                            }
                        }
                        _ => None,
                    },
                    _ => None,
                }
                .map(|rv| StmtKind::Assign(*d, rv)),
                StmtKind::Call { func: Callee::Fn(def, gargs), args, .. } => {
                    call(cx, body, roots, *def, *gargs, args, span)?;
                    None
                }
                _ => None,
            };
            if let Some(kind) = new {
                body.blocks[b].stmts[i].kind = kind;
            }
            // What is left may not read or write through a raw pointer.
            let mut bad = None;
            let locals = &body.locals;
            crate::visit::stmt_places(tcx, &mut body.blocks[b].stmts[i], &mut |p, _| {
                let mut pty = rustc_middle::mir::PlaceTy::from_ty(locals[p.local.as_usize()].ty);
                for e in p.projection.iter() {
                    if e == PlaceElem::Deref && pty.ty.is_raw_ptr() {
                        bad = Some(());
                    }
                    pty = pty.projection_ty(tcx, e);
                }
            });
            if bad.is_some() {
                return cx.err(
                    span,
                    "typed raw read or write through a raw pointer has no row",
                );
            }
        }
        let mut bad = None;
        let locals = &body.locals;
        crate::visit::term_places(tcx, &mut body.blocks[b].term, &mut |p, _| {
            let mut pty = rustc_middle::mir::PlaceTy::from_ty(locals[p.local.as_usize()].ty);
            for e in p.projection.iter() {
                if e == PlaceElem::Deref && pty.ty.is_raw_ptr() {
                    bad = Some(());
                }
                pty = pty.projection_ty(tcx, e);
            }
        });
        if bad.is_some() {
            return cx.err(
                body.blocks[b].term_span,
                "typed raw read through a raw pointer has no row",
            );
        }
    }
    Ok(())
}

/// Checks a call: a row, a generated function, or a call that needs no row.
fn call<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    roots: &BTreeMap<Local, Ty<'tcx>>,
    def: DefId,
    gargs: ty::GenericArgs<'tcx>,
    args: &[Operand<'tcx>],
    span: Span,
) -> Res<()> {
    let tcx = cx.tcx;
    // A value that holds a Ref inside it cannot be given to a callee, which takes values.
    for a in args {
        if let Some(p) = a.place() {
            if roots.contains_key(&p.local)
                && first_deref(cx, body, p).is_none()
                && !body.place_ty(tcx, p).ty.is_ref()
            {
                return cx.err(
                    span,
                    "a value that holds a reference made from a raw pointer is passed to a call",
                );
            }
        }
    }
    crate::raw_rows::silent_discard(cx, def, gargs, span)?;
    if let Some(Row::Text(_) | Row::Site | Row::Dep(..) | Row::Drop(_) | Row::Model(_)) =
        row(cx, def, gargs, span)?
    {
        return Ok(());
    }
    if def.is_local() || !tcx.def_kind(def).is_fn_like() {
        return Ok(());
    }
    let p = path(cx, def);
    let mut unsafe_fn = !tcx.fn_sig(def).skip_binder().safety().is_safe();
    // An unsafe trait method is a field of its class. At an impl of this crate it is the
    // generated body, at a type parameter the instance the caller gives. Another crate's impl
    // needs a row.
    if unsafe_fn && tcx.trait_of_assoc(def).is_some() {
        let tenv = ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(body.def_id));
        match ty::Instance::try_resolve(tcx, tenv, def, gargs) {
            Ok(Some(inst)) if inst.def_id().is_local() => unsafe_fn = false,
            Ok(None) => unsafe_fn = false,
            _ => {}
        }
    }
    let built_in = ["core::pin::Pin::new_unchecked", "core::future::get_context"]
        .contains(&p.as_str())
        || p.starts_with("core::fmt::");
    if unsafe_fn && !built_in {
        return cx.err(
            span,
            format!("call of unsafe function {p} of another crate, which has no row"),
        );
    }
    // The declared signature: a generic function only moves a pointer as a value.
    let sig = tcx.fn_sig(def).skip_binder().skip_binder();
    if sig
        .inputs_and_output
        .iter()
        .any(|t| crate::raw_rows::mentions_raw(cx, t))
    {
        return cx.err(
            span,
            format!("{p} takes or returns a raw pointer, a NonNull or a Layout and has no row"),
        );
    }
    Ok(())
}

impl<'c, 'a, 'tcx> crate::emit::Emit<'c, 'a, 'tcx> {
    /// A row with its operands. A row uses its operands, so a reference made from a raw
    /// pointer is read with Ref.get first, as for a call argument (Bytes.asPtr of the inner
    /// Bytes of Storage::External).
    pub fn raw_row(
        &mut self,
        text: &str,
        ops: &[Operand<'tcx>],
        ind: usize,
        span: Span,
    ) -> Res<String> {
        let mut args = Vec::new();
        for op in ops {
            args.push(self.raw_arg(op, ind, span)?);
        }
        Ok(crate::raw_rows::render(text, &args))
    }

    /// A call argument. A reference made from a raw pointer is read with Ref.get first: the
    /// callee takes the value, and the read is where Rust uses the reference.
    pub fn raw_arg(&mut self, op: &Operand<'tcx>, ind: usize, span: Span) -> Res<String> {
        let text = self.operand(op, ind, span)?;
        let tcx = self.cx.tcx;
        let Some(p) = op.place() else { return Ok(text) };
        if !self.body.raw_roots.contains_key(&p.local)
            || p.projection.contains(&PlaceElem::Deref)
            || !self.body.place_ty(tcx, p).ty.is_ref()
        {
            return Ok(text);
        }
        let v = self.tmp("r");
        self.line(
            ind,
            format!("let {v} \u{2190} Commonware.Raw.Ref.get {text}"),
        );
        Ok(v)
    }

    /// The reference to a part of the value behind a reference made from a raw pointer. It
    /// keeps the pointer and composes the projection, so it reads nothing.
    pub fn raw_ref_proj(
        &mut self,
        p: Place<'tcx>,
        k: usize,
        ind: usize,
        span: Span,
    ) -> Res<String> {
        let tcx = self.cx.tcx;
        let base = Place {
            local: p.local,
            projection: tcx.mk_place_elems(&p.projection[..k]),
        };
        let mut expr = self.read_place(base, ind, span)?;
        let mut pty = self
            .body
            .place_ty(tcx, base)
            .projection_ty(tcx, PlaceElem::Deref);
        let rest = &p.projection[k + 1..];
        let mut j = 0;
        while j < rest.len() {
            match rest[j] {
                PlaceElem::Field(f, _) => {
                    let part = self.field("v", pty, f.as_usize(), span)?;
                    expr = format!("(Commonware.Raw.Ref.field {expr} (fun v => {part}))");
                    pty = pty.projection_ty(tcx, rest[j]);
                    j += 1;
                }
                PlaceElem::Downcast(_, var) => {
                    let Some(fe @ PlaceElem::Field(f, _)) = rest.get(j + 1).copied() else {
                        return self.cx.err(span, "downcast without a field");
                    };
                    let ty::Adt(adt, _) = pty.ty.kind() else { return self.cx.err(span, "downcast of a type that is not an enum") };
                    let (ctor, n) = self.ctor(*adt, var, span)?;
                    let vars: Vec<String> = (0..n).map(|i| format!("x{i}")).collect();
                    let other = if adt.variants().len() > 1 { " | _ => none" } else { "" };
                    expr = format!("(Commonware.Raw.Ref.variant {expr} (fun v => match v with | {ctor} {} => some x{}{other}))", vars.join(" "), f.as_usize());
                    pty = pty.projection_ty(tcx, rest[j]).projection_ty(tcx, fe);
                    j += 2;
                }
                other => return self.cx.err(span, format!("unsupported projection {other:?} behind a reference made from a raw pointer")),
            }
        }
        Ok(expr)
    }
}
