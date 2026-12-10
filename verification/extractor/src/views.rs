//! Pass: `UninitSlice::new` of a `&mut [u8]` parameter (DESIGN.md 4.7, Core/RawUninit.lean).
//! Runs inside the raw pass, after its site rewrites.
//!
//! ```text
//!  Rust                              after this pass
//!  s = UninitSlice::new(&mut *buf)   v = row ofMutSlice (*buf)       region and its end
//!                                    s = row pure v.1
//!                                    e = row pure v.2
//!  .. uses of s and of values made from s ..
//!  (none of them is live any more)   (*buf) = row e                  the borrow ends here
//! ```
//!
//! The values that may hold the region are `s` and every local assigned from one of them
//! whose type can carry a place in the region (holds_region): reborrows, sub-regions, futures,
//! and the raw pointers made from it, with every value that holds one. The borrow ends at the
//! first point where none of them is live. The end reads the bytes back into the slice and
//! frees the region, so a later use of the region is undefined behaviour. Std/UninitView.lean
//! states what the caller then sees.
//!
//! ```text
//!  holder of the region                     why
//!  a type that names a lifetime             a reference into it, as the borrow checker sees
//!  a raw pointer, NonNull                   an address with the region's provenance, which
//!                                           Rust lets the body use until the slice is used
//!  a value that holds one of these          a field, an element, a capture, a saved local
//!  a type parameter, an associated or       its caller chooses it, and it can be a pointer
//!  opaque type, a trait object
//!  not: an integer                          raw.rs refuses every way back from an integer to
//!                                           a pointer with provenance, and a pointer without
//!                                           one reaches no memory in Rust or in the model
//! ```
//!
//! A data type of std or of another crate holds what its type arguments hold: raw.rs gives
//! no row that puts a raw pointer into one, other than the pointer types above.
//!
//! Invariants checked here, each a hard error with its location:
//! - The slice is a whole `&mut [u8]` parameter or capture, or a copy or reborrow of one. The
//!   end writes back to it and the body returns it to the caller.
//! - The region values become live only at the call. A value of the set assigned from another
//!   source would make the end run on paths that never made the region.
//! - No region value is returned, and none is stored behind a reference.
//! - Every path into a block where the region dies holds it, so the end goes at the start of
//!   that block. An edge that leaves the region only on some paths into a block is refused.
//! - The slice is not used while a region value is live. The borrow checker promises this.
//!   The check holds the end to it, so the slice is never read before its bytes are back.
//!
//! Code that runs at a statement (a callee, the body of an awaited future, a destructor) may
//! store what it reads from a holder through the mutable paths it is given. The places those
//! paths reach are holders from then on (targets, linked):
//!
//! ```text
//!  path given to the code                     the place it reaches
//!  &mut l, &raw l, and every copy, cast,       l, and what l reaches
//!  aggregate or call result made from one
//!  a path a parameter, a capture or the        unknown: a hard error
//!  resume argument brings in
//!  an argument of a call whose declared        only the places that can hold an address
//!  type shares no generic parameter of the     (pointer_holder): a value that carries a
//!  callee with the argument that holds the     lifetime of the region has no type to go to
//!  region, where clauses merging parameters    there (the context of a poll)
//! ```
//!
//! A future may be dropped while it waits and a holder of the region is live. Rust then drops
//! the holders, and the lender of the slice sees the bytes the region holds. Here each cleanup
//! of the lender gets those bytes (Commonware.Raw.UninitSlice.peek), and the end of the borrow
//! runs after every cleanup (at_awaits, emit_body.rs await).
//!
//! ```text
//!  at an await where a holder of the region of view k is live
//!  M.withDrops ([owed] ++ (lent.map fun lent_e => peek s >>= fun x => lent_e x) ++ [e >>= ..])
//! ```

use crate::{
    cx::Cx,
    ir::*,
    raw::{def_alias, defs, op_local},
    raw_rows::path,
};
use rustc_middle::{
    mir::{Local, Operand, Place, PlaceElem, Rvalue},
    ty::{self, GenericArgKind, Ty},
};
use std::collections::{BTreeMap, BTreeSet};

const NEW: &str = "bytes::buf::uninit_slice::UninitSlice::new";
const RESULT: Local = Local::from_u32(0);

/// One `UninitSlice::new` call of the body.
struct View<'tcx> {
    block: usize,
    stmt: usize,
    /// The local that receives the region.
    dest: Local,
    /// The slice the region borrows: the deref of a parameter or capture.
    target: Place<'tcx>,
    /// The parameter or capture and the locals that copy or reborrow it up to the call.
    aliases: BTreeSet<Local>,
}

/// Where the end of each borrow goes: after a statement or at the start of a block.
#[derive(Default)]
struct Ends {
    after: BTreeMap<(usize, usize), Vec<usize>>,
    start: BTreeMap<usize, Vec<usize>>,
}

pub fn run<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    let views = find(cx, body)?;
    if views.is_empty() {
        return Ok(());
    }
    let mut ends = Ends::default();
    let mut helds = Vec::new();
    for (k, v) in views.iter().enumerate() {
        let held = holders(cx, body, v)?;
        place_ends(cx, body, v, &held, k, &mut ends)?;
        helds.push(held);
    }
    let backs = rewrite(cx, body, &views, ends);
    for ((v, holders), end) in views.iter().zip(helds).zip(backs) {
        body.views.push(ViewRec {
            cap: v.target.local,
            region: v.dest,
            end,
            holders,
        });
    }
    Ok(())
}

/// Lists at each await the views whose region is live there: a value that may hold it is live
/// before the await, the awaited future among them.
pub fn at_awaits<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) {
    for k in 0..body.views.len() {
        let live = liveness(cx, body, &body.views[k].holders);
        let rec = (body.views[k].cap, body.views[k].region, body.views[k].end);
        for (b, blk) in body.blocks.iter_mut().enumerate() {
            for (i, s) in blk.stmts.iter_mut().enumerate() {
                if let StmtKind::Await { views, .. } = &mut s.kind {
                    if !live[b][i].is_empty() {
                        views.push(rec);
                    }
                }
            }
        }
    }
}

/// The calls of `UninitSlice::new` and the slice each one borrows.
fn find<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>) -> Res<Vec<View<'tcx>>> {
    let tcx = cx.tcx;
    let defs = defs(body);
    let mut out = Vec::new();
    for (b, blk) in body.blocks.iter().enumerate() {
        for (i, s) in blk.stmts.iter().enumerate() {
            let StmtKind::Call {
                dest,
                func: Callee::Fn(def, _),
                args,
                ..
            } = &s.kind
            else {
                continue;
            };
            if path(cx, *def) != NEW {
                continue;
            }
            let span = s.span;
            let Some(d) = dest.as_local() else {
                return cx.err(
                    span,
                    "UninitSlice::new whose region is not assigned to a local",
                );
            };
            let Some(mut l) = op_local(&args[0]) else {
                return cx.err(span, "UninitSlice::new of a slice that is not a local");
            };
            let mut aliases = BTreeSet::from([l]);
            while let Some(next) = def_alias(body, &defs, l) {
                l = next;
                aliases.insert(l);
            }
            let whole_param =
                (1..=body.arg_count).contains(&l.as_usize()) || body.caps.contains(&l);
            let bytes = matches!(crate::types::mut_pointee(body.locals[l.as_usize()].ty).map(|t| t.kind()),
                Some(ty::Slice(e)) if matches!(e.kind(), ty::Uint(ty::UintTy::U8)));
            if !whole_param || !bytes {
                return cx.err(span, "UninitSlice::new of a slice that is not a whole &mut [u8] parameter or capture: its end has no place to write the bytes back to");
            }
            let target = tcx.mk_place_deref(Place::from(l));
            out.push(View {
                block: b,
                stmt: i,
                dest: d,
                target,
                aliases,
            });
        }
    }
    Ok(out)
}

/// True when a value of the type can carry a place in the region (the table of the module).
fn holds_region<'tcx>(cx: &Cx<'_, 'tcx>, tenv: ty::TypingEnv<'tcx>, t: Ty<'tcx>) -> Res<bool> {
    if t.walk()
        .any(|a| matches!(a.kind(), GenericArgKind::Lifetime(_)))
    {
        return Ok(true);
    }
    pointer_holder(cx, tenv, t)
}

/// True when a value of the type can hold an address with the provenance of the region that no
/// lifetime ties to it: a raw pointer, a NonNull, a type its caller chooses, or a value that
/// holds one. Safe Rust lets code store such an address anywhere it can write.
fn pointer_holder<'tcx>(cx: &Cx<'_, 'tcx>, tenv: ty::TypingEnv<'tcx>, t: Ty<'tcx>) -> Res<bool> {
    use crate::walk::Step;
    let found = crate::walk::find(cx, tenv, t, false, &mut |p| {
        Ok(match p.kind() {
            ty::RawPtr(..) | ty::Param(_) | ty::Alias(..) | ty::Dynamic(..) | ty::Foreign(_) => {
                Step::Found
            }
            ty::Adt(adt, args) if !adt.did().is_local() => {
                let mut held = path(cx, adt.did()) == "core::ptr::non_null::NonNull";
                for a in args.types() {
                    held = held || pointer_holder(cx, tenv, a)?;
                }
                if held { Step::Found } else { Step::Skip }
            }
            _ => Step::Descend,
        })
    })?;
    Ok(found.is_some())
}

/// True when a value of the type holds a path through which code can store a holder of the
/// region: a mutable reference or a raw pointer, held directly or by a part, to a type that can
/// carry a place in it (to one that can hold an address, with raw set). A type its caller
/// chooses may hold one.
fn store_path<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    t: Ty<'tcx>,
    raw: bool,
) -> Res<bool> {
    use crate::walk::Step;
    let target = |inner: Ty<'tcx>| {
        if raw {
            pointer_holder(cx, tenv, inner)
        } else {
            holds_region(cx, tenv, inner)
        }
    };
    let found = crate::walk::find(cx, tenv, t, false, &mut |p| {
        Ok(match p.kind() {
            ty::Ref(_, inner, m) if m.is_mut() => {
                if target(*inner)? {
                    Step::Found
                } else {
                    Step::Skip
                }
            }
            ty::RawPtr(inner, _) => {
                if target(*inner)? {
                    Step::Found
                } else {
                    Step::Skip
                }
            }
            ty::Param(_) | ty::Alias(..) | ty::Dynamic(..) | ty::Foreign(_) => Step::Found,
            ty::Adt(adt, args) if !adt.did().is_local() => {
                let mut found = path(cx, adt.did()) == "core::ptr::non_null::NonNull"
                    && target(args.type_at(0))?;
                for a in args.types() {
                    found = found || store_path(cx, tenv, a, raw)?;
                }
                if found { Step::Found } else { Step::Skip }
            }
            _ => Step::Descend,
        })
    })?;
    Ok(found.is_some())
}

/// A place that a mutable path may reach: a local of the body, or the unknown places behind a
/// path that a parameter, a capture or the resume argument (the local named) brings in.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Target {
    Place(Local),
    Entry(Local),
}

/// The places a value of each local may reach by a mutable reference or a raw pointer: made
/// from a place of the local, then copied, cast, put in an aggregate or given to a call whose
/// result may hold it.
type Targets = BTreeMap<Local, BTreeSet<Target>>;

fn targets<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>, tenv: ty::TypingEnv<'tcx>) -> Res<Targets> {
    let mut out: Targets = BTreeMap::new();
    let entry = (1..=body.arg_count)
        .map(Local::from_usize)
        .chain(body.caps.iter().copied())
        .chain(body.env)
        .chain(body.resume);
    for l in entry {
        if store_path(cx, tenv, body.locals[l.as_usize()].ty, false)? {
            out.entry(l).or_default().insert(Target::Entry(l));
        }
    }
    loop {
        let mut changed = false;
        for blk in &body.blocks {
            for s in &blk.stmts {
                let (reads, writes) = uses(cx, s);
                let mut from: BTreeSet<Target> = reads
                    .iter()
                    .filter_map(|l| out.get(l))
                    .flatten()
                    .copied()
                    .collect();
                // A borrow of a place of the body reaches that place and what it reaches.
                if let StmtKind::Assign(
                    _,
                    Rv::Mir(
                        Rvalue::Ref(_, _, p) | Rvalue::Reborrow(_, _, p) | Rvalue::RawPtr(_, p),
                    ),
                ) = &s.kind
                {
                    from.extend(out.get(&p.local).into_iter().flatten().copied());
                    if !p.projection.contains(&PlaceElem::Deref) {
                        from.insert(Target::Place(p.local));
                    }
                }
                for w in writes {
                    let e = out.entry(w.local).or_default();
                    for t in &from {
                        changed |= e.insert(*t);
                    }
                }
            }
        }
        if !changed {
            return Ok(out);
        }
    }
}

/// For each argument of a call of def, the generic parameters of the callee its declared type
/// names, merged where a where clause names several (one class per merged set). A callee can
/// store a value that carries a lifetime of one argument through another only when their
/// classes meet: a type of the other's must name that lifetime. None when every argument may
/// meet every other.
fn linked<'tcx>(
    cx: &Cx<'_, 'tcx>,
    func: &Callee<'tcx>,
    nargs: usize,
) -> Option<Vec<BTreeSet<u32>>> {
    use rustc_middle::ty::{TypeSuperVisitable, TypeVisitable, TypeVisitor};
    struct Params(BTreeSet<u32>);
    impl<'tcx> TypeVisitor<ty::TyCtxt<'tcx>> for Params {
        fn visit_ty(&mut self, t: Ty<'tcx>) {
            if let ty::Param(p) = t.kind() {
                self.0.insert(p.index);
            }
            t.super_visit_with(self)
        }
        fn visit_region(&mut self, r: ty::Region<'tcx>) {
            match r.kind() {
                ty::ReEarlyParam(p) => {
                    self.0.insert(p.index);
                }
                // A late-bound lifetime of the signature: a key apart from the parameters.
                ty::ReBound(_, b) => {
                    self.0.insert(u32::MAX / 2 + b.var.as_u32());
                }
                _ => {}
            }
        }
        fn visit_const(&mut self, c: ty::Const<'tcx>) {
            if let ty::ConstKind::Param(p) = c.kind() {
                self.0.insert(p.index);
            }
            c.super_visit_with(self)
        }
    }
    fn root(class: &BTreeMap<u32, u32>, mut k: u32) -> u32 {
        while let Some(&p) = class.get(&k).filter(|p| **p != k) {
            k = p;
        }
        k
    }
    let tcx = cx.tcx;
    let Callee::Fn(def, _) = func else {
        return None;
    };
    if !tcx.def_kind(*def).is_fn_like() {
        return None;
    }
    let sig = tcx.fn_sig(*def).instantiate_identity().skip_normalization();
    let inputs = sig.skip_binder().inputs();
    if inputs.len() != nargs {
        return None;
    }
    // Merge the parameters each where clause names, a trait's own Self: Trait among them.
    let mut class: BTreeMap<u32, u32> = BTreeMap::new();
    for clause in tcx.clauses_of(*def).instantiate_identity(tcx).clauses {
        let mut v = Params(BTreeSet::new());
        clause.skip_normalization().visit_with(&mut v);
        let mut keys = v.0.into_iter();
        let Some(first) = keys.next() else { continue };
        let first = root(&class, first);
        for k in keys {
            let k = root(&class, k);
            if k != first {
                class.insert(k, first);
            }
        }
    }
    Some(
        inputs
            .iter()
            .map(|t| {
                let mut v = Params(BTreeSet::new());
                t.visit_with(&mut v);
                v.0.into_iter().map(|k| root(&class, k)).collect()
            })
            .collect(),
    )
}

/// Locals a statement reads, a drop counted as a read, and the places it writes.
fn uses<'tcx>(cx: &Cx<'_, 'tcx>, s: &Stmt<'tcx>) -> (Vec<Local>, Vec<Place<'tcx>>) {
    let (mut reads, mut writes) = (Vec::new(), Vec::new());
    let mut s = s.clone();
    crate::visit::stmt_places(cx.tcx, &mut s, &mut |p, usage| match usage {
        crate::visit::Use::Read | crate::visit::Use::Drop => {
            reads.extend(crate::visit::place_locals(p))
        }
        crate::visit::Use::Write => {
            if !p.projection.is_empty() {
                reads.extend(crate::visit::place_locals(p));
            }
            writes.push(*p);
        }
    });
    (reads, writes)
}

/// Locals a terminator reads. Return reads the result.
fn term_uses<'tcx>(cx: &Cx<'_, 'tcx>, t: &Term<'tcx>) -> Vec<Local> {
    let mut t = t.clone();
    let mut out = crate::visit::term_reads(cx.tcx, &mut t);
    if matches!(t, Term::Return) {
        out.push(RESULT);
    }
    out
}

/// The locals that may hold the region of a view: its destination and every local assigned
/// from one of them whose type can carry a place in the region, or reached by a mutable path
/// that code reading one of them is given (the table of the module).
fn holders<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>, v: &View<'tcx>) -> Res<BTreeSet<Local>> {
    let tcx = cx.tcx;
    let tenv = ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(body.def_id));
    let targets = targets(cx, body, tenv)?;
    let stored = "a value that may hold the region of UninitSlice::new is stored behind a reference: the end of its borrow cannot be placed";
    let mut held = BTreeSet::from([v.dest]);
    loop {
        let mut changed = false;
        for blk in &body.blocks {
            for s in &blk.stmts {
                let (reads, writes) = uses(cx, s);
                if !reads.iter().any(|l| held.contains(l)) {
                    continue;
                }
                for w in writes {
                    if !holds_region(cx, tenv, body.place_ty(tcx, w).ty)? {
                        continue;
                    }
                    if w.projection.contains(&PlaceElem::Deref) {
                        return cx.err(s.span, stored);
                    }
                    changed |= held.insert(w.local);
                }
                // Code that runs here (a callee, the body of an awaited future, a destructor)
                // may store what it reads from a holder through the mutable paths it is given:
                // the places they reach are holders.
                let given: Vec<Vec<Local>> = match &s.kind {
                    StmtKind::Call { func, args, .. } => {
                        let mut ops: Vec<Vec<Local>> = args
                            .iter()
                            .map(|a| a.place().map(|p| vec![p.local]).unwrap_or_default())
                            .collect();
                        if let Callee::Value(f) = func {
                            ops.push(f.place().map(|p| vec![p.local]).unwrap_or_default());
                        }
                        ops
                    }
                    StmtKind::Await { fut, .. } => vec![vec![fut.local]],
                    StmtKind::Drop(p) => vec![vec![p.local]],
                    _ => continue,
                };
                let reads_holder = |ls: &Vec<Local>| {
                    ls.iter().any(|l| {
                        held.contains(l)
                            || targets.get(l).is_some_and(|ts| {
                                ts.iter()
                                    .any(|t| matches!(t, Target::Place(p) if held.contains(p)))
                            })
                    })
                };
                let from: Vec<usize> = (0..given.len())
                    .filter(|i| reads_holder(&given[*i]))
                    .collect();
                if from.is_empty() {
                    continue;
                }
                let classes = match &s.kind {
                    StmtKind::Call { func, args, .. } => linked(cx, func, args.len()),
                    _ => None,
                };
                // Through an argument the signature does not link to a holder, only an address
                // can travel: it carries no lifetime.
                let mut reached = BTreeSet::new();
                for (j, ls) in given.iter().enumerate() {
                    let meets = match &classes {
                        Some(cs) if j < cs.len() => from
                            .iter()
                            .any(|i| *i == j || cs.get(*i).is_some_and(|c| !c.is_disjoint(&cs[j]))),
                        _ => true,
                    };
                    reached.extend(ls.iter().flat_map(|l| {
                        targets
                            .get(l)
                            .into_iter()
                            .flatten()
                            .map(move |t| (*t, meets))
                    }));
                }
                for (t, meets) in reached {
                    match t {
                        Target::Place(l) => {
                            let ty = body.locals[l.as_usize()].ty;
                            if if meets {
                                holds_region(cx, tenv, ty)?
                            } else {
                                pointer_holder(cx, tenv, ty)?
                            } {
                                changed |= held.insert(l);
                            }
                        }
                        Target::Entry(l) => {
                            if meets || store_path(cx, tenv, body.locals[l.as_usize()].ty, true)? {
                                return cx.err(s.span, "a value that may hold the region of UninitSlice::new reaches code that may store it through a mutable path that a parameter or a capture brings in: the end of its borrow cannot be placed");
                            }
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    if held.contains(&RESULT) {
        return cx.err(body.span, "a value that may hold the region of UninitSlice::new is returned: the borrow outlives the body, so its end has no place");
    }
    Ok(held)
}

/// Backward liveness of the holders: the live set before each statement and before the
/// terminator of every block.
pub(crate) fn liveness<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    held: &BTreeSet<Local>,
) -> Vec<Vec<BTreeSet<Local>>> {
    let n = body.blocks.len();
    let succs = crate::cfg::succs(body);
    let order = crate::cfg::rpo(body);
    let mut live: Vec<Vec<BTreeSet<Local>>> = body
        .blocks
        .iter()
        .map(|b| vec![BTreeSet::new(); b.stmts.len() + 1])
        .collect();
    let mut entry: Vec<BTreeSet<Local>> = vec![BTreeSet::new(); n];
    loop {
        let mut changed = false;
        for &b in order.iter().rev() {
            let blk = &body.blocks[b];
            let mut cur: BTreeSet<Local> = succs[b]
                .iter()
                .flat_map(|s| entry[*s].iter().copied())
                .collect();
            cur.extend(
                term_uses(cx, &blk.term)
                    .into_iter()
                    .filter(|l| held.contains(l)),
            );
            live[b][blk.stmts.len()] = cur.clone();
            for (i, s) in blk.stmts.iter().enumerate().rev() {
                for d in crate::visit::stmt_defs(s) {
                    cur.remove(&d);
                }
                cur.extend(uses(cx, s).0.into_iter().filter(|l| held.contains(l)));
                live[b][i] = cur.clone();
            }
            if entry[b] != cur {
                entry[b] = cur;
                changed = true;
            }
        }
        if !changed {
            return live;
        }
    }
}

/// Finds where the borrow of view k ends and checks the invariants of the module doc.
fn place_ends<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    v: &View<'tcx>,
    held: &BTreeSet<Local>,
    k: usize,
    ends: &mut Ends,
) -> Res<()> {
    let live = liveness(cx, body, held);
    let preds = crate::cfg::preds(body);
    let site = body.blocks[v.block].stmts[v.stmt].span;
    for b in crate::cfg::rpo(body) {
        let blk = &body.blocks[b];
        let is_live = |i: usize| !live[b][i].is_empty();
        if b == 0 && is_live(0) {
            return cx.err(site, "a value that may hold the region of UninitSlice::new is live where the body starts");
        }
        // An edge from a block where a holder is live into one where none is. The end goes at
        // the start of the block when every path into it holds the region.
        if !is_live(0) {
            let from = preds[b]
                .iter()
                .filter(|p| !live[**p][body.blocks[**p].stmts.len()].is_empty())
                .count();
            if from > 0 && from < preds[b].len() {
                return cx.err(blk.stmts.first().map_or(blk.term_span, |s| s.span), "the borrow of UninitSlice::new ends on an edge into a block that a path without the region reaches too");
            }
            if from > 0 {
                ends.start.entry(b).or_default().push(k);
            }
        }
        for (i, s) in blk.stmts.iter().enumerate() {
            let (before, after) = (is_live(i), is_live(i + 1));
            let here = (b, i) == (v.block, v.stmt);
            if here && before {
                return cx.err(s.span, "UninitSlice::new runs again while a value that may hold its earlier region is live");
            }
            if !here && !before && after {
                return cx.err(s.span, "a value that may hold the region of UninitSlice::new is assigned from another source: the end of the borrow would run on a path that never made the region");
            }
            if !here && before {
                let (reads, writes) = uses(cx, s);
                if reads
                    .iter()
                    .chain(writes.iter().map(|w| &w.local))
                    .any(|l| v.aliases.contains(l))
                {
                    return cx.err(
                        s.span,
                        "the slice is used while UninitSlice::new borrows it",
                    );
                }
            }
            if (before || here) && !after {
                ends.after.entry((b, i)).or_default().push(k);
            }
        }
    }
    Ok(())
}

/// The statements of each view and the ends of its borrow. Returns the local of the end of
/// each view.
fn rewrite<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &mut Body<'tcx>,
    views: &[View<'tcx>],
    ends: Ends,
) -> Vec<Local> {
    let unit = cx.tcx.types.unit;
    let mut made: BTreeMap<(usize, usize), Vec<Stmt<'tcx>>> = BTreeMap::new();
    let mut back: Vec<Local> = Vec::new();
    for v in views {
        let span = body.blocks[v.block].stmts[v.stmt].span;
        let pair = body.fresh(unit);
        body.locals[pair.as_usize()].lean_ty =
            Some("(Commonware.Raw.UninitSlice \u{d7} M (Array U8))".into());
        let e = body.fresh(unit);
        body.locals[e.as_usize()].lean_ty = Some("(M (Array U8))".into());
        body.view_ends.insert(e);
        let row = |text: &str, op: Operand<'tcx>| Rv::Row(text.into(), vec![op]);
        made.insert(
            (v.block, v.stmt),
            vec![
                Stmt {
                    kind: StmtKind::Assign(
                        Place::from(pair),
                        row(
                            "Commonware.Raw.UninitSlice.ofMutSlice {0}",
                            Operand::Copy(v.target),
                        ),
                    ),
                    span,
                },
                Stmt {
                    kind: StmtKind::Assign(
                        Place::from(v.dest),
                        row("pure {0}.1", Operand::Copy(Place::from(pair))),
                    ),
                    span,
                },
                Stmt {
                    kind: StmtKind::Assign(
                        Place::from(e),
                        row("pure {0}.2", Operand::Copy(Place::from(pair))),
                    ),
                    span,
                },
            ],
        );
        back.push(e);
    }
    let end = |k: usize, span| Stmt {
        kind: StmtKind::Assign(
            views[k].target,
            Rv::Row("{0}".into(), vec![Operand::Copy(Place::from(back[k]))]),
        ),
        span,
    };
    for b in 0..body.blocks.len() {
        let old = std::mem::take(&mut body.blocks[b].stmts);
        let mut new = Vec::with_capacity(old.len());
        let first = old.first().map_or(body.blocks[b].term_span, |s| s.span);
        for k in ends.start.get(&b).into_iter().flatten() {
            new.push(end(*k, first));
        }
        for (i, s) in old.into_iter().enumerate() {
            let span = s.span;
            match made.remove(&(b, i)) {
                Some(stmts) => new.extend(stmts),
                None => new.push(s),
            }
            for k in ends.after.get(&(b, i)).into_iter().flatten() {
                new.push(end(*k, span));
            }
        }
        body.blocks[b].stmts = new;
    }
    back
}
