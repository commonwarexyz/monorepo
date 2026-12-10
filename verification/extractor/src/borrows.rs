//! Pass 4: mutable borrow elimination (DESIGN.md section 4.4).
//!
//! A local of type &mut T that is not a parameter is not a Lean variable. A forward dataflow
//! maps it to the place it borrows, and every use is rewritten to that place.
//!
//! ```text
//!  r = &mut p.a      state: r -> p.a          statement removed
//!  *r = v            p.a = v
//!  g(move r, y)      (ret, o) = g(p.a, y)     then p.a = o
//! ```
//!
//! Invariants this pass relies on:
//! - The borrow checker accepted the body, so while r is live no other path reads or writes
//!   the borrowed place. Reading the place at each use therefore sees what *r would see.
//! - A mapped place means the same location at every use. The only part of a place that can
//!   change is an index local, so assigning one invalidates the mappings that mention it.
//! - Predecessors agree on the mapping of every reference that is used after a join.
//! - A callee that receives &mut T and returns no mutable reference can affect the caller
//!   only through its result and the final value of the referent.
//! - A local that stands for a borrow keeps standing for the same borrow: a &mut parameter
//!   or capture is never assigned as a whole, except a slice cursor re-pointed into its own
//!   referent, and no callee can swap such a local for another value of its type.
//! A use that breaks one of these is an error. Nothing falls back to a copy.

use crate::{
    cx::Cx,
    ir::*,
    types::{carries_mut, mut_pointee, mut_refs},
};
use rustc_middle::{
    mir::{Local, Place, PlaceElem},
    ty,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, PartialEq)]
enum Ref<'tcx> {
    /// The reference points at this place. Its root is a value local.
    Alias(Place<'tcx>),
    /// The mapping cannot be used. The text says why.
    Invalid(&'static str),
}

#[derive(Clone, PartialEq, Default)]
struct State<'tcx> {
    refs: BTreeMap<Local, Ref<'tcx>>,
    /// Materialized slice references and the place their backing array is written back to.
    /// None means the predecessors disagree, so a write could not be synced.
    mats: BTreeMap<Local, Option<Place<'tcx>>>,
    /// Futures that hold mutable borrows. None means the predecessors disagree.
    futs: BTreeMap<Local, Option<Held<'tcx>>>,
    /// Values a write-back model lent out. None means the predecessors disagree.
    wbs: BTreeMap<Local, Option<Lent<'tcx>>>,
    /// Handles: values that keep mutable borrows inside their type, such as a map entry or a
    /// writer adapter around references. What each one borrows. None means the predecessors
    /// disagree.
    handles: BTreeMap<Local, Option<Hold<'tcx>>>,
}

/// What a handle borrows and how each borrowed place is read back from it after a write.
///
/// ```text
///  handle                               Hold                     read back
///  e = m.entry(k)                       Lent(m)                  m = lends e
///  l = (&mut t).limit(n)                Wrapped([t], Limit<..>)  t = l.inner
///  c = l.chain_mut(&mut u)              Wrapped([t, u], ..)      t = c.a.inner, u = c.b
/// ```
#[derive(Clone, PartialEq)]
enum Hold<'tcx> {
    /// One place, read back through the Lends instance of the handle type.
    Lent(Place<'tcx>),
    /// The type of the handle wraps mutable references at type parameters of data types
    /// without a Drop impl (wrapped_leaves). One place per reference, in the order of a walk
    /// of the type, each read back from the field that holds its reference.
    Wrapped(Vec<Place<'tcx>>, ty::Ty<'tcx>),
}

impl<'tcx> Hold<'tcx> {
    fn places(&self) -> &[Place<'tcx>] {
        match self {
            Hold::Lent(p) => std::slice::from_ref(p),
            Hold::Wrapped(ps, _) => ps,
        }
    }
}

/// How a place comes back from the value a call returns for it.
enum Back<'tcx> {
    /// The value is the new value of the place.
    Use,
    /// The value is a final handle, and the place is what it lends (Lends.lends).
    Finish,
    /// The value is a writer around references as the callee left it, and these places are
    /// read back from the fields that hold their references.
    Wrapped(Vec<Place<'tcx>>, ty::Ty<'tcx>),
    /// The value is a callable without state that a root gives back: nothing comes back from it.
    Spent,
}

/// A reference that a callee returned into one of its arguments (DESIGN.md section 4.4).
#[derive(Clone, PartialEq)]
struct Lent<'tcx> {
    /// The borrowed argument place.
    target: Place<'tcx>,
    /// The local holding the write-back function: new referent value to new place value.
    wb: Local,
    /// True for a value that carries the reference (Option<&mut T>), false for the
    /// reference itself, whose Lean variable holds the referent.
    carrier: bool,
}

/// The borrows a future value holds until it is awaited.
#[derive(Clone, PartialEq)]
struct Held<'tcx> {
    /// The borrowed places, in the order the await returns their new values.
    places: Vec<Place<'tcx>>,
    /// True when creating the future ran no code, as for an async fn or an async block.
    /// Such a future may be dropped without an await.
    lazy: bool,
}

struct Pass<'c, 'a, 'tcx> {
    cx: &'c Cx<'a, 'tcx>,
    /// Parameters and captures. When one is a &mut, its Lean variable holds the referent.
    params: BTreeSet<Local>,
    /// &mut [T] locals whose address is taken. They become MutSlice variables.
    materialized: BTreeSet<Local>,
    /// Reference locals that a write-back model defines. Their Lean variable holds the
    /// referent, and every write to it is followed by the write-back.
    valued: BTreeSet<Local>,
    /// The local that holds the write-back function of each lending destination.
    wb_of: BTreeMap<Local, Local>,
    /// Slice parameters that are re-pointed into their own referent, each with the local of
    /// the function from its current window to the slice the caller passed.
    cursors: BTreeMap<Local, Local>,
    /// Cursors that are locals: each took over a whole slice parameter or capture by a move,
    /// and that parameter gets the slice back from the cursor at each return.
    taken: BTreeMap<Local, Local>,
    /// False while the dataflow iterates. Fresh locals are only made in the final sweep.
    emit: bool,
    /// The place that a slice made from a raw pointer borrows: raw memory, a unit local
    /// whose write-back stores the slice through the pointer (from_raw_parts_mut).
    memory: Option<Local>,
    /// The Rust path of the body, for the audit log.
    path: String,
    /// Tuple locals with the component that lends when the tuple is a handle: the one whose
    /// type keeps a borrow (OccupiedEntry::remove gives (T, VacantEntry<'a, T>)). None when
    /// more than one component keeps one.
    tuple_lends: BTreeMap<Local, Option<Place<'tcx>>>,
    /// The type of the callable parameter of a variant 'lend (fnstate.rs). A reference to it
    /// is a mutable reference to that parameter, which a closure may capture as its state.
    lend_ty: Option<ty::Ty<'tcx>>,
}

/// Merges the states of two predecessors. A disagreement poisons the entry.
fn join<'tcx>(a: &State<'tcx>, b: &State<'tcx>) -> State<'tcx> {
    let mut out = State::default();
    for k in a.refs.keys().chain(b.refs.keys()) {
        let v = match (a.refs.get(k), b.refs.get(k)) {
            (Some(x), Some(y)) if x == y => x.clone(),
            _ => Ref::Invalid("predecessors disagree on the borrowed place"),
        };
        out.refs.insert(*k, v);
    }
    for k in a.mats.keys().chain(b.mats.keys()) {
        let agreed = match (a.mats.get(k), b.mats.get(k)) {
            (Some(x), Some(y)) if x == y => *x,
            _ => None,
        };
        out.mats.insert(*k, agreed);
    }
    for k in a.futs.keys().chain(b.futs.keys()) {
        let agreed = match (a.futs.get(k), b.futs.get(k)) {
            (Some(x), Some(y)) if x == y => x.clone(),
            _ => None,
        };
        out.futs.insert(*k, agreed);
    }
    for k in a.wbs.keys().chain(b.wbs.keys()) {
        let agreed = match (a.wbs.get(k), b.wbs.get(k)) {
            (Some(x), Some(y)) if x == y => x.clone(),
            _ => None,
        };
        out.wbs.insert(*k, agreed);
    }
    for k in a.handles.keys().chain(b.handles.keys()) {
        let agreed = match (a.handles.get(k), b.handles.get(k)) {
            (Some(x), Some(y)) if x == y => x.clone(),
            _ => None,
        };
        out.handles.insert(*k, agreed);
    }
    out
}

pub fn run<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    let mut params: BTreeSet<Local> = (1..=body.arg_count).map(Local::from_usize).collect();
    params.extend(body.caps.iter().copied());
    let path = crate::names::path(cx.tcx, body.def_id)
        .map(|p| crate::names::rust_path(&p))
        .unwrap_or_default();
    let memory = raw_slices(cx, body).then(|| body.fresh(cx.tcx.types.unit));
    let tuple_lends = tuple_lends(cx.tcx, body);
    // The callable of a variant 'lend that is a parameter by value. A closure's capture of the
    // callable of its parent is a &mut already.
    let lend_ty = body
        .lend_param
        .filter(|p| !body.caps.contains(p))
        .map(|p| body.locals[p.as_usize()].ty);
    let mut pass = Pass {
        cx,
        params,
        materialized: BTreeSet::new(),
        valued: BTreeSet::new(),
        wb_of: BTreeMap::new(),
        cursors: BTreeMap::new(),
        taken: BTreeMap::new(),
        emit: false,
        memory,
        path,
        tuple_lends,
        lend_ty,
    };
    pass.find_materialized(body);
    pass.find_valued(body)?;
    pass.ret_lend(body)?;
    pass.find_cursors(body)?;
    let n = body.blocks.len();
    let preds = crate::cfg::preds(body);
    let order = crate::cfg::rpo(body);
    let mut exit: Vec<Option<State<'tcx>>> = vec![None; n];
    let entry_of = |b: usize, exit: &Vec<Option<State<'tcx>>>| -> State<'tcx> {
        let mut it = preds[b].iter().filter_map(|p| exit[*p].as_ref());
        let Some(first) = it.next() else {
            return State::default();
        };
        it.fold(first.clone(), |acc, s| join(&acc, s))
    };
    // Fixpoint over exit states. Errors wait for the final sweep, when states are stable.
    loop {
        let mut changed = false;
        for &b in &order {
            let mut st = entry_of(b, &exit);
            let mut scratch = Vec::new();
            let _ = pass.block(body, b, &mut st, &mut scratch);
            if exit[b].as_ref() != Some(&st) {
                exit[b] = Some(st);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    pass.emit = true;
    for &b in &order {
        let mut st = entry_of(b, &exit);
        let mut out = Vec::new();
        pass.block(body, b, &mut st, &mut out)?;
        body.blocks[b].stmts = out;
    }
    for (cursor, src) in &pass.taken {
        body.cursor_of.insert(*src, (*cursor, pass.cursors[cursor]));
    }
    pass.check_done(body)
}

impl<'c, 'a, 'tcx> Pass<'c, 'a, 'tcx> {
    fn find_materialized(&mut self, body: &Body<'tcx>) {
        for b in &body.blocks {
            for s in &b.stmts {
                let StmtKind::Assign(_, Rv::Mir(rv)) = &s.kind else {
                    continue;
                };
                let Some((src, true)) = borrow_of(rv) else {
                    continue;
                };
                let Some(l) = src.as_local() else { continue };
                let is_mut_slice =
                    matches!(mut_pointee(body.locals[l.as_usize()].ty), Some(t) if t.is_slice());
                if is_mut_slice && !self.params.contains(&l) {
                    self.materialized.insert(l);
                }
            }
        }
    }

    /// True for a local that has no Lean variable: a non-parameter &mut that is not
    /// materialized.
    fn is_ref_local(&self, body: &Body<'tcx>, l: Local) -> bool {
        mut_pointee(body.locals[l.as_usize()].ty).is_some()
            && !self.params.contains(&l)
            && !self.materialized.contains(&l)
            && !self.valued.contains(&l)
            && !self.is_fn_ref(body.locals[l.as_usize()].ty)
    }

    /// True for &mut F where F is a type parameter that its bounds make a callable. Its
    /// Lean value is the function. A function has no state to write back, so such a
    /// reference is a copy of the function (DESIGN.md 4.4). The callable of a variant 'lend
    /// has state: a reference to it borrows that parameter.
    fn is_fn_ref(&self, ty: ty::Ty<'tcx>) -> bool {
        mut_pointee(ty).is_some_and(|p| self.cx.fn_param(p).is_some() && Some(p) != self.lend_ty)
    }

    fn is_mut_param(&self, body: &Body<'tcx>, l: Local) -> bool {
        mut_pointee(body.locals[l.as_usize()].ty).is_some() && self.params.contains(&l)
    }

    /// The place a reference-typed operand points at, when the operand is a bare local.
    fn target(
        &self,
        body: &Body<'tcx>,
        st: &State<'tcx>,
        l: Local,
        span: rustc_span::Span,
    ) -> Res<Place<'tcx>> {
        if self.is_mut_param(body, l) || self.valued.contains(&l) {
            return Ok(self.cx.tcx.mk_place_deref(Place::from(l)));
        }
        match st.refs.get(&l) {
            Some(Ref::Alias(p)) => Ok(*p),
            Some(Ref::Invalid(why)) => self
                .cx
                .err(span, format!("conflicting mutable borrow: {why}")),
            None => self.cx.err(
                span,
                "unresolved mutable borrow: the reference has no known target",
            ),
        }
    }

    /// Rewrites a place so that its root is a value local.
    fn resolve(
        &self,
        body: &Body<'tcx>,
        st: &State<'tcx>,
        place: Place<'tcx>,
        span: rustc_span::Span,
    ) -> Res<Place<'tcx>> {
        let tcx = self.cx.tcx;
        let mut out = place;
        if self.is_ref_local(body, place.local) {
            let Some(PlaceElem::Deref) = place.projection.first() else {
                return self
                    .cx
                    .err(span, "a mutable reference is used as a value here");
            };
            let base = self.target(body, st, place.local, span)?;
            out = base.project_deeper(&place.projection[1..], tcx);
        } else if self.materialized.contains(&place.local) && !place.projection.is_empty() {
            return self.cx.err(
                span,
                "unsupported use of a slice reference whose address is taken",
            );
        }
        // A deref of &mut below the root would read a reference stored inside a value.
        let mut pty = rustc_middle::mir::PlaceTy::from_ty(body.locals[out.local.as_usize()].ty);
        for (i, elem) in out.projection.iter().enumerate() {
            if elem == PlaceElem::Deref && i > 0 && mut_pointee(pty.ty).is_some() {
                return self.cx.err(
                    span,
                    "a mutable reference stored inside a value is dereferenced",
                );
            }
            pty = pty.projection_ty(tcx, elem);
        }
        Ok(out)
    }

    /// Records where a rule of this pass fired. A survey run writes the log.
    fn note(&self, rule: &str, span: rustc_span::Span) {
        if self.emit {
            self.cx.borrow_log.borrow_mut().push(format!(
                "{rule}\t{}\t{}",
                self.path,
                self.cx.loc(span)
            ));
        }
    }

    /// Local l stands for a borrow and gets a new value as a whole. What was borrowed
    /// through its old referent has no place in the model any more, so every mapping
    /// through it is poisoned and a later use of one is an error.
    fn rebind(&self, st: &mut State<'tcx>, l: Local, span: rustc_span::Span) {
        let through =
            |p: &Place<'tcx>| p.local == l && p.projection.first() == Some(&PlaceElem::Deref);
        let mut hit = false;
        for r in st.refs.values_mut() {
            if matches!(r, Ref::Alias(p) if through(p)) {
                *r = Ref::Invalid("the reference it was borrowed through was assigned again");
                hit = true;
            }
        }
        for m in st.mats.values_mut() {
            if m.is_some_and(|p| through(&p)) {
                *m = None;
                hit = true;
            }
        }
        for h in st.handles.values_mut() {
            if h.as_ref().is_some_and(|h| h.places().iter().any(through)) {
                *h = None;
                hit = true;
            }
        }
        for (k, w) in st.wbs.iter_mut() {
            if *k != l && w.as_ref().is_some_and(|w| through(&w.target)) {
                *w = None;
                hit = true;
            }
        }
        for f in st.futs.values_mut() {
            if f.as_ref().is_some_and(|h| h.places.iter().any(through)) {
                *f = None;
                hit = true;
            }
        }
        if hit {
            self.note(
                "1 a lent reference is assigned again while its referent is borrowed",
                span,
            );
        }
    }

    /// A &mut parameter or capture stands for its referent, so it cannot be re-pointed.
    fn no_param_write(
        &self,
        body: &Body<'tcx>,
        dest: Place<'tcx>,
        span: rustc_span::Span,
    ) -> Res<()> {
        if dest.as_local().is_some_and(|l| self.is_mut_param(body, l)) {
            self.note("4 a &mut parameter or capture is assigned as a whole", span);
            return self.cx.err(
                span,
                "a mutable reference parameter or capture is assigned as a whole",
            );
        }
        Ok(())
    }

    /// After the sweep no statement may mention a reference local.
    fn check_done(&self, body: &mut Body<'tcx>) -> Res<()> {
        let mut bad: Option<Local> = None;
        let reach = crate::cfg::rpo(body);
        let tcx = self.cx.tcx;
        for b in reach {
            let blk = &mut body.blocks[b];
            let mut found = Vec::new();
            for s in &mut blk.stmts {
                crate::visit::stmt_places(tcx, s, &mut |p, _| {
                    found.extend(crate::visit::place_locals(p))
                });
            }
            crate::visit::term_places(tcx, &mut blk.term, &mut |p, _| {
                found.extend(crate::visit::place_locals(p))
            });
            let locals = &body.locals;
            if let Some(l) = found.into_iter().find(|l| {
                // A local with a Lean type of its own holds a materialized value.
                mut_pointee(locals[l.as_usize()].ty).is_some()
                    && locals[l.as_usize()].lean_ty.is_none()
                    && !self.params.contains(l)
                    && !self.materialized.contains(l)
                    && !self.valued.contains(l)
                    && !self.is_fn_ref(locals[l.as_usize()].ty)
            }) {
                bad = Some(l);
            }
        }
        match bad {
            Some(l) => self.cx.err(
                body.span,
                format!("unresolved mutable borrow: local {l:?} survives"),
            ),
            None => Ok(()),
        }
    }
}

/// The borrowed place of a borrow rvalue and whether the borrow is mutable.
/// The Rust path of slice::from_raw_parts_mut.
const RAW_SLICE_MUT: &str = "core::slice::raw::from_raw_parts_mut";

/// True when raw memory is on and the body makes a slice from a raw pointer.
fn raw_slices<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>) -> bool {
    cx.cfg.raw()
        && body.blocks.iter().flat_map(|b| &b.stmts).any(|s| {
            matches!(&s.kind, StmtKind::Call { func: Callee::Fn(def, _), .. }
                if crate::names::path(cx.tcx, *def).is_ok_and(|p| crate::names::rust_path(&p) == RAW_SLICE_MUT))
        })
}

/// For each tuple local whose type keeps a borrow, the component a handle of that type lends
/// through: the one component whose type has a lifetime, or None when several have one.
fn tuple_lends<'tcx>(
    tcx: ty::TyCtxt<'tcx>,
    body: &Body<'tcx>,
) -> BTreeMap<Local, Option<Place<'tcx>>> {
    let region = |t: ty::Ty<'tcx>| {
        t.walk()
            .any(|a| matches!(a.kind(), ty::GenericArgKind::Lifetime(_)))
    };
    let mut out = BTreeMap::new();
    for (i, decl) in body.locals.iter().enumerate() {
        let ty::Tuple(ts) = decl.ty.kind() else {
            continue;
        };
        let keeps: Vec<usize> = (0..ts.len()).filter(|&k| region(ts[k])).collect();
        let local = Local::from_usize(i);
        match keeps.as_slice() {
            [] => {}
            [k] => {
                let field = rustc_abi::FieldIdx::from_usize(*k);
                out.insert(
                    local,
                    Some(tcx.mk_place_field(Place::from(local), field, ts[*k])),
                );
            }
            _ => {
                out.insert(local, None);
            }
        }
    }
    out
}

fn borrow_of<'tcx>(rv: &rustc_middle::mir::Rvalue<'tcx>) -> Option<(Place<'tcx>, bool)> {
    use rustc_middle::mir::{BorrowKind, Rvalue};
    match rv {
        Rvalue::Ref(_, BorrowKind::Mut { .. }, p) => Some((*p, true)),
        Rvalue::Ref(_, _, p) => Some((*p, false)),
        Rvalue::Reborrow(_, m, p) => Some((*p, m.is_mut())),
        _ => None,
    }
}

impl<'c, 'a, 'tcx> Pass<'c, 'a, 'tcx> {
    fn block(
        &mut self,
        body: &mut Body<'tcx>,
        b: usize,
        st: &mut State<'tcx>,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<()> {
        let span = body.blocks[b].term_span;
        if b == 0 {
            self.cursors_enter(span, out);
        }
        for s in body.blocks[b].stmts.clone() {
            self.stmt(body, st, s, out)?;
        }
        if matches!(body.blocks[b].term, Term::Return) {
            self.cursors_leave(span, out);
        }
        let mut term = body.blocks[b].term.clone();
        let mut err = None;
        crate::visit::term_places(self.cx.tcx, &mut term, &mut |p, _| match self
            .resolve(body, st, *p, span)
        {
            Ok(q) => *p = q,
            Err(e) => err = Some(e),
        });
        if let Some(e) = err {
            return Err(e);
        }
        if self.emit {
            body.blocks[b].term = term;
        }
        Ok(())
    }

    fn stmt(
        &mut self,
        body: &mut Body<'tcx>,
        st: &mut State<'tcx>,
        s: Stmt<'tcx>,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<()> {
        let span = s.span;
        let sets_result = match &s.kind {
            StmtKind::Assign(d, _)
            | StmtKind::Call { dest: d, .. }
            | StmtKind::Await { dest: d, .. } => d.as_local() == Some(RESULT),
            _ => false,
        };
        self.stmt_inner(body, st, s, out)?;
        if sets_result {
            self.ret_writeback(body, st, span, out)?;
        }
        // The place and the write-back of each reference a call returned: a cleanup block that
        // refills a place behind it reaches the borrowed value through it (ir.rs ref_lents).
        if self.emit {
            for (l, w) in &st.wbs {
                let Some(w) = w.as_ref().filter(|w| !w.carrier) else {
                    continue;
                };
                let lent = Some((w.target, w.wb));
                let seen = body.ref_lents.entry(*l).or_insert(lent);
                if *seen != lent {
                    *seen = None;
                }
            }
        }
        Ok(())
    }

    fn stmt_inner(
        &mut self,
        body: &mut Body<'tcx>,
        st: &mut State<'tcx>,
        mut s: Stmt<'tcx>,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<()> {
        match &s.kind {
            StmtKind::StorageDead(l) => {
                // The scope of l ends. Its mapping ends with it. A reference that a model
                // lent keeps its write-back: a reborrow of its referent can outlive it, and
                // a write through that reborrow still has to go back.
                st.refs.remove(l);
                st.mats.remove(l);
                if !self.valued.contains(l) {
                    st.wbs.remove(l);
                } else if st
                    .refs
                    .values()
                    .any(|r| matches!(r, Ref::Alias(p) if p.local == *l))
                {
                    self.note("1 a reborrow outlives the reference a model lent", s.span);
                }
                st.handles.remove(l);
                return self.end_future(st, *l, s.span);
            }
            StmtKind::Await { .. } => return self.await_(body, st, s, out),
            StmtKind::Unwind(..) => {
                unreachable!("unwind markers come after this pass (drops_gen.rs)")
            }
            StmtKind::Drop(p) => {
                let bare = p.projection.is_empty();
                if bare && st.futs.contains_key(&p.local) {
                    return self.end_future(st, p.local, s.span);
                }
                if bare {
                    // Every write to a handle was synced at once, so its drop changes nothing.
                    st.handles.remove(&p.local);
                }
                if bare
                    && (self.is_ref_local(body, p.local) || self.materialized.contains(&p.local))
                {
                    return Ok(());
                }
            }
            StmtKind::Assign(dest, rv) => {
                let (dest, rv) = (*dest, rv.clone());
                return self.assign(body, st, dest, rv, s.span, out);
            }
            StmtKind::Call { .. } => return self.call(body, st, s, out),
            StmtKind::Assert { .. } => {}
        }
        self.no_future_use(st, &mut s)?;
        self.resolve_all(body, st, &mut s)?;
        out.push(s);
        Ok(())
    }

    /// Resolves every place of a statement. A bare reference local is an error here.
    fn resolve_all(&self, body: &Body<'tcx>, st: &State<'tcx>, s: &mut Stmt<'tcx>) -> Res<()> {
        let span = s.span;
        let mut err = None;
        crate::visit::stmt_places(
            self.cx.tcx,
            s,
            &mut |p, _| match self.resolve(body, st, *p, span) {
                Ok(q) => *p = q,
                Err(e) => err = Some(e),
            },
        );
        err.map_or(Ok(()), Err)
    }

    /// Bookkeeping after a write to a resolved place.
    fn after_write(
        &self,
        st: &mut State<'tcx>,
        dest: Place<'tcx>,
        span: rustc_span::Span,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<()> {
        // A materialized slice is synced into the place it borrows after every write.
        match st.mats.get(&dest.local).copied() {
            Some(Some(target)) => {
                let read = rustc_middle::mir::Operand::Copy(Place::from(dest.local));
                let kind =
                    StmtKind::Assign(target, Rv::Model("core.slice.MutSlice.backing", vec![read]));
                out.push(Stmt { kind, span });
                self.after_write(st, target, span, out)?;
            }
            Some(None) => {
                return self.cx.err(span, "conflicting mutable borrow: predecessors disagree on the place a slice reference writes back to");
            }
            None => {}
        }
        // A handle: recover the borrowed collection from it at once. A tuple lends through
        // its one component that keeps the borrow.
        match st.handles.get(&dest.local).cloned() {
            Some(Some(Hold::Lent(target))) => {
                let lender = match self.tuple_lends.get(&dest.local) {
                    None => Place::from(dest.local),
                    Some(Some(component)) => *component,
                    Some(None) => {
                        return self.cx.err(
                            span,
                            "a tuple keeps mutable borrows in more than one component",
                        );
                    }
                };
                let read = rustc_middle::mir::Operand::Copy(lender);
                out.push(Stmt {
                    kind: StmtKind::Assign(target, Rv::Finish(read)),
                    span,
                });
                self.after_write(st, target, span, out)?;
            }
            // A writer around references: each place is the referent in the field that holds
            // its reference.
            Some(Some(Hold::Wrapped(targets, ty))) => {
                let leaves = wrapped_leaves(self.cx.tcx, Place::from(dest.local), ty)
                    .or_else(|e| self.cx.err(span, e))?;
                if leaves.len() != targets.len() {
                    return self.cx.err(span, format!("a value of type {ty} wraps {} mutable references and borrows {} places", leaves.len(), targets.len()));
                }
                for (target, leaf) in targets.into_iter().zip(leaves) {
                    let read = rustc_middle::mir::Operand::Copy(leaf);
                    out.push(Stmt {
                        kind: StmtKind::Assign(target, Rv::Use(read)),
                        span,
                    });
                    self.after_write(st, target, span, out)?;
                }
            }
            Some(None) => {
                return self.cx.err(span, "conflicting mutable borrow: predecessors disagree on the place a handle borrows");
            }
            None => {}
        }
        // A reference lent by a write-back model: hand the new referent back at once.
        match st.wbs.get(&dest.local).cloned() {
            Some(Some(lent)) if !lent.carrier => {
                use rustc_middle::mir::Operand;
                let (f, v) = (
                    Operand::Copy(Place::from(lent.wb)),
                    Operand::Copy(Place::from(dest.local)),
                );
                out.push(Stmt {
                    kind: StmtKind::Assign(lent.target, Rv::Apply(f, v)),
                    span,
                });
                self.after_write(st, lent.target, span, out)?;
            }
            Some(None) => {
                return self.cx.err(span, "conflicting mutable borrow: the write-back of this reference is unknown here (predecessors disagree, or the iterator that lent it moved on)");
            }
            _ => {}
        }
        // A mapping through an index is only valid for the index value it was made with.
        if let Some(l) = dest.as_local() {
            for r in st.refs.values_mut() {
                if matches!(r, Ref::Alias(p) if p.projection.iter().any(|e| e == PlaceElem::Index(l)))
                {
                    *r = Ref::Invalid("an index of the borrowed place was reassigned");
                }
            }
        }
        Ok(())
    }
}

impl<'c, 'a, 'tcx> Pass<'c, 'a, 'tcx> {
    fn assign(
        &mut self,
        body: &mut Body<'tcx>,
        st: &mut State<'tcx>,
        dest: Place<'tcx>,
        rv: Rv<'tcx>,
        span: rustc_span::Span,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<()> {
        use rustc_middle::mir::{CastKind, Operand, Rvalue};
        if let Some(d) = dest
            .as_local()
            .filter(|l| self.is_fn_ref(body.locals[l.as_usize()].ty) && !self.params.contains(l))
        {
            // A reference to a callable is a copy of the function value.
            let src = match &rv {
                Rv::Mir(mir) => match (borrow_of(mir), mir) {
                    (Some((p, _)), _) => Some(p),
                    (None, Rvalue::Use(Operand::Move(p) | Operand::Copy(p), _)) => Some(*p),
                    _ => None,
                },
                _ => None,
            };
            let Some(src) = src else {
                return self
                    .cx
                    .err(span, "unsupported definition of a reference to a callable");
            };
            let src = self.resolve(body, st, src, span)?;
            out.push(Stmt {
                kind: StmtKind::Assign(Place::from(d), Rv::Use(Operand::Copy(src))),
                span,
            });
            return Ok(());
        }
        if let Some(p) = dest.as_local().filter(|l| self.cursors.contains_key(l)) {
            return self.repoint(body, st, p, &rv, span, out);
        }
        let dest_ref = dest
            .as_local()
            .filter(|l| self.is_ref_local(body, *l) || self.materialized.contains(l));
        let Some(d) = dest_ref else {
            self.no_param_write(body, dest, span)?;
            if let Rv::Mir(Rvalue::Aggregate(kind, ops)) = &rv {
                if matches!(**kind, rustc_middle::mir::AggregateKind::Closure(..))
                    && ops.iter().any(|o| self.mut_capture(body, o))
                {
                    let ops: Vec<Operand<'tcx>> = ops.iter().cloned().collect();
                    return self.stateful_closure(body, st, dest, kind.clone(), ops, span, out);
                }
            }
            if dest.as_local() == Some(RESULT)
                && body.ret_lend.is_some()
                && self.valued.contains(&RESULT)
                && self.result_reference(body, st, &rv, span, out)?
            {
                return Ok(());
            }
            if self.lend_assign(body, st, dest, &rv, span, out)? {
                return Ok(());
            }
            // A plain value replaces what the local held. It carries no borrow.
            if let Some(l) = dest.as_local().filter(|l| !self.valued.contains(l)) {
                self.unlend(st, l);
                st.wbs.remove(&l);
                st.handles.remove(&l);
            }
            // A borrowing future that moves keeps its borrows.
            if let (
                Some(d),
                Rv::Use(Operand::Move(src)) | Rv::Mir(Rvalue::Use(Operand::Move(src), _)),
            ) = (dest.as_local(), &rv)
            {
                if let Some(l) = src.as_local().filter(|l| st.futs.contains_key(l)) {
                    let held = st.futs.remove(&l).expect("checked");
                    st.futs.insert(d, held);
                    if self.emit {
                        body.locals[d.as_usize()].lean_ty =
                            body.locals[l.as_usize()].lean_ty.clone();
                    }
                    out.push(Stmt {
                        kind: StmtKind::Assign(dest, rv),
                        span,
                    });
                    return Ok(());
                }
            }
            if let (Rv::Mir(Rvalue::Aggregate(kind, ops)), Some(RESULT), true) =
                (&rv, dest.as_local(), body.ret_lend.is_some())
            {
                let refs: Vec<Local> = ops
                    .iter()
                    .filter_map(|o| o.place())
                    .filter_map(|p| p.as_local())
                    .filter(|l| self.is_ref_local(body, *l))
                    .collect();
                if let [r] = refs[..] {
                    let ops: Vec<Operand<'tcx>> = ops.iter().cloned().collect();
                    return self.result_carrier(body, st, kind.clone(), ops, r, span, out);
                }
            }
            if let Rv::Mir(Rvalue::Aggregate(kind, ops)) = &rv {
                if matches!(**kind, rustc_middle::mir::AggregateKind::Coroutine(..)) {
                    let ops: Vec<Operand<'tcx>> = ops.iter().cloned().collect();
                    return self.coroutine_value(body, st, dest, kind.clone(), ops, span, out);
                }
            }
            let mut s = Stmt {
                kind: StmtKind::Assign(dest, rv),
                span,
            };
            self.no_future_use(st, &mut s)?;
            self.view_reads(body, &mut s, out);
            self.resolve_all(body, st, &mut s)?;
            let StmtKind::Assign(dest, _) = &s.kind else {
                unreachable!()
            };
            let dest = *dest;
            out.push(s);
            return self.after_write(st, dest, span, out);
        };
        // The destination is a reference. Find the place it will point at.
        let Rv::Mir(rv) = &rv else {
            return self
                .cx
                .err(span, "unsupported definition of a mutable reference");
        };
        let target = match (borrow_of(rv), rv) {
            (Some((src, true)), _) => match src.as_local() {
                Some(l) if self.materialized.contains(&l) => Place::from(l),
                Some(l) if self.is_ref_local(body, l) => {
                    return self.cx.err(
                        span,
                        "a reference to a mutable reference is only supported for slices",
                    );
                }
                // A callee could swap the local for another value of its type, and the
                // local would then stand for the wrong borrow.
                Some(l)
                    if self.is_mut_param(body, l)
                        || self.valued.contains(&l)
                        || st.wbs.contains_key(&l) =>
                {
                    self.note(
                        "5 a mutable reference to a local that stands for a borrow",
                        span,
                    );
                    return self.cx.err(
                        span,
                        "a mutable reference is taken to a local that stands for a borrow",
                    );
                }
                Some(l) if st.futs.contains_key(&l) => {
                    self.note(
                        "8 a reference to a future that holds a mutable borrow",
                        span,
                    );
                    return self.cx.err(
                        span,
                        "a future that holds a mutable borrow is used other than by an await",
                    );
                }
                _ => self.resolve(body, st, src, span)?,
            },
            // A move, a reborrow by copy or an unsizing coercion forwards the borrow.
            (None, Rvalue::Use(Operand::Move(p) | Operand::Copy(p), _))
            | (
                None,
                Rvalue::Cast(CastKind::PointerCoercion(..), Operand::Move(p) | Operand::Copy(p), _),
            ) if p.projection.is_empty() => self.target(body, st, p.local, span)?,
            _ => {
                return self
                    .cx
                    .err(span, "unsupported definition of a mutable reference");
            }
        };
        self.bind_ref(body, st, d, target, span, out)
    }

    /// A read through a materialized slice reference sees the window that the reference
    /// still covers. The window is bound to a new local and the place is rooted there.
    ///
    /// ```text
    ///  n = Len((*buf))        v = MutSlice.view buf
    ///                         n = Len(v)
    /// ```
    fn view_reads(&self, body: &mut Body<'tcx>, s: &mut Stmt<'tcx>, out: &mut Vec<Stmt<'tcx>>) {
        let tcx = self.cx.tcx;
        let span = s.span;
        let mats = &self.materialized;
        crate::visit::stmt_places(tcx, s, &mut |p, how| {
            let through = p.projection.first() == Some(&PlaceElem::Deref);
            if !matches!(how, crate::visit::Use::Read) || !through || !mats.contains(&p.local) {
                return;
            }
            let Some(slice) = mut_pointee(body.locals[p.local.as_usize()].ty) else {
                return;
            };
            let v = body.fresh(slice);
            let read = rustc_middle::mir::Operand::Copy(Place::from(p.local));
            out.push(Stmt {
                kind: StmtKind::Assign(
                    Place::from(v),
                    Rv::Model("core.slice.MutSlice.view", vec![read]),
                ),
                span,
            });
            *p = Place::from(v).project_deeper(&p.projection[1..], tcx);
        });
    }

    /// Points reference local d at target. A materialized d gets its MutSlice value here.
    fn bind_ref(
        &mut self,
        body: &mut Body<'tcx>,
        st: &mut State<'tcx>,
        d: Local,
        target: Place<'tcx>,
        span: rustc_span::Span,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<()> {
        if !self.materialized.contains(&d) {
            st.refs.insert(d, Ref::Alias(target));
            return Ok(());
        }
        if target
            .projection
            .iter()
            .any(|e| matches!(e, PlaceElem::Index(_)))
        {
            return self.cx.err(
                span,
                "slice reference into an indexed place has its address taken",
            );
        }
        if self.emit {
            let elem = match mut_pointee(body.locals[d.as_usize()].ty).map(|t| t.kind()) {
                Some(ty::Slice(e)) => *e,
                _ => return self.cx.err(span, "materialized reference is not a slice"),
            };
            self.cx.external(
                "core.slice.MutSlice",
                "helper: a &mut [T] used as a value (DESIGN.md 4.4)".into(),
            );
            body.locals[d.as_usize()].lean_ty = Some(format!(
                "(core.slice.MutSlice {})",
                self.cx.ty_in(elem, span)?
            ));
        }
        let read = rustc_middle::mir::Operand::Copy(target);
        let kind = StmtKind::Assign(
            Place::from(d),
            Rv::Model("core.slice.MutSlice.new", vec![read]),
        );
        out.push(Stmt { kind, span });
        st.mats.insert(d, Some(target));
        Ok(())
    }
}

/// True when a callee that takes its argument i as &mut T, for its type parameter T, can
/// only change the value in place: it has no other value of type T to put there.
///
/// ```text
///  mem::swap<T>(&mut T, &mut T)       another input has type T          false
///  mem::take<T: Default>(&mut T) -> T the result has type T             false
///  Write::write<B: BufMut>(.., &mut B) BufMut cannot make a B           true
///  Iterator::next(&mut self)           the receiver of a trait method    true
/// ```
///
/// A value of type T can only come from another input, or from a bound of T with an item
/// that makes one: a function that returns Self without taking self by value, or a
/// constant of type Self. The receiver of a trait method is exempt from the bound check,
/// because its impl is written for the type of the value.
fn in_place_only<'tcx>(
    tcx: ty::TyCtxt<'tcx>,
    def: rustc_hir::def_id::DefId,
    param: ty::ParamTy,
    i: usize,
) -> bool {
    let mentions = |t: ty::Ty<'tcx>, index: u32| {
        t.walk().any(
            |a| matches!(a.as_type().map(|t| t.kind()), Some(ty::Param(p)) if p.index == index),
        )
    };
    let sig = tcx.fn_sig(def).skip_binder().skip_binder();
    if mentions(sig.output(), param.index)
        || sig
            .inputs()
            .iter()
            .enumerate()
            .any(|(j, t)| j != i && mentions(*t, param.index))
    {
        return false;
    }
    if param.index == 0 && tcx.trait_of_assoc(def).is_some() {
        return true;
    }
    // Every trait the parameter is bound by, with supertraits.
    let mut work: Vec<rustc_hir::def_id::DefId> = Vec::new();
    for clause in tcx.clauses_of(def).instantiate_identity(tcx).clauses {
        let Some(t) = clause.skip_normalization().as_trait_clause() else {
            continue;
        };
        if matches!(t.skip_binder().self_ty().kind(), ty::Param(p) if p.index == param.index) {
            work.push(t.skip_binder().trait_ref.def_id);
        }
    }
    let mut seen = Vec::new();
    while let Some(tr) = work.pop() {
        if seen.contains(&tr) {
            continue;
        }
        seen.push(tr);
        for item in tcx.associated_items(tr).in_definition_order() {
            if item.is_fn() {
                let sig = tcx.fn_sig(item.def_id).skip_binder().skip_binder();
                let by_value = sig
                    .inputs()
                    .first()
                    .is_some_and(|t| matches!(t.kind(), ty::Param(p) if p.index == 0));
                let out = sig.output();
                let makes = !out.is_ref() && mentions(out, 0);
                if makes && !by_value {
                    return false;
                }
            } else if !item.is_type()
                && mentions(
                    tcx.type_of(item.def_id)
                        .instantiate_identity()
                        .skip_normalization(),
                    0,
                )
            {
                return false;
            }
        }
        for sup in tcx.explicit_super_clauses_of(tr).iter_identity_copied() {
            let (sup, _) = sup.skip_normalization();
            work.extend(
                sup.as_trait_clause()
                    .map(|s| s.skip_binder().trait_ref.def_id),
            );
        }
    }
    true
}

/// Traits whose impls at the adapters of bytes (ADAPTERS) and at &mut T are the ones of bytes:
/// each method calls the methods of the inner writers and leaves every reference in its field.
const KEEPS_REFS: &[&str] = &["bytes::buf::buf_mut::BufMut", "bytes::buf::buf_impl::Buf"];

/// The adapters of bytes that a wrapped value may be built of when a callee reaches it through a
/// bound of KEEPS_REFS. The orphan rule leaves their impls of those traits to bytes.
const ADAPTERS: &[&str] = &[
    "bytes::buf::limit::Limit",
    "bytes::buf::chain::Chain",
    "bytes::buf::take::Take",
];

/// Checks a callee that receives the mutable references of a wrapped value of type t as its
/// argument i: the wrapper by value or by &mut, or a reference that the result wraps. Lean
/// writes a reference as its referent, so a callee that put another reference into the wrapper
/// would read back as a new value of the borrowed place. The callee must take the value as a
/// type parameter that nothing else names, so it can make no other value of that type, and
/// each bound of the parameter must be a trait without methods or of KEEPS_REFS.
///
/// ```text
///  callee                                   bound   impls reached          verdict
///  fill<T>(&mut T)                          none    none                   kept
///  Write::write<B: BufMut>(.., &mut B)      BufMut  bytes' Limit, Chain    kept
///  flip(&mut Ch<&mut A, &mut A>)            typed for the wrapper          refused
///  g<B: Flip>(&mut B)                       Flip    its impl may swap      refused
/// ```
///
/// A bound of KEEPS_REFS reaches the impls of the wrapper types and of each &mut L in t: the
/// wrappers must be ADAPTERS, and each referent L must implement the trait itself, so that the
/// impl at &mut L is the forwarding impl of bytes (no other impl may overlap it).
fn keeps_refs<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    def: rustc_hir::def_id::DefId,
    i: usize,
    t: ty::Ty<'tcx>,
) -> Result<(), String> {
    let tcx = cx.tcx;
    let refused =
        "a callee that could replace a mutable reference inside a wrapped value receives one";
    let sig = tcx.fn_sig(def).skip_binder().skip_binder();
    let Some(declared) = sig.inputs().get(i).copied() else {
        return Err(format!("{refused}: argument {i} has no declared type"));
    };
    let (param, by_ref) = match declared.kind() {
        ty::Param(p) => (*p, false),
        ty::Ref(_, inner, m) if m.is_mut() => match inner.kind() {
            ty::Param(p) => (*p, true),
            _ => {
                return Err(format!(
                    "{refused}: the callee is written for the type {declared}, so it can reach the references"
                ));
            }
        },
        _ => {
            return Err(format!(
                "{refused}: the callee is written for the type {declared}, so it can reach the references"
            ));
        }
    };
    let mentions = |u: ty::Ty<'tcx>| {
        u.walk().any(|a| matches!(a.as_type().map(|x| *x.kind()), Some(ty::Param(p)) if p.index == param.index))
    };
    if sig
        .inputs()
        .iter()
        .enumerate()
        .any(|(j, u)| j != i && mentions(*u))
        || (by_ref && mentions(sig.output()))
    {
        return Err(format!(
            "{refused}: another input or the result of the callee names its type parameter {}",
            param.name
        ));
    }
    // The bounds of the parameter, with their supertraits. Self of a trait method has its trait.
    let mut work: Vec<rustc_hir::def_id::DefId> = Vec::new();
    if param.index == 0 {
        work.extend(tcx.trait_of_assoc(def));
    }
    for clause in tcx.clauses_of(def).instantiate_identity(tcx).clauses {
        let Some(tr) = clause.skip_normalization().as_trait_clause() else {
            continue;
        };
        if matches!(tr.skip_binder().self_ty().kind(), ty::Param(p) if p.index == param.index) {
            work.push(tr.skip_binder().trait_ref.def_id);
        }
    }
    let mut seen = Vec::new();
    let mut kept = Vec::new();
    while let Some(tr) = work.pop() {
        if seen.contains(&tr) {
            continue;
        }
        seen.push(tr);
        let path =
            crate::names::rust_path(&crate::names::path(tcx, tr).map_err(|e| e.to_string())?);
        if KEEPS_REFS.contains(&path.as_str()) {
            kept.push(tr);
        } else if tcx
            .associated_items(tr)
            .in_definition_order()
            .next()
            .is_some()
        {
            return Err(format!(
                "{refused}: the bound {path} of its type parameter {} reaches impls that could",
                param.name
            ));
        }
        for sup in tcx.explicit_super_clauses_of(tr).iter_identity_copied() {
            let (sup, _) = sup.skip_normalization();
            work.extend(
                sup.as_trait_clause()
                    .map(|s| s.skip_binder().trait_ref.def_id),
            );
        }
    }
    for tr in kept {
        for part in t.walk().filter_map(|g| g.as_type()) {
            match part.kind() {
                ty::Adt(adt, _) if mut_refs(part) > 0 => {
                    let path = crate::names::rust_path(
                        &crate::names::path(tcx, adt.did()).map_err(|e| e.to_string())?,
                    );
                    if !ADAPTERS.contains(&path.as_str()) {
                        return Err(format!(
                            "{refused}: a bound of bytes reaches the impls of {path}, which is no adapter of bytes"
                        ));
                    }
                }
                ty::Ref(_, inner, m) if m.is_mut() => {
                    let goal = ty::TraitRef::new(tcx, tr, [*inner]);
                    let met = match tcx
                        .try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(goal))
                    {
                        Ok(goal) => tcx
                            .codegen_select_candidate(tenv.as_query_input(goal))
                            .is_ok(),
                        Err(_) => false,
                    };
                    if !met {
                        return Err(format!(
                            "{refused}: {inner} does not implement a bound of bytes itself, so the impl at &mut {inner} need not be the one of bytes"
                        ));
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// The places of the mutable references that a value of type t at root holds, in the order of a
/// walk of t: the referent of each, reached through the fields that hold its reference.
///
/// ```text
///  t                                       leaves
///  Limit<&mut A>                           *root.inner
///  Limit<Chain<Limit<&mut A>, &mut B>>     *root.inner.a.inner, *root.inner.b
/// ```
///
/// A data type is followed only when dropping it runs no code of its own (no Drop impl) and
/// each type parameter that carries a reference is the declared type of exactly one field and
/// is named by no other field. That field then holds the reference that was passed in, and a
/// drop of the value leaves the referent where it is.
fn wrapped_leaves<'tcx>(
    tcx: ty::TyCtxt<'tcx>,
    root: Place<'tcx>,
    t: ty::Ty<'tcx>,
) -> Result<Vec<Place<'tcx>>, String> {
    let mut out = Vec::new();
    leaves_into(tcx, root, t, &mut out)?;
    Ok(out)
}

fn leaves_into<'tcx>(
    tcx: ty::TyCtxt<'tcx>,
    root: Place<'tcx>,
    t: ty::Ty<'tcx>,
    out: &mut Vec<Place<'tcx>>,
) -> Result<(), String> {
    match t.kind() {
        ty::Ref(_, inner, m) if m.is_mut() && !crate::types::value_ref(*inner) => {
            if mut_refs(*inner) > 0 {
                return Err(format!(
                    "a value wraps a mutable reference to {inner}, which holds mutable references itself"
                ));
            }
            // Lean writes a &mut [T] inside a value as a window into its slice, not as the slice.
            if matches!(inner.kind(), ty::Slice(_) | ty::Str) {
                return Err(format!(
                    "a value wraps a mutable reference to the slice {inner}, which Lean writes as a window and not as the place it borrows"
                ));
            }
            out.push(tcx.mk_place_deref(root));
            Ok(())
        }
        ty::Tuple(parts) => {
            for (k, p) in parts.iter().enumerate() {
                if mut_refs(p) > 0 {
                    leaves_into(
                        tcx,
                        tcx.mk_place_field(root, rustc_abi::FieldIdx::from_usize(k), p),
                        p,
                        out,
                    )?;
                }
            }
            Ok(())
        }
        ty::Adt(adt, args) if adt.is_struct() && adt.destructor(tcx).is_none() => {
            let fields = &adt.non_enum_variant().fields;
            let declared = |f: &ty::FieldDef| {
                tcx.type_of(f.did)
                    .instantiate_identity()
                    .skip_normalization()
            };
            for (k, arg) in args.iter().enumerate() {
                let Some(a) = arg.as_type().filter(|a| mut_refs(*a) > 0) else {
                    continue;
                };
                let names = |d: ty::Ty<'tcx>| {
                    d.walk().any(|g| matches!(g.as_type().map(|x| *x.kind()), Some(ty::Param(p)) if p.index as usize == k))
                };
                let holders: Vec<_> = fields
                    .iter_enumerated()
                    .filter(|(_, f)| names(declared(f)))
                    .collect();
                match holders.as_slice() {
                    [(idx, f)] if matches!(declared(f).kind(), ty::Param(p) if p.index as usize == k) =>
                    {
                        leaves_into(tcx, tcx.mk_place_field(root, *idx, a), a, out)?;
                    }
                    _ => {
                        return Err(format!(
                            "{t} holds a mutable reference at a type parameter that is not the declared type of exactly one of its fields"
                        ));
                    }
                }
            }
            Ok(())
        }
        _ => Err(format!(
            "a value of type {t} keeps mutable borrows in a way the extractor does not follow (a data type with a Drop impl, an enum, or another container)"
        )),
    }
}

/// For each argument of def: the position, among the type parameters that its declared result
/// type names in a walk of it, of the parameter the argument is declared as, when it is declared
/// as a bare type parameter that the result names. The arguments a result wraps then come in
/// the order of the references in the result type (wrapped_leaves).
fn result_slots<'tcx>(
    tcx: ty::TyCtxt<'tcx>,
    def: rustc_hir::def_id::DefId,
) -> Result<Vec<Option<usize>>, String> {
    let sig = tcx.fn_sig(def).skip_binder().skip_binder();
    let out = sig.output();
    if mut_refs(out) > 0 {
        return Err(format!(
            "the declared result {out} wraps a mutable reference of its own"
        ));
    }
    let mut named: Vec<u32> = Vec::new();
    let mut twice = BTreeSet::new();
    for g in out.walk() {
        if let Some(ty::Param(p)) = g.as_type().map(|x| *x.kind()) {
            if named.contains(&p.index) {
                twice.insert(p.index);
            } else {
                named.push(p.index);
            }
        }
    }
    let mut used = BTreeSet::new();
    let mut slots = Vec::new();
    for input in sig.inputs() {
        let slot = match input.kind() {
            ty::Param(p) if named.contains(&p.index) => {
                if twice.contains(&p.index) || !used.insert(p.index) {
                    return Err(format!(
                        "the declared result {out} names the type parameter {} more than once, or two arguments are declared as it",
                        p.name
                    ));
                }
                named.iter().position(|i| *i == p.index)
            }
            _ => None,
        };
        slots.push(slot);
    }
    Ok(slots)
}

/// Calls whose result is the mutable reference that their first argument carries. They
/// return it or do not return.
const UNWRAPS: &[&str] = &[
    "core::option::Option::unwrap",
    "core::option::Option::expect",
];

/// Calls whose result carries the mutable reference that their first argument carries.
const CARRIES: &[&str] = &["core::ops::try_trait::Try::branch"];

/// Calls whose result holds no reference at all, although its type has room for one: the
/// early exit of ? builds None or Err from a residual that holds none.
const EMPTY_CARRIERS: &[&str] = &["core::ops::try_trait::FromResidual::from_residual"];

/// The return place.
const RESULT: Local = Local::from_u32(0);

/// Calls that take a mutable iterator by reference and return a reference into the
/// collection it borrows (DESIGN.md 4.4, mutable iterators).
const LENDS_ITEM: &[&str] = &[
    "core::iter::traits::iterator::Iterator::next",
    "core::iter::traits::double_ended::DoubleEndedIterator::next_back",
];

/// Calls whose result is the same reference as their first argument.
const FORWARDS: &[&str] = &[
    "core::array::Array::as_mut_slice",
    "core::pin::Pin::new_unchecked",
    "core::pin::Pin::get_mut",
    "core::pin::Pin::as_mut",
];

impl<'c, 'a, 'tcx> Pass<'c, 'a, 'tcx> {
    fn call(
        &mut self,
        body: &mut Body<'tcx>,
        st: &mut State<'tcx>,
        s: Stmt<'tcx>,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<()> {
        use rustc_middle::mir::Operand;
        let (tcx, span) = (self.cx.tcx, s.span);
        let StmtKind::Call {
            dest,
            mut func,
            mut args,
            ..
        } = s.kind
        else {
            unreachable!()
        };
        let item_lender = self.item_lender(body, st, &func, &args, dest, span)?;
        if let Some(h) = item_lender {
            // The iterator moves on, so a reference it lent before may not be written any more.
            self.unlend(st, h);
        }
        let dest_ref = dest
            .as_local()
            .filter(|l| self.is_ref_local(body, *l) || self.materialized.contains(l));
        if let Some(d) = dest_ref {
            let forwards = match &func {
                Callee::Fn(def, _) => FORWARDS
                    .contains(&crate::names::rust_path(&crate::names::path(tcx, *def)?).as_str()),
                Callee::Value(_) => false,
            };
            let first = args
                .first()
                .and_then(|a| a.place())
                .filter(|p| p.projection.is_empty());
            let (true, Some(p)) = (forwards, first) else {
                return self.cx.err(
                    span,
                    "a function that returns a mutable reference has no write-back model",
                );
            };
            let target = self.target(body, st, p.local, span)?;
            return self.bind_ref(body, st, d, target, span, out);
        }
        // The reference leaves the value that carried it through a call. Its variable gets
        // the referent and keeps the write-back.
        let carrier = args
            .first()
            .and_then(|a| a.place())
            .and_then(|p| p.as_local())
            .filter(|l| {
                st.wbs
                    .get(l)
                    .is_some_and(|w| w.as_ref().is_some_and(|w| w.carrier))
            });
        let unwraps = match &func {
            Callee::Fn(def, _) => {
                UNWRAPS.contains(&crate::names::rust_path(&crate::names::path(tcx, *def)?).as_str())
            }
            Callee::Value(_) => false,
        };
        if let (true, Some(src), Some(d)) = (
            unwraps,
            carrier,
            dest.as_local().filter(|l| self.valued.contains(l)),
        ) {
            for a in args.iter_mut().skip(1) {
                self.resolve_operand(body, st, a, span)?;
            }
            let lent = st.wbs.remove(&src).flatten().expect("checked");
            self.rebind(st, d, span);
            out.push(Stmt {
                kind: StmtKind::Call {
                    dest,
                    func,
                    args,
                    outs: vec![],
                    mut_generic: false,
                    lend: false,
                    extra: vec![],
                    handle_wb: false,
                    of_fn: false,
                },
                span,
            });
            st.wbs.insert(
                d,
                Some(Lent {
                    carrier: false,
                    ..lent
                }),
            );
            return Ok(());
        }
        let carries_on = match &func {
            Callee::Fn(def, _) => {
                CARRIES.contains(&crate::names::rust_path(&crate::names::path(tcx, *def)?).as_str())
            }
            Callee::Value(_) => false,
        };
        if let (true, Some(src), Some(d)) = (
            carries_on,
            carrier,
            dest.as_local().filter(|l| !self.valued.contains(l)),
        ) {
            for a in args.iter_mut().skip(1) {
                self.resolve_operand(body, st, a, span)?;
            }
            let lent = st.wbs.remove(&src).flatten().expect("checked");
            if self.emit {
                self.cx.carrier.set(true);
                let carried = self.cx.ty_in(body.locals[d.as_usize()].ty, span);
                self.cx.carrier.set(false);
                body.locals[d.as_usize()].lean_ty = Some(carried?);
            }
            out.push(Stmt {
                kind: StmtKind::Call {
                    dest,
                    func,
                    args,
                    outs: vec![],
                    mut_generic: false,
                    lend: false,
                    extra: vec![],
                    handle_wb: false,
                    of_fn: false,
                },
                span,
            });
            st.wbs.insert(
                d,
                Some(Lent {
                    carrier: true,
                    ..lent
                }),
            );
            return Ok(());
        }
        self.no_param_write(body, dest, span)?;
        let dest_ty = body.place_ty(tcx, dest).ty;
        let mut dest_refs = mut_refs(dest_ty);
        let empty_carrier = match &func {
            Callee::Fn(def, _) => EMPTY_CARRIERS
                .contains(&crate::names::rust_path(&crate::names::path(tcx, *def)?).as_str()),
            Callee::Value(_) => false,
        };
        if empty_carrier
            && dest_refs > 0
            && args.iter().all(|a| mut_refs(body.operand_ty(tcx, a)) == 0)
        {
            // No argument holds a reference, so the result holds none. It is a plain value
            // of the type with the referent in place.
            if self.emit && dest.projection.is_empty() {
                self.cx.carrier.set(true);
                let carried = self.cx.ty_in(dest_ty, span);
                self.cx.carrier.set(false);
                body.locals[dest.local.as_usize()].lean_ty = Some(carried?);
            }
            dest_refs = 0;
        }
        let mut lent = Vec::new();
        // Arguments that point at a whole local which stands for a borrow.
        let mut pointed = 0;
        let declared = match &func {
            Callee::Fn(def, _) => tcx
                .fn_sig(*def)
                .skip_binder()
                .skip_binder()
                .inputs()
                .to_vec(),
            Callee::Value(_) => vec![],
        };
        // Borrows that the result keeps alive. Only a future may keep one: it returns the
        // new value of the place when it is awaited.
        let (kept, lazy) = match &func {
            Callee::Fn(def, _) if tcx.def_kind(*def).is_fn_like() => (
                crate::captures::kept_borrows(tcx, *def),
                tcx.asyncness(*def).is_async(),
            ),
            _ => (vec![], false),
        };
        let future_out = self.cx.future_output(dest_ty);
        let mut held = Vec::new();
        // A borrow can only live on in a result whose type has a place for a lifetime. The
        // declared signature alone would also count Option<Self::Output>, which for
        // Self = &mut Shared is a plain value.
        let dest_has_region = dest_ty
            .walk()
            .any(|a| matches!(a.kind(), ty::GenericArgKind::Lifetime(_)));
        let flows = match &func {
            Callee::Fn(def, _) if tcx.def_kind(*def).is_fn_like() && dest_has_region => {
                crate::captures::handle_flows(tcx, *def)
            }
            _ => vec![],
        };
        let tenv = ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(body.def_id));
        let mut by_generic = false;
        // Arguments whose mutable references the result wraps at type parameters: the index of
        // each and the places it brings.
        let mut wrapped: Vec<(usize, Vec<Place<'tcx>>)> = Vec::new();
        let mut by_lend = false;
        let mut extra: Vec<usize> = Vec::new();
        let mut of_fn = false;
        let mut from_handle = false;
        // Places to update after the call: (place, local with the new value, how the place
        // comes back from that local).
        let mut writes: Vec<(Place<'tcx>, Local, Back<'tcx>)> = Vec::new();
        for (i, a) in args.iter_mut().enumerate() {
            if a.place()
                .and_then(|p| p.as_local())
                .is_some_and(|l| st.futs.contains_key(&l))
            {
                return self.cx.err(
                    span,
                    "a future that holds a mutable borrow is used other than by an await",
                );
            }
            // A handle passed by value. Either the result keeps its borrow, or the callee
            // uses it up and the model returns its final state.
            if let Some(l) = a
                .place()
                .and_then(|p| p.as_local())
                .filter(|l| st.handles.contains_key(l))
            {
                self.unlend(st, l);
                let (Operand::Move(_), Some(Some(hold))) = (&*a, st.handles.remove(&l)) else {
                    return self.cx.err(span, "a value that keeps a mutable borrow is used in a way the extractor does not follow");
                };
                if flows.get(i).copied().unwrap_or(false) {
                    if future_out.is_some() || !dest.projection.is_empty() {
                        return self.cx.err(span, "a value that keeps a mutable borrow moves into a future or a projected place");
                    }
                    from_handle = true;
                    match hold {
                        Hold::Lent(target) => lent.push(target),
                        Hold::Wrapped(places, t) => {
                            let Callee::Fn(def, _) = &func else {
                                return self.cx.err(span, "a callable value receives a value that wraps mutable references");
                            };
                            keeps_refs(self.cx, tenv, *def, i, t)
                                .or_else(|e| self.cx.err(span, e))?;
                            wrapped.push((i, places));
                        }
                    }
                } else {
                    let o = if self.emit {
                        body.fresh(body.operand_ty(tcx, a))
                    } else {
                        Local::from_usize(0)
                    };
                    if self.emit {
                        body.locals[o.as_usize()].lean_ty =
                            body.locals[l.as_usize()].lean_ty.clone();
                    }
                    match hold {
                        Hold::Lent(target) => writes.push((target, o, Back::Finish)),
                        // A model that uses up a writer around references returns it as it is
                        // at its drop. Each borrowed place is read back from the field that
                        // holds its reference, as after a write to the writer.
                        Hold::Wrapped(places, t) => {
                            let Callee::Fn(def, gargs) = &func else {
                                return self.cx.err(span, "a callable value uses up a value that wraps mutable references");
                            };
                            if !crate::raw_bytes::uses_up_wrapped(self.cx, *def, *gargs) {
                                return self.cx.err(span, "a value that wraps mutable references is used up by a call, which could keep the references: only a model that gives the value back as it is at its drop may take it (raw_bytes.rs uses_up_wrapped)");
                            }
                            keeps_refs(self.cx, tenv, *def, i, t)
                                .or_else(|e| self.cx.err(span, e))?;
                            writes.push((Place::from(o), o, Back::Wrapped(places, t)));
                        }
                    }
                    by_lend = true;
                    extra.push(i);
                }
                continue;
            }
            // The callable of a variant 'lend goes by value to an extracted function, whose own
            // variant 'lend gives it back with its new state (fnstate.rs).
            // A temporary that took the callable by a move has its type (fnstate.rs aliases).
            let moves_callable = |lp: &Local| matches!(&*a, Operand::Move(q) if q.projection.is_empty() && (q.local == *lp || (self.lend_ty.is_some() && body.locals[q.local.as_usize()].ty == body.locals[lp.as_usize()].ty)));
            if let Some(lp) = body.lend_param.filter(moves_callable) {
                // A root of an imported crate whose callable has state takes it the same way.
                let extracted = match &func {
                    Callee::Fn(def, _) if !def.is_local() => {
                        crate::captures::lend_param_of(self.cx, *def)? == Some(i)
                    }
                    Callee::Fn(def, _) => {
                        !tcx.trait_of_assoc(*def).is_some_and(|t| tcx.is_fn_trait(t))
                            && self.cx.class(*def)? == crate::cx::Class::Extract
                    }
                    Callee::Value(_) => false,
                };
                if extracted {
                    let o = if self.emit {
                        body.fresh(body.locals[lp.as_usize()].ty)
                    } else {
                        Local::from_usize(0)
                    };
                    if self.emit {
                        body.locals[o.as_usize()].lean_ty =
                            body.locals[lp.as_usize()].lean_ty.clone();
                    }
                    by_lend = true;
                    extra.push(i);
                    writes.push((Place::from(lp), o, Back::Use));
                    continue;
                }
            }
            // A callable without state goes to a root whose callable has state: its Lean value
            // becomes an FnSt over the state (), which never changes, and the root gives it back
            // spent (Std/FnState.lean ofFn1). Its drop runs nothing, so its type has no drop glue.
            if let Callee::Fn(def, _) = &func {
                if crate::captures::lend_param_of(self.cx, *def)? == Some(i) {
                    let t = body.operand_ty(tcx, a);
                    if !matches!(t.kind(), ty::Closure(..)) {
                        return self.cx.err(span, format!("{} takes a callable with state, and this call passes a value of type {t}, which is no closure", tcx.def_path_str(*def)));
                    }
                    if t.needs_drop(tcx, tenv) {
                        return self.cx.err(span, format!("{} takes a callable with state, and this call passes a closure without state whose captures have a destructor, which its FnSt would not run", tcx.def_path_str(*def)));
                    }
                    self.resolve_operand(body, st, a, span)?;
                    let o = if self.emit {
                        body.fresh(t)
                    } else {
                        Local::from_usize(0)
                    };
                    by_lend = true;
                    of_fn = true;
                    extra.push(i);
                    writes.push((Place::from(o), o, Back::Spent));
                    continue;
                }
            }
            if a.place().is_some_and(|p| {
                st.wbs
                    .get(&p.local)
                    .is_some_and(|w| w.as_ref().is_none_or(|w| w.carrier))
            }) {
                return self.cx.err(
                    span,
                    "a value that holds a mutable reference is passed to a call",
                );
            }
            if self.is_fn_ref(body.operand_ty(tcx, a)) {
                // A callable passed by reference is the function value. Nothing comes back.
                self.resolve_operand(body, st, a, span)?;
                continue;
            }
            let Some(pointee) = mut_pointee(body.operand_ty(tcx, a)) else {
                self.resolve_operand(body, st, a, span)?;
                continue;
            };
            let Some(p) = a.place().filter(|p| p.projection.is_empty()) else {
                return self
                    .cx
                    .err(span, "mutable reference argument is not a local");
            };
            let target = self.target(body, st, p.local, span)?;
            // A callee that gets a wrapped value by &mut could put other references into it.
            if let Some(Some(Hold::Wrapped(_, t))) =
                target.as_local().and_then(|l| st.handles.get(&l)).cloned()
            {
                let Callee::Fn(def, _) = &func else {
                    return self.cx.err(
                        span,
                        "a callable value receives a value that wraps mutable references",
                    );
                };
                keeps_refs(self.cx, tenv, *def, i, t).or_else(|e| self.cx.err(span, e))?;
            }
            if target
                .as_local()
                .is_some_and(|l| st.handles.contains_key(&l) || st.mats.contains_key(&l))
            {
                // The reference points at a handle or a slice variable as a whole. That is
                // fine for a callee written for the type of the value, which changes the
                // value in place. A callee that takes any type could swap it for another
                // value, and the variable would then stand for the wrong borrow.
                let own = match (&func, declared.get(i).and_then(|t| mut_pointee(*t))) {
                    (Callee::Fn(def, _), Some(inner)) => match inner.kind() {
                        ty::Param(param) => in_place_only(tcx, *def, *param, i),
                        _ => true,
                    },
                    _ => false,
                };
                pointed += 1;
                if (!own && item_lender.is_none()) || pointed > 1 {
                    self.note("5 a reference to a value that keeps a mutable borrow goes to a callee that could replace it", span);
                    return self.cx.err(span, "a reference to a value that keeps a mutable borrow is passed to a callee that could replace the value");
                }
            }
            // The reference enters through a type parameter of the callee.
            let through_param = declared.get(i).is_some_and(|t| mut_pointee(*t).is_none());
            if through_param && flows.get(i).copied().unwrap_or(false) {
                // The reference enters through a type parameter that the result type names
                // (bytes::Buf::take on &mut B gives Take<&mut B>). The result wraps the
                // reference, so it is a handle on the borrowed place. Its Lean value is the
                // wrapper around the referent, the same as for an owned argument.
                if !dest.projection.is_empty() || future_out.is_some() {
                    return self.cx.err(
                        span,
                        "a wrapped mutable reference moves into a future or a projected place",
                    );
                }
                if let Callee::Fn(def, _) = &func {
                    keeps_refs(self.cx, tenv, *def, i, body.operand_ty(tcx, a))
                        .or_else(|e| self.cx.err(span, e))?;
                }
                *a = Operand::Copy(target);
                wrapped.push((i, vec![target]));
                continue;
            }
            by_generic |= through_param;
            if through_param {
                extra.push(i);
            }
            *a = Operand::Copy(target);
            if kept.get(i).copied().unwrap_or(false) {
                if !dest.projection.is_empty() {
                    return self.cx.err(span, "a call result that keeps a mutable borrow alive is stored into a projected place");
                }
                if future_out.is_some() {
                    held.push(target);
                    continue;
                }
                lent.push(target);
                let generated = match &func {
                    Callee::Fn(def, _) => self.cx.is_generated(*def)?,
                    Callee::Value(_) => false,
                };
                if !(generated && dest_refs > 0) {
                    continue;
                }
                // A generated function that returns a reference also returns the argument
                // as it is at its return, because its body may have changed other parts.
            }
            let o = if self.emit {
                body.fresh(pointee)
            } else {
                Local::from_usize(0)
            };
            if self.emit {
                if let Some(l) = target.as_local() {
                    body.locals[o.as_usize()].lean_ty = body.locals[l.as_usize()].lean_ty.clone();
                }
            }
            writes.push((target, o, Back::Use));
        }
        if let Callee::Value(op) = &mut func {
            self.resolve_operand(body, st, op, span)?;
        }
        // A call through the callable parameter of a variant 'lend changes its state, which
        // comes back first (fnstate.rs, Commonware.Std.FnSt.run).
        if let Some(p) = body
            .lend_param
            .filter(|p| self.calls_through(&func, &args, *p))
        {
            let o = if self.emit {
                body.fresh(body.locals[p.as_usize()].ty)
            } else {
                Local::from_usize(0)
            };
            if self.emit {
                body.locals[o.as_usize()].lean_ty = body.locals[p.as_usize()].lean_ty.clone();
            }
            writes.insert(0, (Place::from(p), o, Back::Use));
        }
        // A slice made from a raw pointer borrows raw memory: its write-back stores the new
        // slice through the pointer and returns no value (Core/RawMem.lean fromRawPartsMut).
        if let (Some(m), Callee::Fn(def, _)) = (self.memory, &func) {
            if lent.is_empty()
                && crate::names::rust_path(&crate::names::path(tcx, *def)?) == RAW_SLICE_MUT
            {
                lent.push(Place::from(m));
            }
        }
        // A result that holds a mutable reference needs a write-back model: exactly one
        // reference, into exactly one argument.
        // An item of a mutable iterator borrows the collection through the iterator. Its
        // write-back puts the item into the iterator, which then gives the collection back.
        if let Some(h) = item_lender {
            lent.push(Place::from(h));
        }
        let valued_dest = dest.as_local().is_some_and(|l| self.valued.contains(&l));
        let mut lender = None;
        let mut new_handle = None;
        match (&lent[..], dest_refs) {
            // The result wraps the references of its arguments at type parameters: a handle on
            // all their places, in the order its type holds the references.
            ([], _) if !wrapped.is_empty() => {
                let Callee::Fn(def, _) = &func else {
                    return self.cx.err(span, "a callable value wraps mutable references in its result");
                };
                let slots = result_slots(tcx, *def).or_else(|e| self.cx.err(span, e))?;
                let mut order = Vec::new();
                for (i, places) in wrapped {
                    let Some(slot) = slots.get(i).copied().flatten() else {
                        return self.cx.err(span, "a mutable reference flows into a call result whose declared type does not name the parameter it is passed as");
                    };
                    order.push((slot, places));
                }
                order.sort_by_key(|(slot, _)| *slot);
                let places: Vec<Place<'tcx>> = order.into_iter().flat_map(|(_, p)| p).collect();
                let leaves = wrapped_leaves(tcx, dest, dest_ty).or_else(|e| self.cx.err(span, e))?;
                if leaves.len() != places.len() {
                    return self.cx.err(span, format!("call result {dest_ty} wraps {} mutable references and its arguments bring {}", leaves.len(), places.len()));
                }
                if self.emit {
                    self.cx.carrier.set(true);
                    let carried = self.cx.ty_in(dest_ty, span);
                    self.cx.carrier.set(false);
                    body.locals[dest.local.as_usize()].lean_ty = Some(carried?);
                }
                new_handle = Some(Hold::Wrapped(places, dest_ty));
            }
            (_, _) if !wrapped.is_empty() => {
                return self.cx.err(span, "a call result wraps mutable references and keeps a borrow of another kind");
            }
            ([], 0) => {}
            // The result keeps the borrow without a visible reference: it is a handle.
            ([target], 0) if dest.projection.is_empty() => new_handle = Some(Hold::Lent(*target)),
            ([], _) => return self.cx.err(span, format!("call result {dest_ty} holds a mutable reference that borrows no argument")),
            ([target], 1) if valued_dest || carries_mut(dest_ty) => {
                // One function local per destination. It is made on first use, so the dataflow
                // and the final sweep name the same local.
                let wb = match self.wb_of.get(&dest.local) {
                    Some(w) => *w,
                    None => {
                        let w = body.fresh(tcx.types.unit);
                        self.wb_of.insert(dest.local, w);
                        w
                    }
                };
                if self.emit {
                    let referent = dest_ty.walk().find_map(|a| match a.as_type().map(|t| t.kind()) {
                        Some(ty::Ref(_, inner, m)) if m.is_mut() => Some(*inner),
                        _ => None,
                    });
                    let place_ty = match target.as_local().and_then(|l| body.locals[l.as_usize()].lean_ty.clone()) {
                        Some(t) => t,
                        None => self.cx.ty(body.place_ty(tcx, *target).ty, span)?,
                    };
                    let referent_ty = self.cx.ty_in(referent.expect("counted"), span)?;
                    body.locals[wb.as_usize()].lean_ty = Some(format!("({referent_ty} \u{2192} M {place_ty})"));
                    if !valued_dest {
                        // The carrier is the same value with each reference replaced by its referent.
                        self.cx.carrier.set(true);
                        let carried = self.cx.ty_in(dest_ty, span);
                        self.cx.carrier.set(false);
                        body.locals[dest.local.as_usize()].lean_ty = Some(carried?);
                    }
                }
                lender = Some(Lent { target: *target, wb, carrier: !valued_dest });
            }
            _ => return self.cx.err(span, "a call result that keeps mutable borrows alive must hold one reference into one argument"),
        }
        let dest = if valued_dest {
            dest
        } else {
            self.resolve(body, st, dest, span)?
        };
        // The model returns its result, then the write-back function, then the new values of
        // the other mutable arguments.
        // The write-back of an iterator item is made below from the moved iterator.
        let outs = lender
            .iter()
            .filter(|_| item_lender.is_none())
            .map(|l| l.wb)
            .chain(writes.iter().map(|w| w.1))
            .collect();
        let handle_wb = from_handle && lender.is_some();
        out.push(Stmt {
            kind: StmtKind::Call {
                dest,
                func,
                args,
                outs,
                mut_generic: by_generic,
                lend: by_lend,
                extra,
                handle_wb,
                of_fn,
            },
            span,
        });
        // The destination has a new value. What it stood for before is gone.
        if let Some(l) = dest.as_local() {
            self.unlend(st, l);
            st.wbs.remove(&l);
            st.handles.remove(&l);
            if self.valued.contains(&l) {
                self.rebind(st, l, span);
            }
        }
        // Creating a handle can already change the place it borrows, and so can its drop.
        // The handle is registered before the write is recorded, so the place is read back
        // from it at once.
        if let Some(hold) = new_handle {
            st.handles.insert(dest.local, Some(hold));
            self.note("2 a handle is created", span);
        }
        self.after_write(st, dest, span, out)?;
        if let Some(l) = lender {
            if from_handle {
                // The callee used up a handle and may have changed the collection already, so
                // the write-back is applied once right away.
                if l.carrier {
                    return self.cx.err(
                        span,
                        "a handle is turned into a value that carries a mutable reference",
                    );
                }
                let (f, v) = (
                    Operand::Copy(Place::from(l.wb)),
                    Operand::Copy(Place::from(dest.local)),
                );
                out.push(Stmt {
                    kind: StmtKind::Assign(l.target, Rv::Apply(f, v)),
                    span,
                });
                self.after_write(st, l.target, span, out)?;
            }
            st.wbs.insert(dest.local, Some(l));
        }
        if let (false, Some(fut_out)) = (held.is_empty(), future_out) {
            if self.emit {
                body.locals[dest.local.as_usize()].lean_ty =
                    Some(self.held_ty(body, fut_out, &held, span)?);
            }
            st.futs
                .insert(dest.local, Some(Held { places: held, lazy }));
        }
        for (target, o, back) in writes {
            let value = Operand::Move(Place::from(o));
            let rv = match back {
                Back::Use => Rv::Use(value),
                Back::Finish => Rv::Finish(value),
                Back::Spent => continue,
                Back::Wrapped(places, t) => {
                    let before = st.handles.insert(o, Some(Hold::Wrapped(places, t)));
                    self.after_write(st, Place::from(o), span, out)?;
                    match before {
                        Some(h) => st.handles.insert(o, h),
                        None => st.handles.remove(&o),
                    };
                    continue;
                }
            };
            out.push(Stmt {
                kind: StmtKind::Assign(target, rv),
                span,
            });
            self.after_write(st, target, span, out)?;
        }
        if let (Some(h), Some(Some(l))) = (item_lender, st.wbs.get(&dest.local)) {
            let back = Rv::Model(
                "Commonware.Std.LendsItem.back",
                vec![Operand::Copy(Place::from(h))],
            );
            out.push(Stmt {
                kind: StmtKind::Assign(Place::from(l.wb), back),
                span,
            });
        }
        Ok(())
    }

    /// The handle h of next(&mut h) when h is a mutable iterator: its items are references
    /// into the collection that h borrows. Commonware.Std.LendsItem.back h v puts the item
    /// that the last next lent back into h.
    fn item_lender(
        &self,
        body: &Body<'tcx>,
        st: &State<'tcx>,
        func: &Callee<'tcx>,
        args: &[rustc_middle::mir::Operand<'tcx>],
        dest: Place<'tcx>,
        span: rustc_span::Span,
    ) -> Res<Option<Local>> {
        let tcx = self.cx.tcx;
        let Callee::Fn(def, _) = func else {
            return Ok(None);
        };
        if !LENDS_ITEM.contains(&crate::names::rust_path(&crate::names::path(tcx, *def)?).as_str())
            || mut_refs(body.place_ty(tcx, dest).ty) != 1
        {
            return Ok(None);
        }
        let Some(r) = args
            .first()
            .and_then(|a| a.place())
            .and_then(|p| p.as_local())
            .filter(|l| self.is_ref_local(body, *l))
        else {
            return Ok(None);
        };
        let Some(h) = self
            .target(body, st, r, span)?
            .as_local()
            .filter(|l| matches!(st.handles.get(l), Some(Some(Hold::Lent(_)))))
        else {
            return Ok(None);
        };
        let hty = crate::types::peel(body.locals[h.as_usize()].ty);
        let ty::Adt(adt, _) = hty.kind() else {
            return self.cx.err(
                span,
                format!("a mutable iterator of type {hty} is not a data type"),
            );
        };
        let name = self.cx.lean_name(adt.did())?;
        if !self.cx.has_instance("Commonware.Std.LendsItem", &name) {
            return self.cx.err(span, format!("an iterator of type {hty} lends references into the collection it borrows, and no hand model says where an item goes back (an instance of Commonware.Std.LendsItem for {name})"));
        }
        self.note(
            "9 an iterator lends an item of the collection it borrows",
            span,
        );
        Ok(Some(h))
    }

    /// True when the call goes through the callable parameter p of a variant 'lend.
    fn calls_through(
        &self,
        func: &Callee<'tcx>,
        args: &[rustc_middle::mir::Operand<'tcx>],
        p: Local,
    ) -> bool {
        let tcx = self.cx.tcx;
        match func {
            Callee::Value(op) => op.place() == Some(Place::from(p)),
            Callee::Fn(def, _) => {
                tcx.trait_of_assoc(*def).is_some_and(|t| tcx.is_fn_trait(t))
                    && args.first().and_then(|a| a.place()) == Some(Place::from(p))
            }
        }
    }

    /// A captured value of a closure that is a mutable reference, not one to a callable.
    fn mut_capture(&self, body: &Body<'tcx>, op: &rustc_middle::mir::Operand<'tcx>) -> bool {
        let t = body.operand_ty(self.cx.tcx, op);
        mut_pointee(t).is_some() && !self.is_fn_ref(t)
    }

    /// A closure that captures one mutable reference (fnstate.rs). Its value is a
    /// Commonware.Std.FnSt whose state starts as the referent, and it is a handle on the
    /// borrowed place, which is read back from it after every write.
    #[allow(clippy::too_many_arguments)]
    fn stateful_closure(
        &mut self,
        body: &mut Body<'tcx>,
        st: &mut State<'tcx>,
        dest: Place<'tcx>,
        kind: Box<rustc_middle::mir::AggregateKind<'tcx>>,
        mut ops: Vec<rustc_middle::mir::Operand<'tcx>>,
        span: rustc_span::Span,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<()> {
        use rustc_middle::mir::{Operand, Rvalue};
        let tcx = self.cx.tcx;
        let Some(d) = dest.as_local() else {
            return self.cx.err(
                span,
                "a closure that keeps a mutable borrow is stored in a part of a value",
            );
        };
        let muts: Vec<usize> = (0..ops.len())
            .filter(|i| self.mut_capture(body, &ops[*i]))
            .collect();
        let [k] = muts[..] else {
            return self
                .cx
                .err(span, "a closure captures more than one mutable reference");
        };
        let Some(r) = ops[k]
            .place()
            .filter(|p| p.projection.is_empty())
            .map(|p| p.local)
        else {
            return self
                .cx
                .err(span, "mutable reference argument is not a local");
        };
        // Commonware.Std.FnSt drops without running code, so the closure may own nothing with
        // a destructor.
        let tenv = ty::TypingEnv::post_analysis(tcx, body.def_id);
        if ops
            .iter()
            .any(|o| body.operand_ty(tcx, o).needs_drop(tcx, tenv))
        {
            return self.cx.err(
                span,
                "a closure that keeps a mutable borrow also owns a value with a destructor",
            );
        }
        let target = self.target(body, st, r, span)?;
        if target.as_local().is_some_and(|l| {
            st.handles.contains_key(&l) || st.mats.contains_key(&l) || st.futs.contains_key(&l)
        }) {
            return self.cx.err(
                span,
                "a closure captures a mutable reference to a value that keeps a mutable borrow",
            );
        }
        ops[k] = Operand::Copy(target);
        if self.emit {
            let Some((inputs, output)) = self.cx.callable_sig(body.locals[d.as_usize()].ty) else {
                return self.cx.err(span, "a closure without a signature");
            };
            if inputs.len() > 2 {
                return self
                    .cx
                    .err(span, "a callable with state takes more than two arguments");
            }
            let state = match target
                .as_local()
                .and_then(|l| body.locals[l.as_usize()].lean_ty.clone())
            {
                Some(t) => t,
                None => self.cx.ty(body.place_ty(tcx, target).ty, span)?,
            };
            body.locals[d.as_usize()].lean_ty =
                Some(self.cx.fnst_ty(inputs, output, &state, span)?);
        }
        let mut s = Stmt {
            kind: StmtKind::Assign(
                dest,
                Rv::Mir(Rvalue::Aggregate(kind, ops.into_iter().collect())),
            ),
            span,
        };
        self.no_future_use(st, &mut s)?;
        self.view_reads(body, &mut s, out);
        self.resolve_all(body, st, &mut s)?;
        out.push(s);
        self.unlend(st, d);
        st.wbs.remove(&d);
        st.handles.insert(d, Some(Hold::Lent(target)));
        self.note("10 a closure keeps a mutable borrow", span);
        self.after_write(st, dest, span, out)
    }

    /// Handle h moves on, is used up or gets a new value. A reference it lent before would
    /// write back into a state of h that is gone, so every such reference is poisoned and a
    /// later write through one is an error.
    fn unlend(&self, st: &mut State<'tcx>, h: Local) {
        if !st.handles.contains_key(&h) {
            return;
        }
        for w in st.wbs.values_mut() {
            if w.as_ref().is_some_and(|w| w.target == Place::from(h)) {
                *w = None;
            }
        }
    }

    fn resolve_operand(
        &self,
        body: &Body<'tcx>,
        st: &State<'tcx>,
        op: &mut rustc_middle::mir::Operand<'tcx>,
        span: rustc_span::Span,
    ) -> Res<()> {
        let mut err = None;
        crate::visit::operand_places(self.cx.tcx, op, &mut |p, _| match self
            .resolve(body, st, *p, span)
        {
            Ok(q) => *p = q,
            Err(e) => err = Some(e),
        });
        err.map_or(Ok(()), Err)
    }
}

/// Futures that hold mutable borrows (DESIGN.md section 4.4).
///
/// Invariant: such a future is only moved, awaited or dropped. The await is the single point
/// where the borrowed places change, and they receive the values the future returns. A
/// future whose creation may already have run code must be awaited: dropping it would lose
/// what that code did to the borrowed places.
impl<'c, 'a, 'tcx> Pass<'c, 'a, 'tcx> {
    /// The scope or value of local l ends.
    fn end_future(&self, st: &mut State<'tcx>, l: Local, span: rustc_span::Span) -> Res<()> {
        match st.futs.remove(&l) {
            Some(Some(h)) if !h.lazy => self.cx.err(
                span,
                "a future that holds a mutable borrow is dropped without an await",
            ),
            // Awaited on one path and not on another. Whether dropping it is harmless is not
            // known here, so this is rejected.
            Some(None) => self.cx.err(
                span,
                "a future that holds a mutable borrow is awaited on some paths only",
            ),
            _ => Ok(()),
        }
    }

    /// Rejects a statement that reads a borrowing future in any way this pass does not model.
    fn no_future_use(&self, st: &State<'tcx>, s: &mut Stmt<'tcx>) -> Res<()> {
        // A lent reference or the value that carries it may not be copied around as a whole.
        // A shared borrow of a handle only reads it.
        let shared = matches!(&s.kind, StmtKind::Assign(_, Rv::Mir(rv)) if matches!(borrow_of(rv), Some((_, false))));
        let mut whole = false;
        crate::visit::stmt_places(self.cx.tcx, s, &mut |p, usage| {
            let tracked =
                st.wbs.contains_key(&p.local) || (!shared && st.handles.contains_key(&p.local));
            whole |= usage == crate::visit::Use::Read && p.projection.is_empty() && tracked;
        });
        if whole {
            return self.cx.err(s.span, "a value that keeps a mutable borrow is used in a way the extractor does not follow");
        }
        if st.futs.is_empty() {
            return Ok(());
        }
        let reads = crate::visit::stmt_reads(self.cx.tcx, s);
        match reads.iter().find(|l| st.futs.contains_key(l)) {
            Some(_) => self.cx.err(
                s.span,
                "a future that holds a mutable borrow is used other than by an await",
            ),
            None => Ok(()),
        }
    }

    /// The Lean type of a future of output type out that also returns the places it borrows.
    fn held_ty(
        &self,
        body: &Body<'tcx>,
        out: ty::Ty<'tcx>,
        places: &[Place<'tcx>],
        span: rustc_span::Span,
    ) -> Res<String> {
        let mut parts = vec![self.cx.ty_in(out, span)?];
        for p in places {
            let own = p
                .as_local()
                .and_then(|l| body.locals[l.as_usize()].lean_ty.clone());
            parts.push(match own {
                Some(t) => t,
                None => self.cx.ty(body.place_ty(self.cx.tcx, *p).ty, span)?,
            });
        }
        Ok(format!("(Future {})", crate::types::product(parts)))
    }

    fn await_(
        &mut self,
        body: &mut Body<'tcx>,
        st: &mut State<'tcx>,
        s: Stmt<'tcx>,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<()> {
        use rustc_middle::mir::Operand;
        let span = s.span;
        let StmtKind::Await {
            dest, fut, path, ..
        } = s.kind
        else {
            unreachable!()
        };
        self.no_param_write(body, dest, span)?;
        if st.handles.contains_key(&fut.local) {
            // The await runs code that changes the borrowed place, and the awaited value
            // is used up, so nothing is left to read the place back from.
            self.note(
                "3 an awaited value keeps a mutable borrow inside its type",
                span,
            );
            return self.cx.err(span, "an awaited value keeps a mutable borrow inside its type: its effect on the borrowed place is not modelled");
        }
        let held = match fut.as_local().and_then(|l| st.futs.remove(&l)) {
            Some(Some(h)) => h.places,
            Some(None) => {
                return self.cx.err(span, "conflicting mutable borrow: predecessors disagree on what the awaited future borrows");
            }
            None => Vec::new(),
        };
        let fut = self.resolve(body, st, fut, span)?;
        let dest = self.resolve(body, st, dest, span)?;
        let mut outs = Vec::new();
        for p in &held {
            let o = if self.emit {
                body.fresh(body.place_ty(self.cx.tcx, *p).ty)
            } else {
                Local::from_usize(0)
            };
            if self.emit {
                // The new value has the Lean type of the place, also when that is a model type.
                let own = p
                    .as_local()
                    .and_then(|l| body.locals[l.as_usize()].lean_ty.clone());
                let value_ty = self.cx.ty(body.locals[o.as_usize()].ty, span)?;
                body.locals[o.as_usize()].lean_ty = Some(own.unwrap_or(value_ty));
            }
            outs.push(o);
        }
        out.push(Stmt {
            kind: StmtKind::Await {
                dest,
                fut,
                outs: outs.clone(),
                path,
                drops: vec![],
                views: vec![],
            },
            span,
        });
        self.after_write(st, dest, span, out)?;
        for (p, o) in held.into_iter().zip(outs) {
            out.push(Stmt {
                kind: StmtKind::Assign(p, Rv::Use(Operand::Move(Place::from(o)))),
                span,
            });
            self.after_write(st, p, span, out)?;
        }
        Ok(())
    }
}

impl<'c, 'a, 'tcx> Pass<'c, 'a, 'tcx> {
    /// An async block or the body of an async fn as a value. Each &mut it captures becomes a
    /// borrow the future holds, and the capture is the current value of the borrowed place.
    #[allow(clippy::too_many_arguments)]
    fn coroutine_value(
        &mut self,
        body: &mut Body<'tcx>,
        st: &mut State<'tcx>,
        dest: Place<'tcx>,
        kind: Box<rustc_middle::mir::AggregateKind<'tcx>>,
        mut ops: Vec<rustc_middle::mir::Operand<'tcx>>,
        span: rustc_span::Span,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<()> {
        use rustc_middle::mir::{Operand, Rvalue};
        let tcx = self.cx.tcx;
        let Some(d) = dest.as_local() else {
            return self
                .cx
                .err(span, "a coroutine is stored into a projected place");
        };
        let mut places = Vec::new();
        for op in ops.iter_mut() {
            if op
                .place()
                .and_then(|p| p.as_local())
                .is_some_and(|l| st.futs.contains_key(&l))
            {
                return self.cx.err(
                    span,
                    "a future that holds a mutable borrow is used other than by an await",
                );
            }
            if mut_pointee(body.operand_ty(tcx, op)).is_none() {
                self.resolve_operand(body, st, op, span)?;
                continue;
            }
            let Some(p) = op.place().filter(|p| p.projection.is_empty()) else {
                return self
                    .cx
                    .err(span, "captured mutable reference is not a local");
            };
            let target = self.target(body, st, p.local, span)?;
            *op = Operand::Copy(target);
            places.push(target);
        }
        if !places.is_empty() {
            st.futs.insert(d, Some(Held { places, lazy: true }));
        }
        let fields = rustc_index::IndexVec::from_raw(ops);
        out.push(Stmt {
            kind: StmtKind::Assign(dest, Rv::Mir(Rvalue::Aggregate(kind, fields))),
            span,
        });
        self.after_write(st, dest, span, out)
    }
}

/// References lent by write-back models (DESIGN.md section 4.4).
///
/// Invariant: the callee returns exactly one mutable reference, and it points into exactly
/// one argument. The model returns the referent and a function from a new referent to the
/// new value of that argument. The borrow checker keeps the argument untouched while the
/// reference lives, so applying the function after each write equals writing in place.
impl<'c, 'a, 'tcx> Pass<'c, 'a, 'tcx> {
    /// Reference locals whose Lean variable holds the referent: results of calls that are
    /// not forwards, and references moved out of a value that carries them.
    fn find_valued(&mut self, body: &Body<'tcx>) -> Res<()> {
        use rustc_middle::mir::{Operand, Rvalue};
        let tcx = self.cx.tcx;
        for b in &body.blocks {
            for s in &b.stmts {
                let d = match &s.kind {
                    StmtKind::Call {
                        dest,
                        func: Callee::Fn(def, _),
                        ..
                    } => {
                        let forward = FORWARDS.contains(
                            &crate::names::rust_path(&crate::names::path(tcx, *def)?).as_str(),
                        );
                        dest.as_local().filter(|_| !forward)
                    }
                    StmtKind::Assign(dest, Rv::Mir(Rvalue::Use(Operand::Move(src), _))) => {
                        let from_carrier = !src.projection.is_empty()
                            && carries_mut(body.locals[src.local.as_usize()].ty);
                        dest.as_local().filter(|_| from_carrier)
                    }
                    _ => None,
                };
                let Some(d) = d else { continue };
                if self.is_ref_local(body, d) {
                    self.valued.insert(d);
                }
            }
        }
        Ok(())
    }

    /// d = move (carrier as Some).0 and whole moves of a carrier. Returns true when handled.
    fn lend_assign(
        &mut self,
        body: &mut Body<'tcx>,
        st: &mut State<'tcx>,
        dest: Place<'tcx>,
        rv: &Rv<'tcx>,
        span: rustc_span::Span,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<bool> {
        use rustc_middle::mir::{Operand, Rvalue};
        let Some(d) = dest.as_local() else {
            return Ok(false);
        };
        let src = match rv {
            Rv::Mir(Rvalue::Use(Operand::Move(p), _)) | Rv::Use(Operand::Move(p)) => Some(*p),
            _ => None,
        };
        let lent = src.and_then(|p| st.wbs.get(&p.local).cloned());
        if self.valued.contains(&d) {
            // The reference leaves the value that carried it. Its variable gets the referent.
            let (Some(src), Some(Some(lent))) = (src, lent) else {
                return self.cx.err(span, "unresolved mutable borrow: the reference comes from a value without a write-back model");
            };
            let src = self.resolve(body, st, src, span)?;
            self.rebind(st, d, span);
            out.push(Stmt {
                kind: StmtKind::Assign(dest, Rv::Use(Operand::Copy(src))),
                span,
            });
            st.wbs.insert(
                d,
                Some(Lent {
                    carrier: false,
                    ..lent
                }),
            );
            return Ok(true);
        }
        // A handle moves as a whole, or the payload of a handle variant moves out. Either way
        // the destination keeps the same borrow.
        if let Some(src) = src.filter(|p| st.handles.contains_key(&p.local)) {
            let entry = st.handles.get(&src.local).cloned().expect("checked");
            if !src.projection.is_empty() && matches!(entry, Some(Hold::Wrapped(..))) {
                return self.cx.err(
                    span,
                    "a part of a value that wraps mutable references moves out of it",
                );
            }
            self.unlend(st, d);
            if src.projection.is_empty() {
                self.unlend(st, src.local);
                st.handles.remove(&src.local);
            }
            st.handles.insert(d, entry);
            let src = self.resolve(body, st, src, span)?;
            out.push(Stmt {
                kind: StmtKind::Assign(dest, Rv::Use(Operand::Move(src))),
                span,
            });
            return Ok(true);
        }
        let (Some(src), Some(lent)) = (src, lent) else {
            return Ok(false);
        };
        if !src.projection.is_empty() {
            return Ok(false);
        }
        // The whole carrier moves. Its write-back moves with it.
        if self.emit {
            body.locals[d.as_usize()].lean_ty = body.locals[src.local.as_usize()].lean_ty.clone();
        }
        st.wbs.remove(&src.local);
        st.wbs.insert(d, lent);
        out.push(Stmt {
            kind: StmtKind::Assign(dest, Rv::Use(Operand::Move(src))),
            span,
        });
        Ok(true)
    }
}

/// Results that hold a mutable reference (DESIGN.md section 4.4).
///
/// ```text
///  fn get_mut(&mut self, k: &K) -> Option<&mut V> {
///      let v = self.map.get_mut(k)?;      v holds the referent, w writes it back to self.map
///      self.hits += 1;
///      Some(v)                            result: Some of the referent
///  }                                      wb: fun x p => do let m <- w x; pure { p with map := m }
///  returns (result, fun x => wb x self)
/// ```
///
/// Invariant: the result holds exactly one mutable reference, and it points into exactly
/// one &mut parameter. While the caller holds it, the borrow checker keeps the caller from
/// touching that argument. So the new value of the argument is the value of the parameter
/// at the return, with the place the reference points at replaced by the new referent.
impl<'c, 'a, 'tcx> Pass<'c, 'a, 'tcx> {
    /// Finds out whether the result of the body holds a mutable reference, and from which
    /// parameter it borrows.
    fn ret_lend(&mut self, body: &mut Body<'tcx>) -> Res<()> {
        let tcx = self.cx.tcx;
        let (ret_ty, span) = (body.locals[0].ty, body.span);
        if mut_refs(ret_ty) == 0 || body.env.is_some() || !tcx.def_kind(body.def_id).is_fn_like() {
            return Ok(());
        }
        if mut_refs(ret_ty) != 1 {
            return self.cx.err(
                span,
                "a result with mutable references must hold exactly one",
            );
        }
        if !carries_mut(ret_ty) {
            // The result is the reference itself. Its variable holds the referent.
            self.valued.insert(RESULT);
        }
        let kept = crate::captures::kept_borrows(tcx, body.def_id);
        let lenders: Vec<usize> = kept
            .iter()
            .enumerate()
            .filter(|(_, k)| **k)
            .map(|(i, _)| i)
            .collect();
        let [i] = lenders[..] else {
            return self.cx.err(
                span,
                "a result with a mutable reference must borrow it from exactly one &mut parameter",
            );
        };
        let param = Local::from_usize(i + 1);
        let Some(pointee) = mut_pointee(body.locals[param.as_usize()].ty) else {
            return self.cx.err(
                span,
                "a result with a mutable reference borrows from a parameter that is not a &mut",
            );
        };
        let referent = ret_ty
            .walk()
            .find_map(|a| match a.as_type().map(|t| t.kind()) {
                Some(ty::Ref(_, inner, m)) if m.is_mut() => Some(*inner),
                _ => None,
            });
        let (r, p) = (
            self.cx.ty_in(referent.expect("counted"), span)?,
            self.cx.ty(pointee, span)?,
        );
        self.cx.carrier.set(true);
        let carried = if carries_mut(ret_ty) {
            self.cx.ty_in(ret_ty, span)
        } else {
            Ok(r.clone())
        };
        self.cx.carrier.set(false);
        body.locals[0].lean_ty = Some(carried?);
        let wb = body.fresh(tcx.types.unit);
        body.locals[wb.as_usize()].lean_ty = Some(format!("({r} \u{2192} {p} \u{2192} M {p})"));
        body.ret_lend = Some(RetLend {
            wb,
            param,
            fn_ty: format!("({r} \u{2192} M {p})"),
        });
        Ok(())
    }

    /// The result was assigned. Records how a new referent of the reference it holds goes
    /// back into the parameter.
    fn ret_writeback(
        &mut self,
        body: &mut Body<'tcx>,
        st: &mut State<'tcx>,
        span: rustc_span::Span,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<()> {
        use rustc_middle::mir::Operand;
        let Some(lend) = &body.ret_lend else {
            return Ok(());
        };
        let (wb, param) = (lend.wb, lend.param);
        let rv = match st.wbs.get(&RESULT) {
            // A slice of raw memory: the write-back stores it, the parameter stays as it is.
            Some(Some(lent)) if Some(lent.target.local) == self.memory && !lent.carrier => {
                Rv::RetWb(Some(Operand::Copy(Place::from(lent.wb))), None)
            }
            Some(Some(lent)) => {
                if lent.target.local != param || lent.target.projection.first() != Some(&PlaceElem::Deref) {
                    return self.cx.err(span, "the result holds a mutable reference that does not point into the parameter it borrows");
                }
                Rv::RetWb(Some(Operand::Copy(Place::from(lent.wb))), Some(lent.target))
            }
            Some(None) => return self.cx.err(span, "conflicting mutable borrow: predecessors disagree on the reference the result holds"),
            None => Rv::RetWb(None, None),
        };
        out.push(Stmt {
            kind: StmtKind::Assign(Place::from(wb), rv),
            span,
        });
        Ok(())
    }

    /// How a new referent of a reference that points at the place goes back: through the
    /// write-back of the reference a model lent, or straight into the parameter.
    fn lender_of(
        &mut self,
        body: &mut Body<'tcx>,
        st: &State<'tcx>,
        pointed: Place<'tcx>,
        span: rustc_span::Span,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<Lent<'tcx>> {
        let tcx = self.cx.tcx;
        let param = body.ret_lend.as_ref().expect("checked").param;
        let through = pointed.as_ref();
        if let ([PlaceElem::Deref], Some(Some(lent))) =
            (through.projection, st.wbs.get(&through.local))
        {
            if !lent.carrier {
                return Ok(lent.clone());
            }
        }
        // A part of the referent of a reference a model lent (&mut v[i].field): the new part
        // goes into the referent as it is now, and the referent goes back through the lent
        // write-back. The referent cannot change otherwise while the result holds the part.
        if let ([PlaceElem::Deref, _, ..], Some(Some(lent))) =
            (through.projection, st.wbs.get(&through.local))
        {
            if !lent.carrier && self.valued.contains(&through.local) {
                let part = if self.emit {
                    body.fresh(tcx.types.unit)
                } else {
                    Local::from_usize(0)
                };
                if self.emit {
                    let t = self.cx.ty_in(body.place_ty(tcx, pointed).ty, span)?;
                    let place = match lent
                        .target
                        .as_local()
                        .and_then(|l| body.locals[l.as_usize()].lean_ty.clone())
                    {
                        Some(p) => p,
                        None => self.cx.ty(body.place_ty(tcx, lent.target).ty, span)?,
                    };
                    body.locals[part.as_usize()].lean_ty =
                        Some(format!("({t} \u{2192} M {place})"));
                }
                self.note(
                    "7 a result holds a part of the referent of a lent reference",
                    span,
                );
                let wb = rustc_middle::mir::Operand::Copy(Place::from(lent.wb));
                out.push(Stmt {
                    kind: StmtKind::Assign(Place::from(part), Rv::WbPart(wb, pointed)),
                    span,
                });
                return Ok(Lent {
                    target: lent.target,
                    wb: part,
                    carrier: true,
                });
            }
        }
        if pointed.local != param {
            return self.cx.err(span, "the result holds a mutable reference that the extractor cannot write back: it is neither lent by a model nor a place of the borrowed parameter");
        }
        // The referent goes back into the place as it is.
        let same = if self.emit {
            body.fresh(tcx.types.unit)
        } else {
            Local::from_usize(0)
        };
        if self.emit {
            let t = self.cx.ty_in(body.place_ty(tcx, pointed).ty, span)?;
            body.locals[same.as_usize()].lean_ty = Some(format!("({t} \u{2192} M {t})"));
        }
        out.push(Stmt {
            kind: StmtKind::Assign(Place::from(same), Rv::Model("(fun v => pure v)", vec![])),
            span,
        });
        Ok(Lent {
            target: pointed,
            wb: same,
            carrier: true,
        })
    }

    /// result = &mut place, or result = move r for a reference r. The result variable holds
    /// the referent. Returns false when the statement is not of that form.
    fn result_reference(
        &mut self,
        body: &mut Body<'tcx>,
        st: &mut State<'tcx>,
        rv: &Rv<'tcx>,
        span: rustc_span::Span,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<bool> {
        use rustc_middle::mir::{Operand, Rvalue};
        let Rv::Mir(mir) = rv else { return Ok(false) };
        let pointed = match (borrow_of(mir), mir) {
            (Some((p, true)), _) => self.resolve(body, st, p, span)?,
            (None, Rvalue::Use(Operand::Move(p) | Operand::Copy(p), _))
                if p.projection.is_empty() && self.is_ref_local(body, p.local) =>
            {
                self.target(body, st, p.local, span)?
            }
            _ => return Ok(false),
        };
        let lent = self.lender_of(body, st, pointed, span, out)?;
        out.push(Stmt {
            kind: StmtKind::Assign(Place::from(RESULT), Rv::Use(Operand::Copy(pointed))),
            span,
        });
        st.wbs.insert(
            RESULT,
            Some(Lent {
                carrier: false,
                ..lent
            }),
        );
        Ok(true)
    }

    /// result = Variant(.., move r, ..) where r is a mutable reference. The result holds
    /// the referent, and the write-back of r becomes the write-back of the result.
    fn result_carrier(
        &mut self,
        body: &mut Body<'tcx>,
        st: &mut State<'tcx>,
        kind: Box<rustc_middle::mir::AggregateKind<'tcx>>,
        mut ops: Vec<rustc_middle::mir::Operand<'tcx>>,
        r: Local,
        span: rustc_span::Span,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<()> {
        use rustc_middle::mir::{Operand, Rvalue};
        let pointed = self.target(body, st, r, span)?;
        let lent = self.lender_of(body, st, pointed, span, out)?;
        for op in ops.iter_mut() {
            if op.place().and_then(|p| p.as_local()) == Some(r) {
                *op = Operand::Copy(pointed);
            }
        }
        let mut s = Stmt {
            kind: StmtKind::Assign(
                Place::from(RESULT),
                Rv::Mir(Rvalue::Aggregate(kind, ops.into_iter().collect())),
            ),
            span,
        };
        self.no_future_use(st, &mut s)?;
        self.resolve_all(body, st, &mut s)?;
        out.push(s);
        st.wbs.insert(
            RESULT,
            Some(Lent {
                carrier: true,
                ..lent
            }),
        );
        Ok(())
    }
}

/// Slice parameters re-pointed into their own referent (DESIGN.md section 4.4).
///
/// ```text
///  fn f(mut dst: &mut [u8])               dst holds the current window, w maps a new window
///                                          to the slice the caller passed
///  (entry)                                 w := fun v => pure v
///  let r = &mut dst[n..];                  (r, wr) <- index_mut dst n..
///  dst = r;                                w := fun x => do w (<- wr x);  dst := r
///  (return)                                dst := w dst
/// ```
///
/// A local that takes over the whole parameter by a move in the entry block and is re-pointed
/// later is the cursor instead: the binding of an async fn parameter in its coroutine body, or
/// `let mut rest = dst;`. The move ends every use of the parameter itself.
///
/// ```text
///  let mut rest = dst;                     rest := dst
///  rest = &mut rest[n..];                  as above, with rest for dst
///  (return)                                dst := w rest
/// ```
///
/// Invariant: the parameter is assigned as a whole only from a reference that a write-back
/// model lent out of its current referent. The borrow checker keeps the rest of the old
/// window unreachable from then on, so a write through the new window changes the slice the
/// caller passed exactly where the composed write-backs put it.
impl<'c, 'a, 'tcx> Pass<'c, 'a, 'tcx> {
    /// Finds the slice parameters that the body assigns as a whole.
    fn find_cursors(&mut self, body: &mut Body<'tcx>) -> Res<()> {
        let tcx = self.cx.tcx;
        let mut found = BTreeSet::new();
        for b in &body.blocks {
            for s in &b.stmts {
                if let StmtKind::Assign(d, _) = &s.kind {
                    found.extend(
                        d.as_local()
                            .filter(|l| l.as_usize() >= 1 && l.as_usize() <= body.arg_count),
                    );
                }
            }
        }
        for p in found {
            let Some(slice) = mut_pointee(body.locals[p.as_usize()].ty).filter(|t| t.is_slice())
            else {
                continue;
            };
            // A closure or coroutine returns its captures in another shape, and a result that
            // keeps the borrow of the parameter would need its window.
            let plain = body.env.is_none()
                && tcx.def_kind(body.def_id).is_fn_like()
                && !tcx.is_coroutine(body.def_id);
            if !plain || body.ret_lend.as_ref().is_some_and(|r| r.param == p) {
                continue;
            }
            let w = body.fresh(tcx.types.unit);
            let t = self.cx.ty(slice, body.span)?;
            body.locals[w.as_usize()].lean_ty = Some(format!("({t} \u{2192} M {t})"));
            self.cursors.insert(p, w);
        }
        self.find_taken(body)
    }

    /// Finds the slice locals that take over a whole slice parameter or capture by a move in
    /// the entry block and are assigned again. Each becomes a cursor over that parameter. The
    /// entry block runs before any return, so every return sees the cursor defined.
    fn find_taken(&mut self, body: &mut Body<'tcx>) -> Res<()> {
        use rustc_middle::mir::{Operand, Rvalue};
        let tcx = self.cx.tcx;
        // A closure returns its captures in another shape. A coroutine body returns the
        // captured references after its output, as a function returns its parameters.
        let plain = body.env.is_none()
            && tcx.def_kind(body.def_id).is_fn_like()
            && !tcx.is_coroutine(body.def_id);
        if !plain && !tcx.is_coroutine(body.def_id) {
            return Ok(());
        }
        let mut writes: BTreeMap<Local, usize> = BTreeMap::new();
        for b in &body.blocks {
            for s in &b.stmts {
                if let StmtKind::Assign(d, _)
                | StmtKind::Call { dest: d, .. }
                | StmtKind::Await { dest: d, .. } = &s.kind
                {
                    if let Some(l) = d.as_local() {
                        *writes.entry(l).or_default() += 1;
                    }
                }
            }
        }
        let mut takes = Vec::new();
        for s in body
            .blocks
            .first()
            .map(|b| b.stmts.as_slice())
            .unwrap_or_default()
        {
            let StmtKind::Assign(d, rv) = &s.kind else {
                continue;
            };
            let src = match rv {
                Rv::Mir(Rvalue::Use(Operand::Move(s), _)) | Rv::Use(Operand::Move(s))
                    if s.projection.is_empty() =>
                {
                    s.local
                }
                _ => continue,
            };
            let Some(l) = d.as_local() else { continue };
            let taken_before = takes.iter().any(|(t, c, _)| *t == l || *c == src);
            let other_role = self.params.contains(&l)
                || self.materialized.contains(&l)
                || self.valued.contains(&l);
            if taken_before
                || other_role
                || !self.is_mut_param(body, src)
                || self.cursors.contains_key(&src)
            {
                continue;
            }
            // Assigned once, the local only renames the parameter, which the dataflow follows.
            if writes.get(&l).copied().unwrap_or(0) < 2
                || body.locals[l.as_usize()].ty != body.locals[src.as_usize()].ty
            {
                continue;
            }
            let Some(slice) = mut_pointee(body.locals[l.as_usize()].ty).filter(|t| t.is_slice())
            else {
                continue;
            };
            if body.ret_lend.as_ref().is_some_and(|r| r.param == src) {
                continue;
            }
            takes.push((l, src, slice));
        }
        for (l, src, slice) in takes {
            let w = body.fresh(tcx.types.unit);
            let t = self.cx.ty(slice, body.span)?;
            body.locals[w.as_usize()].lean_ty = Some(format!("({t} \u{2192} M {t})"));
            self.params.insert(l);
            self.cursors.insert(l, w);
            self.taken.insert(l, src);
        }
        Ok(())
    }

    /// At the entry the window is the whole slice.
    fn cursors_enter(&self, span: rustc_span::Span, out: &mut Vec<Stmt<'tcx>>) {
        for w in self.cursors.values() {
            out.push(Stmt {
                kind: StmtKind::Assign(Place::from(*w), Rv::Model("(fun v => pure v)", vec![])),
                span,
            });
        }
    }

    /// At a return the parameter goes back to the caller as the whole slice. A cursor that
    /// took over a parameter gives it to that parameter.
    fn cursors_leave(&self, span: rustc_span::Span, out: &mut Vec<Stmt<'tcx>>) {
        use rustc_middle::mir::Operand;
        for (p, w) in &self.cursors {
            let referent = self.cx.tcx.mk_place_deref(Place::from(*p));
            let back = self
                .taken
                .get(p)
                .map_or(referent, |c| self.cx.tcx.mk_place_deref(Place::from(*c)));
            let kind = StmtKind::Assign(
                back,
                Rv::Apply(Operand::Copy(Place::from(*w)), Operand::Copy(referent)),
            );
            out.push(Stmt { kind, span });
        }
    }

    /// p = r, where r must be a reference that a write-back model lent out of the referent of
    /// p. The write-back of r is put in front of the function to the caller's slice.
    fn repoint(
        &mut self,
        body: &Body<'tcx>,
        st: &mut State<'tcx>,
        p: Local,
        rv: &Rv<'tcx>,
        span: rustc_span::Span,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> Res<()> {
        use rustc_middle::mir::{Operand, Rvalue};
        let tcx = self.cx.tcx;
        let src = match rv {
            Rv::Mir(Rvalue::Use(Operand::Move(s) | Operand::Copy(s), _))
            | Rv::Use(Operand::Move(s) | Operand::Copy(s))
                if s.projection.is_empty() =>
            {
                s.local
            }
            _ => {
                return self.cx.err(
                    span,
                    "a mutable slice parameter is assigned a value that is not a reference",
                );
            }
        };
        // The move that hands the whole parameter to a cursor local: its window is all of it.
        if self.taken.get(&p) == Some(&src) {
            let whole = tcx.mk_place_deref(Place::from(src));
            out.push(Stmt {
                kind: StmtKind::Assign(
                    tcx.mk_place_deref(Place::from(p)),
                    Rv::Use(Operand::Copy(whole)),
                ),
                span,
            });
            self.rebind(st, p, span);
            return Ok(());
        }
        // A lent reference holds its referent, a reference local maps to its place, and
        // another parameter stands for its own referent.
        let pointed = if self.is_ref_local(body, src)
            || self.valued.contains(&src)
            || self.is_mut_param(body, src)
        {
            self.target(body, st, src, span)?
        } else {
            return self.cx.err(
                span,
                "a mutable slice parameter is assigned a value that is not a reference",
            );
        };
        let lent = match (pointed.projection.as_slice(), st.wbs.get(&pointed.local)) {
            ([PlaceElem::Deref], Some(Some(lent))) if !lent.carrier => lent.clone(),
            _ => return self.cx.err(span, "a mutable slice parameter is re-pointed at a place that no write-back model lent out of its own referent"),
        };
        let referent = tcx.mk_place_deref(Place::from(p));
        if lent.target != referent {
            return self.cx.err(
                span,
                "a mutable slice parameter is re-pointed into another place than its own referent",
            );
        }
        self.note(
            "6 a slice parameter is re-pointed into its own referent",
            span,
        );
        let w = self.cursors[&p];
        let compose = Rv::Model(
            "(fun f g x => do g (\u{2190} f x))",
            vec![
                Operand::Copy(Place::from(lent.wb)),
                Operand::Copy(Place::from(w)),
            ],
        );
        out.push(Stmt {
            kind: StmtKind::Assign(Place::from(w), compose),
            span,
        });
        out.push(Stmt {
            kind: StmtKind::Assign(referent, Rv::Use(Operand::Copy(pointed))),
            span,
        });
        // What pointed into the old window has no place in the model any more.
        self.rebind(st, p, span);
        Ok(())
    }
}
