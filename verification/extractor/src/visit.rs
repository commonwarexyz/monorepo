//! Place traversal over the IR.

use crate::ir::*;
use rustc_middle::{
    mir::{
        Local, Location, Operand, Place, PlaceElem,
        visit::{MutVisitor, PlaceContext},
    },
    ty::TyCtxt,
};

/// How a statement touches a place.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Use {
    Read,
    /// The place is assigned. A projected write also reads the base local.
    Write,
    /// A drop. It is not a read for liveness.
    Drop,
}

pub type PlaceFn<'f, 'tcx> = dyn FnMut(&mut Place<'tcx>, Use) + 'f;

struct Pv<'f, 'g, 'tcx> {
    tcx: TyCtxt<'tcx>,
    f: &'f mut PlaceFn<'g, 'tcx>,
}

impl<'tcx> MutVisitor<'tcx> for Pv<'_, '_, 'tcx> {
    fn tcx(&self) -> TyCtxt<'tcx> {
        self.tcx
    }

    fn visit_place(&mut self, place: &mut Place<'tcx>, _: PlaceContext, _: Location) {
        (self.f)(place, Use::Read)
    }
}

pub fn operand_places<'tcx>(tcx: TyCtxt<'tcx>, op: &mut Operand<'tcx>, f: &mut PlaceFn<'_, 'tcx>) {
    Pv { tcx, f }.visit_operand(op, Location::START)
}

pub fn stmt_places<'tcx>(tcx: TyCtxt<'tcx>, s: &mut Stmt<'tcx>, f: &mut PlaceFn<'_, 'tcx>) {
    match &mut s.kind {
        StmtKind::Assign(place, rv) => {
            match rv {
                Rv::Mir(rv) => Pv { tcx, f: &mut *f }.visit_rvalue(rv, Location::START),
                Rv::Use(op) | Rv::Finish(op) | Rv::DropGlue(op) => operand_places(tcx, op, f),
                Rv::Checked(_, a, b) | Rv::Apply(a, b) | Rv::DropGlueIf(a, b) => {
                    operand_places(tcx, a, f);
                    operand_places(tcx, b, f);
                }
                Rv::Model(_, ops) | Rv::Row(_, ops) => {
                    ops.iter_mut().for_each(|o| operand_places(tcx, o, f))
                }
                Rv::RefProj(p, _) => f(p, Use::Read),
                Rv::RetWb(wb, target) => {
                    wb.iter_mut().for_each(|o| operand_places(tcx, o, f));
                    target.iter_mut().for_each(|p| f(p, Use::Read));
                }
                Rv::WbPart(wb, part) => {
                    operand_places(tcx, wb, f);
                    f(part, Use::Read);
                }
            }
            f(place, Use::Write);
        }
        StmtKind::Call {
            dest, func, args, ..
        } => {
            if let Callee::Value(op) = func {
                operand_places(tcx, op, f);
            }
            args.iter_mut().for_each(|o| operand_places(tcx, o, f));
            f(dest, Use::Write);
        }
        StmtKind::Assert { cond, .. } => operand_places(tcx, cond, f),
        StmtKind::Await {
            dest,
            fut,
            drops,
            views,
            ..
        } => {
            f(fut, Use::Read);
            for (flag, p) in drops.iter_mut() {
                if let Some(flag) = flag {
                    let mut place = Place::from(*flag);
                    f(&mut place, Use::Read);
                    *flag = place.local;
                }
                f(p, Use::Read);
            }
            // A drop of the future here reads each live region and runs the end of its borrow.
            for (_, region, end) in views.iter_mut() {
                for l in [region, end] {
                    let mut place = Place::from(*l);
                    f(&mut place, Use::Read);
                    *l = place.local;
                }
            }
            f(dest, Use::Write);
        }
        StmtKind::Drop(place) => f(place, Use::Drop),
        StmtKind::StorageDead(_) => {}
        StmtKind::Unwind(drops, holders) => {
            for (flag, p) in drops.iter_mut() {
                if let Some(flag) = flag {
                    let mut place = Place::from(*flag);
                    f(&mut place, Use::Read);
                    *flag = place.local;
                }
                f(p, Use::Read);
            }
            // The lent entries read the value of each capture as the chain leaves it.
            for (_, h) in holders.iter_mut() {
                let mut place = Place::from(*h);
                f(&mut place, Use::Read);
                *h = place.local;
            }
        }
    }
}

pub fn term_places<'tcx>(tcx: TyCtxt<'tcx>, t: &mut Term<'tcx>, f: &mut PlaceFn<'_, 'tcx>) {
    match t {
        Term::Switch { discr, .. } => operand_places(tcx, discr, f),
        Term::Match { place, .. } => f(place, Use::Read),
        Term::Yield {
            value, resume_arg, ..
        } => {
            operand_places(tcx, value, f);
            f(resume_arg, Use::Write);
        }
        _ => {}
    }
}

pub fn body_places<'tcx>(tcx: TyCtxt<'tcx>, body: &mut Body<'tcx>, f: &mut PlaceFn<'_, 'tcx>) {
    for b in &mut body.blocks {
        for s in &mut b.stmts {
            stmt_places(tcx, s, f);
        }
        term_places(tcx, &mut b.term, f);
    }
}

/// Locals read when place is evaluated: the base and every index operand.
pub fn place_locals(place: &Place<'_>) -> Vec<Local> {
    let mut out = vec![place.local];
    for e in place.projection.iter() {
        if let PlaceElem::Index(l) = e {
            out.push(l);
        }
    }
    out
}

/// Locals whose value a statement reads. A projected write reads its base.
pub fn stmt_reads<'tcx>(tcx: TyCtxt<'tcx>, s: &mut Stmt<'tcx>) -> Vec<Local> {
    let mut out = Vec::new();
    stmt_places(tcx, s, &mut |p, usage| match usage {
        Use::Read => out.extend(place_locals(p)),
        Use::Write if !p.projection.is_empty() => out.extend(place_locals(p)),
        Use::Write | Use::Drop => {}
    });
    out
}

/// Locals a statement assigns as a whole.
pub fn stmt_defs(s: &Stmt<'_>) -> Vec<Local> {
    match &s.kind {
        StmtKind::Assign(p, _) => p.as_local().into_iter().collect(),
        StmtKind::Call { dest, outs, .. } | StmtKind::Await { dest, outs, .. } => dest
            .as_local()
            .into_iter()
            .chain(outs.iter().copied())
            .collect(),
        _ => vec![],
    }
}

pub fn term_reads<'tcx>(tcx: TyCtxt<'tcx>, t: &mut Term<'tcx>) -> Vec<Local> {
    let mut out = Vec::new();
    term_places(tcx, t, &mut |p, _| out.extend(place_locals(p)));
    out
}
