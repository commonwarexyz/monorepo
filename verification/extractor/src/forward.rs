//! Pass: a method of a forwarding impl for &mut T called with &self (DESIGN.md section 4.4).
//!
//! ```text
//!  x : &mut T                                  x : &mut T
//!  r = &x                   r : & &mut T       r = &(*x)                r : &T
//!  y = <&mut T as Tr>::m(move r, ..)           y = <T as Tr>::m(move r, ..)
//! ```
//!
//! Method lookup on x : &mut T picks the impl of Tr for &mut T when m takes &self: it borrows
//! the reference itself. For a trait listed under forwards that impl calls the same method on
//! T through (**self), so the call is the call on T with a shared reborrow of the referent.
//! While r lives the borrow checker freezes x, so both read the same T.
//!
//! The rewrite applies when Tr is listed under forwards, Self is &mut T, the receiver &self is
//! the only parameter that names Self and the result does not name it, and r is assigned once,
//! by a shared borrow of a place of type &mut T, and read only as this receiver. Any other
//! call keeps r : & &mut T, which the translation of types rejects.

use crate::{cx::Cx, ir::*};
use rustc_middle::{
    mir::{BorrowKind, Local, Operand, PlaceElem, Rvalue},
    ty::{self, Ty},
};

pub fn run<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    if cx.cfg.forwards.is_empty() {
        return Ok(());
    }
    let tcx = cx.tcx;
    for b in 0..body.blocks.len() {
        for i in 0..body.blocks[b].stmts.len() {
            let StmtKind::Call {
                func: Callee::Fn(def, gargs),
                args,
                ..
            } = &body.blocks[b].stmts[i].kind
            else {
                continue;
            };
            let (def, gargs) = (*def, *gargs);
            let Some(Operand::Move(recv)) = args.first() else {
                continue;
            };
            let Some(r) = recv.as_local() else { continue };
            let Some(tr) = tcx.trait_of_assoc(def) else {
                continue;
            };
            let path = crate::names::rust_path(&crate::names::path(tcx, tr)?);
            if !crate::config::any_glob(&cx.cfg.forwards, &path) {
                continue;
            }
            let ty::Ref(_, inner, ty::Mutability::Mut) = gargs.type_at(0).kind() else {
                continue;
            };
            if !receiver_only(tcx, def) {
                continue;
            }
            let Some((bb, si)) = only_shared_borrow_of_mut_ref(tcx, body, r) else {
                continue;
            };
            if reads(tcx, body, r) != 1 {
                continue;
            }
            // The reborrow of the referent, then the call on T.
            let StmtKind::Assign(_, Rv::Mir(Rvalue::Ref(region, _, place))) =
                &body.blocks[bb].stmts[si].kind
            else {
                continue;
            };
            let (region, place) = (*region, *place);
            let referent = place.project_deeper(&[PlaceElem::Deref], tcx);
            body.blocks[bb].stmts[si].kind = StmtKind::Assign(
                rustc_middle::mir::Place::from(r),
                Rv::Mir(Rvalue::Ref(region, BorrowKind::Shared, referent)),
            );
            body.locals[r.as_usize()].ty = Ty::new_imm_ref(tcx, region, *inner);
            let args =
                tcx.mk_args_from_iter(std::iter::once((*inner).into()).chain(gargs.iter().skip(1)));
            let (def, args) = own_impl_method(tcx, body.def_id, def, args);
            if let StmtKind::Call { func, .. } = &mut body.blocks[b].stmts[i].kind {
                *func = Callee::Fn(def, args);
            }
        }
    }
    Ok(())
}

/// True when the method takes &self and names Self nowhere else in its signature.
fn receiver_only<'tcx>(tcx: ty::TyCtxt<'tcx>, def: rustc_hir::def_id::DefId) -> bool {
    let sig = tcx.fn_sig(def).instantiate_identity().skip_binder();
    let self_param = tcx.types.self_param;
    let names_self = |t: Ty<'tcx>| t.walk().any(|a| a.as_type() == Some(self_param));
    let Some((first, rest)) = sig.inputs().split_first() else {
        return false;
    };
    matches!(first.kind(), ty::Ref(_, s, ty::Mutability::Not) if *s == self_param)
        && !rest.iter().any(|t| names_self(*t))
        && !names_self(sig.output())
}

/// The statement that assigns r, when it is the only one and it is a shared borrow of a
/// place whose type is a mutable reference.
fn only_shared_borrow_of_mut_ref<'tcx>(
    tcx: ty::TyCtxt<'tcx>,
    body: &Body<'tcx>,
    r: Local,
) -> Option<(usize, usize)> {
    let mut found = None;
    for (b, blk) in body.blocks.iter().enumerate() {
        for (i, s) in blk.stmts.iter().enumerate() {
            let assigns = match &s.kind {
                StmtKind::Assign(p, _) => p.local == r,
                StmtKind::Call { dest, .. } => dest.local == r,
                _ => false,
            };
            if !assigns {
                continue;
            }
            let StmtKind::Assign(p, Rv::Mir(Rvalue::Ref(_, BorrowKind::Shared, place))) = &s.kind
            else {
                return None;
            };
            if !p.projection.is_empty() || found.is_some() {
                return None;
            }
            if !matches!(
                body.place_ty(tcx, *place).ty.kind(),
                ty::Ref(_, _, ty::Mutability::Mut)
            ) {
                return None;
            }
            found = Some((b, i));
        }
    }
    found
}

/// How many places outside the assignments of r mention r.
fn reads<'tcx>(tcx: ty::TyCtxt<'tcx>, body: &Body<'tcx>, r: Local) -> usize {
    let mut n = 0;
    for blk in &body.blocks {
        for s in &blk.stmts {
            if matches!(&s.kind, StmtKind::Drop(p) if p.local == r && p.projection.is_empty()) {
                continue;
            }
            let mut s = s.clone();
            let target = match &mut s.kind {
                StmtKind::Assign(p, _) if p.local == r => Some(()),
                _ => None,
            };
            if target.is_some() {
                continue;
            }
            crate::visit::stmt_places(tcx, &mut s, &mut |p, _| {
                if crate::visit::place_locals(p).contains(&r) {
                    n += 1;
                }
            });
        }
        let mut term = blk.term.clone();
        crate::visit::term_places(tcx, &mut term, &mut |p, _| {
            if crate::visit::place_locals(p).contains(&r) {
                n += 1;
            }
        });
    }
    n
}

/// A trait method call that resolves to a method of the impl being extracted is a call of
/// that definition, as lower.rs does for the calls it lowers.
fn own_impl_method<'tcx>(
    tcx: ty::TyCtxt<'tcx>,
    body_def: rustc_hir::def_id::DefId,
    def: rustc_hir::def_id::DefId,
    args: ty::GenericArgs<'tcx>,
) -> (rustc_hir::def_id::DefId, ty::GenericArgs<'tcx>) {
    let root = tcx.typeck_root_def_id(body_def);
    let Some(own) = tcx.trait_impl_of_assoc(root) else {
        return (def, args);
    };
    let tenv = ty::TypingEnv::non_body_analysis(tcx, root);
    match ty::Instance::try_resolve(tcx, tenv, def, args) {
        Ok(Some(found)) if tcx.trait_impl_of_assoc(found.def_id()) == Some(own) => {
            (found.def_id(), found.args)
        }
        _ => (def, args),
    }
}
