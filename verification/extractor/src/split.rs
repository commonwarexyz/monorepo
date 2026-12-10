//! Pass: `split_at_mut` of which one half is used (DESIGN.md section 4.4).
//!
//! ```text
//!  t = <[T]>::split_at_mut(s, mid)        r = RangeFrom { start: mid }
//!  x = move (t.1)                        h = IndexMut::index_mut(s, move r)
//!  (t.0 is never read)                   x = move h
//! ```
//!
//! A half that is never read is a reference that nothing reads or writes through, so the call
//! is the reborrow of the other half, `&mut s[mid..]` or `&mut s[..mid]`, which the borrow
//! pass already follows. Both panic exactly when `mid > s.len()`, as `split_at_mut` does.
//! A call whose two halves are both read keeps two references into one argument, and the
//! borrow pass rejects it.

use crate::{cx::Cx, ir::*};
use rustc_middle::{
    mir::{AggregateKind, Operand, Place, PlaceElem, Rvalue},
    ty::{self, Ty},
};

const SPLIT_AT_MUT: &str = "core::slice::Slice::split_at_mut";

pub fn run<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    let tcx = cx.tcx;
    for b in 0..body.blocks.len() {
        let mut i = 0;
        while i < body.blocks[b].stmts.len() {
            let s = &body.blocks[b].stmts[i];
            let StmtKind::Call {
                dest,
                func: Callee::Fn(def, gargs),
                args,
                ..
            } = &s.kind
            else {
                i += 1;
                continue;
            };
            let (dest, gargs, args, span) = (*dest, *gargs, args.clone(), s.span);
            let (Some(t), [whole, mid]) = (dest.as_local(), &args[..]) else {
                i += 1;
                continue;
            };
            if crate::names::rust_path(&crate::names::path(tcx, *def)?) != SPLIT_AT_MUT {
                i += 1;
                continue;
            }
            let Some(half) = one_half(tcx, body, t) else {
                i += 1;
                continue;
            };
            // The range of the half that is used, and the reborrow of it.
            let (range_def, field) = match half {
                0 => (tcx.lang_items().range_to_struct(), "end"),
                _ => (tcx.lang_items().range_from_struct(), "start"),
            };
            let (Some(range_def), Some(index_mut)) =
                (range_def, tcx.lang_items().index_mut_trait())
            else {
                return cx.err(span, "the range types of core are not known");
            };
            let Some(method) = tcx
                .associated_items(index_mut)
                .in_definition_order()
                .find(|a| a.is_fn())
                .map(|a| a.def_id)
            else {
                return cx.err(span, "IndexMut has no method");
            };
            debug_assert_eq!(
                tcx.adt_def(range_def)
                    .non_enum_variant()
                    .fields
                    .iter()
                    .next()
                    .map(|f| f.name.to_string()),
                Some(field.to_string())
            );
            let elem = gargs.type_at(0);
            let slice = Ty::new_slice(tcx, elem);
            let range_args = tcx.mk_args(&[tcx.types.usize.into()]);
            let range_ty = Ty::new_adt(tcx, tcx.adt_def(range_def), range_args);
            let half_ty = body.place_ty(tcx, dest).ty;
            let ty::Tuple(halves) = half_ty.kind() else {
                return cx.err(span, "split_at_mut does not return a pair");
            };
            let r = body.fresh(range_ty);
            let h = body.fresh(halves[half]);
            let kind =
                AggregateKind::Adt(range_def, rustc_abi::FIRST_VARIANT, range_args, None, None);
            let make_range = Stmt {
                kind: StmtKind::Assign(
                    Place::from(r),
                    Rv::Mir(Rvalue::Aggregate(
                        Box::new(kind),
                        [mid.clone()].into_iter().collect(),
                    )),
                ),
                span,
            };
            let call = StmtKind::Call {
                dest: Place::from(h),
                func: Callee::Fn(method, tcx.mk_args(&[slice.into(), range_ty.into()])),
                args: vec![whole.clone(), Operand::Move(Place::from(r))],
                outs: vec![],
                mut_generic: false,
                lend: false,
                extra: vec![],
                handle_wb: false,
                of_fn: false,
            };
            body.blocks[b].stmts[i].kind = call;
            body.blocks[b].stmts.insert(i, make_range);
            replace_half(tcx, body, t, half, h);
            i += 2;
        }
    }
    Ok(())
}

/// The one field of the pair in local t that the body reads, when t is read only through
/// moves or copies of that field. A pair that is never read counts as its second half.
fn one_half<'tcx>(
    tcx: ty::TyCtxt<'tcx>,
    body: &Body<'tcx>,
    t: rustc_middle::mir::Local,
) -> Option<usize> {
    let mut fields: Vec<usize> = Vec::new();
    let mut other = false;
    for blk in &body.blocks {
        for s in &blk.stmts {
            if let StmtKind::Call { dest, .. } = &s.kind {
                if dest.local == t {
                    continue;
                }
            }
            if matches!(&s.kind, StmtKind::Drop(p) if p.local == t && p.projection.is_empty()) {
                continue;
            }
            let mut s = s.clone();
            crate::visit::stmt_places(tcx, &mut s, &mut |p, _| {
                if !crate::visit::place_locals(p).contains(&t) {
                    return;
                }
                match p.projection.as_slice() {
                    [PlaceElem::Field(f, _)] if p.local == t => fields.push(f.as_usize()),
                    _ => other = true,
                }
            });
        }
        let mut term = blk.term.clone();
        crate::visit::term_places(tcx, &mut term, &mut |p, _| {
            other |= crate::visit::place_locals(p).contains(&t)
        });
    }
    fields.sort_unstable();
    fields.dedup();
    match (&fields[..], other) {
        ([], false) => Some(1),
        ([f], false) => Some(*f),
        _ => None,
    }
}

/// Replaces every read of field half of local t by local h.
fn replace_half<'tcx>(
    tcx: ty::TyCtxt<'tcx>,
    body: &mut Body<'tcx>,
    t: rustc_middle::mir::Local,
    half: usize,
    h: rustc_middle::mir::Local,
) {
    for blk in &mut body.blocks {
        for s in &mut blk.stmts {
            crate::visit::stmt_places(tcx, s, &mut |p, _| {
                if p.local == t
                    && matches!(p.projection.as_slice(), [PlaceElem::Field(f, _)] if f.as_usize() == half)
                {
                    *p = Place::from(h);
                }
            });
        }
    }
}
