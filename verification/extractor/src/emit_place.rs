//! Reads and writes of places.
//!
//! A read through a downcast is a match whose other arms are M.unreachable. A write rebuilds
//! the value around the changed part, so the old value is never mutated.

use crate::{emit::Emit, ir::Res};
use rustc_middle::{
    mir::{Place, PlaceElem, PlaceTy},
    ty,
};
use rustc_span::Span;

impl<'c, 'a, 'tcx> Emit<'c, 'a, 'tcx> {
    /// The root variable of a place and the index of its first projection.
    fn root(&self, place: Place<'tcx>, span: Span) -> Res<(String, PlaceTy<'tcx>, usize)> {
        let tcx = self.cx.tcx;
        let pty = PlaceTy::from_ty(self.body.locals[place.local.as_usize()].ty);
        let _ = tcx;
        if self.body.env == Some(place.local) {
            return self
                .cx
                .err(span, "the closure environment is used as a whole");
        }
        Ok((self.names[place.local.as_usize()].clone(), pty, 0))
    }

    /// One field step from a value of type pty.
    pub(crate) fn field(
        &self,
        expr: &str,
        pty: PlaceTy<'tcx>,
        f: usize,
        span: Span,
    ) -> Res<String> {
        match pty.ty.kind() {
            ty::Tuple(ts) => Ok(Self::tuple_proj(expr, f, ts.len())),
            ty::Adt(adt, _) if adt.is_struct() => {
                self.cx.open_adts.borrow_mut().insert(adt.did());
                let fd = &adt.non_enum_variant().fields[rustc_abi::FieldIdx::from_usize(f)];
                Ok(format!("{expr}.{}", crate::fields::name(self.cx.tcx, fd)?))
            }
            _ => self
                .cx
                .err(span, format!("field of unsupported type {}", pty.ty)),
        }
    }

    /// Binds the fields of variant v of expr. Returns the constructor and the field names.
    fn open_variant(
        &mut self,
        expr: &str,
        pty: PlaceTy<'tcx>,
        v: rustc_abi::VariantIdx,
        ind: usize,
        span: Span,
    ) -> Res<(String, Vec<String>)> {
        self.open_variant_or(expr, pty, v, "M.unreachable", ind, span)
    }

    /// As open_variant, with the term of the other arms given. A downcast of a value read
    /// through a reference made from a raw pointer is undefined behaviour on another variant
    /// (Ref.variant, Core/RawUninit.lean), never a panic.
    fn open_variant_or(
        &mut self,
        expr: &str,
        pty: PlaceTy<'tcx>,
        v: rustc_abi::VariantIdx,
        other_arm: &str,
        ind: usize,
        span: Span,
    ) -> Res<(String, Vec<String>)> {
        let ty::Adt(adt, _) = pty.ty.kind() else {
            return self
                .cx
                .err(span, format!("downcast of non-enum type {}", pty.ty));
        };
        let (ctor, n) = self.ctor(*adt, v, span)?;
        let vars: Vec<String> = (0..n).map(|_| self.tmp("x")).collect();
        let tuple = if n == 1 {
            vars[0].clone()
        } else {
            format!("({})", vars.join(", "))
        };
        let other = if adt.variants().len() > 1 {
            format!(" | _ => {other_arm}")
        } else {
            String::new()
        };
        self.line(
            ind,
            format!(
                "let {tuple} \u{2190} match {expr} with | {ctor} {} => pure {tuple}{other}",
                vars.join(" ")
            ),
        );
        Ok((ctor, vars))
    }

    /// A pure Lean expression for the value of place. Helper bindings go to the output.
    pub fn read_place(&mut self, place: Place<'tcx>, ind: usize, span: Span) -> Res<String> {
        let tcx = self.cx.tcx;
        let (mut expr, mut pty, mut i) = self.root(place, span)?;
        let proj = place.projection;
        // The first Deref of a local that holds references made from raw pointers reads the
        // value behind the reference (raw.rs).
        let mut raw_ref = self.body.raw_roots.contains_key(&place.local);
        let mut through_ref = false;
        while i < proj.len() {
            let elem = proj[i];
            // Whatever sits inside erased observability state is erased as well.
            if self.cx.is_erased_ty(pty.ty)? {
                return Ok("Commonware.Erased.mk".into());
            }
            match elem {
                PlaceElem::Deref if pty.ty.is_raw_ptr() => {
                    return self.cx.err(span, "raw pointer dereference");
                }
                PlaceElem::Deref if raw_ref => {
                    raw_ref = false;
                    through_ref = true;
                    let d = self.tmp("r");
                    self.line(
                        ind,
                        format!("let {d} \u{2190} Commonware.Raw.Ref.get {expr}"),
                    );
                    expr = d;
                }
                PlaceElem::Deref => raw_ref = false,
                PlaceElem::Field(f, _) => expr = self.field(&expr, pty, f.as_usize(), span)?,
                PlaceElem::Downcast(_, v) => {
                    let Some(PlaceElem::Field(f, _)) = proj.get(i + 1).copied() else {
                        return self.cx.err(span, "downcast without a field");
                    };
                    let other_arm = if through_ref { "M.ub" } else { "M.unreachable" };
                    let (_, vars) = self.open_variant_or(&expr, pty, v, other_arm, ind, span)?;
                    expr = vars[f.as_usize()].clone();
                    pty = pty.projection_ty(tcx, elem).projection_ty(tcx, proj[i + 1]);
                    i += 2;
                    continue;
                }
                PlaceElem::ConstantIndex {
                    offset,
                    from_end: false,
                    ..
                } => {
                    // A slice pattern: MIR checked the length before it reads the element.
                    self.cx
                        .external("core.slice.index_usize", "helper: a[i] as a read".into());
                    let d = self.tmp("e");
                    self.line(
                        ind,
                        format!(
                            "let {d} \u{2190} core.slice.index_usize {expr} ({offset} : Usize)"
                        ),
                    );
                    expr = d;
                }
                PlaceElem::Index(l) => {
                    self.cx
                        .external("core.slice.index_usize", "helper: a[i] as a read".into());
                    let d = self.tmp("e");
                    let idx = self.names[l.as_usize()].clone();
                    self.line(
                        ind,
                        format!("let {d} \u{2190} core.slice.index_usize {expr} {idx}"),
                    );
                    expr = d;
                }
                other => {
                    return self
                        .cx
                        .err(span, format!("unsupported place projection {other:?}"));
                }
            }
            pty = pty.projection_ty(tcx, elem);
            i += 1;
        }
        Ok(expr)
    }
}

impl<'c, 'a, 'tcx> Emit<'c, 'a, 'tcx> {
    /// Rebinds the root variable of place to its value with the addressed part replaced.
    pub fn write_place(
        &mut self,
        place: Place<'tcx>,
        value: String,
        ind: usize,
        span: Span,
    ) -> Res<()> {
        let (root, pty, i) = self.root(place, span)?;
        let new = self.update(root.clone(), pty, place, i, value, ind, span)?;
        if i == 0 {
            let ty = self.local_ty(place.local, span)?;
            self.line(ind, format!("let {root} : {ty} := {new}"));
        } else {
            self.line(ind, format!("let {root} := {new}"));
        }
        Ok(())
    }

    /// The value of expr with the part at projection[i..] replaced by value.
    pub(crate) fn update(
        &mut self,
        expr: String,
        pty: PlaceTy<'tcx>,
        place: Place<'tcx>,
        i: usize,
        value: String,
        ind: usize,
        span: Span,
    ) -> Res<String> {
        let tcx = self.cx.tcx;
        let proj = place.projection;
        let Some(elem) = proj.get(i).copied() else {
            return Ok(value);
        };
        let next = pty.projection_ty(tcx, elem);
        match elem {
            PlaceElem::Deref if pty.ty.is_raw_ptr() => self.cx.err(span, "raw pointer dereference"),
            PlaceElem::Deref
                if self.body.raw_roots.contains_key(&place.local)
                    && !proj[..i].contains(&PlaceElem::Deref) =>
            {
                self.cx
                    .err(span, "a write through a reference made from a raw pointer")
            }
            PlaceElem::Deref => self.update(expr, next, place, i + 1, value, ind, span),
            PlaceElem::Field(f, _) => {
                let f = f.as_usize();
                let old = self.field(&expr, pty, f, span)?;
                let inner = self.update(old, next, place, i + 1, value, ind, span)?;
                match pty.ty.kind() {
                    ty::Tuple(ts) if ts.len() == 1 => Ok(inner),
                    ty::Tuple(ts) => {
                        let parts: Vec<String> = (0..ts.len())
                            .map(|k| {
                                if k == f {
                                    inner.clone()
                                } else {
                                    Self::tuple_proj(&expr, k, ts.len())
                                }
                            })
                            .collect();
                        Ok(format!("({})", parts.join(", ")))
                    }
                    ty::Adt(adt, _) => {
                        let fd = &adt.non_enum_variant().fields[rustc_abi::FieldIdx::from_usize(f)];
                        Ok(format!(
                            "{{ {expr} with {} := {inner} }}",
                            crate::fields::name(self.cx.tcx, fd)?
                        ))
                    }
                    _ => self
                        .cx
                        .err(span, format!("field write on unsupported type {}", pty.ty)),
                }
            }
            PlaceElem::Downcast(_, v) => {
                let Some(fe @ PlaceElem::Field(f, _)) = proj.get(i + 1).copied() else {
                    return self.cx.err(span, "downcast without a field");
                };
                let (ctor, mut vars) = self.open_variant(&expr, pty, v, ind, span)?;
                let old = vars[f.as_usize()].clone();
                let inner = self.update(
                    old,
                    next.projection_ty(tcx, fe),
                    place,
                    i + 2,
                    value,
                    ind,
                    span,
                )?;
                vars[f.as_usize()] = format!("({inner})");
                Ok(format!("({ctor} {})", vars.join(" ")))
            }
            PlaceElem::Index(l) => {
                self.cx
                    .external("core.slice.index_usize", "helper: a[i] as a read".into());
                self.cx
                    .external("core.slice.set_usize", "helper: a[i] = v".into());
                let idx = self.names[l.as_usize()].clone();
                let old = self.tmp("e");
                self.line(
                    ind,
                    format!("let {old} \u{2190} core.slice.index_usize {expr} {idx}"),
                );
                let inner = self.update(old, next, place, i + 1, value, ind, span)?;
                let new = self.tmp("a");
                self.line(
                    ind,
                    format!("let {new} \u{2190} core.slice.set_usize {expr} {idx} {inner}"),
                );
                Ok(new)
            }
            other => self
                .cx
                .err(span, format!("unsupported place projection {other:?}")),
        }
    }
}
