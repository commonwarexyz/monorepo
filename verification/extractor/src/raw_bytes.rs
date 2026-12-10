//! Rows of bytes::Bytes and BytesMut over raw memory (Std/BytesRaw.lean), on with
//! memory = ["raw", "bytes"], and the BufMut calls that have no meaning at value-backed
//! buffers. A Bytes or BytesMut method without a row is a hard error.
//!
//! ```text
//!  Rust                              Lean
//!  b.len(), b.is_empty()             Bytes.length b, Bytes.isEmpty b
//!  &*b (Deref), b.as_ref()           Bytes.asRef b            (fromRawParts ptr len)
//!  b.as_ptr() (Deref, then as_ptr)   Bytes.asPtr b            (raw.rs rewrites the pair)
//!  b.clone()                         Bytes.clone b
//!  b.slice(a..c)                     Bytes.slice b a (some c) (the five std ranges)
//!  Bytes::from(v)                    Bytes.fromVec v          (the capacity is drawn)
//!  Bytes::copy_from_slice(s)         Bytes.copyFromSlice s    (capacity = length)
//!  Vec::from(b)                      Bytes.toVec OwnerDrops.dropOwner b
//!  m.put(src)  (m: BytesMut)         BytesMut.put m src       (put'lend when src wraps &mut)
//!  Bytes::from_owner(x)              Bytes.fromOwner T.as_ref_at tag(T) x
//! ```
//!
//! A drop of a Bytes can run the destructor of its owner, which is generated code of the
//! crate that called from_owner. Generated files therefore take an OwnerDrops instance as a
//! section variable, and that crate writes its instance (assemble.rs owner_drops).

use crate::{
    cx::Cx,
    ir::{Body, Callee, Res, Rv, StmtKind},
    raw_rows::{Row, path},
};
use rustc_hir::def_id::DefId;
use rustc_middle::{
    mir::{Local, Operand, Rvalue},
    ty::{self, GenericArgs, Ty},
};
use rustc_span::Span;

const BYTES: &str = "bytes::bytes::Bytes";
const BYTES_MUT: &str = "bytes::bytes_mut::BytesMut";
const PUT: &str = "bytes::buf::buf_mut::BufMut::put";

fn adt_path<'tcx>(cx: &Cx<'_, 'tcx>, ty: Option<Ty<'tcx>>) -> String {
    match ty.map(|t| crate::types::peel(t).kind()) {
        Some(ty::Adt(adt, _)) => path(cx, adt.did()),
        Some(ty::Slice(_)) => "[]".into(),
        _ => String::new(),
    }
}

/// The (first, stop) arguments of Bytes.slice for a range value {1} of a std range type
/// (bytes' range resolution). None for any other range type.
pub fn range<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> Option<(&'static str, &'static str)> {
    match adt_path(cx, Some(ty)).as_str() {
        "core::ops::range::Range" => Some(("{1}.start.val.toNat", "(some {1}.«end».val.toNat)")),
        "core::ops::range::RangeFrom" => Some(("{1}.start.val.toNat", "none")),
        "core::ops::range::RangeTo" => Some(("0", "(some {1}.«end».val.toNat)")),
        "core::ops::range::RangeFull" => Some(("0", "none")),
        "core::ops::range::RangeInclusive" => {
            Some(("{1}.start.val.toNat", "(some stop_.val.toNat)"))
        }
        _ => None,
    }
}

/// Refuses a BufMut call that needs a region in memory at a buffer that is a value: chunk_mut
/// and advance_mut at a Vec or a BytesMut, and chunk_mut at a &mut [u8]. The advance_mut of a
/// &mut [u8] moves the start of its window, which a value can say. It holds with any memory
/// switch: without raw memory these buffers are values of Std/Bytes.lean, whose chunk_mut is
/// M.ub (exact.rs run checks every call).
pub fn value_region<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    gargs: GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    let p = path(cx, def);
    let self_ty = gargs.types().next();
    let on = |name: &str| adt_path(cx, self_ty) == name;
    let slice = self_ty
        .is_some_and(|t| matches!(t.kind(), ty::Ref(_, s, ty::Mutability::Mut) if s.is_slice()));
    if (p == "bytes::buf::buf_mut::BufMut::chunk_mut"
        || p == "bytes::buf::buf_mut::BufMut::advance_mut")
        && (on("alloc::vec::Vec") || on(BYTES_MUT))
        || (p == "bytes::buf::buf_mut::BufMut::chunk_mut" && slice)
    {
        return cx.err(span, format!("chunk_mut at a value-backed BufMut: {p} at {} has no row (its region is not in memory)", self_ty.map(|t| t.to_string()).unwrap_or_default()));
    }
    // The models of Limit and Chain write through chunk_mut and advance_mut of the buffers they
    // wrap, which a value-backed buffer does not have, so an adapter over one is refused too.
    if p == "bytes::buf::buf_mut::BufMut::limit" || p == "bytes::buf::buf_mut::BufMut::chain_mut" {
        let value_backed = |t: ty::Ty<'tcx>| {
            let t = t.peel_refs();
            matches!(t.kind(), ty::Slice(_))
                || ["alloc::vec::Vec", BYTES_MUT].contains(&adt_path(cx, Some(t)).as_str())
        };
        if let Some(t) = gargs.types().find(|t| value_backed(*t)) {
            return cx.err(span, format!("{p} over {t}, a value-backed BufMut: the adapter writes through its chunk_mut, which has no region in memory (raw_bytes.rs value_region)"));
        }
    }
    // With raw bytes, Bytes and BytesMut have rows for some of their own methods and no model
    // of their Buf or BufMut impls. A callee whose bounds ask for such an impl at one of them
    // would get an uninterpreted stub, so the call is refused as a direct call is.
    if cx.cfg.raw_bytes() {
        for clause in cx.tcx.clauses_of(def).instantiate(cx.tcx, gargs).clauses {
            let Some(tp) = clause.as_trait_clause() else {
                continue;
            };
            let tp = tp.skip_binder();
            let tr = path(cx, tp.def_id());
            let at = adt_path(cx, Some(tp.self_ty()));
            // The impl of BufMut for BytesMut is the one of a method with a row (row, put).
            if tr == "bytes::buf::buf_mut::BufMut"
                && at == BYTES_MUT
                && p == PUT
                && Some(tp.self_ty()) == self_ty
            {
                continue;
            }
            if (tr == "bytes::buf::buf_impl::Buf" || tr == "bytes::buf::buf_mut::BufMut")
                && (at == BYTES || at == BYTES_MUT)
            {
                return cx.err(
                    span,
                    format!("{p} needs impl {tr} for {at}, which has no row"),
                );
            }
        }
    }
    Ok(())
}

/// value_region at every call and function item value (exact.rs call_rules). A buffer that
/// the caller of the body chooses may be a Vec, a BytesMut or a &mut [u8], so chunk_mut and
/// advance_mut at one are refused as well.
pub fn value_region_at<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    def: DefId,
    gargs: GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    value_region(cx, def, gargs, span)?;
    let p = path(cx, def);
    let Some(self_ty) = gargs.types().next() else {
        return Ok(());
    };
    if (p == "bytes::buf::buf_mut::BufMut::chunk_mut"
        || p == "bytes::buf::buf_mut::BufMut::advance_mut")
        && crate::exact::open_type(cx, tenv, self_ty)
    {
        return cx.err(span, format!("{p} at {self_ty}, a buffer that the caller of this body chooses: a Vec, a BytesMut or a &mut [u8] there is a value, which has no region in memory to lend (raw_bytes.rs value_region)"));
    }
    Ok(())
}

/// True when the call is BytesMut's put, whose model returns src as it is at its drop
/// (BytesMut.put'lend): a src that wraps mutable references gives each place back
/// (borrows.rs).
pub fn uses_up_wrapped<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId, gargs: GenericArgs<'tcx>) -> bool {
    cx.cfg.raw_bytes() && path(cx, def) == PUT && adt_path(cx, gargs.types().next()) == BYTES_MUT
}

/// The row of a call of a bytes item, None when the callee is not one.
pub fn row<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    gargs: GenericArgs<'tcx>,
    span: Span,
) -> Res<Option<Row>> {
    let p = path(cx, def);
    let text = |t: &str| Ok(Some(Row::Text(t.to_string())));
    let self_ty = gargs.types().next();
    let on = |name: &str| adt_path(cx, self_ty) == name;
    value_region(cx, def, gargs, span)?;
    if !cx.cfg.raw_bytes() {
        return Ok(None);
    }
    let inherent = |name: &str| p.strip_prefix(name).and_then(|r| r.strip_prefix("::"));
    if let Some(m) = inherent(BYTES) {
        return match m {
            "new" => text("pure Commonware.RawBytes.Bytes.new"),
            "from_static" => text("Commonware.RawBytes.Bytes.fromStatic {0}"),
            "len" => text("pure (Commonware.RawBytes.Bytes.length {0})"),
            "is_empty" => text("pure (Commonware.RawBytes.Bytes.isEmpty {0})"),
            "copy_from_slice" => text("Commonware.RawBytes.Bytes.copyFromSlice {0}"),
            "slice" => {
                let rty = gargs.types().next().expect("range type");
                match range(cx, rty) {
                    Some((first, stop)) => {
                        let call = format!("Commonware.RawBytes.Bytes.slice {{0}} {first} {stop}");
                        if adt_path(cx, Some(rty)) == "core::ops::range::RangeInclusive" {
                            // a..=b ends after b, and b + 1 panics at usize::MAX.
                            text(&format!("(do let stop_ \u{2190} if {{1}}.exhausted then pure {{1}}.«end» else Usize.add {{1}}.«end» (1 : Usize); {call})"))
                        } else {
                            text(&call)
                        }
                    }
                    None => cx.err(span, format!("range type not resolvable: Bytes::slice at {rty}, which is not one of the five std ranges")),
                }
            }
            "from_owner" => {
                let owner = gargs.types().next().expect("owner type");
                // The table finds an owner's destructor by the tag of its type: an owner type
                // with type arguments would give every instantiation one tag.
                if let ty::Adt(adt, args) = owner.kind() {
                    if adt.did().is_local() && !args.is_empty() {
                        return cx.err(span, format!("from_owner of {owner}: the owner type takes type arguments, and the table of owner destructors finds a destructor by the tag of a type, which each instantiation would share"));
                    }
                }
                let as_ref = match owner.kind() {
                    ty::Adt(adt, args) if adt.did().is_local() && args.is_empty() => {
                        owner_as_ref(cx, owner)
                    }
                    _ => None,
                };
                let Some(as_ref) = as_ref else {
                    return cx.err(span, format!("from_owner of {owner}: the owner type is not local, or its as_ref does not end in from_raw_parts"));
                };
                crate::cells::require(cx, owner, span)?;
                let tag = crate::raw_rows::tag(cx, owner, span)?;
                let name = crate::extract::companion(cx, as_ref, owner, span)?;
                let row = format!("Commonware.RawBytes.Bytes.fromOwner {name} {tag} {{0}}");
                // The owner type is local and takes no type arguments: its destructor needs no
                // binder of any definition.
                let walk = crate::destructs::Walk {
                    tenv: ty::TypingEnv::fully_monomorphized(),
                    leaf: &|_| false,
                    span,
                };
                let drop = crate::destructs::drop_head(cx, &walk, owner)?;
                cx.bytes_owners
                    .borrow_mut()
                    .insert(cx.ty_in(owner, span)?, (tag, drop));
                Ok(Some(Row::Dep(row, as_ref)))
            }
            other => cx.err(span, format!("no row for Bytes method {other}")),
        };
    }
    if let Some(m) = inherent(BYTES_MUT) {
        return match m {
            "with_capacity" => text("Commonware.RawBytes.BytesMut.withCapacity {0}"),
            "extend_from_slice" => text("Commonware.RawBytes.BytesMut.extendFromSlice {0} {1}"),
            "freeze" => text("Commonware.RawBytes.BytesMut.freeze {0}"),
            other => cx.err(span, format!("no row for BytesMut method {other}: BytesMut is modelled by its bytes and capacity for with_capacity, extend_from_slice and freeze only")),
        };
    }
    // Trait methods at Bytes and BytesMut.
    let at_bytes = on(BYTES) || on(BYTES_MUT);
    match p.as_str() {
        "core::ops::deref::Deref::deref" | "core::convert::AsRef::as_ref" if on(BYTES) => {
            text("Commonware.RawBytes.Bytes.asRef {0}")
        }
        "core::clone::Clone::clone" if on(BYTES) => text("Commonware.RawBytes.Bytes.clone {0}"),
        "core::default::Default::default" if on(BYTES) => {
            text("pure Commonware.RawBytes.Bytes.new")
        }
        "core::convert::From::from" if on(BYTES) => {
            let src = gargs.types().nth(1);
            match adt_path(cx, src).as_str() {
                "alloc::vec::Vec" => text("Commonware.RawBytes.Bytes.fromVec {0}"),
                "[]" if src
                    .is_some_and(|t| matches!(t.kind(), ty::Ref(r, _, _) if r.is_static())) =>
                {
                    text("Commonware.RawBytes.Bytes.fromStatic {0}")
                }
                // An impl of this crate (From<IoBuf> for Bytes) is generated.
                _ if matches!(src.map(|t| t.kind()), Some(ty::Adt(adt, _)) if adt.did().is_local()) => {
                    Ok(None)
                }
                _ => cx.err(
                    span,
                    format!(
                        "no row for Bytes method From<{}>",
                        src.map(|t| t.to_string()).unwrap_or_default()
                    ),
                ),
            }
        }
        // BytesMut's own put (bytes_mut.rs 1295-1321), over its bytes and capacity.
        PUT if on(BYTES_MUT) => Ok(Some(Row::Model("Commonware.RawBytes.BytesMut.put".into()))),
        "core::convert::From::from"
            if on("alloc::vec::Vec") && adt_path(cx, gargs.types().nth(1)) == BYTES =>
        {
            text("Commonware.RawBytes.Bytes.toVec Commonware.RawBytes.OwnerDrops.dropOwner {0}")
        }
        _ if at_bytes && is_trait_method(cx, def) && !def.is_local() => cx.err(
            span,
            format!(
                "no row for Bytes method {p} at {}",
                self_ty.map(|t| t.to_string()).unwrap_or_default()
            ),
        ),
        _ => Ok(None),
    }
}

/// The as_ref method of the impl AsRef<[u8]> of a local owner type, None without one.
fn owner_as_ref<'tcx>(cx: &Cx<'_, 'tcx>, owner: Ty<'tcx>) -> Option<DefId> {
    let tcx = cx.tcx;
    let trait_id = tcx.get_diagnostic_item(rustc_span::sym::AsRef)?;
    let method = tcx
        .associated_items(trait_id)
        .in_definition_order()
        .find(|a| a.is_fn() && a.name().as_str() == "as_ref")?
        .def_id;
    let args = tcx.mk_args(&[owner.into(), Ty::new_slice(tcx, tcx.types.u8).into()]);
    let inst = ty::Instance::try_resolve(tcx, ty::TypingEnv::fully_monomorphized(), method, args)
        .ok()??;
    inst.def_id().is_local().then(|| inst.def_id())
}

/// Turns the body of an owner's as_ref into its companion as_ref_at (DESIGN.md 4.7). The
/// from_raw_parts whose slice the body returns becomes fromRawPartsAt, which returns the
/// address and the length of that slice. Every other statement stays.
///
/// ```text
///  as_ref     let s <- fromRawParts p n ; ret := s      : M (Array U8)
///  as_ref_at  let s <- fromRawPartsAt p n ; ret := s    : M (Ptr x Nat)
/// ```
///
/// Any other shape is hard error 6 at the from_owner call (span).
pub fn as_ref_at<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>, span: Span) -> Res<()> {
    let tcx = cx.tcx;
    let fail = |why: &str| {
        cx.err(
            span,
            format!("from_owner of a type whose as_ref does not end in from_raw_parts: {why}"),
        )
    };
    // The one from_raw_parts of the body.
    let mut found = None;
    for (b, blk) in body.blocks.iter().enumerate() {
        for (i, s) in blk.stmts.iter().enumerate() {
            let StmtKind::Call {
                dest,
                func: Callee::Fn(d, _),
                args,
                ..
            } = &s.kind
            else {
                continue;
            };
            if path(cx, *d) != "core::slice::raw::from_raw_parts" {
                continue;
            }
            if found.is_some() {
                return fail("its body calls from_raw_parts twice");
            }
            found = Some((b, i, *dest, args.clone()));
        }
    }
    let Some((b, i, dest, args)) = found else {
        return fail("its body calls no from_raw_parts");
    };
    if !dest.projection.is_empty() {
        return fail("the slice goes into a part of a value");
    }
    // The return place receives that slice and nothing else: it is the destination of the
    // call, or the one copy or reborrow (&*s) of a destination that has no other use.
    let l = dest.local;
    let ret = Local::from_u32(0);
    let (mut ret_writes, mut l_reads, mut l_writes) = (0, 0, 0);
    crate::visit::body_places(tcx, body, &mut |p, u| {
        let whole = p.projection.is_empty();
        match u {
            crate::visit::Use::Write if p.local == ret => ret_writes += if whole { 1 } else { 2 },
            crate::visit::Use::Write if p.local == l => l_writes += 1,
            crate::visit::Use::Read if p.local == l => l_reads += 1,
            _ => {}
        }
    });
    let is_l = |p: &rustc_middle::mir::Place<'tcx>| {
        p.local == l
            && (p.projection.is_empty()
                || p.projection.as_slice() == [rustc_middle::mir::PlaceElem::Deref])
    };
    let copied = body
        .blocks
        .iter()
        .flat_map(|blk| &blk.stmts)
        .any(|s| match &s.kind {
            StmtKind::Assign(to, Rv::Use(Operand::Copy(from) | Operand::Move(from)))
            | StmtKind::Assign(
                to,
                Rv::Mir(Rvalue::Use(Operand::Copy(from) | Operand::Move(from), _)),
            )
            | StmtKind::Assign(to, Rv::Mir(Rvalue::Ref(_, _, from))) => {
                to.local == ret && to.projection.is_empty() && is_l(from)
            }
            _ => false,
        });
    let returns = if l == ret {
        ret_writes == 1
    } else {
        ret_writes == 1 && l_writes == 1 && l_reads == 1 && copied
    };
    if !returns {
        return fail("the slice it makes is not the value it returns");
    }
    let at = "(Commonware.Raw.Ptr \u{d7} Nat)".to_string();
    body.blocks[b].stmts[i].kind = StmtKind::Assign(
        dest,
        Rv::Row("Commonware.Raw.fromRawPartsAt {0} {1n}".into(), args),
    );
    body.locals[l.as_usize()].lean_ty = Some(at.clone());
    body.locals[0].lean_ty = Some(at);
    Ok(())
}

fn is_trait_method(cx: &Cx<'_, '_>, def: DefId) -> bool {
    cx.tcx.trait_of_assoc(def).is_some()
}
