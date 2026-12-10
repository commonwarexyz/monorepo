//! The meaning table of raw memory: which core, alloc and bytes items are rows, and the Lean
//! each one becomes (DESIGN.md section 4.7). raw.rs decides where a row may be used.
//!
//! A row is a template over the translated arguments. {i} is argument i, {in} is its
//! value as a Nat (a count, offset or length that Rust passes as a usize).
//!
//! ```text
//!  Rust                                  Lean
//!  p.add(n) on NonNull<u8>, *mut u8      Commonware.Raw.add p n.val.toNat
//!  alloc(l)                              Commonware.Raw.alloc l false
//!  NonNull::new(p)                       pure (Commonware.Raw.Ptr.nonNull? p)
//! ```

use crate::{cx::Cx, ir::Res};
use rustc_hir::def_id::DefId;
use rustc_middle::ty::{self, GenericArgs, Ty};
use rustc_span::Span;

/// The Rust path of an item. Methods of the primitive pointer types have no Lean name, so
/// they go by the path rustc prints (core::ptr::mut_ptr::MutPtrT::add).
pub fn path(cx: &Cx<'_, '_>, def: DefId) -> String {
    crate::names::path(cx.tcx, def)
        .map(|p| crate::names::rust_path(&p))
        .unwrap_or_else(|_| cx.tcx.def_path_str(def))
}

/// The pointee of a raw pointer or a NonNull.
pub fn pointee<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> Option<Ty<'tcx>> {
    match ty.kind() {
        ty::RawPtr(t, _) => Some(*t),
        ty::Adt(adt, args) if path(cx, adt.did()) == "core::ptr::non_null::NonNull" => {
            Some(args.type_at(0))
        }
        _ => None,
    }
}

/// The Lean type of a type that only raw memory gives a meaning, None for any other type.
pub fn ty_in<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>, span: Span) -> Option<Res<String>> {
    if !cx.cfg.raw() {
        return None;
    }
    if pointee(cx, ty).is_some() {
        return Some(Ok("Commonware.Raw.Ptr".into()));
    }
    let ty::Adt(adt, args) = ty.kind() else {
        return None;
    };
    if let Err(e) = shared_owner(cx, ty, span) {
        return Some(Err(e));
    }
    match path(cx, adt.did()).as_str() {
        "core::alloc::layout::Layout" => Some(Ok("Commonware.Raw.Layout".into())),
        "core::alloc::layout::LayoutError" => Some(Ok("Commonware.Raw.LayoutError".into())),
        // ManuallyDrop only stops the drop, which drops.rs sees from the Rust type.
        "core::mem::manually_drop::ManuallyDrop" => Some(cx.ty_in(args.type_at(0), span)),
        "bytes::buf::uninit_slice::UninitSlice" => Some(Ok("Commonware.Raw.UninitSlice".into())),
        "bytes::bytes::Bytes" if cx.cfg.raw_bytes() => Some(Ok("Commonware.RawBytes.Bytes".into())),
        "bytes::bytes_mut::BytesMut" if cx.cfg.raw_bytes() => {
            Some(Ok("Commonware.RawBytes.BytesMut".into()))
        }
        _ => None,
    }
}

/// Shared owners whose model copies the content into each clone, so the content's drop
/// would run at every copy instead of once at the last (DESIGN.md 4.7, hard error 16).
/// Arc and Rc are found by their diagnostic items.
const SHARED_OWNERS: &[&str] = &[
    "futures_util::future::future::shared::Shared",
    "commonware_utils::futures::shared::Shared",
];

/// Std models that discard elements of a type parameter without running their destructor,
/// with the index of that parameter (hard error 16).
const SILENT_DISCARDS: &[(&str, usize)] = &[
    ("alloc::vec::Vec::drain", 0),
    ("alloc::vec::Vec::dedup", 0),
    ("alloc::vec::Vec::dedup_by", 0),
    ("alloc::vec::Vec::dedup_by_key", 0),
    ("alloc::vec::Vec::resize", 0),
    ("alloc::vec::Vec::split_off", 0),
    ("alloc::collections::vec_deque::VecDeque::truncate", 0),
    ("alloc::collections::vec_deque::VecDeque::drain", 0),
    ("alloc::collections::vec_deque::VecDeque::retain", 0),
    ("std::collections::hash::map::HashMap::clear", 0),
    ("std::collections::hash::map::HashMap::retain", 0),
    ("std::collections::hash::set::HashSet::clear", 0),
    ("std::collections::hash::set::HashSet::retain", 0),
];

fn drop_runs_code<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> Res<bool> {
    crate::drops::runs_code(cx, ty::TypingEnv::fully_monomorphized(), ty, 0)
}

/// Hard error 16 at a shared owner type: an Arc, Rc or Shared over a content whose drop
/// runs code, while the model of the owner does not count its copies.
pub fn shared_owner<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>, span: Span) -> Res<()> {
    let ty::Adt(adt, args) = ty.kind() else {
        return Ok(());
    };
    let p = path(cx, adt.did());
    let counted = [rustc_span::sym::Arc, rustc_span::sym::Rc]
        .iter()
        .any(|s| cx.tcx.is_diagnostic_item(*s, adt.did()));
    if !counted && !SHARED_OWNERS.contains(&p.as_str()) {
        return Ok(());
    }
    // A ticket owner holds a future made from a ticket (peephole::ticket_sources), and the
    // drop of a ticket runs nothing the model could observe (no_drop).
    if crate::config::any_glob(&cx.cfg.tickets, &p) && crate::config::any_glob(&cx.cfg.no_drop, &p)
    {
        return Ok(());
    }
    // A Shared of another crate that no hand model defines is a declared type, and a generated
    // one may keep its destructor uninterpreted. Either drop is the uninterpreted
    // Commonware.Std.unknown_drop, which skips nothing. A ticket owner is decided by the ticket
    // rule above.
    let ticket = crate::config::any_glob(&cx.cfg.tickets, &p);
    if !counted
        && !ticket
        && (declared_without_drop(cx, adt.did())? || uninterpreted_drop(cx, adt.did())?)
    {
        return Ok(());
    }
    let Some(content) = args.types().next() else {
        return Ok(());
    };
    // An Arc that counts its references runs the content's drop once (arcs.rs).
    if crate::arcs::counted(cx, ty)?.is_some() {
        return Ok(());
    }
    if drop_runs_code(cx, content)? {
        return cx.err(span, format!("a destructor Rust runs that the model would skip: a shared owner {p} over {content}, whose drop runs code, while the model of the owner does not count its copies"));
    }
    Ok(())
}

/// True for a generated data type whose destructor stays uninterpreted: under unknown_drops of
/// this crate, or of the crate that generates it (its reqs.txt "unknown_drop" lines).
fn uninterpreted_drop(cx: &Cx<'_, '_>, def: DefId) -> Res<bool> {
    if def.is_local() {
        return Ok(cx.class(def)? == crate::cx::Class::Extract
            && crate::config::any_glob(&cx.cfg.unknown_drops, &path(cx, def)));
    }
    Ok(cx.is_imported_type(def)? && cx.imported_unknown_drops.contains(&cx.lean_name(def)?))
}

/// True for a type of another crate that is declared: neither generated by an imported crate
/// nor defined by a hand model, and without a Destruct instance in either.
fn declared_without_drop(cx: &Cx<'_, '_>, def: DefId) -> Res<bool> {
    if def.is_local() || cx.is_imported_type(def)? {
        return Ok(false);
    }
    let name = cx.lean_name(def)?;
    let class = "core.marker.Destruct ";
    let has_drop = cx
        .hand_instances
        .iter()
        .chain(cx.imported_instances.iter())
        .filter_map(|h| h.strip_prefix(class))
        .any(|rest| {
            let rest = rest.strip_prefix('(').unwrap_or(rest);
            rest.strip_prefix(name.as_str())
                .is_some_and(|after| after.is_empty() || after.starts_with([' ', ')']))
        });
    Ok(!cx.provided.contains(&name) && !has_drop)
}

/// Hard error 16 at a call: a Std model that discards elements whose drop runs code
/// without running it.
pub fn silent_discard<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    gargs: GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    let p = path(cx, def);
    let Some((_, i)) = SILENT_DISCARDS.iter().find(|(q, _)| *q == p) else {
        return Ok(());
    };
    let Some(elem) = gargs.types().nth(*i) else {
        return Ok(());
    };
    if drop_runs_code(cx, elem)? {
        return cx.err(span, format!("a destructor Rust runs that the model would skip: {p} discards elements of {elem}, whose drop runs code, and its model runs no destructor"));
    }
    Ok(())
}

/// True when a value of the type is plain data in a cell: an address or a layout.
pub fn first_order<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> bool {
    if !cx.cfg.raw() {
        return false;
    }
    let named = |want: &str| matches!(ty.kind(), ty::Adt(adt, _) if path(cx, adt.did()) == want);
    // A Bytes of Std/BytesRaw.lean is plain data: its count is a cell of its own.
    pointee(cx, ty).is_some()
        || named("core::alloc::layout::Layout")
        || (cx.cfg.raw_bytes() && named("bytes::bytes::Bytes"))
}

/// The type tag of a value that lives behind a typed raw pointer, as a Lean term: the crate
/// name and def path of its data type, which Commonware.Raw.typeTag maps injectively to a
/// number (DESIGN.md 4.7). The path is the same on every machine and at every checkout path.
pub fn tag<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>, span: Span) -> Res<String> {
    let ty::Adt(adt, args) = ty.kind() else {
        return cx.err(
            span,
            format!("a typed raw pointer to {ty}, which is not a data type, has no row"),
        );
    };
    if !args.is_empty() || !adt.did().is_local() {
        return cx.err(span, format!("a typed raw pointer to {ty} has no row: the pointee must be a data type of this crate without parameters"));
    }
    Ok(tag_term(&path(cx, adt.did())))
}

/// The Lean term of the tag of a def path. A Rust string literal escapes as a Lean one does
/// for the characters a def path can hold.
pub fn tag_term(path: &str) -> String {
    format!("(Commonware.Raw.typeTag {path:?})")
}

/// Size and alignment of a type on the extraction target, as a Lean Layout.
pub fn layout<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>, span: Span) -> Res<String> {
    let (size, align) = size_align(cx, ty, span)?;
    Ok(format!(
        "({{ size := {size}, align := {align} }} : Commonware.Raw.Layout)"
    ))
}

fn size_align<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>, span: Span) -> Res<(u64, u64)> {
    let tenv = ty::TypingEnv::fully_monomorphized();
    match cx.tcx.layout_of(tenv.as_query_input(ty)) {
        Ok(l) => Ok((l.size.bytes(), l.align.bytes())),
        Err(e) => cx.err(span, format!("no layout for {ty}: {e:?}")),
    }
}

/// What a call of a core, alloc or bytes item means.
pub enum Row {
    /// A template, in M (pure rows are written with pure).
    Text(String),
    /// A row whose operands raw.rs rewrites at the call site.
    Site,
    /// A template that names a generated definition of this crate, which the caller
    /// therefore follows (the companion of Bytes::from_owner, raw_bytes.rs).
    Dep(String, DefId),
    /// A template whose {drop} is core.mem.drop_glue with the destructor of the first type
    /// argument bound by name around it (Emit::drop_head).
    Drop(String),
    /// The hand model of a trait method at the type a row covers, a function of its own. The
    /// call names it as the function of another crate: the method's own type arguments by
    /// name, the instances of its bounds and the destructors of its type parameters bound
    /// around it, and the suffix 'lend when it uses up a value that wraps mutable references
    /// (borrows.rs LENDS_WRAPPED).
    Model(String),
}

const U8_ARITH: &[&str] = &[
    "core::ptr::non_null::NonNull::add",
    "core::ptr::non_null::NonNull::sub",
    "core::ptr::mut_ptr::MutPtrT::add",
    "core::ptr::mut_ptr::MutPtrT::sub",
    "core::ptr::const_ptr::ConstPtrT::add",
    "core::ptr::const_ptr::ConstPtrT::sub",
];

/// Raw pointer arithmetic that has no row, whatever the pointee (hard error 1).
const NO_ARITH: &[&str] = &[
    "wrapping_add",
    "wrapping_sub",
    "wrapping_offset",
    "offset",
    "byte_add",
    "byte_sub",
    "byte_offset",
    "offset_from",
    "offset_from_unsigned",
    "byte_offset_from",
    "sub_ptr",
    "map_addr",
    "with_addr",
];

/// Typed reads and writes through a raw pointer (hard error 4).
const TYPED: &[&str] = &[
    "core::ptr::read",
    "core::ptr::write",
    "core::ptr::copy",
    "core::ptr::swap",
    "core::ptr::replace",
    "core::ptr::read_unaligned",
    "core::ptr::write_unaligned",
    "core::ptr::read_volatile",
    "core::ptr::write_volatile",
    "core::ptr::swap_nonoverlapping",
];

/// The row of a call, None when the callee is not a row. An error is a hard error of
/// the memory half with its number in DESIGN.md 4.7.
pub fn row<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    gargs: GenericArgs<'tcx>,
    span: Span,
) -> Res<Option<Row>> {
    if let Some(r) = crate::raw_bytes::row(cx, def, gargs, span)? {
        return Ok(Some(r));
    }
    let p = path(cx, def);
    let ty_at = |i: usize| gargs.types().nth(i);
    let is_u8 =
        |t: Option<Ty<'tcx>>| t.is_some_and(|t| matches!(t.kind(), ty::Uint(ty::UintTy::U8)));
    let method = p.rsplit("::").next().unwrap_or("");
    let on_ptr = p.starts_with("core::ptr::non_null::NonNull::")
        || p.starts_with("core::ptr::mut_ptr::")
        || p.starts_with("core::ptr::const_ptr::");
    let text = |t: &str| Ok(Some(Row::Text(t.to_string())));
    if U8_ARITH.contains(&p.as_str()) {
        if !is_u8(ty_at(0)) {
            return cx.err(
                span,
                format!(
                    "raw pointer arithmetic on a pointee that is not u8: {p} at {}",
                    ty_at(0).map(|t| t.to_string()).unwrap_or_default()
                ),
            );
        }
        return text(if method == "add" {
            "Commonware.Raw.add {0} {1n}"
        } else {
            "Commonware.Raw.sub {0} {1n}"
        });
    }
    if on_ptr && NO_ARITH.contains(&method) {
        return cx.err(span, format!("raw pointer arithmetic {p} has no row"));
    }
    if TYPED.contains(&p.as_str())
        || (on_ptr
            && matches!(
                method,
                "read"
                    | "write"
                    | "replace"
                    | "swap"
                    | "copy_to"
                    | "copy_from"
                    | "copy_to_nonoverlapping"
                    | "copy_from_nonoverlapping"
                    | "write_bytes"
            ))
    {
        return cx.err(span, format!("typed raw read or write {p} has no row"));
    }
    match p.as_str() {
        "core::ptr::non_null::NonNull::as_ptr"
        | "core::ptr::non_null::NonNull::cast"
        | "core::ptr::mut_ptr::MutPtrT::cast"
        | "core::ptr::const_ptr::ConstPtrT::cast"
        | "core::ptr::mut_ptr::MutPtrT::cast_const"
        | "core::ptr::const_ptr::ConstPtrT::cast_mut" => text("pure {0}"),
        "core::ptr::null_mut" | "core::ptr::null" => text("pure Commonware.Raw.Ptr.null"),
        "core::ptr::without_provenance_mut" | "core::ptr::without_provenance" => {
            text("pure (Commonware.Raw.Ptr.addr {0n})")
        }
        "core::ptr::with_exposed_provenance"
        | "core::ptr::with_exposed_provenance_mut"
        | "core::ptr::from_exposed_addr"
        | "core::ptr::from_exposed_addr_mut" => {
            cx.err(span, format!("int-to-pointer cast with provenance: {p}"))
        }
        "core::ptr::non_null::NonNull::dangling" => {
            let t = ty_at(0).expect("pointee");
            let (_, align) = size_align(cx, t, span)?;
            text(&format!("pure (Commonware.Raw.Ptr.dangling {align})"))
        }
        "core::ptr::mut_ptr::MutPtrT::addr" | "core::ptr::const_ptr::ConstPtrT::addr" => {
            text("pure (Commonware.Raw.addrOf {0})")
        }
        "core::ptr::mut_ptr::MutPtrT::is_null" | "core::ptr::const_ptr::ConstPtrT::is_null" => {
            text("pure (Commonware.Raw.Ptr.isNull {0})")
        }
        "core::ptr::non_null::NonNull::new" => text("pure (Commonware.Raw.Ptr.nonNull? {0})"),
        "core::ptr::non_null::NonNull::new_unchecked" => {
            text("Commonware.Raw.Ptr.nonNullUnchecked {0}")
        }
        "core::alloc::layout::Layout::from_size_align" => {
            text("pure (Commonware.Raw.Layout.fromSizeAlign {0n} {1n})")
        }
        "core::alloc::layout::Layout::from_size_align_unchecked" => {
            text("Commonware.Raw.Layout.fromSizeAlignUnchecked {0n} {1n}")
        }
        "core::alloc::layout::Layout::array" if is_u8(ty_at(0)) => {
            text("pure (Commonware.Raw.Layout.arrayU8 {0n})")
        }
        "core::alloc::layout::Layout::new" => text(&format!(
            "pure {}",
            layout(cx, ty_at(0).expect("type"), span)?
        )),
        "core::alloc::layout::Layout::size" => text("pure (Commonware.Raw.Layout.sizeU {0})"),
        "core::alloc::layout::Layout::align" => text("pure (Commonware.Raw.Layout.alignU {0})"),
        "alloc::alloc::alloc" => text("Commonware.Raw.alloc {0} false"),
        "alloc::alloc::alloc_zeroed" => text("Commonware.Raw.alloc {0} true"),
        "alloc::alloc::dealloc" => text("Commonware.Raw.dealloc {0} {1}"),
        "alloc::alloc::handle_alloc_error" => text("Commonware.Raw.handleAllocError {0}"),
        "std::process::abort" => text("M.abort"),
        "core::slice::raw::from_raw_parts" if is_u8(ty_at(0)) => {
            text("Commonware.Raw.fromRawParts {0} {1n}")
        }
        // The slice and its write-back, which the borrow pass applies after each write.
        "core::slice::raw::from_raw_parts_mut" if is_u8(ty_at(0)) => {
            text("Commonware.Raw.fromRawPartsMut {0} {1n}")
        }
        // A write-only region (Core/RawUninit.lean). A &mut UninitSlice is a value: writes
        // through it go to memory (types.rs value_ref).
        "bytes::buf::uninit_slice::UninitSlice::from_raw_parts_mut" => {
            text("Commonware.Raw.UninitSlice.fromRawPartsMut {0} {1n}")
        }
        "bytes::buf::uninit_slice::UninitSlice::len" => {
            text("pure (Commonware.Raw.UninitSlice.length {0})")
        }
        "bytes::buf::uninit_slice::UninitSlice::as_mut_ptr" => {
            text("pure (Commonware.Raw.UninitSlice.asMutPtr {0})")
        }
        "bytes::buf::uninit_slice::UninitSlice::copy_from_slice" => {
            text("Commonware.Raw.UninitSlice.copyFromSlice {0} {1}")
        }
        "bytes::buf::uninit_slice::UninitSlice::new" => Ok(Some(Row::Site)),
        // &mut s[range] of a region: the sub-region, with Rust's panics on a bad range.
        "core::ops::index::IndexMut::index_mut" | "core::ops::index::Index::index"
            if ty_at(0).is_some_and(crate::types::value_ref) =>
        {
            let range = ty_at(1).map(|t| match t.kind() {
                ty::Adt(adt, _) => path(cx, adt.did()),
                _ => String::new(),
            });
            match range.as_deref() {
                Some("core::ops::range::Range") => text(
                    "Commonware.Raw.UninitSlice.index {0} {1}.start.val.toNat {1}.«end».val.toNat",
                ),
                Some("core::ops::range::RangeFrom") => {
                    text("Commonware.Raw.UninitSlice.index {0} {1}.start.val.toNat {0}.len")
                }
                Some("core::ops::range::RangeTo") => {
                    text("Commonware.Raw.UninitSlice.index {0} 0 {1}.«end».val.toNat")
                }
                Some("core::ops::range::RangeFull") => {
                    text("Commonware.Raw.UninitSlice.index {0} 0 {0}.len")
                }
                _ => cx.err(
                    span,
                    format!(
                        "index of a write-only region by {} has no row",
                        ty_at(1).map(|t| t.to_string()).unwrap_or_default()
                    ),
                ),
            }
        }
        _ if p.starts_with("bytes::buf::uninit_slice::UninitSlice::") => {
            cx.err(span, format!("UninitSlice method {p} has no row"))
        }
        "core::slice::raw::from_raw_parts" | "core::slice::raw::from_raw_parts_mut"
            if !is_u8(ty_at(0)) =>
        {
            cx.err(
                span,
                format!("{p} at an element type other than u8 has no row"),
            )
        }
        "core::ptr::write_bytes" if is_u8(ty_at(0)) => {
            text("Commonware.Raw.writeBytes {0} {1} {2n}")
        }
        "core::sync::atomic::fence" => text("Commonware.Raw.fence {0}.toSync"),
        "core::sync::atomic::Atomic_MutPtrT::new" => text("Commonware.Sync.Atomic.new {0}"),
        "core::sync::atomic::Atomic_MutPtrT::load" => {
            text("Commonware.Sync.Atomic.load_ord {0} {1}.toSync")
        }
        "core::sync::atomic::Atomic_MutPtrT::store" => {
            text("Commonware.Sync.Atomic.store_ord {0} {1} {2}.toSync")
        }
        // The value and its write-back, which the borrow pass applies where the &mut ends.
        "core::sync::atomic::Atomic_MutPtrT::get_mut" => text("Commonware.Sync.Atomic.get_mut {0}"),
        "core::sync::atomic::Atomic_MutPtrT::compare_exchange" => {
            text("Commonware.Raw.ptrCompareExchange {0} {1} {2} {3}.toSync {4}.toSync")
        }
        _ if p.starts_with("core::sync::atomic::Atomic_MutPtrT::") => {
            cx.err(span, format!("atomic method {p} has no row"))
        }
        "core::sync::atomic::Atomic_Usize::new"
        | "core::sync::atomic::Atomic_Usize::load"
        | "core::sync::atomic::Atomic_Usize::fetch_add"
        | "core::sync::atomic::Atomic_Usize::fetch_sub" => Ok(None),
        _ if p.starts_with("core::sync::atomic::Atomic_Usize::") => {
            cx.err(span, format!("atomic method {p} has no row"))
        }
        "core::ptr::non_null::NonNull::as_ref" => {
            let t = ty_at(0).expect("pointee");
            let tag = tag(cx, t, span)?;
            text(&format!(
                "pure (Commonware.Raw.Ref.ofPtr (R := {}) {tag} {{0}})",
                cx.ty_in(t, span)?
            ))
        }
        "core::ptr::drop_in_place" | "core::ptr::non_null::NonNull::drop_in_place" => {
            let t = ty_at(0).expect("pointee");
            let tag = tag(cx, t, span)?;
            Ok(Some(Row::Drop(format!(
                "Commonware.Raw.dropInPlace (T := {}) {tag} {{0}} {{drop}}",
                cx.ty_in(t, span)?
            ))))
        }
        "alloc::boxed::Box_Global::into_raw" => {
            let t = ty_at(0).expect("content");
            let tag = tag(cx, t, span)?;
            text(&format!(
                "Commonware.Raw.boxIntoRaw (T := {}) {tag} {{0}} {}",
                cx.ty_in(t, span)?,
                layout(cx, t, span)?
            ))
        }
        "core::mem::manually_drop::ManuallyDrop::new" => text("pure {0}"),
        "core::ops::deref::Deref::deref" if is_manually_drop(cx, ty_at(0)) => text("pure {0}"),
        "core::ptr::copy_nonoverlapping"
        | "core::slice::Slice::as_ptr"
        | "core::slice::Slice::as_mut_ptr"
        | "alloc::vec::Vec::as_mut_ptr"
        | "alloc::vec::Vec::as_ptr" => Ok(Some(Row::Site)),
        "core::ops::deref::DerefMut::deref_mut" if is_manually_drop(cx, ty_at(0)) => {
            Ok(Some(Row::Site))
        }
        "core::intrinsics::transmute" | "core::mem::transmute" | "core::mem::transmute_copy" => {
            cx.err(span, format!("{p} has no row"))
        }
        _ => Ok(None),
    }
}

/// True for ManuallyDrop<T>.
pub fn is_manually_drop<'tcx>(cx: &Cx<'_, 'tcx>, ty: Option<Ty<'tcx>>) -> bool {
    matches!(ty.map(|t| t.kind()), Some(ty::Adt(adt, _)) if path(cx, adt.did()) == "core::mem::manually_drop::ManuallyDrop")
}

/// True when a type names a raw pointer, a NonNull or a Layout, so a call that takes or
/// returns it needs a row.
pub fn mentions_raw<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> bool {
    ty.walk().filter_map(|a| a.as_type()).any(|t| {
        pointee(cx, t).is_some()
            || matches!(t.kind(), ty::Adt(adt, _) if matches!(path(cx, adt.did()).as_str(), "core::alloc::layout::Layout" | "core::mem::maybe_uninit::MaybeUninit"))
    })
}

/// Renders a template with the translated arguments.
pub fn render(template: &str, args: &[String]) -> String {
    let mut out = template.to_string();
    for (i, a) in args.iter().enumerate().rev() {
        out = out.replace(&format!("{{{i}n}}"), &format!("{a}.val.toNat"));
        out = out.replace(&format!("{{{i}}}"), a);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_names_the_path() {
        let t = tag_term("commonware_runtime::iobuf::owner::Record");
        assert_eq!(
            t,
            "(Commonware.Raw.typeTag \"commonware_runtime::iobuf::owner::Record\")"
        );
    }

    #[test]
    fn render_substitutes_nat_arguments() {
        assert_eq!(
            render("Commonware.Raw.add {0} {1n}", &["p".into(), "n".into()]),
            "Commonware.Raw.add p n.val.toNat"
        );
        assert_eq!(
            render(
                "f {10} {1}",
                &(0..11).map(|i| format!("a{i}")).collect::<Vec<_>>()
            ),
            "f a10 a1"
        );
    }
}
