//! The Arc that counts its references (Std/Arc.lean), under the memory switch "arc".
//!
//! ```text
//!  Arc<T> or Rc<T> counts when            Lean
//!  the drop of T runs code (drops.rs)     Commonware.Std.Arc T
//!  T is listed under counted_arcs         Commonware.Std.Arc T
//!  otherwise                              T, the content (types.rs)
//! ```
//!
//! A Weak<T> of a counted Arc<T> is Commonware.Std.Arc.Weak T. A call on a counted Arc becomes
//! a row. Any other inherent method of Arc, Rc or Weak on it is a hard error.
//!
//! ```text
//!  Rust                                    Lean
//!  Arc::new(x), From::from(x)              Commonware.Std.Arc.new x
//!  Arc::from(s), s: &[E] and E not Copy    the call, with the instance NAMED gives its impl:
//!                                          each element cloned, then a new count cell
//!  Clone::clone(&a)                        the call: Clone (Arc T) of Std/Arc.lean
//!  Deref, AsRef, Borrow of &a              pure a.val
//!  Arc::downgrade(&a)                      Commonware.Std.Arc.downgrade a
//!  Arc::ptr_eq(&a, &b)                     pure (Commonware.Std.Arc.ptr_eq a b)
//!  Weak::new()                             pure Commonware.Std.Arc.Weak.new
//!  Weak::upgrade(&w)                       Commonware.Std.Arc.Weak.upgrade w
//!  drop(a)                                 core.mem.drop_glue a: Destruct (Arc T)
//! ```
//!
//! The decision is a function of the content type and of the crate's configuration. A
//! generic Arc<T> counts, since the drop of a type parameter runs code. A use that
//! instantiates it with a content that does not count would join two Lean types: a hard error
//! at that use (`boundary`). A method that observes sharing (ptr_eq, the counts, get_mut, the
//! upgrade of a Weak) on an Arc that does not count is a hard error too, with or without the
//! switch: its content goes under counted_arcs.

use crate::{cx::Cx, ir::*};
use rustc_middle::ty::{self, GenericArgs, Ty, TypeVisitableExt};
use rustc_span::{Span, sym};

/// Methods that observe the sharing of an Arc, which the content model cannot answer.
const OBSERVERS: &[&str] = &[
    "ptr_eq",
    "as_ptr",
    "strong_count",
    "weak_count",
    "get_mut",
    "make_mut",
    "try_unwrap",
    "into_inner",
    "into_raw",
    "from_raw",
    "unwrap_or_clone",
];

/// Refuses a method of an Arc, an Rc or a Weak (weak) over content that does not count its
/// references, when the method observes sharing: one of OBSERVERS, or the upgrade of a Weak,
/// whose answer is whether a strong reference is left.
fn observer<'tcx>(
    cx: &Cx<'_, 'tcx>,
    weak: bool,
    name: &str,
    content: Ty<'tcx>,
    span: Span,
) -> Res<()> {
    if OBSERVERS.contains(&name) || (weak && name == "upgrade") {
        let owner = if weak { "Weak" } else { "Arc" };
        return cx.err(span, format!("{owner}::{name} observes the sharing of an Arc over {content}, which the content model cannot answer: list {content} under counted_arcs, with the memory switch arc"));
    }
    Ok(())
}

fn kind<'tcx>(tcx: ty::TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<(bool, Ty<'tcx>)> {
    let ty::Adt(adt, args) = ty.kind() else {
        return None;
    };
    let is = |s: &[rustc_span::Symbol]| s.iter().any(|s| tcx.is_diagnostic_item(*s, adt.did()));
    if is(&[sym::Arc, sym::Rc]) {
        Some((false, args.type_at(0)))
    } else if is(&[sym::ArcWeak, sym::RcWeak]) {
        Some((true, args.type_at(0)))
    } else {
        None
    }
}

/// True when an Arc over this content counts its references.
fn counts<'tcx>(cx: &Cx<'_, 'tcx>, content: Ty<'tcx>) -> Res<bool> {
    if crate::drops::runs_code(cx, ty::TypingEnv::fully_monomorphized(), content, 0)? {
        return Ok(true);
    }
    let ty::Adt(adt, _) = content.kind() else {
        return Ok(false);
    };
    Ok(crate::config::any_glob(
        &cx.cfg.counted_arcs,
        &crate::raw_rows::path(cx, adt.did()),
    ))
}

/// The content of a counted Arc, Rc or Weak, with true for a Weak. None for any other type.
pub fn counted<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> Res<Option<(bool, Ty<'tcx>)>> {
    if !cx.cfg.arc_count() {
        return Ok(None);
    }
    match kind(cx.tcx, ty) {
        Some((weak, content)) if counts(cx, content)? => Ok(Some((weak, content))),
        _ => Ok(None),
    }
}

/// Why an Arc or Rc that does not count may not hold this content, None when it may. Such an
/// Arc is its content in Lean, so the drop of one clone would run the drop of the content
/// while other clones still hold it, where Rust runs nothing. A content whose drop runs code,
/// a type parameter included, is refused unless uncounted_arc_drops names the function or
/// data type being translated.
pub fn uncounted<'tcx>(cx: &Cx<'_, 'tcx>, content: Ty<'tcx>) -> Res<Option<String>> {
    if !crate::drops::runs_code(cx, ty::TypingEnv::fully_monomorphized(), content, 0)? {
        return Ok(None);
    }
    let at = cx.current.borrow().clone();
    if crate::config::any_glob(&cx.cfg.uncounted_arc_drops, &at) {
        return Ok(None);
    }
    let at = if at.is_empty() {
        "the item being declared".to_string()
    } else {
        at
    };
    Ok(Some(format!(
        "an Arc over {content}, whose drop runs code, does not count its references in this crate: its Lean value is its content, so dropping one clone would run that drop while other clones hold the content. Turn on the counted Arc (memory = [\"arc\"]) or list {at} under uncounted_arc_drops with the reason"
    )))
}

/// The Lean type of a counted Arc or Weak, None for any other type.
pub fn ty_in<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>, span: Span) -> Option<Res<String>> {
    match counted(cx, ty) {
        Err(e) => Some(Err(e)),
        Ok(None) => None,
        Ok(Some((weak, content))) => {
            let name = if weak {
                "Commonware.Std.Arc.Weak"
            } else {
                "Commonware.Std.Arc"
            };
            Some(cx.ty_in(content, span).map(|c| format!("({name} {c})")))
        }
    }
}

/// True for an item of core, alloc or std. Their models are written by hand over Arcs that
/// are their content, so their generic types never hold a counted Arc.
fn std_item(cx: &Cx<'_, '_>, def: rustc_hir::def_id::DefId) -> bool {
    crate::drops::is_std_item(cx.tcx, def)
}

/// Hard error where a generic type of generated code, with a counted Arc over a type
/// parameter, is instantiated with a content whose Arc does not count: the generic Lean type
/// and the instance would not agree. `owner` is the item that declares the generic type.
pub fn boundary<'tcx>(
    cx: &Cx<'_, 'tcx>,
    owner: rustc_hir::def_id::DefId,
    generic: Ty<'tcx>,
    args: GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    if !cx.cfg.arc_count() || !generic.has_param() || std_item(cx, owner) {
        return Ok(());
    }
    for t in generic.walk().filter_map(|a| a.as_type()) {
        let Some((_, content)) = kind(cx.tcx, t).filter(|(_, c)| c.has_param()) else {
            continue;
        };
        let inst = ty::EarlyBinder::bind(cx.tcx, content)
            .instantiate(cx.tcx, args)
            .skip_normalization();
        if counts(cx, content)? && !counts(cx, inst)? {
            return cx.err(span, format!("an Arc over {content} counts its references, and here it is an Arc over {inst}, which does not: list {inst} under counted_arcs"));
        }
    }
    Ok(())
}

/// Refuses the impl rustc chose for target: From<source> when target is a wrapper (a reference,
/// Box, Pin, Arc or Rc) of content and the conversion runs code of the program. Lean writes the
/// wrapper as its content and answers every such conversion with the identity From<T> for T
/// or Arc.new, which is right only where std moves or copies bytes. A counted Arc is a type of
/// its own: there the conversion that clones each element is the hand instance that the table
/// NAMED gives rustc's impl (overlap.rs), and the call keeps that impl (calls).
///
/// ```text
///  source                 content          std does                     here
///  target or content      any              moves the value              accepted
///  Vec<E>, String         [E], str         moves the elements           accepted
///  &[E], &str             [E], str         copies (E: TrivialClone)     accepted
///  &[E]                   [E]              clones each E (otherwise)    a counted Arc: accepted,
///                                                                       else refused
///  anything else                                                        refused
/// ```
///
/// std copies the elements of a slice where they implement TrivialClone (the lang item that the
/// derive of Clone gives a Copy type, and whose clone is a copy), and clones them otherwise: a
/// Copy type with a Clone impl of its own is cloned.
pub fn wrapper_from<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tr: ty::TraitRef<'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    span: Span,
) -> Res<()> {
    let tcx = cx.tcx;
    if !tcx.is_diagnostic_item(sym::From, tr.def_id) || tr.args.len() < 2 {
        return Ok(());
    }
    let (target, source) = (tr.args.type_at(0), tr.args.type_at(1));
    let Some(content) = crate::types::wrapper_content(tcx, target) else {
        return Ok(());
    };
    let moved = match (source.kind(), content.kind()) {
        _ if source == target || source == content => true,
        (ty::Adt(adt, args), ty::Slice(e)) => {
            tcx.is_diagnostic_item(sym::Vec, adt.did()) && args.type_at(0) == *e
        }
        (ty::Adt(adt, _), ty::Str) => tcx.lang_items().string() == Some(adt.did()),
        (ty::Ref(_, s, _), ty::Slice(e)) => {
            matches!(s.kind(), ty::Slice(f) if f == e) && trivial_clone(cx, tenv, *e)
        }
        (ty::Ref(_, s, _), ty::Str) => s.is_str(),
        _ => false,
    };
    if moved {
        return Ok(());
    }
    if clones_each(cx, tr, tenv) {
        if counted(cx, target)?.is_some() {
            return Ok(());
        }
        return cx.err(span, format!("rustc chose an impl of From<{source}> for {target}, which clones each element: this Arc does not count its references (memory = [\"arc\"] counts an Arc whose content's drop runs code), so Lean writes it as its content {content}, where the conversion would be the identity"));
    }
    cx.err(span, format!("rustc chose an impl of From<{source}> for {target}: Lean writes {target} as {content} and would answer the conversion with the identity, where std runs code of the program (a clone) or a conversion that has no model"))
}

/// True when std copies the elements of a slice of e instead of cloning them: they implement
/// TrivialClone, on which std specializes From<&[T]>.
fn trivial_clone<'tcx>(cx: &Cx<'_, 'tcx>, tenv: ty::TypingEnv<'tcx>, e: Ty<'tcx>) -> bool {
    cx.tcx
        .lang_items()
        .trivial_clone_trait()
        .is_some_and(|tc| crate::exact::implements(cx, tenv, e, tc))
}

/// True when tr is From<&[E]> for an Arc of [E] whose elements std clones (not TrivialClone):
/// each element is cloned into the new allocation (`from_slice` of ArcFromSlice). The same
/// conversion into an Rc has no hand model: it stays refused.
pub fn clones_each<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tr: ty::TraitRef<'tcx>,
    tenv: ty::TypingEnv<'tcx>,
) -> bool {
    let tcx = cx.tcx;
    if !tcx.is_diagnostic_item(sym::From, tr.def_id) || tr.args.len() < 2 {
        return false;
    }
    let (target, source) = (tr.args.type_at(0), tr.args.type_at(1));
    let ty::Adt(adt, args) = target.kind() else {
        return false;
    };
    if !tcx.is_diagnostic_item(sym::Arc, adt.did()) {
        return false;
    }
    let content = args.type_at(0);
    match (source.kind(), content.kind()) {
        (ty::Ref(_, s, ty::Mutability::Not), ty::Slice(e)) => {
            matches!(s.kind(), ty::Slice(f) if f == e) && !trivial_clone(cx, tenv, *e)
        }
        _ => false,
    }
}

/// Rewrites the calls on counted Arcs into the rows of the module doc, and checks the
/// boundary at every call.
pub fn calls<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    let tcx = cx.tcx;
    for blk in &mut body.blocks {
        for s in &mut blk.stmts {
            let StmtKind::Call {
                dest,
                func: Callee::Fn(def, gargs),
                args,
                ..
            } = &s.kind
            else {
                continue;
            };
            let (def, gargs, dest) = (*def, *gargs, *dest);
            // Without the switch no Arc counts: only the observers of sharing are checked.
            if !cx.cfg.arc_count() {
                if let Some(imp) = tcx.inherent_impl_of_assoc(def) {
                    if let Some((weak, content)) = kind(
                        tcx,
                        tcx.type_of(imp)
                            .instantiate(tcx, gargs)
                            .skip_normalization(),
                    ) {
                        observer(cx, weak, tcx.item_name(def).as_str(), content, s.span)?;
                    }
                }
                continue;
            }
            if tcx.def_kind(def).is_fn_like() {
                let sig = tcx
                    .fn_sig(def)
                    .instantiate_identity()
                    .skip_normalization()
                    .skip_binder();
                for t in sig.inputs().iter().chain([&sig.output()]) {
                    boundary(cx, def, *t, gargs, s.span)?;
                }
            }
            let name = tcx.item_name(def);
            let row = |text: &str, n: usize| {
                Rv::Row(text.to_string(), args.iter().take(n).cloned().collect())
            };
            let rv = if let Some(tr) = tcx.trait_of_assoc(def) {
                let Some((false, _)) = counted(cx, gargs.type_at(0))? else {
                    continue;
                };
                if Some(tr) == tcx.lang_items().deref_trait()
                    || tcx.is_diagnostic_item(sym::AsRef, tr)
                    || tcx.is_diagnostic_item(sym::Borrow, tr)
                {
                    row("pure (Commonware.Std.Arc.val {0})", 1)
                } else if tcx.is_diagnostic_item(sym::From, tr) {
                    let (conv, tenv) = (
                        ty::TraitRef::from_assoc(tcx, tr, gargs),
                        ty::TypingEnv::post_analysis(tcx, body.def_id),
                    );
                    // A conversion that clones each element keeps its call, which binds the hand
                    // instance that the table NAMED gives rustc's impl (overlap.rs).
                    if clones_each(cx, conv, tenv) {
                        continue;
                    }
                    wrapper_from(cx, conv, tenv, s.span)?;
                    row("Commonware.Std.Arc.new {0}", 1)
                } else {
                    continue;
                }
            } else if let Some(imp) = tcx.inherent_impl_of_assoc(def) {
                let own = tcx
                    .type_of(imp)
                    .instantiate(tcx, gargs)
                    .skip_normalization();
                let Some((weak, content)) = kind(tcx, own) else {
                    continue;
                };
                if counted(cx, own)?.is_none() {
                    observer(cx, weak, name.as_str(), content, s.span)?;
                    continue;
                }
                match (weak, name.as_str()) {
                    (false, "new") => row("Commonware.Std.Arc.new {0}", 1),
                    (false, "downgrade") => row("Commonware.Std.Arc.downgrade {0}", 1),
                    (false, "ptr_eq") => row("pure (Commonware.Std.Arc.ptr_eq {0} {1})", 2),
                    (true, "new") => row("pure Commonware.Std.Arc.Weak.new", 0),
                    (true, "upgrade") => row("Commonware.Std.Arc.Weak.upgrade {0}", 1),
                    _ => {
                        let owner = if weak { "Weak" } else { "Arc" };
                        return cx.err(s.span, format!("{owner}::{name} of an Arc over {content} that counts its references has no row (Std/Arc.lean)"));
                    }
                }
            } else {
                continue;
            };
            s.kind = StmtKind::Assign(dest, rv);
        }
    }
    Ok(())
}
