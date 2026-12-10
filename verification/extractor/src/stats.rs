//! How the instance arguments and the drops of the generated code are decided, and their counts.
//!
//! Every instance argument of a Rust trait in generated code is named by the extractor, except
//! the holes below, which Lean's search fills until the guard is on (guard.rs ON). Each is
//! counted by what names it, and
//! marked when the trait reference rustc resolved holds a type Lean writes as its content (a
//! reference, Box, Pin, an Arc or Rc that does not count):
//!
//! ```text
//!  kind        named by
//!  byname      (self := N), N the instance generated for the impl rustc chose
//!  generated   letI with N, at any other use of it
//!  named       letI with the hand model of a row of NAMED, the clone or iterator of a
//!              reference, or the instance of a Lean future
//!  stub        letI with the stub generated for the impl, which has no hand model: its
//!              binders are the impl's where clauses
//!  destructor  letI with the destructor of the type, by rustc's type (destructs.rs)
//!  builtin     letI with the term of a row of BUILTIN for a builtin impl (builtin.rs)
//!  silent      letI with core.marker.Destruct.none: no drop glue, a part held by reference
//!  binder      the binder of the definition: rustc resolved the goal from its where clauses
//!  forward     an impl of FORWARD, whose goal is the goal of the clause below it
//!  unasked     no Lean instance above it takes it (Cx::asks)
//!  undeclared  nothing declares a class or type of the goal: no Lean code asks for it
//!  none        no Lean instance exists at the goal: no Lean code can ask for it
//!  hole        left to Lean's search: a part of the goal is a type Lean infers from a body
//! ```
//!
//! A drop is counted as drop.glue (a value dropped by the body), drop.field (a field dropped by a
//! generated destructor) or drop.model (a type with a drop model), marked when its Rust type
//! holds a reference. Counts go to the file COMMONWARE_EXTRACT_STATS names, one line per crate
//! and kind.
//!
//! A use of an impl that has a hand instance at its goal but no row of NAMED is refused. With
//! COMMONWARE_EXTRACT_STRICT_ERASED=report a refused use is a line of the counts file instead
//! (measurement only).

use crate::{cx::Cx, ir::Res};
use rustc_middle::ty::{self, Ty};

/// The first part of the arguments of tr that Lean writes as its content, with the kind of
/// wrapper and whether it is the self type itself. A counted Arc is a type of its own, and so
/// is a &mut [T] that is an argument itself: a call passes it as the value
/// core.slice.MutSlice T, and refuses to pass it as the array (Emit::named_args).
pub fn erased<'tcx>(cx: &Cx<'_, 'tcx>, tr: ty::TraitRef<'tcx>) -> Option<(&'static str, bool)> {
    let tcx = cx.tcx;
    let kind = |t: Ty<'tcx>| -> Option<&'static str> {
        match t.kind() {
            ty::Ref(_, _, ty::Mutability::Not) => Some("&"),
            ty::Ref(_, _, ty::Mutability::Mut) => Some("&mut"),
            ty::Adt(adt, _) if adt.is_box() => Some("Box"),
            ty::Adt(adt, _) if adt.is_pin() => Some("Pin"),
            ty::Adt(..) if crate::types::is_shared_pointer(tcx, t) => {
                match crate::arcs::counted(cx, t) {
                    Ok(Some(_)) => None,
                    _ => Some("Arc"),
                }
            }
            _ => None,
        }
    };
    let slice_value = |t: Ty<'tcx>| match t.kind() {
        ty::Ref(_, inner, ty::Mutability::Mut) if matches!(inner.kind(), ty::Slice(_)) => {
            Some(*inner)
        }
        _ => None,
    };
    let self_ty = tr.self_ty();
    if slice_value(self_ty).is_none() {
        if let Some(k) = kind(self_ty) {
            return Some((k, true));
        }
    }
    tr.args
        .iter()
        .filter_map(|a| a.as_type())
        .flat_map(|t| match slice_value(t) {
            Some(inner) => inner.walk(),
            None => t.walk(),
        })
        .filter_map(|a| a.as_type())
        .find_map(kind)
        .map(|k| (k, false))
}

/// The suffix of a count for a goal: .erased_self when its self type is such a wrapper,
/// .erased when another part is.
pub fn suffix<'tcx>(cx: &Cx<'_, 'tcx>, tr: ty::TraitRef<'tcx>) -> &'static str {
    match erased(cx, tr) {
        Some((_, true)) => ".erased_self",
        Some((_, false)) => ".erased",
        None => "",
    }
}

/// Counts one instance argument of the given kind at the goal tr.
pub fn inst<'tcx>(cx: &Cx<'_, 'tcx>, kind: &str, tr: ty::TraitRef<'tcx>) {
    count(cx, format!("inst.{kind}{}", suffix(cx, tr)));
}

/// Counts one drop of a value of type ty.
pub fn drop<'tcx>(cx: &Cx<'_, 'tcx>, kind: &str, ty: Ty<'tcx>) {
    let held = ty.walk().filter_map(|a| a.as_type()).any(|t| t.is_ref());
    count(cx, format!("drop.{kind}{}", if held { ".ref" } else { "" }));
}

pub fn count(cx: &Cx<'_, '_>, key: String) {
    *cx.stats.borrow_mut().entry(key).or_default() += 1;
}

/// The strict rule at a use that no rule admits: why it is refused, with the reason why the rule
/// sole does not hold, or None when refusals are only reported (a line of the counts naming the
/// function at, the goal, imp, the impl rustc chose, and the reason).
pub fn refusal<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tr: ty::TraitRef<'tcx>,
    imp: Option<rustc_hir::def_id::DefId>,
    at: &str,
    why: &str,
) -> Option<String> {
    let what = imp
        .map(|i| cx.tcx.def_path_str(i))
        .unwrap_or_else(|| "built-in".into());
    if std::env::var_os("COMMONWARE_EXTRACT_STRICT_ERASED").is_some_and(|m| m == "report") {
        count(cx, format!("strict\t{at}\t{tr}\t{what}\t{why}"));
        return None;
    }
    let held = match erased(cx, tr) {
        Some((kind, _)) => {
            format!(", and the goal holds a {kind}, which Lean writes as its content")
        }
        None => String::new(),
    };
    Some(format!(
        "the instance of {tr} (rustc chose {what}) is left to Lean's search{held}: no rule shows that Lean's choice there is rustc's impl ({why})"
    ))
}

/// Appends the counts of the crate to the file COMMONWARE_EXTRACT_STATS names.
pub fn write(cx: &Cx<'_, '_>, krate: &str) -> Res<()> {
    let Some(path) = std::env::var_os("COMMONWARE_EXTRACT_STATS") else {
        return Ok(());
    };
    let text: String = cx
        .stats
        .borrow()
        .iter()
        .map(|(k, n)| format!("{krate}\t{k}\t{n}\n"))
        .collect();
    use std::io::Write as _;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("open {}: {e}", std::path::Path::new(&path).display()))?;
    f.write_all(text.as_bytes())
        .map_err(|e| format!("write stats: {e}"))
}
