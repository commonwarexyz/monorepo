//! Goals that rustc proves by a builtin impl: an impl that the compiler provides and no
//! crate writes. Generated code names the Lean term of each one it uses, as it names the
//! instance of any other impl, and every builtin impl without a term is refused where it is
//! used:
//!
//! ```text
//!  goal                          rustc's builtin impl            generated code binds
//!  Clone for ()                  the unit value                  instCloneUnit
//!  Clone for (A, B)              clones A, then B                Commonware.Core.Builtin.cloneProd,
//!                                                                with the clones of A and B
//!  Clone for a Copy closure,     a copy of the value             Commonware.Core.Builtin.cloneCopy
//!  fn item or fn pointer
//!  Clone for any other closure   clones each captured value      refused: a Lean function holds
//!                                                                no captured value
//!  Debug for dyn Debug           the fmt of the vtable           core.fmt.instDebugDyn
//!  Debug for dyn Trait, Trait    the fmt of the vtable, of a     <trait object>.instDebug, made
//!  with supertrait Debug         type the object does not name   with the trait object's type
//! ```

use crate::{cx::Cx, ir::Res};
use rustc_middle::ty::{self, TraitRef, TypingEnv};
use rustc_span::Span;

/// The namespace of the terms of Core/BuiltinImpls.lean.
pub const MODULE_PREFIX: &str = "Commonware.Core.Builtin.";

/// The builtin impls that have a Lean term. Each row: the trait, the impl's self type, the
/// Lean term by name, and why the term is the impl. A row is the trust that the term models
/// the impl.
pub const BUILTIN: &[(&str, &str, &str, &str)] = &[
    (
        "core::clone::Clone",
        "()",
        "instCloneUnit",
        "helper: the builtin impl Clone for (), which returns the unit value (Std/CoreInst.lean)",
    ),
    (
        "core::clone::Clone",
        "(A, B)",
        "Commonware.Core.Builtin.cloneProd",
        "helper: the builtin impl Clone for (A, B), which clones A and then B (Core/BuiltinImpls.lean)",
    ),
    (
        "core::clone::Clone",
        "a Copy closure, fn item or fn pointer",
        "Commonware.Core.Builtin.cloneCopy",
        "helper: the builtin impl Clone for a closure whose captured values are all Copy, a fn item or a fn pointer, which copies the value (Core/BuiltinImpls.lean)",
    ),
    (
        "core::fmt::Debug",
        "dyn Debug",
        "core.fmt.instDebugDyn",
        "helper: the builtin impl Debug for dyn Debug, the fmt of its vtable, which core.fmt.Debug.Dyn holds (Std/Formatter.lean)",
    ),
    (
        "core::fmt::Debug",
        "dyn Trait, with Debug a supertrait of Trait",
        "<the trait object's type>.instDebug",
        "uninterpreted: the builtin impl Debug for a trait object calls the fmt of the type behind it, which the trait object does not name. The instance made with the trait object's type keeps the class default Commonware.Std.Fmt.debugFmt, which no proof can unfold",
    ),
];

/// The term of BUILTIN for the builtin impl that rustc chose for goal, with its row's reason.
/// The term of a pair takes the clones of its parts, which rustc resolves as the impl's
/// conditions (cx.rs need_impl). None for a goal of a trait other than Clone and Debug, or of
/// Debug at a type that is no trait object. A builtin impl of Clone without a row is refused.
pub fn term<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: TypingEnv<'tcx>,
    goal: TraitRef<'tcx>,
    span: Span,
) -> Res<Option<(String, &'static str)>> {
    let tcx = cx.tcx;
    let row = |k: &str| BUILTIN.iter().find(|r| r.1 == k).map(|r| (r.2, r.3));
    let ty = goal.self_ty();
    if Some(goal.def_id) == tcx.get_diagnostic_item(rustc_span::sym::Debug) {
        let ty::Dynamic(preds, ..) = ty.kind() else {
            return Ok(None);
        };
        if preds.principal_def_id() == Some(goal.def_id) {
            return Ok(row("dyn Debug").map(|(t, why)| (t.to_string(), why)));
        }
        // The trait object's type, made by stubgen.rs, gets the instance (Cx::dyn_debugs).
        let object = cx.ty_in(ty, span)?;
        cx.dyn_debugs.borrow_mut().insert(object.clone());
        return Ok(row("dyn Trait, with Debug a supertrait of Trait")
            .map(|(_, why)| (format!("{object}.instDebug"), why)));
    }
    if Some(goal.def_id) != tcx.lang_items().clone_trait() {
        return Ok(None);
    }
    let found = match ty.kind() {
        ty::Tuple(parts) if parts.is_empty() => row("()"),
        ty::Tuple(parts) if parts.len() == 2 => row("(A, B)"),
        ty::Closure(..) | ty::FnDef(..) | ty::FnPtr(..) if tcx.type_is_copy_modulo_regions(tenv, ty) => row("a Copy closure, fn item or fn pointer"),
        ty::Closure(..) => return cx.err(span, format!("rustc clones the closure {ty} by its builtin impl, which clones each value the closure captures: the closure is a Lean function, which holds no captured value, so no term stands for that clone")),
        _ => None,
    };
    match found {
        Some((t, why)) => Ok(Some((t.to_string(), why))),
        None => cx.err(span, format!("rustc proves {goal} by a builtin impl that has no Lean term: a row of extractor/src/builtin.rs BUILTIN must name one")),
    }
}
