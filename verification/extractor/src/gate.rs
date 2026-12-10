//! The one check behind every rule that deletes code or assumes what code does.
//!
//! ```text
//!  question                                  half     answer
//!  does dropping a T run code?               drop     drops::drop_code over the parts of
//!                                                     walk.rs (captures and the locals a
//!                                                     coroutine keeps included)
//!  can code handed a T act on the model?     effect   carrier: the first part that is a
//!                                                     callable, a future, a &mut, a raw
//!                                                     pointer, state that is not Freeze, or a
//!                                                     type parameter, trait object or opaque
//!                                                     type that is not erased
//! ```
//!
//! A value may be deleted, or handed to code that the model deletes or whose result it
//! assumes, only when it is inert: no carrier and a drop that runs no code. The rules that
//! ask are erase (every argument of an erased call, in a macro region or not), error payloads,
//! tickets given back, select losers and the drop rules. Default deny: what the walk cannot
//! see into counts as a carrier. No Rust bound proves Freeze, so a type parameter is never
//! inert for the effect half. A Copy bound proves the drop half (needs_drop).

use crate::{cx::Cx, ir::Res, walk::Step};
use rustc_middle::ty::{self, Ty};

/// The first part of a value of type t through which code that is handed the value could act
/// on the model, with what it is. Erased state is not looked into, nor is a part for which
/// skip holds.
pub fn carrier<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    t: Ty<'tcx>,
    skip: &mut dyn FnMut(Ty<'tcx>) -> Res<bool>,
) -> Res<Option<(Ty<'tcx>, &'static str)>> {
    let tcx = cx.tcx;
    let mut why = "";
    let found = crate::walk::find(cx, tenv, t, true, &mut |p| {
        if cx.is_erased_ty(p)? || erased_trait_object(cx, p)? || skip(p)? {
            return Ok(Step::Skip);
        }
        why = match p.kind() {
            ty::Closure(..)
            | ty::FnDef(..)
            | ty::FnPtr(..)
            | ty::Coroutine(..)
            | ty::CoroutineClosure(..) => "code it can run",
            _ if cx.future_output(p).is_some() || cx.fn_param(p).is_some() => "code it can run",
            ty::Ref(_, inner, rustc_middle::mir::Mutability::Mut)
                if !cx.is_erased_ty(*inner)? =>
            {
                "a mutable reference"
            }
            ty::RawPtr(..) => "a raw pointer",
            ty::Param(_) => {
                "a type parameter, which no bound proves free of state that changes behind a shared reference"
            }
            ty::Dynamic(..) => "a trait object, whose methods run code the walk does not see",
            ty::Alias(..) if crate::drops::hidden_type(cx, p)?.is_none() => {
                "an opaque type the walk does not see into"
            }
            ty::Foreign(..) => "a foreign type",
            ty::Alias(..) => return Ok(Step::Descend),
            _ if !p.is_freeze(tcx, tenv) => "state that can change behind a shared reference",
            _ => return Ok(Step::Descend),
        };
        Ok(Step::Found)
    })?;
    Ok(found.map(|p| {
        (
            p,
            if why.is_empty() {
                "a part the walk cannot decide"
            } else {
                why
            },
        )
    }))
}

/// True for a trait object that code handed it can only use through methods whose effects the
/// model does not need. Its concrete type is unknown, so the erase entry of its trait alone
/// does not say that: the trait must also be listed under erased_objects, with the reason
/// that every impl of it is free of effects, and each of its supertraits must be erased too.
///
/// ```text
///  &dyn Debug           Debug erased, listed, no supertrait          skipped
///  &dyn Sink            Sink erased, not listed                      a carrier
///  &dyn Sink: RealMut   RealMut not erased                           a carrier
/// ```
fn erased_trait_object<'tcx>(cx: &Cx<'_, 'tcx>, t: Ty<'tcx>) -> Res<bool> {
    let ty::Dynamic(preds, ..) = t.kind() else {
        return Ok(false);
    };
    let Some(def) = preds.principal_def_id() else {
        return Ok(false);
    };
    let path = crate::names::rust_path(&crate::names::path(cx.tcx, def)?);
    if cx.class(def)? != crate::cx::Class::Erased
        || !crate::config::any_glob(&cx.cfg.erased_objects, &path)
    {
        return Ok(false);
    }
    for sup in cx.supertraits(ty::TraitRef::identity(cx.tcx, def)) {
        if cx.class(sup.def_id)? != crate::cx::Class::Erased {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Why a value of type t may not be deleted or handed to deleted or assumed code, None when it
/// is inert: it carries no effect and its drop runs no code.
pub fn not_inert<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    t: Ty<'tcx>,
) -> Res<Option<String>> {
    if let Some((part, why)) = carrier(cx, tenv, t, &mut |_| Ok(false))? {
        return Ok(Some(format!(
            "a value of type {t} holds {why} (a value of type {part})"
        )));
    }
    if crate::drops::runs_code(cx, tenv, t, 0)? {
        return Ok(Some(format!(
            "a value of type {t} has a destructor that runs code"
        )));
    }
    Ok(None)
}
