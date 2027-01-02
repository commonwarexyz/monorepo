#![feature(rustc_private)]
#![warn(unused_extern_crates)]

extern crate rustc_errors;
extern crate rustc_hir;
extern crate rustc_middle;
extern crate rustc_span;

use rustc_errors::DiagDecorator;
use rustc_hir::{Item, ItemKind, def_id::DefId};
use rustc_lint::{LateContext, LateLintPass, LintContext};
use rustc_middle::ty::{self, Ty};
use rustc_span::Span;

dylint_linting::declare_late_lint! {
    /// ### What it does
    ///
    /// Enforces "Do not give a hasher type a destructor" of AGENTS.md. It rejects an
    /// implementation of `commonware_cryptography::Hasher` for a type that runs a destructor
    /// from this workspace, on the type or on anything that it holds inline. A derived
    /// `ZeroizeOnDrop` counts.
    ///
    /// ### Why is this bad?
    ///
    /// Merkle hashing, verification and public transcripts use the same type and would pay
    /// for the wipe. The owner of a secret state wipes it.
    ///
    /// ### Known limits
    ///
    /// The lint ignores destructors of dependencies. Some of them do nothing, and a feature
    /// that only tests turn on can add others.
    /// `just check-hasher-features` covers the features.
    ///
    /// It also ignores what other memory holds, the types that verify signatures, types that
    /// only a transcript uses, and code that the build leaves out.
    ///
    /// ### Example
    ///
    /// ```rust,ignore
    /// #[derive(Zeroize, ZeroizeOnDrop)]
    /// pub struct Sha256(State);
    /// impl Hasher for Sha256 { .. }
    /// ```
    ///
    /// Use instead:
    ///
    /// ```rust,ignore
    /// #[derive(Zeroize)]
    /// pub struct Sha256(State);
    /// impl Hasher for Sha256 { .. }
    ///
    /// let state = Secret::new(Sha256::default());
    /// ```
    pub HASHER_DESTRUCTOR,
    Deny,
    "hasher type with a destructor"
}

impl<'tcx> LateLintPass<'tcx> for HasherDestructor {
    fn check_item(&mut self, cx: &LateContext<'tcx>, item: &'tcx Item<'tcx>) {
        // Tests may use a hasher that records what happens to it.
        if cx.tcx.sess.opts.test {
            return;
        }
        let ItemKind::Impl(implementation) = item.kind else {
            return;
        };
        let Some(hasher) = implementation.of_trait else {
            return;
        };
        let Some(hasher) = hasher.trait_ref.trait_def_id() else {
            return;
        };
        if cx.tcx.item_name(hasher).as_str() != "Hasher"
            || cx.tcx.crate_name(hasher.krate).as_str() != "commonware_cryptography"
            || !cx.tcx.parent(hasher).is_crate_root()
        {
            return;
        }

        let ty = cx
            .tcx
            .type_of(item.owner_id)
            .instantiate_identity()
            .skip_norm_wip();
        if let Some(destructor) = destructor(cx, ty) {
            let span: Span = implementation.self_ty.span;
            cx.emit_span_lint(
                HASHER_DESTRUCTOR,
                span,
                DiagDecorator(|diag| {
                    diag.primary_message("hasher type with a destructor");
                    diag.span_help(
                        cx.tcx.def_span(destructor),
                        "public callers would pay for this, so wipe the state in its owner",
                    );
                }),
            );
        }
    }
}

/// Returns the type of this workspace that runs a destructor when `ty` drops.
///
/// This looks at what `ty` holds inline, and not behind a `Box` or in a `Vec`. A value that never
/// drops, such as the contents of a `ManuallyDrop`, does not count.
fn destructor<'tcx>(cx: &LateContext<'tcx>, ty: Ty<'tcx>) -> Option<DefId> {
    if !ty.needs_drop(cx.tcx, cx.typing_env()) {
        return None;
    }
    match ty.kind() {
        ty::Array(element, _) => destructor(cx, *element),
        ty::Tuple(elements) => elements.iter().find_map(|element| destructor(cx, element)),
        ty::Adt(adt, args) => {
            let id = adt.did();
            if adt.destructor(cx.tcx).is_some()
                && (id.is_local()
                    || cx
                        .tcx
                        .crate_name(id.krate)
                        .as_str()
                        .starts_with("commonware"))
            {
                return Some(id);
            }
            adt.all_fields()
                .find_map(|field| destructor(cx, field.ty(cx.tcx, args).skip_norm_wip()))
        }
        _ => None,
    }
}

#[test]
fn ui() {
    dylint_testing::ui_test(env!("CARGO_PKG_NAME"), "ui");
}
