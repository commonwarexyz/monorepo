#![feature(rustc_private)]
#![warn(unused_extern_crates)]

extern crate rustc_errors;
extern crate rustc_hir;
extern crate rustc_infer;
extern crate rustc_middle;
extern crate rustc_trait_selection;

use rustc_errors::DiagDecorator;
use rustc_hir::{Expr, ExprKind, def_id::DefId};
use rustc_infer::infer::TyCtxtInferExt as _;
use rustc_lint::{LateContext, LateLintPass};
use rustc_middle::ty::{self, Ty, TypeVisitableExt as _};
use rustc_trait_selection::infer::InferCtxtExt as _;

dylint_linting::declare_late_lint! {
    /// ### What it does
    ///
    /// Enforces "Do not put a `Vec`, `String`, `Box` or `Bytes` inside a `Secret`" of
    /// AGENTS.md. It rejects `Secret::new` for a type that is one of them or a collection of the
    /// standard library, or that holds one inline, also in a field of a field.
    ///
    /// ### Why is this bad?
    ///
    /// A `Secret` wipes its own block. The bytes of the vector are in another one, which is
    /// freed as it is:
    ///
    /// ```text
    ///     Secret ---> | pointer, length |  wiped
    ///                      |
    ///                      +---> | bytes |  not wiped
    /// ```
    ///
    /// ### Exceptions
    ///
    /// If the other memory holds no secret, mark the function and give the reason:
    ///
    /// ```rust,ignore
    /// // The vector holds the public key.
    /// #[cfg_attr(dylint_lib = "secret_heap", allow(secret_heap))]
    /// ```
    ///
    /// ### Known limits
    ///
    /// A type that implements `ZeroizeOnDrop` counts as wiped. The `unwiped_field` lint checks that
    /// promise for the types of this workspace. This lint does not look behind an
    /// `Rc`, an `Arc` or a reference, or into a generic type parameter.
    ///
    /// ### Example
    ///
    /// ```rust,ignore
    /// let key = Secret::new(vec![0; length]);
    /// ```
    ///
    /// Use instead:
    ///
    /// ```rust,ignore
    /// let key = Zeroizing::new(vec![0; length]);
    /// ```
    pub SECRET_HEAP,
    Deny,
    "secret with memory that nobody wipes"
}

impl<'tcx> LateLintPass<'tcx> for SecretHeap {
    fn check_expr(&mut self, cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) {
        // Every `Secret` comes from `Secret::new`, which is called or passed on by its path.
        if cx.tcx.sess.opts.test || !matches!(expr.kind, ExprKind::Path(_)) {
            return;
        }
        let ty::FnDef(function, args) = *cx.typeck_results().expr_ty(expr).kind() else {
            return;
        };
        if cx.tcx.item_name(function).as_str() != "new" {
            return;
        }
        let Some(owner) = cx.tcx.inherent_impl_of_assoc(function) else {
            return;
        };
        let owner = cx.tcx.type_of(owner).instantiate_identity().skip_norm_wip();
        if !owner
            .ty_adt_def()
            .is_some_and(|adt| is_item(cx, adt.did(), "commonware_cryptography", "Secret"))
        {
            return;
        }
        let Some(heap) = args
            .skip_binder()
            .types()
            .next()
            .and_then(|ty| heap(cx, ty))
        else {
            return;
        };
        cx.tcx.emit_node_span_lint(
            SECRET_HEAP,
            expr.hir_id,
            expr.span,
            DiagDecorator(|diag| {
                diag.primary_message("secret with memory that nobody wipes");
                diag.help(format!(
                    "the `Secret` wipes its own block and not that of the `{heap}`, so use `Zeroizing` or a type that wipes itself"
                ));
            }),
        );
    }
}

fn is_item(cx: &LateContext<'_>, item: DefId, krate: &str, name: &str) -> bool {
    cx.tcx.crate_name(item.krate).as_str() == krate && cx.tcx.item_name(item).as_str() == name
}

/// Returns the type that owns other memory in a value of type `ty`, unless it is wiped on drop.
fn heap<'tcx>(cx: &LateContext<'tcx>, ty: Ty<'tcx>) -> Option<Ty<'tcx>> {
    let ty = cx
        .tcx
        .try_normalize_erasing_regions(cx.typing_env(), ty::Unnormalized::new(ty))
        .unwrap_or(ty);
    match ty.kind() {
        ty::Array(element, _) => heap(cx, *element),
        ty::Tuple(elements) => elements.iter().find_map(|element| heap(cx, element)),
        ty::Adt(adt, args) if !wipes_itself(cx, ty) => {
            let is_heap = adt.is_box()
                || cx.tcx.lang_items().string() == Some(adt.did())
                || cx.tcx.get_diagnostic_name(adt.did()).is_some_and(|name| {
                    matches!(
                        name.as_str(),
                        "Vec" | "VecDeque" | "LinkedList" | "HashMap" | "HashSet" | "BTreeMap"
                    )
                })
                || is_item(cx, adt.did(), "bytes", "Bytes")
                || is_item(cx, adt.did(), "bytes", "BytesMut");
            if is_heap {
                return Some(ty);
            }
            adt.all_fields()
                .find_map(|field| heap(cx, field.ty(cx.tcx, args).skip_norm_wip()))
        }
        _ => None,
    }
}

/// Returns whether `ty` implements `zeroize::ZeroizeOnDrop`.
fn wipes_itself<'tcx>(cx: &LateContext<'tcx>, ty: Ty<'tcx>) -> bool {
    !ty.has_escaping_bound_vars()
        && cx
            .tcx
            .all_traits_including_private()
            .find(|id| is_item(cx, *id, "zeroize", "ZeroizeOnDrop"))
            .is_some_and(|id| {
                cx.tcx
                    .infer_ctxt()
                    .build(cx.typing_mode())
                    .type_implements_trait(id, [ty], cx.param_env)
                    .must_apply_modulo_regions()
            })
}

#[test]
fn ui() {
    dylint_testing::ui_test(env!("CARGO_PKG_NAME"), "ui");
}
