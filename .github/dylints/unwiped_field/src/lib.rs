#![feature(rustc_private)]
#![warn(unused_extern_crates)]

extern crate rustc_errors;
extern crate rustc_hir;
extern crate rustc_infer;
extern crate rustc_middle;
extern crate rustc_span;
extern crate rustc_trait_selection;

use rustc_errors::DiagDecorator;
use rustc_hir::{
    ByRef, Expr, ExprKind, HirId, Item, ItemKind, Mutability, Node, Pat, PatKind, UnOp,
    def::Res,
    def_id::{DefId, LocalDefId},
    intravisit::{self, Visitor},
    pat_util::EnumerateAndAdjustIterator as _,
};
use rustc_infer::infer::TyCtxtInferExt as _;
use rustc_lint::{LateContext, LateLintPass};
use rustc_middle::{
    hir::nested_filter,
    ty::{
        self, Ty, TyCtxt, TypeVisitableExt as _, TypeckResults,
        adjustment::{Adjust, AutoBorrow, AutoBorrowMutability},
    },
};
use rustc_span::{Symbol, sym};
use rustc_trait_selection::infer::InferCtxtExt as _;

dylint_linting::declare_late_lint! {
    /// ### What it does
    ///
    /// Checks the types that promise to wipe themselves. For each type that implements
    /// `zeroize::ZeroizeOnDrop`, it rejects a field that nobody wipes. A field passes if
    ///
    /// - its type wipes itself, such as a `Secret` or a `Zeroizing`
    /// - the destructor of the type assigns it or borrows it mutably, also in a function that it
    ///   gives `self` to
    /// - it holds no secret bytes: a word that is not in an array or a vector, a reference, or a
    ///   type that implements `commonware_cryptography::Verifier`
    ///
    /// ### Why is this bad?
    ///
    /// The marker is empty, so a new secret field compiles and stays in memory.
    ///
    /// ### Exceptions
    ///
    /// Mark a field that is public and give the reason. `#[zeroize(skip)]` on the field or on
    /// its variant counts as a mark.
    ///
    /// ```rust,ignore
    /// /// Public randomizer.
    /// #[cfg_attr(dylint_lib = "unwiped_field", allow(unwiped_field))]
    /// label: [u8; 32],
    /// ```
    ///
    /// ### Known limits
    ///
    /// The lint does not check what the destructor does with a field that it changes. These count
    /// as a wipe and are none: a write to one element (`self.seed[0] = 0`), a mutable binding that
    /// nothing uses, `Vec::clear`, `Vec::truncate`, `Option::take`, and `mem::take` of a vector.
    ///
    /// It does not follow `self` into a generic function, through a `Deref` of the type or into
    /// another variable (`let alias = &mut *self`), and it does not see a wipe through a shared
    /// reference, such as that of a lock or a cell. It reports a field that is wiped there.
    ///
    /// A single word can be a secret and passes. A type that holds itself, such as a list, is
    /// reported unless it has the marker. The lint does not see a type with secrets that has no
    /// marker.
    ///
    /// ### Example
    ///
    /// ```rust,ignore
    /// struct Key { seed: Secret<[u8; 32]>, table: [u64; 64] }
    /// impl ZeroizeOnDrop for Key {}
    /// ```
    ///
    /// Use instead:
    ///
    /// ```rust,ignore
    /// struct Key { seed: Secret<[u8; 32]>, table: Secret<[u64; 64]> }
    /// impl ZeroizeOnDrop for Key {}
    /// ```
    pub UNWIPED_FIELD,
    Deny,
    "field that a type with `ZeroizeOnDrop` does not wipe"
}

impl<'tcx> LateLintPass<'tcx> for UnwipedField {
    fn check_item(&mut self, cx: &LateContext<'tcx>, item: &'tcx Item<'tcx>) {
        if cx.tcx.sess.opts.test {
            return;
        }
        let ItemKind::Impl(implementation) = item.kind else {
            return;
        };
        let Some(marker) = implementation
            .of_trait
            .and_then(|of_trait| of_trait.trait_ref.trait_def_id())
            .filter(|id| is_item(cx, *id, "zeroize", "ZeroizeOnDrop"))
        else {
            return;
        };
        let ty = cx
            .tcx
            .type_of(item.owner_id)
            .instantiate_identity()
            .skip_norm_wip();
        let ty::Adt(adt, args) = ty.kind() else {
            return;
        };
        let public = cx.tcx.all_traits_including_private().find(|id| {
            is_item(cx, *id, "commonware_cryptography", "Verifier")
                && cx.tcx.parent(*id).is_crate_root()
        });
        let mut types = Types {
            cx,
            accepted: [Some(marker), public],
            path: Vec::new(),
        };

        let mut destructor = Destructor {
            tcx: cx.tcx,
            adt: *adt,
            bodies: Vec::new(),
            results: None,
            this: None,
            fields: Vec::new(),
        };
        if let Some(drop) = adt.destructor(cx.tcx).and_then(|drop| drop.did.as_local()) {
            destructor.visit_function(drop);
        }

        for field in adt.all_fields() {
            let Some(id) = field.did.as_local() else {
                return;
            };
            let id = cx.tcx.local_def_id_to_hir_id(id);
            // The attribute is on the field or on its variant.
            if destructor.fields.contains(&field.did)
                || types.is_wiped(field.ty(cx.tcx, args).skip_norm_wip(), false)
                || is_skipped(cx, id)
                || is_skipped(cx, cx.tcx.parent_hir_id(id))
            {
                continue;
            }
            cx.tcx.emit_node_span_lint(
                UNWIPED_FIELD,
                id,
                cx.tcx.def_span(field.did),
                DiagDecorator(|diag| {
                    diag.primary_message("field that nobody wipes");
                    diag.span_help(
                        item.span,
                        "this promises a wipe, so wipe the field on drop, or hold it in a `Secret` or a `Zeroizing`",
                    );
                }),
            );
        }
    }
}

fn is_item(cx: &LateContext<'_>, item: DefId, krate: &str, name: &str) -> bool {
    cx.tcx.crate_name(item.krate).as_str() == krate && cx.tcx.item_name(item).as_str() == name
}

/// Returns whether `item` carries `#[zeroize(skip)]`.
fn is_skipped(cx: &LateContext<'_>, item: HirId) -> bool {
    cx.tcx.hir_attrs(item).iter().any(|attribute| {
        attribute.has_name(Symbol::intern("zeroize"))
            && attribute.meta_item_list().is_some_and(|list| {
                list.iter()
                    .any(|meta| meta.has_name(Symbol::intern("skip")))
            })
    })
}

/// The types that a walk is inside of. Each type argument can grow with every level, so a walk
/// that gets this deep does not end.
const MAX_DEPTH: usize = 64;

/// Decides which types need no wipe from the type that holds them.
struct Types<'a, 'tcx> {
    cx: &'a LateContext<'tcx>,
    /// The traits of types that wipe themselves and of public keys.
    accepted: [Option<DefId>; 2],
    /// The types around the current one.
    path: Vec<Ty<'tcx>>,
}

impl<'tcx> Types<'_, 'tcx> {
    /// Returns whether each part of `ty` has one of the accepted traits, points to memory of
    /// someone else, or is a word. In an array or a vector, words are a buffer and do not count.
    ///
    /// A type that holds itself is not resolved and counts as unwiped.
    fn is_wiped(&mut self, ty: Ty<'tcx>, buffer: bool) -> bool {
        if self
            .accepted
            .into_iter()
            .flatten()
            .any(|id| self.implements(id, ty))
        {
            return true;
        }
        if self.path.contains(&ty) || self.path.len() == MAX_DEPTH {
            return false;
        }
        self.path.push(ty);
        let wiped = self.has_wiped_parts(ty, buffer);
        self.path.pop();
        wiped
    }

    fn has_wiped_parts(&mut self, ty: Ty<'tcx>, buffer: bool) -> bool {
        let tcx = self.cx.tcx;
        match ty.kind() {
            ty::Ref(..) => true,
            ty::Array(element, _) | ty::Slice(element) => self.is_wiped(*element, true),
            ty::Tuple(elements) => elements
                .iter()
                .all(|element| self.is_wiped(element, buffer)),
            // Neither runs the destructor of its contents.
            ty::Adt(adt, _) if adt.is_union() || adt.is_manually_drop() => false,
            ty::Adt(adt, args) => {
                // These own their elements behind a pointer.
                let name = tcx.get_diagnostic_name(adt.did());
                let is_vec = name == Some(sym::Vec);
                if is_vec || adt.is_box() || matches!(name, Some(sym::Rc | sym::Arc)) {
                    return args
                        .types()
                        .next()
                        .is_some_and(|ty| self.is_wiped(ty, buffer || is_vec));
                }
                adt.all_fields()
                    .all(|field| self.is_wiped(field.ty(tcx, args).skip_norm_wip(), buffer))
            }
            _ => !buffer && ty.is_scalar() && !ty.is_raw_ptr(),
        }
    }

    fn implements(&self, id: DefId, ty: Ty<'tcx>) -> bool {
        let cx = self.cx;
        let ty = cx.tcx.erase_and_anonymize_regions(ty);
        !ty.has_escaping_bound_vars()
            && cx
                .tcx
                .infer_ctxt()
                .build(cx.typing_mode())
                .type_implements_trait(id, [ty], cx.param_env)
                .must_apply_modulo_regions()
    }
}

/// Collects the fields that a destructor assigns or borrows mutably.
///
/// ```text
///     fn drop(&mut self) { self.clear() }
///                               |
///     fn clear(&mut self) { self.0.fill(0) }     borrows the field 0
/// ```
struct Destructor<'tcx> {
    tcx: TyCtxt<'tcx>,
    adt: ty::AdtDef<'tcx>,
    /// The functions that were visited.
    bodies: Vec<LocalDefId>,
    /// The types of the function that is visited.
    results: Option<&'tcx TypeckResults<'tcx>>,
    /// The first parameter of that function.
    this: Option<HirId>,
    fields: Vec<DefId>,
}

impl<'tcx> Destructor<'tcx> {
    fn visit_function(&mut self, function: LocalDefId) {
        if self.bodies.contains(&function) {
            return;
        }
        self.bodies.push(function);
        let Some(body) = self.tcx.hir_maybe_body_owned_by(function) else {
            return;
        };
        let this = body.params.first().map(|param| param.pat.hir_id);
        let caller = (self.results, self.this);
        (self.results, self.this) = (Some(self.tcx.typeck(function)), this);
        self.visit_body(body);
        (self.results, self.this) = caller;
    }

    fn is_this(&self, expr: &Expr<'_>) -> bool {
        match expr.kind {
            ExprKind::AddrOf(_, _, expr) | ExprKind::Unary(_, expr) => self.is_this(expr),
            ExprKind::Path(ref path) => self.results.is_some_and(|results| {
                matches!(results.qpath_res(path, expr.hir_id), Res::Local(id) if Some(id) == self.this)
            }),
            _ => false,
        }
    }

    /// Returns whether the place `expr` or a part of it is assigned or borrowed mutably.
    fn is_changed(&self, results: &TypeckResults<'tcx>, mut expr: &'tcx Expr<'tcx>) -> bool {
        loop {
            // A method call borrows its receiver, and an index or a `*` can borrow what it is
            // applied to.
            let borrows = results.expr_adjustments(expr).iter().any(|adjustment| {
                matches!(
                    adjustment.kind,
                    Adjust::Borrow(AutoBorrow::Ref(AutoBorrowMutability::Mut { .. }))
                )
            });
            if borrows {
                return true;
            }
            let Node::Expr(parent) = self.tcx.parent_hir_node(expr.hir_id) else {
                return false;
            };
            match parent.kind {
                ExprKind::AddrOf(_, mutability, _) => return mutability.is_mut(),
                ExprKind::Assign(place, ..) | ExprKind::AssignOp(_, place, _) => {
                    return place.hir_id == expr.hir_id;
                }
                ExprKind::Field(..) | ExprKind::Unary(UnOp::Deref, _) => expr = parent,
                ExprKind::Index(place, ..) if place.hir_id == expr.hir_id => expr = parent,
                _ => return false,
            }
        }
    }

    /// Visits a function of this crate that is called with `self`.
    fn visit_callee(&mut self, call: &Expr<'_>) {
        let results = self.results.expect("a function is visited");
        let (function, args) = match call.kind {
            ExprKind::Call(callee, [this, ..]) if self.is_this(this) => {
                match *results.expr_ty(callee).kind() {
                    ty::FnDef(function, args) => (function, args.skip_binder()),
                    _ => return,
                }
            }
            ExprKind::MethodCall(_, this, ..) if self.is_this(this) => {
                match results.type_dependent_def_id(call.hir_id) {
                    Some(function) => (function, results.node_args(call.hir_id)),
                    None => return,
                }
            }
            _ => return,
        };
        let env = ty::TypingEnv::post_analysis(self.tcx, results.hir_owner.to_def_id());
        let args = self.tcx.erase_and_anonymize_regions(args);
        if let Ok(Some(function)) = ty::Instance::try_resolve(self.tcx, env, function, args)
            && let Some(function) = function.def_id().as_local()
        {
            self.visit_function(function);
        }
    }
}

impl<'tcx> Visitor<'tcx> for Destructor<'tcx> {
    type NestedFilter = nested_filter::OnlyBodies;

    fn maybe_tcx(&mut self) -> TyCtxt<'tcx> {
        self.tcx
    }

    fn visit_expr(&mut self, expr: &'tcx Expr<'tcx>) {
        match expr.kind {
            ExprKind::Field(this, _) if self.is_this(this) => {
                let results = self.results.expect("a function is visited");
                let index = results.field_index(expr.hir_id);
                // A `Deref` of the type can lead to the field of another one.
                let owner = results.expr_ty_adjusted(this).ty_adt_def();
                if owner == Some(self.adt) && self.is_changed(results, expr) {
                    self.fields
                        .push(self.adt.non_enum_variant().fields[index].did);
                }
            }
            _ => self.visit_callee(expr),
        }
        intravisit::walk_expr(self, expr);
    }

    /// The derived destructor takes `self` apart.
    fn visit_pat(&mut self, pat: &'tcx Pat<'tcx>) {
        let results = self.results.expect("a function is visited");
        let adt = results.node_type(pat.hir_id).peel_refs().ty_adt_def();
        if adt == Some(self.adt)
            && let PatKind::Struct(path, ..) | PatKind::TupleStruct(path, ..) = &pat.kind
        {
            let variant = self.adt.variant_of_res(results.qpath_res(path, pat.hir_id));
            let parts: Vec<_> = match pat.kind {
                PatKind::Struct(_, parts, _) => parts
                    .iter()
                    .map(|part| (results.field_index(part.hir_id).as_usize(), part.pat))
                    .collect(),
                PatKind::TupleStruct(_, parts, gap) => parts
                    .iter()
                    .enumerate_and_adjust(variant.fields.len(), gap)
                    .collect(),
                _ => Vec::new(),
            };
            for (index, part) in parts {
                part.each_binding(|_, binding, _, _| {
                    let mode = results.pat_binding_modes().get(binding);
                    if mode.is_some_and(|mode| matches!(mode.0, ByRef::Yes(_, Mutability::Mut))) {
                        self.fields.push(variant.fields.raw[index].did);
                    }
                });
            }
        }
        intravisit::walk_pat(self, pat);
    }
}

#[test]
fn ui() {
    dylint_testing::ui_test(env!("CARGO_PKG_NAME"), "ui");
}
