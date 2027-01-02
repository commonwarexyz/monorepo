#![feature(rustc_private)]
#![warn(unused_extern_crates)]

extern crate rustc_errors;
extern crate rustc_hir;
extern crate rustc_hir_typeck;
extern crate rustc_infer;
extern crate rustc_middle;
extern crate rustc_span;
extern crate rustc_trait_selection;

use rustc_errors::DiagDecorator;
use rustc_hir::{
    BindingMode, Block, Body, ByRef, Expr, ExprKind, HirId, Mutability, Node, Pat, PatKind,
    StructTailExpr, UnOp,
    def::{DefKind, Res},
    def_id::DefId,
    intravisit::{self, Visitor},
};
use rustc_hir_typeck::expr_use_visitor::{Delegate, ExprUseVisitor, PlaceWithHirId};
use rustc_infer::infer::TyCtxtInferExt as _;
use rustc_lint::{LateContext, LateLintPass};
use rustc_middle::{
    mir::FakeReadCause,
    ty::{self, Ty, TypeVisitableExt as _, adjustment::Adjust},
};
use rustc_span::Span;
use rustc_trait_selection::infer::InferCtxtExt as _;

dylint_linting::impl_late_lint! {
    /// ### What it does
    ///
    /// Enforces "Do not move a secret to wipe it" of AGENTS.md. It rejects the direct forms of
    /// a value that is moved into a guard, and of a value that is copied out of one:
    ///
    /// ```text
    ///     Secret::new(seed)           the variable `seed` keeps its bytes
    ///     digest(*state)              the argument is a copy that no guard covers
    /// ```
    ///
    /// The guards are `zeroize::Zeroizing`, `commonware_cryptography::Secret` and
    /// `commonware_cryptography::secret::WipeOnDrop`.
    ///
    /// ### Why is this bad?
    ///
    /// A guard wipes the place that it owns or borrows, and no other copy.
    ///
    /// ### Exceptions
    ///
    /// Some values have no form that can be filled in place, such as a key that a dependency
    /// returns by value. Mark the function and give the reason:
    ///
    /// ```rust,ignore
    /// // The dependency returns the key by value.
    /// #[cfg_attr(dylint_lib = "moved_secret", allow(moved_secret))]
    /// ```
    ///
    /// ### Known limits
    ///
    /// The lint does not know which values are secret, so it cannot report a secret that never
    /// gets a guard. It reads one function at a time and does not see
    ///
    /// - a value that is assigned into a guard (`*guard = derive(key)`, `*guard = local`). It stays
    ///   behind in the same way as with `Zeroizing::new(derive(key))`
    /// - a copy that a method returns (`guard.clone()`, `guard.to_bytes()`), or that a function
    ///   makes behind a reference
    /// - a reference that comes from a method or an iterator (`*guard.deref()`), a reference that
    ///   a local `Option`, tuple or struct keeps (a write through it counts as one to an output of
    ///   a caller), or a closure that is not written in the call
    /// - a copy out of a type that wipes itself but is not one of the three guards
    /// - words (integers and enums without fields), and what a `Vec`, `Box` or other pointer
    ///   type holds, however it was built
    /// - an assignment through a reference that the function did not create from a local. A
    ///   reference can have several sources, from an `if` and from later assignments. A write
    ///   is accepted if all of them belong to a caller or a guard, and a read is rejected if one
    ///   is in a guard. The lint does not look at the order, and it does not follow a `match`,
    ///   the value of a loop or an assignment in a closure
    /// - an array that is built from words (`Secret::new([a, b])`), and the value of a call
    ///   without arguments (`Secret::new(random_seed())`), which looks like `Scalar::zero()`
    /// - code that the build leaves out, and test builds
    ///
    /// It reports a copy from a guard into a local whose type wipes itself but is not one of the
    /// three guards, although no bytes stay behind.
    ///
    /// Types that implement `commonware_cryptography::Verifier` are public keys and may move.
    ///
    /// ### Example
    ///
    /// ```rust,ignore
    /// let seed = Zeroizing::new(derive(key));
    /// let digest = hash(*seed);
    /// ```
    ///
    /// Use instead:
    ///
    /// ```rust,ignore
    /// let mut seed = Zeroizing::new([0; 32]);
    /// derive_into(key, &mut seed);
    /// let digest = hash(&seed);
    ///
    /// // If a callee returns the secret, guard a borrow of the returned value.
    /// let mut seed = derive(key);
    /// let seed = WipeOnDrop::new(&mut seed);
    /// ```
    pub MOVED_SECRET,
    Deny,
    "secret moved into or copied out of a guard",
    MovedSecret::default()
}

/// What the lint looks up once per crate.
#[derive(Default)]
struct MovedSecret {
    /// Whether the crate can name a guard and is no test build.
    applies: bool,
    /// The trait of public keys.
    verifier: Option<DefId>,
}

/// A type that wipes a value on drop.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Guard {
    Zeroizing,
    Secret,
    WipeOnDrop,
}

impl<'tcx> LateLintPass<'tcx> for MovedSecret {
    fn check_crate(&mut self, cx: &LateContext<'tcx>) {
        self.applies = !cx.tcx.sess.opts.test
            && cx
                .tcx
                .crates(())
                .iter()
                .any(|krate| cx.tcx.crate_name(*krate).as_str() == "zeroize");

        // `certificate::Verifier` has the same name, and its schemes can hold the key of a signer.
        self.verifier = cx.tcx.all_traits_including_private().find(|id| {
            is_crate(cx, *id, "commonware_cryptography")
                && cx.tcx.item_name(*id).as_str() == "Verifier"
                && cx.tcx.parent(*id).is_crate_root()
        });
    }

    /// Rejects `Secret::new(value)`, `Zeroizing::from(value)`, `value.into()` and the like, unless
    /// `value` is built from constants or its bytes are not secret.
    fn check_expr(&mut self, cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) {
        if !self.applies {
            return;
        }
        let help = match constructed(cx, expr) {
            Some(Moved::Value(value)) if !self.may_move(cx, value, true) => value.span,
            Some(Moved::Type(ty)) if !self.moves_no_secret(cx, ty) => expr.span,
            _ => return,
        };
        report(
            cx,
            expr.hir_id,
            expr.span,
            "secret moved into a guard",
            help,
            "create the guard around zeros and fill it in place, or borrow this value with `WipeOnDrop`",
        );
    }

    /// Rejects a use by value of a place inside a guard, such as `digest(*state)`.
    fn check_body(&mut self, cx: &LateContext<'tcx>, body: &Body<'tcx>) {
        if !self.applies {
            return;
        }
        let mut copies = Copies(Vec::new());
        let owner = cx.tcx.hir_body_owner_def_id(body.id());
        let _ = ExprUseVisitor::for_clippy(cx, owner, &mut copies).consume_body(body);

        // One pattern can copy several fields.
        let mut reported = Vec::new();
        for Copy { place, source, ty } in copies.0 {
            // A closure that takes a guard moves it, and the guard still wipes its bytes.
            if reported.contains(&place)
                || guard_of(cx, ty).is_some()
                || !is_copied(cx, place, source)
                || self.moves_no_secret(cx, ty)
            {
                continue;
            }
            reported.push(place);
            let span = cx.tcx.hir_span(place);
            report(
                cx,
                place,
                span,
                "secret copied out of a guard",
                span,
                "pass a reference, or copy into a place that is guarded as well",
            );
        }
    }
}

impl MovedSecret {
    /// Returns whether a move of `ty` copies no secret bytes, or only a word.
    fn moves_no_secret<'tcx>(&self, cx: &LateContext<'tcx>, ty: Ty<'tcx>) -> bool {
        is_word(ty) || is_pointer(cx, ty) || self.is_verifier(cx, ty)
    }

    /// Returns whether `ty` is public because it verifies signatures, like every public key.
    fn is_verifier<'tcx>(&self, cx: &LateContext<'tcx>, ty: Ty<'tcx>) -> bool {
        let ty = cx.tcx.erase_and_anonymize_regions(ty);
        !ty.has_escaping_bound_vars()
            && self.verifier.is_some_and(|verifier| {
                cx.tcx
                    .infer_ctxt()
                    .build(cx.typing_mode())
                    .type_implements_trait(verifier, [ty], cx.param_env)
                    .must_apply_modulo_regions()
            })
    }

    /// Returns whether a guard may be created around `expr`, because it is built from constants or
    /// its bytes are not secret:
    ///
    /// ```text
    ///     [0; 32]   Keys::ZERO   Scalar::zero()   State { hasher: H::default(), version, table }
    /// ```
    ///
    /// `held` is set for the value itself and for its fields. It is not set for the arguments of a
    /// call, which may only hold words, because a callee can read a secret through a pointer.
    fn may_move<'tcx>(&self, cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>, held: bool) -> bool {
        let ty = cx.typeck_results().expr_ty_adjusted(expr);
        let accepted = if held {
            self.moves_no_secret(cx, ty)
        } else {
            is_word(ty)
        };
        accepted
            || match &expr.kind {
                ExprKind::Lit(_) | ExprKind::ConstBlock(_) => true,
                ExprKind::Path(path) => !matches!(cx.qpath_res(path, expr.hir_id), Res::Local(_)),
                ExprKind::Repeat(value, _) | ExprKind::AddrOf(_, _, value) => {
                    self.may_move(cx, value, held)
                }
                ExprKind::Array(values) | ExprKind::Tup(values) => {
                    values.iter().all(|value| self.may_move(cx, value, held))
                }
                ExprKind::Struct(_, fields, tail) => {
                    fields
                        .iter()
                        .all(|field| self.may_move(cx, field.expr, held))
                        && match tail {
                            StructTailExpr::Base(base) => self.may_move(cx, base, held),
                            _ => true,
                        }
                }
                ExprKind::Call(callee, values) => {
                    let held = held && is_constructor(cx, callee);
                    self.may_move(cx, callee, false)
                        && values.iter().all(|value| self.may_move(cx, value, held))
                }
                ExprKind::MethodCall(_, receiver, values, _) => {
                    self.may_move(cx, receiver, false)
                        && values.iter().all(|value| self.may_move(cx, value, false))
                }
                _ => false,
            }
    }
}

/// Reports at `id`, so that an `allow` on the statement or the function around it applies.
fn report(
    cx: &LateContext<'_>,
    id: HirId,
    span: Span,
    message: &'static str,
    help_span: Span,
    help: &'static str,
) {
    cx.tcx.emit_node_span_lint(
        MOVED_SECRET,
        id,
        span,
        DiagDecorator(|diag| {
            diag.primary_message(message);
            if help_span == span {
                diag.help(help);
            } else {
                diag.span_help(help_span, help);
            }
        }),
    );
}

fn is_crate(cx: &LateContext<'_>, item: DefId, name: &str) -> bool {
    cx.tcx.crate_name(item.krate).as_str() == name
}

/// Returns the guard that `ty` is, or refers to.
fn guard_of(cx: &LateContext<'_>, ty: Ty<'_>) -> Option<Guard> {
    let id = ty.peel_refs().ty_adt_def()?.did();
    match cx.tcx.item_name(id).as_str() {
        "Zeroizing" if is_crate(cx, id, "zeroize") => Some(Guard::Zeroizing),
        "Secret" if is_crate(cx, id, "commonware_cryptography") => Some(Guard::Secret),
        "WipeOnDrop" if is_crate(cx, id, "commonware_cryptography") => Some(Guard::WipeOnDrop),
        _ => None,
    }
}

/// What a new guard takes over.
enum Moved<'tcx> {
    /// The argument or the receiver of a call.
    Value(&'tcx Expr<'tcx>),
    /// The argument of a function that is passed on, as in `seed.map(Zeroizing::new)`.
    Type(Ty<'tcx>),
}

/// Returns what `expr` moves into a guard that it creates.
///
/// Any function from `T` to a guard of `T` counts, such as `new`, `from` and `into`. [WipeOnDrop]
/// borrows its value, so its type never matches.
///
/// [WipeOnDrop]: Guard::WipeOnDrop
fn constructed<'tcx>(cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) -> Option<Moved<'tcx>> {
    let results = cx.typeck_results();
    let guards = |output: Ty<'tcx>, input: Ty<'tcx>| {
        let ty::Adt(_, args) = output.kind() else {
            return false;
        };
        guard_of(cx, output).is_some() && args.types().next() == Some(input)
    };
    match expr.kind {
        ExprKind::Call(_, [value]) | ExprKind::MethodCall(_, value, [], _) => {
            guards(results.expr_ty(expr), results.expr_ty_adjusted(value))
                .then_some(Moved::Value(value))
        }
        ExprKind::Path(_) => {
            let ty = results.expr_ty(expr);
            if !ty.is_fn() || is_callee(cx, expr) {
                return None;
            }
            let signature = ty.fn_sig(cx.tcx).skip_binder();
            match signature.inputs() {
                [input] if guards(signature.output(), *input) => Some(Moved::Type(*input)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Returns whether `expr` is the function of a call.
fn is_callee(cx: &LateContext<'_>, expr: &Expr<'_>) -> bool {
    matches!(
        cx.tcx.parent_hir_node(expr.hir_id),
        Node::Expr(Expr { kind: ExprKind::Call(callee, _), .. }) if callee.hir_id == expr.hir_id
    )
}

/// Returns whether `ty` is a scalar other than a pointer, or an enum without fields.
fn is_word(ty: Ty<'_>) -> bool {
    match ty.kind() {
        ty::Adt(adt, _) => adt.is_enum() && adt.all_fields().next().is_none(),
        _ => ty.is_scalar() && !ty.is_raw_ptr(),
    }
}

/// Returns whether `ty` keeps its contents behind a pointer.
fn is_pointer(cx: &LateContext<'_>, ty: Ty<'_>) -> bool {
    let ty::Adt(adt, args) = ty.kind() else {
        return ty.is_any_ptr();
    };
    match guard_of(cx, ty) {
        Some(Guard::Zeroizing) => return args.types().next().is_some_and(|ty| is_pointer(cx, ty)),
        Some(_) => return true,
        None => {}
    }
    adt.is_box()
        || cx.tcx.lang_items().string() == Some(adt.did())
        || matches!(
            cx.tcx
                .get_diagnostic_name(adt.did())
                .as_ref()
                .map(|name| name.as_str()),
            Some("Vec" | "Rc" | "Arc")
        )
}

/// Returns whether `callee` is the constructor of a tuple struct or variant.
fn is_constructor(cx: &LateContext<'_>, callee: &Expr<'_>) -> bool {
    let ExprKind::Path(path) = &callee.kind else {
        return false;
    };
    matches!(
        cx.qpath_res(path, callee.hir_id),
        Res::Def(DefKind::Ctor(..), _) | Res::SelfCtor(_)
    )
}

/// Returns whether the use by value of `place` copies out of a guard.
///
/// `place` is an expression, or a pattern with a binding that takes its part of `source`:
///
/// ```text
///     digest(*state)                       place: *state
///     key.map(f)                           place: key, which the call dereferences
///     if let Some(copy) = **seed { .. }    place: Some(copy)    source: **seed
///     secret.expose(|&copy| ..)            place: &copy         source: the parameter
/// ```
fn is_copied(cx: &LateContext<'_>, place: HirId, source: HirId) -> bool {
    match (cx.tcx.hir_node(place), cx.tcx.hir_node(source)) {
        (Node::Expr(place), _) => {
            let results = cx.typeck_results();
            let inside = match results
                .expr_adjustments(place)
                .last()
                .map(|last| &last.kind)
            {
                None => is_inside_guard(cx, place, &mut Vec::new()),
                Some(Adjust::Deref(_)) => is_guarded(cx, place, &mut Vec::new()),
                Some(_) => false,
            };
            inside && !stays_in_guard(cx, place)
        }
        // A branch that yields a value copies it itself, and is reported there.
        (Node::Pat(_), Node::Expr(source)) if cx.typeck_results().expr_ty(source).is_ref() => {
            is_guarded(cx, source, &mut Vec::new())
        }
        (Node::Pat(_), Node::Expr(source)) => is_inside_guard(cx, source, &mut Vec::new()),
        (Node::Pat(_), Node::Param(source)) => is_exposed(cx, source.hir_id),
        _ => false,
    }
}

/// Returns whether the place `expr` reaches into a guard, also through a reference that was taken
/// from it:
///
/// ```text
///     *guard    guard.field    guard[0]
///     let Scratch { state, .. } = &mut *guard;    *state
///     secret.expose(|key| sign(*key))
/// ```
fn is_inside_guard(cx: &LateContext<'_>, expr: &Expr<'_>, seen: &mut Vec<HirId>) -> bool {
    match expr.kind {
        ExprKind::Path(_) => local(cx, expr).is_some_and(|binding| is_borrowed(cx, binding, seen)),
        ExprKind::AddrOf(_, _, base) => is_guarded(cx, base, seen),
        _ => base(expr).is_some_and(|base| is_guarded(cx, base, seen)),
    }
}

/// Returns whether `expr` is a guard or reaches into one, in one of its branches if it has some.
fn is_guarded(cx: &LateContext<'_>, expr: &Expr<'_>, seen: &mut Vec<HirId>) -> bool {
    guard_of(cx, cx.typeck_results().expr_ty(expr)).is_some()
        || match expr.kind {
            ExprKind::If(_, first, Some(second)) => {
                is_guarded(cx, first, seen) || is_guarded(cx, second, seen)
            }
            ExprKind::Block(
                Block {
                    expr: Some(value), ..
                },
                _,
            ) => is_guarded(cx, value, seen),
            _ => is_inside_guard(cx, expr, seen),
        }
}

/// Returns the place that `expr` is a part of, or points from.
fn base<'tcx>(expr: &Expr<'tcx>) -> Option<&'tcx Expr<'tcx>> {
    match expr.kind {
        ExprKind::Field(base, _)
        | ExprKind::Index(base, ..)
        | ExprKind::Unary(UnOp::Deref, base) => Some(base),
        _ => None,
    }
}

/// Returns the binding of the local variable `expr`.
fn local(cx: &LateContext<'_>, expr: &Expr<'_>) -> Option<HirId> {
    let ExprKind::Path(path) = &expr.kind else {
        return None;
    };
    match cx.qpath_res(path, expr.hir_id) {
        Res::Local(binding) => Some(binding),
        _ => None,
    }
}

/// Where a binding takes its value from.
enum Source<'tcx> {
    Expr(&'tcx Expr<'tcx>),
    Param(HirId),
}

/// Returns each value that `binding` can have, at its declaration and from later assignments in the
/// same function.
///
/// `seen` holds the bindings that were asked for. Two references can take their values from each
/// other, and the second question adds nothing.
fn sources<'tcx>(
    cx: &LateContext<'tcx>,
    binding: HirId,
    seen: &mut Vec<HirId>,
) -> Vec<Source<'tcx>> {
    if seen.contains(&binding) {
        return Vec::new();
    }
    seen.push(binding);

    let (_, parent) = cx
        .tcx
        .hir_parent_iter(binding)
        .find(|(_, node)| !matches!(node, Node::Pat(_) | Node::PatField(_)))
        .expect("a binding has an owner");
    let declared = match parent {
        Node::LetStmt(statement) => match statement.init {
            Some(value) => Source::Expr(value),
            None => return assigned(cx, binding),
        },
        Node::Expr(Expr {
            kind: ExprKind::Let(condition),
            ..
        }) => Source::Expr(condition.init),
        Node::Arm(arm) => match cx.tcx.parent_hir_node(arm.hir_id) {
            Node::Expr(Expr {
                kind: ExprKind::Match(scrutinee, ..),
                ..
            }) => Source::Expr(scrutinee),
            _ => return Vec::new(),
        },
        Node::Param(param) => Source::Param(param.hir_id),
        _ => return Vec::new(),
    };
    let mut sources = vec![declared];
    if let Node::Pat(Pat {
        kind: PatKind::Binding(BindingMode(_, Mutability::Mut), ..),
        ..
    }) = cx.tcx.hir_node(binding)
    {
        sources.extend(assigned(cx, binding));
    }
    sources
}

/// Returns whether `binding` is a `ref` binding, which borrows its part of a value.
fn borrows(cx: &LateContext<'_>, binding: HirId) -> bool {
    matches!(
        cx.tcx.hir_node(binding),
        Node::Pat(Pat {
            kind: PatKind::Binding(BindingMode(ByRef::Yes(..), _), ..),
            ..
        })
    )
}

/// Returns the values that the function assigns to `binding`.
fn assigned<'tcx>(cx: &LateContext<'tcx>, binding: HirId) -> Vec<Source<'tcx>> {
    let body = cx.tcx.hir_enclosing_body_owner(binding);
    let mut assigned = Assigned {
        cx,
        binding,
        values: Vec::new(),
    };
    assigned.visit_expr(cx.tcx.hir_body_owned_by(body).value);
    assigned.values
}

/// Collects the values that a function assigns to a local.
struct Assigned<'a, 'tcx> {
    cx: &'a LateContext<'tcx>,
    binding: HirId,
    values: Vec<Source<'tcx>>,
}

impl<'tcx> Visitor<'tcx> for Assigned<'_, 'tcx> {
    fn visit_expr(&mut self, expr: &'tcx Expr<'tcx>) {
        if let ExprKind::Assign(place, value, _) = expr.kind {
            if local(self.cx, place) == Some(self.binding) {
                self.values.push(Source::Expr(value));
            }
        }
        intravisit::walk_expr(self, expr);
    }
}

/// Returns whether `binding` is a reference that can come from a guard.
fn is_borrowed(cx: &LateContext<'_>, binding: HirId, seen: &mut Vec<HirId>) -> bool {
    cx.typeck_results().node_type(binding).is_ref()
        && sources(cx, binding, seen)
            .into_iter()
            .any(|source| match source {
                Source::Expr(source) => is_guarded(cx, source, seen),
                Source::Param(param) => is_exposed(cx, param),
            })
}

/// Returns whether a parameter belongs to a closure that a function of [Guard::Secret], such as
/// `expose`, lends the value to.
fn is_exposed(cx: &LateContext<'_>, param: HirId) -> bool {
    let Node::Expr(closure) = cx.tcx.parent_hir_node(param) else {
        return false;
    };
    let Node::Expr(call) = cx.tcx.parent_hir_node(closure.hir_id) else {
        return false;
    };
    let function = match &call.kind {
        ExprKind::MethodCall(..) => cx.typeck_results().type_dependent_def_id(call.hir_id),
        ExprKind::Call(
            Expr {
                kind: ExprKind::Path(path),
                hir_id,
                ..
            },
            _,
        ) => cx.qpath_res(path, *hir_id).opt_def_id(),
        _ => None,
    };
    function
        .and_then(|function| cx.tcx.inherent_impl_of_assoc(function))
        .is_some_and(|owner| {
            let ty = cx.tcx.type_of(owner).instantiate_identity().skip_norm_wip();
            guard_of(cx, ty) == Some(Guard::Secret)
        })
}

/// Returns whether `expr` is assigned to a place that its owner can guard, or whether
/// [MovedSecret::check_expr] judges it.
fn stays_in_guard(cx: &LateContext<'_>, expr: &Expr<'_>) -> bool {
    let Node::Expr(parent) = cx.tcx.parent_hir_node(expr.hir_id) else {
        return false;
    };
    match parent.kind {
        ExprKind::Assign(place, ..) => is_lent(cx, place, &mut Vec::new()),
        _ => constructed(cx, parent).is_some(),
    }
}

/// Returns whether `place` belongs to a guard or to someone else, and not to a plain local:
///
/// ```text
///     *guard    *output    state.output[0]       with `output` from a caller
///     *alias                                     not with `let alias = &mut local`
///     *(&mut local)                              not this either
///     *(if first { output } else { alias })      not if one branch is not
/// ```
fn is_lent<'tcx>(
    cx: &LateContext<'tcx>,
    mut place: &'tcx Expr<'tcx>,
    seen: &mut Vec<HirId>,
) -> bool {
    loop {
        let ty = cx.typeck_results().expr_ty(place);
        if guard_of(cx, ty).is_some() {
            return true;
        }
        if ty.is_ref() {
            place = match place.kind {
                ExprKind::AddrOf(_, _, target) => target,
                ExprKind::If(_, first, Some(second)) => {
                    return is_lent(cx, first, seen) && is_lent(cx, second, seen);
                }
                ExprKind::Block(
                    Block {
                        expr: Some(value), ..
                    },
                    _,
                ) => value,
                _ => {
                    // A field or a call lends the place.
                    return local(cx, place).is_none_or(|binding| {
                        sources(cx, binding, seen)
                            .into_iter()
                            .all(|source| match source {
                                // A reference that a pattern takes out of a value was lent with it.
                                Source::Expr(source) => {
                                    !cx.typeck_results().expr_ty(source).is_ref()
                                        && !borrows(cx, binding)
                                        || is_lent(cx, source, seen)
                                }
                                Source::Param(_) => true,
                            })
                    });
                }
            };
            continue;
        }
        match base(place) {
            Some(base) => place = base,
            // A call lends what it returns.
            None => return local(cx, place).is_none(),
        }
    }
}

/// A use by value of a place that has the type `ty`.
struct Copy<'tcx> {
    /// The expression, or the pattern around a binding.
    place: HirId,
    /// What the pattern takes apart.
    source: HirId,
    ty: Ty<'tcx>,
}

/// The places that a body uses by value.
struct Copies<'tcx>(Vec<Copy<'tcx>>);

impl<'tcx> Delegate<'tcx> for &mut Copies<'tcx> {
    fn consume(&mut self, place: &PlaceWithHirId<'tcx>, source: HirId) {
        self.0.push(Copy {
            place: place.hir_id,
            source,
            ty: place.place.ty(),
        });
    }

    fn copy(&mut self, place: &PlaceWithHirId<'tcx>, source: HirId) {
        self.consume(place, source);
    }

    fn use_cloned(&mut self, _: &PlaceWithHirId<'tcx>, _: HirId) {}
    fn borrow(&mut self, _: &PlaceWithHirId<'tcx>, _: HirId, _: ty::BorrowKind) {}
    fn mutate(&mut self, _: &PlaceWithHirId<'tcx>, _: HirId) {}
    fn fake_read(&mut self, _: &PlaceWithHirId<'tcx>, _: FakeReadCause, _: HirId) {}
}

#[test]
fn ui() {
    dylint_testing::ui_test(env!("CARGO_PKG_NAME"), "ui");
}
