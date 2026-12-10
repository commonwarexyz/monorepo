//! Renders the generated declarations. See stubs.rs for what they are.

use crate::{
    cx::Cx,
    emit_fn::{binder_list, generic_binders},
    ir::Res,
    stubs::head_shape,
    types::{mut_pointee, mut_refs, product},
};
use rustc_hir::def_id::DefId;
use rustc_middle::ty;

/// The declaration of an external function, from its declared signature.
///
/// ```text
///  &mut argument                          its new value comes back after the result
///  argument listed in extra               same (a &mut or a handle through a type parameter)
///  future result that keeps a &mut        Future (output x new values)
///  result with one &mut into an argument  (result with the referent, referent -> M argument)
/// ```
fn fn_stub<'tcx>(
    cx: &Cx<'_, 'tcx>,
    name: &str,
    def: DefId,
    extra: &[usize],
    handle_wb: bool,
) -> Res<String> {
    let outer = cx.enter(def);
    // The declaration names the function as the item being translated.
    let path = crate::names::path(cx.tcx, def)
        .map(|p| crate::names::rust_path(&p))
        .unwrap_or_default();
    let before = cx.current.replace(path);
    let result = fn_stub_in(cx, name, def, extra, handle_wb);
    *cx.current.borrow_mut() = before;
    *cx.env.borrow_mut() = outer;
    result
}

/// The type of a trait method as a field of the class of its trait. The parameters of the
/// trait are the parameters of the class, and its associated types are fields in scope.
fn method_field<'tcx>(cx: &Cx<'_, 'tcx>, trait_id: DefId, method: DefId) -> Res<String> {
    let outer = cx.enter(method);
    *cx.in_class.borrow_mut() = Some(trait_id);
    *cx.stub_hidden.borrow_mut() = Some("_".to_string());
    cx.stub_hidden_used.set(false);
    cx.proj_reqs.borrow_mut().clear();
    let own = binder_list(cx, method, '{', '}', true);
    let result = own.and_then(|own| fn_stub_sig(cx, "", method, &[], false, own, true));
    cx.proj_reqs.borrow_mut().clear();
    *cx.stub_hidden.borrow_mut() = None;
    *cx.in_class.borrow_mut() = None;
    *cx.env.borrow_mut() = outer;
    if cx.stub_hidden_used.get() {
        return cx.err(
            cx.tcx.def_span(method),
            "the result type is a hidden impl Trait",
        );
    }
    result
}

/// The field of the class of a trait for the hidden type of a result that one of its methods
/// declares with impl Trait (item: that hidden type, as rustc's associated type of the trait or
/// of an impl): the method's name with _Hidden, numbered from the second such type of the
/// method. An instance gives it the type its impl's method returns, which a generated method
/// reveals. None when the class has no such field: a hand-written class, a hidden type that
/// depends on a type or constant parameter of the method, or a provided method whose default
/// body is generated, whose instances could not give that body's type.
///
/// ```text
///  trait Blob {                                  class Blob (Self : Type) where
///    fn read_many(&self, ..)                       read_many_Hidden : Type
///      -> impl Stream<Item = ..>;                  read_many : Self → .. → M read_many_Hidden
///  }
/// ```
pub fn rpitit_field(cx: &Cx<'_, '_>, item: DefId) -> Option<String> {
    let tcx = cx.tcx;
    let item = match tcx.opt_rpitit_info(item)? {
        ty::ImplTraitInTraitData::Trait { .. } => item,
        ty::ImplTraitInTraitData::Impl { .. } => tcx.associated_item(item).trait_item_def_id()?,
    };
    let ty::ImplTraitInTraitData::Trait { fn_def_id, .. } = tcx.opt_rpitit_info(item)? else {
        return None;
    };
    let trait_id = tcx.parent(fn_def_id);
    if !cx.generated_class(trait_id).unwrap_or(false) || cx.provided_default(fn_def_id) {
        return None;
    }
    if tcx
        .generics_of(item)
        .own_params
        .iter()
        .any(|p| !matches!(p.kind, ty::GenericParamDefKind::Lifetime))
    {
        return None;
    }
    // A hidden future is the future of its output (types.rs future_output): no type of its own.
    let output = tcx.lang_items().future_output();
    let future = tcx.explicit_item_bounds(item).skip_binder().iter().any(|(c, _)| {
        c.as_projection_clause().is_some_and(|p| matches!(p.skip_binder().projection_term.kind, ty::AliasTermKind::ProjectionTy { def_id } if Some(def_id) == output))
    });
    if future {
        return None;
    }
    let k = rpitit_items(cx, trait_id, fn_def_id)
        .iter()
        .position(|d| *d == item)?;
    let suffix = if k == 0 { String::new() } else { k.to_string() };
    Some(crate::names::ident(&format!(
        "{}_Hidden{suffix}",
        tcx.item_name(fn_def_id)
    )))
}

/// Refuses an instance at a type that still names the hidden result type of a trait method
/// (rpitit_field) after rustc's normalization and reveal_all: a definition would take it as a
/// binder at the class field's type, which its caller binds at the revealed type, and Lean does
/// not identify the two. A bound that fixes an associated type (Iterator<Item = u64>) would
/// also leave that type open. A call that only passes the hidden value on asks for no instance.
pub fn rpitit_binder<'tcx>(cx: &Cx<'_, 'tcx>, t: ty::Ty<'tcx>, span: rustc_span::Span) -> Res<()> {
    let tcx = cx.tcx;
    for part in t.walk().filter_map(|a| a.as_type()) {
        let ty::Alias(_, alias) = part.kind() else {
            continue;
        };
        let ty::AliasTyKind::Projection { def_id } = alias.kind else {
            continue;
        };
        if !tcx.is_impl_trait_in_trait(def_id) || rpitit_field(cx, def_id).is_none() {
            continue;
        }
        let Some(ty::ImplTraitInTraitData::Trait { fn_def_id, .. }) = tcx.opt_rpitit_info(def_id)
        else {
            continue;
        };
        return cx.err(span, format!("an instance at the hidden result type of {}, which a definition would take as a binder that its caller binds at the revealed type: a use of the hidden value through the bounds of the trait is not supported", tcx.def_path_str(fn_def_id)));
    }
    Ok(())
}

/// The hidden result types of a method of a trait declared with impl Trait, as rustc's
/// associated types of the trait, in their order.
fn rpitit_items(cx: &Cx<'_, '_>, trait_id: DefId, method: DefId) -> Vec<DefId> {
    let tcx = cx.tcx;
    tcx.associated_items(trait_id)
        .in_definition_order()
        .filter(|a| matches!(tcx.opt_rpitit_info(a.def_id), Some(ty::ImplTraitInTraitData::Trait { fn_def_id, .. }) if fn_def_id == method))
        .map(|a| a.def_id)
        .collect()
}

/// Why the generated class of a trait has no field for one of its methods, or None when it
/// has one. The state that method_field sets is restored, so a body being emitted can ask.
pub fn no_field<'tcx>(cx: &Cx<'_, 'tcx>, trait_id: DefId, method: DefId) -> Option<String> {
    field_type(cx, trait_id, method).err()
}

/// The type of the field of a method in the class of its trait, as the class declares it,
/// read without changing the state of the translation in progress.
pub fn field_type<'tcx>(cx: &Cx<'_, 'tcx>, trait_id: DefId, method: DefId) -> Res<String> {
    let reqs = cx.proj_reqs.borrow().clone();
    let class = *cx.in_class.borrow();
    let hidden = cx.stub_hidden.borrow().clone();
    let used = cx.stub_hidden_used.get();
    let result = method_field(cx, trait_id, method);
    *cx.proj_reqs.borrow_mut() = reqs;
    *cx.in_class.borrow_mut() = class;
    *cx.stub_hidden.borrow_mut() = hidden;
    cx.stub_hidden_used.set(used);
    result
}

fn fn_stub_in<'tcx>(
    cx: &Cx<'_, 'tcx>,
    name: &str,
    def: DefId,
    extra: &[usize],
    handle_wb: bool,
) -> Res<String> {
    cx.proj_reqs.borrow_mut().clear();
    let generics = binder_list(cx, def, '{', '}', false)?;
    // A hidden result type gets an opaque type of its own, applied to the parameters.
    let explicit = generic_binders(cx, def, '(', ')')?;
    let args: String = explicit
        .split('(')
        .skip(1)
        .map(|b| format!(" {}", b.split(' ').next().unwrap_or("")))
        .collect();
    *cx.stub_hidden.borrow_mut() = Some(format!("({name}.Hidden{args})"));
    cx.stub_hidden_used.set(false);
    let text = fn_stub_sig(cx, name, def, extra, handle_wb, generics, false);
    *cx.stub_hidden.borrow_mut() = None;
    let text = text?;
    if !cx.stub_hidden_used.get() {
        return Ok(text);
    }
    cx.hidden_stubs
        .borrow_mut()
        .push((def, format!("({name}.Hidden{args})")));
    Ok(format!("opaque {name}.Hidden{explicit} : Type\n{text}"))
}

/// The Lean type of the output of awaiting a data type. None when the impl of Future for
/// the type does not fix it here, or fixes it only through the output of another future:
/// that would ask the use site for instances which built-in impls do not have in Lean.
fn await_output<'tcx>(cx: &Cx<'_, 'tcx>, adt: DefId, span: rustc_span::Span) -> Option<String> {
    let tcx = cx.tcx;
    let output = tcx.lang_items().future_output()?;
    let ty = tcx.type_of(adt).instantiate_identity().skip_normalization();
    let tenv = ty::TypingEnv::non_body_analysis(tcx, adt);
    let proj = ty::Ty::new_projection(tcx, ty::IsRigid::No, output, [ty]);
    let out = tcx
        .try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(proj))
        .ok()?;
    if out == proj {
        return None;
    }
    let outer = cx.enter(adt);
    cx.proj_reqs.borrow_mut().clear();
    let text = cx.ty_in(out, span);
    let needs_instances = !cx
        .proj_reqs
        .borrow_mut()
        .drain(..)
        .collect::<Vec<_>>()
        .is_empty();
    *cx.env.borrow_mut() = outer;
    if needs_instances { None } else { text.ok() }
}

/// The bounds of the hidden result type of a declared function: the traits it implements,
/// and the associated types those bounds fix as (trait, name, type).
type HiddenBounds<'tcx> = (Vec<ty::TraitRef<'tcx>>, Vec<(DefId, String, ty::Ty<'tcx>)>);

fn hidden_bounds<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId) -> HiddenBounds<'tcx> {
    let tcx = cx.tcx;
    let sig = tcx.instantiate_bound_regions_with_erased(
        tcx.fn_sig(def).instantiate_identity().skip_normalization(),
    );
    let mut out: HiddenBounds<'tcx> = (Vec::new(), Vec::new());
    let ty::Alias(_, alias) = sig.output().kind() else {
        return out;
    };
    let opaque = match alias.kind {
        ty::AliasTyKind::Opaque { def_id } => def_id,
        ty::AliasTyKind::Projection { def_id } if tcx.is_impl_trait_in_trait(def_id) => def_id,
        _ => return out,
    };
    for item in tcx
        .explicit_item_bounds(opaque)
        .iter_instantiated_copied(tcx, alias.args)
    {
        let (clause, _) = item.skip_normalization();
        if let Some(t) = clause.as_trait_clause().and_then(|t| t.no_bound_vars()) {
            // A bound brings its supertraits: ExactSizeIterator names Iterator.
            let mut work = vec![t.trait_ref];
            while let Some(tr) = work.pop() {
                if cx.is_marker(tr.def_id) || out.0.contains(&tr) {
                    continue;
                }
                out.0.push(tr);
                for sup in tcx
                    .explicit_super_clauses_of(tr.def_id)
                    .iter_instantiated_copied(tcx, tr.args)
                {
                    let (sup, _) = sup.skip_normalization();
                    work.extend(
                        sup.as_trait_clause()
                            .and_then(|s| s.no_bound_vars())
                            .map(|s| s.trait_ref),
                    );
                }
            }
        }
        let Some(proj) = clause.as_projection_clause() else {
            continue;
        };
        let proj = tcx.instantiate_bound_regions_with_erased(proj);
        let ty::AliasTermKind::ProjectionTy { def_id } = proj.projection_term.kind else {
            continue;
        };
        if !tcx.is_impl_trait_in_trait(def_id) {
            out.1.push((
                tcx.parent(def_id),
                crate::names::ident(tcx.item_name(def_id).as_str()),
                proj.term.expect_type(),
            ));
        }
    }
    out
}

/// The instance that the declaration of a function gives a bound of its hidden result type,
/// by name, when imp is that opaque type and goal is at it: one instance per trait of
/// hidden_bounds, numbered in their order (hidden_instances). None when imp is no opaque type.
pub fn hidden_bound<'tcx>(
    cx: &Cx<'_, 'tcx>,
    imp: DefId,
    goal: ty::TraitRef<'tcx>,
    span: rustc_span::Span,
) -> Res<Option<String>> {
    let tcx = cx.tcx;
    if tcx.def_kind(imp) != rustc_hir::def::DefKind::OpaqueTy {
        return Ok(None);
    }
    let Some(hidden) = cx.declared_hidden(imp)? else {
        return cx.err(
            span,
            format!("{goal} is at a hidden type that no declaration names"),
        );
    };
    let owner = tcx.parent(imp);
    let bounds = hidden_bounds(cx, owner);
    match bounds.0.iter().position(|tr| tr.def_id == goal.def_id) {
        Some(k) => Ok(Some(format!(
            "{}.bound{k}",
            crate::destructs::head_constant(&hidden)
        ))),
        None => cx.err(
            span,
            format!(
                "{goal} is at the hidden result type of {}, whose bounds do not name the trait",
                tcx.def_path_str(owner)
            ),
        ),
    }
}

/// The Destruct instance of an external type without a model, applied to its parameters. Its
/// drop runs nothing when drops.rs finds no code in the drop of every instance of it.
fn stub_destruct<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId) -> Res<String> {
    let tcx = cx.tcx;
    let outer = cx.enter(def);
    let result = (|| -> Res<String> {
        let own = tcx.type_of(def).instantiate_identity().skip_normalization();
        let tenv = ty::TypingEnv::non_body_analysis(tcx, def);
        // A drop that drops.rs cannot classify is code: the uninterpreted one is always sound.
        let runs = !matches!(
            crate::drops::drop_code(cx, tenv, own, 0),
            Ok(crate::drops::DropCode::None)
        );
        let head = cx.ty_in(own, tcx.def_span(def))?;
        Ok(crate::destructs::opaque(
            &generic_binders(cx, def, '{', '}')?,
            &head,
            runs,
        ))
    })();
    *cx.env.borrow_mut() = outer;
    result
}

/// One instance per trait of a hidden result type, so that code which only knows the
/// bounds can use the value. An associated type that the bounds fix is given. Any other
/// field without a default is uninterpreted.
fn hidden_instances<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    hidden: &str,
    bounds: &HiddenBounds<'tcx>,
    fields: &std::collections::BTreeMap<String, Vec<(String, bool)>>,
) -> Res<String> {
    let tcx = cx.tcx;
    let span = tcx.def_span(def);
    let outer = cx.enter(def);
    *cx.stub_hidden.borrow_mut() = Some(hidden.to_string());
    let mut out = String::new();
    let mut render = || -> Res<()> {
        for (k, tr) in bounds.0.iter().enumerate() {
            let class = cx.trait_name(tr.def_id)?;
            let head = crate::assemble::instance_binder(cx, *tr, span)?;
            let Some(decl) = cx.hand_classes.get(&class).or_else(|| fields.get(&class)) else {
                continue;
            };
            out.push_str(&format!(
                "instance {}.bound{k}{} : {head} where\n",
                crate::destructs::head_constant(hidden),
                generic_binders(cx, def, '{', '}')?
            ));
            for (field, has_default) in decl {
                if let Some((_, _, t)) = bounds
                    .1
                    .iter()
                    .find(|(t, n, _)| *t == tr.def_id && n == field)
                {
                    out.push_str(&format!("  {field} := {}\n", cx.ty_in(*t, span)?));
                } else if !has_default || trait_method(cx, tr.def_id, field) {
                    // The hidden type may replace the default body of a method, which nothing
                    // here tells, so the method is uninterpreted like one without a default.
                    let tag = format!("{}::{field}", tcx.def_path_str(def));
                    out.push_str(&format!(
                        "  {field} := {}\n",
                        crate::drops_gen::opaque_field(cx, tr.def_id, field, &tag)
                    ));
                }
            }
        }
        Ok(())
    };
    let result = render().and_then(|_| {
        // The hidden type of a declared function is opaque here, so its drop is uninterpreted
        // (drops.rs revealed).
        out.push_str(&crate::destructs::opaque(
            &generic_binders(cx, def, '{', '}')?,
            hidden,
            true,
        ));
        Ok(())
    });
    *cx.stub_hidden.borrow_mut() = None;
    *cx.env.borrow_mut() = outer;
    result.map(|_| out)
}

/// The trait bounds a method declares on its own type parameters. An instance of the class
/// can only define the method through them, so the field asks for their instances.
fn own_bounds<'tcx>(cx: &Cx<'_, 'tcx>, method: DefId) -> Vec<ty::TraitRef<'tcx>> {
    let tcx = cx.tcx;
    let first = tcx.generics_of(method).parent_count as u32;
    let shaped = cx.shaped_params(method);
    let mut out = Vec::new();
    for clause in tcx.clauses_of(method).instantiate_identity(tcx).clauses {
        let Some(t) = clause
            .skip_normalization()
            .as_trait_clause()
            .and_then(|t| t.no_bound_vars())
        else {
            continue;
        };
        let ty::Param(p) = t.trait_ref.self_ty().kind() else {
            continue;
        };
        if p.index >= first
            && !shaped.iter().any(|(i, _)| *i == p.index)
            && !cx.is_marker(t.trait_ref.def_id)
        {
            out.push(t.trait_ref);
            // The impl of the method may use a supertrait of the bound, which Lean does not
            // get from the class of the bound. So the field asks for those too.
            for sup in cx.supertraits(t.trait_ref) {
                if !out.contains(&sup) {
                    out.push(sup);
                }
            }
        }
    }
    out
}

/// With field set, the result is the type of a class field instead of a declaration.
fn fn_stub_sig<'tcx>(
    cx: &Cx<'_, 'tcx>,
    name: &str,
    def: DefId,
    extra: &[usize],
    handle_wb: bool,
    generics: Vec<String>,
    field: bool,
) -> Res<String> {
    let tcx = cx.tcx;
    let span = tcx.def_span(def);
    let sig = tcx.instantiate_bound_regions_with_erased(
        tcx.fn_sig(def).instantiate_identity().skip_normalization(),
    );
    let kept = crate::captures::kept_borrows(tcx, def);
    let mut params = String::new();
    let mut param_tys: Vec<String> = Vec::new();
    let (mut outs, mut kept_tys) = (Vec::new(), Vec::new());
    for (i, input) in sig.inputs().iter().enumerate() {
        // The task context of a poll is no Lean parameter (poll.rs).
        if crate::poll::is_context(tcx, *input) {
            continue;
        }
        let t = cx.ty(*input, span)?;
        params.push_str(&format!(" (a{i} : {t})"));
        param_tys.push(t.clone());
        match (
            mut_pointee(*input).is_some(),
            kept.get(i).copied().unwrap_or(false),
        ) {
            (true, true) => kept_tys.push(t),
            (true, false) => outs.push(t),
            (false, _) if extra.contains(&i) => outs.push(t),
            _ => {}
        }
    }
    let out = sig.output();
    let plain = cx.ty_in(out, span)?;
    let mut generics = generics;
    if handle_wb {
        // The reference borrows through a handle argument. Which collection that handle
        // borrows is not in this signature, so the use site fixes S.
        generics.push("{S : Type}".to_string());
        kept_tys.push("S".to_string());
    }
    let base = match (cx.future_output(out), kept_tys.len(), mut_refs(out)) {
        (Some(o), n, _) if n > 0 => {
            let mut parts = vec![cx.ty_in(o, span)?];
            parts.extend(kept_tys);
            format!("(Future {})", product(parts))
        }
        (None, 1, 1) => {
            let referent = out
                .walk()
                .find_map(|a| match a.as_type().map(|t| t.kind()) {
                    Some(ty::Ref(_, inner, m)) if m.is_mut() => Some(*inner),
                    _ => None,
                });
            let referent = cx.ty_in(referent.expect("counted"), span)?;
            format!("({plain} \u{d7} ({referent} \u{2192} M {}))", kept_tys[0])
        }
        // No kept borrow, or a handle: the result as it is.
        (_, 0, _) | (None, 1, 0) => plain,
        _ => return cx.err(span, format!("{name}: no convention for this signature")),
    };
    let mut parts = vec![base];
    parts.extend(outs);
    let ret = product(parts);
    let mut reqs: Vec<ty::TraitRef<'tcx>> = cx.proj_reqs.borrow_mut().drain(..).collect();
    if field {
        reqs.extend(own_bounds(cx, def));
    }
    let (binders, _) = crate::assemble::binder_closure(cx, reqs, span)?;
    if field {
        let arrow = " \u{2192} ";
        let mut parts: Vec<String> = generics;
        parts.extend(binders.iter().map(|b| format!("[{b}]")));
        parts.extend(param_tys);
        parts.push(format!("M {ret}"));
        return Ok(parts.join(arrow));
    }
    let generics: String = generics.iter().map(|g| format!(" {g}")).collect();
    let binders: String = binders.iter().map(|b| format!(" [{b}]")).collect();
    // A future that borrows values by &mut takes the drops of the body that lends them, as a
    // generated one does: the declaration says nothing about what it runs with them.
    let lent = crate::drops_gen::stub_lent_param(cx, def, span)?.unwrap_or_default();
    Ok(format!(
        "opaque {name}{generics}{binders}{params}{lent} : M {ret}\n"
    ))
}

/// A class for an external trait: its parameters, associated types and constants, and the
/// methods that extracted code calls or a local impl defines. A method with a default body
/// in Rust gets an uninterpreted default, so an instance may leave it out, unless its body is
/// generated as Trait.method.default (Cx::provided_default): then every instance sets it.
/// Also returns the fields with a flag for those that have a default.
///
/// With pins the result is the class of a bound that fixes associated types: those types
/// are no fields, and the other fields use the fixed types in their place.
///
/// ```text
///  class Read (Self) where                 class Read.Cfg_Unit (Self) where
///    Cfg : Type                              read_cfg : .. → Unit → M ..
///    read_cfg : .. → Cfg → M ..
/// ```
fn class_stub<'tcx>(
    cx: &Cx<'_, 'tcx>,
    name: &str,
    trait_id: DefId,
    methods: &[DefId],
    pins: &[(String, String)],
) -> Res<(String, Vec<(String, bool)>)> {
    *cx.class_pins.borrow_mut() = pins.to_vec();
    let result = class_stub_in(cx, name, trait_id, methods, pins);
    cx.class_pins.borrow_mut().clear();
    result
}

fn class_stub_in<'tcx>(
    cx: &Cx<'_, 'tcx>,
    name: &str,
    trait_id: DefId,
    methods: &[DefId],
    pins: &[(String, String)],
) -> Res<(String, Vec<(String, bool)>)> {
    let tcx = cx.tcx;
    let span = tcx.def_span(trait_id);
    let mut decl: Vec<(String, bool)> = Vec::new();
    let mut out = format!(
        "class {name}{} where\n",
        generic_binders(cx, trait_id, '(', ')')?
    );
    for item in tcx.associated_items(trait_id).in_definition_order() {
        // The hidden result type of a method declared with impl Trait has no name.
        if tcx.is_impl_trait_in_trait(item.def_id) {
            continue;
        }
        let field = crate::names::ident(item.name().as_str());
        if item.is_type() && pins.iter().any(|(n, _)| *n == field) {
            continue;
        }
        if item.is_type() && tcx.generics_of(item.def_id).own_params.is_empty() {
            out.push_str(&format!("  {field} : Type\n"));
            decl.push((field, false));
        } else if item.is_fn() && methods.contains(&item.def_id) {
            // The hidden result types of the method are fields before it, which its type names.
            let hidden: Vec<String> = rpitit_items(cx, trait_id, item.def_id)
                .iter()
                .filter_map(|d| rpitit_field(cx, *d))
                .collect();
            match method_field(cx, trait_id, item.def_id) {
                // A provided method that an impl replaces: every instance sets the field, to the
                // impl's method or to the generated default body (Cx::provided_default).
                Ok(sig) if cx.provided_default(item.def_id) => {
                    out.push_str(&format!("  {field} : {sig}\n"));
                    decl.push((field, false));
                }
                // An uninterpreted default, at an uninterpreted type when the result is hidden.
                Ok(sig) if tcx.defaultness(item.def_id).has_value() => {
                    let tag = tcx.def_path_str(item.def_id);
                    for h in hidden {
                        out.push_str(&format!(
                            "  {h} : Type := Commonware.Std.Opaque.Ty {tag:?}\n"
                        ));
                        decl.push((h, true));
                    }
                    out.push_str(&format!(
                        "  {field} : {sig} := Commonware.Std.Opaque.pick {tag:?}\n"
                    ));
                    decl.push((field, true));
                }
                Ok(sig) => {
                    for h in hidden {
                        out.push_str(&format!("  {h} : Type\n"));
                        decl.push((h, false));
                    }
                    out.push_str(&format!("  {field} : {sig}\n"));
                    decl.push((field, false));
                }
                // A use of the method then fails to build, which asks for a hand model.
                Err(e) => out.push_str(&format!(
                    "  -- no field for {field}: {}\n",
                    e.replace('\n', " ")
                )),
            }
        } else if !item.is_fn() && !item.is_type() {
            // A constant whose type cannot be written is left out. A use of it then fails
            // to build, which asks for a hand model.
            let ty = tcx
                .type_of(item.def_id)
                .instantiate_identity()
                .skip_normalization();
            *cx.in_class.borrow_mut() = Some(trait_id);
            let rendered = cx.ty_in(ty, span);
            *cx.in_class.borrow_mut() = None;
            if let Ok(t) = rendered {
                out.push_str(&format!("  {field} : {t}\n"));
                decl.push((field, false));
            }
        }
    }
    Ok((out, decl))
}

/// True for an impl of Clone in another crate whose clone is known to be a copy of the
/// value, so its instance needs no Rust body to be generated.
///
/// ```text
///  impl Clone for u64 (core)                       fn clone(&self) -> Self { *self }
///  #[derive(Clone, Copy)] struct VecU64(u64);      the derive emits *self
/// ```
///
/// The derive emits *self exactly when the type also derives Copy and has no generic
/// parameter (rustc_builtin_macros, deriving/clone.rs). The impls of the primitive types
/// are written that way in core. Any other impl stays uninterpreted.
fn clone_is_copy<'tcx>(cx: &Cx<'_, 'tcx>, imp: DefId) -> bool {
    let tcx = cx.tcx;
    if Some(tcx.impl_trait_id(imp)) != tcx.lang_items().clone_trait() {
        return false;
    }
    let self_ty = tcx
        .impl_trait_ref(imp)
        .instantiate_identity()
        .skip_normalization()
        .self_ty();
    if self_ty.is_primitive() {
        return true;
    }
    let Some(copy) = tcx.lang_items().copy_trait() else {
        return false;
    };
    let derived_copy = tcx
        .non_blanket_impls_for_ty(copy, self_ty)
        .any(|i| tcx.is_automatically_derived(i));
    tcx.is_automatically_derived(imp) && tcx.generics_of(imp).count() == 0 && derived_copy
}

/// The status of an impl whose instance is generated in full without its Rust body.
pub const GENERATED: &str = "generated";

/// The status of an impl whose instance an imported extracted crate defines.
pub const IMPORTED: &str = "generated by an imported crate";

/// True when the impl defines the method that the class field names.
fn overrides(cx: &Cx<'_, '_>, imp: DefId, field: &str) -> bool {
    cx.tcx
        .associated_items(imp)
        .in_definition_order()
        .any(|it| it.is_fn() && crate::names::ident(it.name().as_str()) == field)
}

/// True when the class field names a method of the trait.
fn trait_method(cx: &Cx<'_, '_>, tr: DefId, field: &str) -> bool {
    cx.tcx
        .associated_items(tr)
        .in_definition_order()
        .any(|it| it.is_fn() && crate::names::ident(it.name().as_str()) == field)
}

/// An instance for an impl of another crate. For a generated class it gives the associated
/// types. For a hand-written class it also gives every field without a default and every
/// method the impl defines: an associated type from the impl, anything else as an
/// uninterpreted value of its own. A method the impl leaves to the trait takes the class's
/// default. An impl that a hand-written instance already covers gets nothing.
fn instance_stub<'tcx>(
    cx: &Cx<'_, 'tcx>,
    imp: DefId,
    hand: Option<&[(String, bool)]>,
    by_hand: bool,
) -> Res<String> {
    let tcx = cx.tcx;
    let span = tcx.def_span(imp);
    let tr = tcx
        .impl_trait_ref(imp)
        .instantiate_identity()
        .skip_normalization();
    // References, Box, Pin, Arc and Rc translate to their content, so an impl on one of them
    // would become an instance on the content type and clash with the impl of that type.
    let self_ty = tr.self_ty();
    if self_ty.is_raw_ptr() || crate::types::wrapper_content(tcx, self_ty).is_some() {
        return cx.err(span, "impl on a wrapper type that the translation erases");
    }
    cx.proj_reqs.borrow_mut().clear();
    let head = crate::assemble::instance_binder(cx, tr, span)?;
    let generics = tcx.generics_of(imp);
    let vars: Vec<String> = (0..generics.count())
        .map(|i| generics.param_at(i, tcx))
        .map(|p| crate::types::param_ident(p.name.as_str(), p.index))
        .collect();
    let shape = head_shape(&head, &vars);
    if cx.imported_instances.contains(&shape) {
        // The crate of the impl extracts it. Its instance comes with the import.
        cx.impl_status
            .borrow_mut()
            .insert(imp, IMPORTED.to_string());
        return Ok(String::new());
    }
    if by_hand && cx.hand_instances.contains(&shape) {
        return Ok(String::new());
    }
    let mut fields = String::new();
    let mut types: Vec<(String, String)> = Vec::new();
    for item in tcx.associated_items(imp).in_definition_order() {
        if tcx.is_impl_trait_in_trait(item.def_id) {
            continue;
        }
        if item.is_type() {
            let ty = tcx
                .type_of(item.def_id)
                .instantiate_identity()
                .skip_normalization();
            types.push((
                crate::names::ident(item.name().as_str()),
                cx.ty_in(ty, span)?,
            ));
        } else if !item.is_fn() && hand.is_none() {
            return cx.err(span, "impl with an associated constant");
        }
    }
    match hand {
        None => types
            .iter()
            .for_each(|(n, t)| fields.push_str(&format!("  {n} := {t}\n"))),
        Some(decl) => {
            for (field, has_default) in decl {
                if let Some((_, t)) = types.iter().find(|(n, _)| n == field) {
                    fields.push_str(&format!("  {field} := {t}\n"));
                } else if !has_default && field.starts_with(char::is_uppercase) {
                    // By convention an upper-case field is an associated type or constant.
                    // The impl does not define it, and it cannot be left uninterpreted.
                    return cx.err(span, format!("the hand-written class has a field {field} that the impl does not define"));
                } else if !has_default && field == "clone" && clone_is_copy(cx, imp) {
                    fields.push_str("  clone := fun x => pure x\n");
                } else if !has_default || overrides(cx, imp, field) {
                    // A method the impl defines replaces the class's default body, so the stub
                    // leaves it uninterpreted like a method without one.
                    let tag = format!("{}::{field}", tcx.def_path_str(imp));
                    fields.push_str(&format!(
                        "  {field} := {}\n",
                        crate::drops_gen::opaque_field(cx, tr.def_id, field, &tag)
                    ));
                }
            }
        }
    }
    // The where clauses of the impl that need instances themselves.
    let mut reqs: Vec<ty::TraitRef<'tcx>> = cx.proj_reqs.borrow_mut().drain(..).collect();
    // A hand class whose header takes the instances of the trait's supertraits (IndexMut takes
    // Index) takes them from binders: a use binds each to the impl rustc chose for it (cx.rs
    // need_impl).
    if cx.dependent_classes.contains(&cx.lean_name(tr.def_id)?) {
        reqs.extend(cx.supertraits(tr));
    }
    for clause in tcx.clauses_of(imp).instantiate_identity(tcx).clauses {
        if let Some(t) = clause
            .skip_normalization()
            .as_trait_clause()
            .and_then(|t| t.no_bound_vars())
        {
            if !cx.is_marker(t.trait_ref.def_id) {
                reqs.push(t.trait_ref);
            }
        }
    }
    let (binders, _) = crate::assemble::binder_closure(cx, reqs, span)?;
    if binders.contains(&head) {
        return cx.err(span, "the instance would need itself");
    }
    // Lean must be able to find every parameter of the instance from its head.
    for i in 0..generics.count() {
        let p = generics.param_at(i, tcx);
        let name = crate::types::param_ident(p.name.as_str(), p.index);
        let in_head = head
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|w| w == name);
        if !matches!(p.kind, ty::GenericParamDefKind::Lifetime) && !in_head {
            return cx.err(
                span,
                format!("parameter {name} of the impl does not occur in the instance head"),
            );
        }
    }
    crate::overlap::binders_apart(cx, &binders, &vars, span)?;
    // Low priority: a hand-written instance that also matches the type is the model, and
    // Lean would otherwise prefer this one for being declared later.
    let keyword = crate::overlap::register(
        cx,
        imp,
        "instance (priority := low)",
        &head,
        &vars,
        &binders,
    );
    let binders: String = binders.iter().map(|b| format!(" [{b}]")).collect();
    Ok(format!(
        "{keyword}{}{binders} : {head} where\n{fields}",
        generic_binders(cx, imp, '{', '}')?
    ))
}

/// True when the item belongs to another crate that is neither a Commonware crate nor an
/// extracted crate this run imports: code of a dependency, which only a hand model may stand
/// for (Core/DepCode.lean).
pub fn of_dependency(cx: &Cx<'_, '_>, def: DefId) -> bool {
    !def.is_local()
        && !cx
            .tcx
            .crate_name(def.krate)
            .as_str()
            .starts_with("commonware")
}

/// Whether the extraction refuses dependency code without a model: a run against the hand models
/// of the library (COMMONWARE_EXTRACT_MODELS names <lean root>/Commonware/Std, beside
/// Core/DepCode.lean, which checks the same class in Lean). The survey of extract.sh, whose output
/// Lean does not build, declares such code instead (COMMONWARE_EXTRACT_UNMODELLED=declare), as a
/// run against the test models of the extractor's tests does.
pub fn refuses_unmodelled() -> bool {
    static REFUSES: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *REFUSES.get_or_init(|| {
        let library = std::env::var_os("COMMONWARE_EXTRACT_MODELS").is_some_and(|dir| {
            std::path::Path::new(&dir)
                .ancestors()
                .nth(2)
                .is_some_and(|root| root.join("Commonware/Core/DepCode.lean").exists())
        });
        library && std::env::var_os("COMMONWARE_EXTRACT_UNMODELLED").is_none_or(|v| v != "declare")
    })
}

/// Refuses the declaration of a function, constant or helper of a dependency that no hand model
/// defines. A declaration in its place would be uninterpreted: a proof could not unfold it, and
/// a run of the model would panic there where Rust returns. The error points at the first use.
fn no_model(cx: &Cx<'_, '_>, name: &str, def: DefId) -> Res<()> {
    let tcx = cx.tcx;
    if !of_dependency(cx, def) || cx.imported_funs.contains(name) || !refuses_unmodelled() {
        return Ok(());
    }
    let span = cx
        .ext_use_spans
        .borrow()
        .get(name)
        .copied()
        .unwrap_or_else(|| tcx.def_span(def));
    cx.err(span, format!("{} of the crate {} has no model: a declaration in its place would be uninterpreted, so a proof could not unfold it and a run of the model would panic there", tcx.def_path_str(def), tcx.crate_name(def.krate)))
}

/// The declarations in two parts, and the names they declare. The first part holds types
/// and classes and comes before the extracted types. The second part holds instances and
/// functions, whose signatures may name extracted types, and comes after them.
pub fn generate<'tcx>(cx: &Cx<'_, 'tcx>) -> Res<(String, String, Vec<String>, Vec<String>)> {
    // In a declared signature a nested &mut stands for its referent, as in a carrier.
    cx.carrier.set(true);
    let result = generate_all(cx);
    cx.carrier.set(false);
    result
}

fn generate_all<'tcx>(cx: &Cx<'_, 'tcx>) -> Res<(String, String, Vec<String>, Vec<String>)> {
    use std::collections::BTreeMap;
    let tcx = cx.tcx;
    // The names of the first part and of the second part.
    let mut names: Vec<String> = Vec::new();
    let mut late_names: Vec<String> = Vec::new();
    cx.hidden_stubs.borrow_mut().clear();
    // What cannot be declared is left as a comment. A use of it then fails to build.
    let missing =
        |what: &str, e: String| format!("-- no declaration for {what}: {}\n", e.replace('\n', " "));
    // Functions come first in the work order because rendering them names more types.
    //
    // A trait method is declared in one of two ways. When the crate has a local impl of
    // the trait, the method is a field of the class, so that the impl can define it and a
    // call reaches that definition. Otherwise it is a function of its own that takes Self
    // as a type argument, which needs no instance for a call on a concrete type.
    //
    // A trait of this crate that stays opaque is declared here for every crate that uses
    // it. Its class has all its methods as fields, so that an instance can give them
    // meaning.
    let mut fns = String::new();
    let mut methods: BTreeMap<String, Vec<DefId>> = BTreeMap::new();
    let mut with_local_impl: Vec<String> = Vec::new();
    for imp in cx.impls.borrow().iter() {
        with_local_impl.push(cx.lean_name(tcx.impl_trait_id(*imp))?);
    }
    let ext_fns = cx.ext_fns.borrow().clone();
    for (name, (def, extra, handle_wb)) in &ext_fns {
        if let Some(tr) = tcx.trait_of_assoc(*def) {
            let class = cx.lean_name(tr)?;
            let plain = *name
                == format!(
                    "{class}.{}",
                    crate::names::ident(tcx.item_name(*def).as_str())
                );
            let field = crate::names::ident(tcx.item_name(*def).as_str());
            let fields = cx.hand_classes.get(&class);
            if cx.provided.contains(&class)
                && (!plain || fields.is_none_or(|fs| fs.iter().any(|(f, _)| *f == field)))
                && !name.contains('\u{27}')
            {
                // A method of a hand-written class is a field of that class.
                continue;
            }
            if cx.provided.contains(&class)
                && plain
                && fields.is_some()
                && !cx.provided.contains(name)
            {
                // The hand-written class has no such field, so the method is a function
                // of its own.
                no_model(cx, name, *def)?;
                match fn_stub(cx, name, *def, extra, *handle_wb) {
                    Ok(text) => {
                        fns.push_str(&text);
                        late_names.push(name.clone());
                    }
                    Err(e) => fns.push_str(&missing(name, e)),
                }
                continue;
            }
            // A method that a hand model defines as a function of its own stays one.
            if plain && (with_local_impl.contains(&class) || tr.is_local()) {
                if !cx.provided.contains(name) {
                    methods.entry(class).or_default().push(*def);
                }
                continue;
            }
        }
        if cx.provided.contains(name) {
            continue;
        }
        no_model(cx, name, *def)?;
        match fn_stub(cx, name, *def, extra, *handle_wb) {
            Ok(text) => {
                fns.push_str(&text);
                late_names.push(name.clone());
            }
            Err(e) => fns.push_str(&missing(name, e)),
        }
    }
    // A local impl defines its methods as instance fields, so the class needs them too.
    for imp in cx.impls.borrow().iter() {
        let class = cx.lean_name(tcx.impl_trait_id(*imp))?;
        // The poll of an impl of Future is a function and an instance of Pollable (poll.rs).
        if crate::poll::is_future_trait(tcx, tcx.impl_trait_id(*imp)) {
            continue;
        }
        for item in tcx
            .associated_items(*imp)
            .in_definition_order()
            .filter(|a| a.is_fn())
        {
            if let Some(m) = item.trait_item_def_id() {
                methods.entry(class.clone()).or_default().push(m);
            }
        }
    }
    let consts = cx.ext_consts.borrow().clone();
    for def in consts {
        let name = cx.lean_name(def)?;
        if cx.provided.contains(&name) {
            continue;
        }
        no_model(cx, &name, def)?;
        let ty = tcx.type_of(def).instantiate_identity().skip_normalization();
        let rendered = generic_binders(cx, def, '{', '}')
            .and_then(|g| Ok((g, cx.ty_in(ty, tcx.def_span(def))?)));
        match rendered {
            Ok((g, t)) => {
                fns.push_str(&format!("opaque {name}{g} : M {t}\n"));
                late_names.push(name);
            }
            Err(e) => fns.push_str(&missing(&name, e)),
        }
    }
    // Functions that are named after a data type: the await of a future type and the drop
    // of a type whose drop has a model.
    let mut helpers: Vec<(DefId, &str)> = cx
        .ext_awaits
        .borrow()
        .iter()
        .map(|d| (*d, "await"))
        .collect();
    helpers.extend(cx.ext_drops.borrow().iter().map(|d| (*d, "drop")));
    helpers.sort_by_key(|(d, what)| (tcx.def_path_str(*d), *what));
    for (adt, what) in helpers {
        let name = format!("{}.{what}", cx.lean_name(adt)?);
        if cx.provided.contains(&name) {
            continue;
        }
        no_model(cx, &name, adt)?;
        let ty = tcx.type_of(adt).instantiate_identity().skip_normalization();
        let span = tcx.def_span(adt);
        let rendered =
            generic_binders(cx, adt, '{', '}').and_then(|g| Ok((g, cx.ty_in(ty, span)?)));
        // The output of an await is fixed by the impl of Future for the type.
        let output = match what {
            "await" => await_output(cx, adt, span),
            _ => Some("Unit".to_string()),
        };
        match (rendered, output) {
            (Ok((g, t)), Some(out)) => {
                fns.push_str(&format!("opaque {name}{g} (h : {t}) : M {out}\n"));
                late_names.push(name);
            }
            (Ok(_), None) => fns.push_str(&missing(
                &name,
                "the output type of the future is not known".to_string(),
            )),
            (Err(e), _) => fns.push_str(&missing(&name, e)),
        }
    }
    // Classes, then the instances of foreign impls, which need the field lists. An instance
    // can name a trait for the first time, so classes are rendered until none is left.
    let mut class_texts: Vec<(String, String)> = Vec::new();
    let mut fields: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
    let mut done = 0;
    // The bound classes that were written next to their class: class name, bound name.
    let bound_names: std::cell::RefCell<Vec<(String, String)>> = Default::default();
    let render_classes = |done: &mut usize,
                          class_texts: &mut Vec<(String, String)>,
                          fields: &mut BTreeMap<String, Vec<(String, bool)>>,
                          names: &mut Vec<String>|
     -> Res<()> {
        let mut bound_names = bound_names.borrow_mut();
        while *done < cx.ext_traits.borrow().len() {
            let trait_id = cx.ext_traits.borrow()[*done];
            *done += 1;
            let name = cx.lean_name(trait_id)?;
            if cx.provided.contains(&name) {
                continue;
            }
            let mut wanted = methods.get(&name).cloned().unwrap_or_default();
            if trait_id.is_local() {
                // A provided method that is extracted from its default body is no field.
                let fns = tcx
                    .associated_items(trait_id)
                    .in_definition_order()
                    .filter(|a| a.is_fn() && !cx.provided_extracted(a.def_id));
                wanted = fns.map(|a| a.def_id).collect();
            }
            let (mut text, decl) = class_stub(cx, &name, trait_id, &wanted, &[])?;
            // The classes of the bounds that fix associated types of this class, each with
            // the instance that makes a type under the bound an instance of the class.
            let pins: Vec<(String, Vec<(String, String)>)> = cx
                .pin_classes
                .borrow()
                .iter()
                .filter(|(_, (t, _))| *t == trait_id)
                .map(|(b, (_, f))| (b.clone(), f.clone()))
                .collect();
            for (bound, fixed) in pins {
                let (bound_text, bound_decl) = class_stub(cx, &bound, trait_id, &wanted, &fixed)?;
                text.push_str(&bound_text);
                let params = binder_list(cx, trait_id, '{', '}', false)?;
                let vars: Vec<String> = params
                    .iter()
                    .map(|b| {
                        b.trim_start_matches('{')
                            .split(' ')
                            .next()
                            .unwrap_or("")
                            .to_string()
                    })
                    .collect();
                let named: String = vars.iter().map(|v| format!(" ({v} := {v})")).collect();
                // It gives the class from a binder of the bound: Lean's search may use it in
                // generated code (Core/ExtractedGuard.lean extracted_bridge).
                let tag = if crate::guard::ON {
                    "@[extracted_bridge] "
                } else {
                    ""
                };
                text.push_str(&format!("{tag}instance (priority := low) {bound}.toClass {} [{bound} {}] : {name} {} where\n", params.join(" "), vars.join(" "), vars.join(" ")));
                for (field, ty) in &fixed {
                    text.push_str(&format!("  {field} := {ty}\n"));
                }
                for (field, _) in &bound_decl {
                    let method = tcx
                        .associated_items(trait_id)
                        .in_definition_order()
                        .find(|a| a.is_fn() && crate::names::ident(a.name().as_str()) == *field);
                    let value = format!("{bound}.{field}{named}");
                    let value = match method {
                        Some(m) => crate::assemble::const_params_by_name(cx, m.def_id, value),
                        None => value,
                    };
                    text.push_str(&format!("  {field} := {value}\n"));
                }
                bound_names.push((name.clone(), bound));
            }
            class_texts.push((name.clone(), text));
            fields.insert(name.clone(), decl);
            names.push(name);
        }
        Ok(())
    };
    let mut insts = String::new();
    // Instances of a class whose header takes another instance (IndexMut takes Index).
    // They follow every other instance, so that the one they need is already there.
    let mut dependent_insts = String::new();
    // A coroutine, an impl Future and a dyn Future all translate to Future T. The Rust
    // impls behind them are compiler built-ins or sit on erased wrappers, so the class of
    // the Future trait gets its instance for Future T here.
    let mut future_inst = String::new();
    let mut waiting: Vec<DefId> = cx.ext_impls.borrow().clone();
    loop {
        render_classes(&mut done, &mut class_texts, &mut fields, &mut names)?;
        let mut later = Vec::new();
        let before = waiting.len();
        for imp in waiting {
            let class = cx.lean_name(tcx.impl_trait_id(imp))?;
            let (decl, by_hand) = match (
                cx.hand_classes.get(&class),
                fields.get(&class),
                cx.imported_classes.get(&class),
            ) {
                (Some(d), ..) => (d.clone(), true),
                (None, Some(d), _) => (d.clone(), false),
                // An imported extracted crate generates the class. The instance is declared
                // here unless that crate declares it too (instance_stub checks).
                (None, None, Some(d)) => (d.clone(), false),
                // The class is not rendered yet.
                (None, None, None) => {
                    later.push(imp);
                    continue;
                }
            };
            let status = match instance_stub(cx, imp, Some(&decl[..]), by_hand) {
                Ok(text) => {
                    // A method left uninterpreted is code of a dependency without a model: a
                    // use of the instance is refused (overlap.rs resolve).
                    if text.contains("Opaque.pick") && of_dependency(cx, imp) {
                        cx.unmodelled_impls.borrow_mut().insert(imp);
                    }
                    if cx.dependent_classes.contains(&class) {
                        dependent_insts.push_str(&text);
                    } else {
                        insts.push_str(&text);
                    }
                    if text.is_empty() {
                        "written directly: a hand instance".to_string()
                    } else if text.contains("  clone := fun x => pure x") {
                        GENERATED.to_string()
                    } else if decl.is_empty() {
                        // The class has no field, so the instance leaves nothing out. Once
                        // extracted code calls a method of the trait, the class has its field
                        // and this instance declares it uninterpreted, as the next case says.
                        GENERATED.to_string()
                    } else if text.contains("Opaque.pick") {
                        "declared: its methods are uninterpreted".to_string()
                    } else {
                        "declared: associated types only, methods are separate declarations"
                            .to_string()
                    }
                }
                Err(e) => {
                    insts.push_str(&missing(
                        &format!("impl {}", tcx.def_path_str(imp)),
                        e.clone(),
                    ));
                    format!("no instance: {}", e.rsplit(": ").next().unwrap_or(""))
                }
            };
            cx.impl_status.borrow_mut().entry(imp).or_insert(status);
        }
        waiting = later;
        // An instance can name a trait for the first time. Its class is rendered next round.
        if waiting.len() == before && done == cx.ext_traits.borrow().len() {
            break;
        }
    }
    // An impl whose class is declared nowhere stays visible as a missing declaration.
    for imp in waiting {
        let e = cx
            .err::<()>(tcx.def_span(imp), "its class is declared nowhere")
            .unwrap_err();
        insts.push_str(&missing(&format!("impl {}", tcx.def_path_str(imp)), e));
        cx.impl_status
            .borrow_mut()
            .entry(imp)
            .or_insert_with(|| "no instance: its class is declared nowhere".to_string());
    }
    if let Some(future) = tcx.lang_items().future_trait() {
        let class = cx.lean_name(future)?;
        if cx.ext_traits.borrow().contains(&future) && !cx.provided.contains(&class) {
            future_inst.push_str(&format!(
                "instance {} {{T : Type}} : {class} (Future T) where\n  Output := T\n",
                crate::destructs::LEAN_FUTURE
            ));
            // The class has a field per method that a local impl defines. A Lean future
            // is run by its await, so those stay uninterpreted here.
            for (field, has_default) in fields.get(&class).map(|f| &f[..]).unwrap_or(&[]) {
                if field != "Output" && !has_default {
                    future_inst.push_str(&format!("  {field} := Commonware.Std.Opaque.pick \"Future::{field} of a Lean future\"\n"));
                }
            }
        }
    }
    insts = format!("{future_inst}{insts}{dependent_insts}");
    // The hidden result types of declared functions. Their bounds can name a trait for the
    // first time, so the classes are rendered once more before the instances.
    let hidden: Vec<(DefId, String)> = cx.hidden_stubs.borrow().clone();
    let mut hidden_bounds_of = Vec::new();
    for (def, _) in &hidden {
        let bounds = hidden_bounds(cx, *def);
        for tr in &bounds.0 {
            cx.trait_name(tr.def_id)?;
        }
        hidden_bounds_of.push(bounds);
    }
    render_classes(&mut done, &mut class_texts, &mut fields, &mut names)?;
    // These instances follow the functions, which declare the hidden types.
    let mut hidden_insts = String::new();
    for ((def, text), bounds) in hidden.iter().zip(&hidden_bounds_of) {
        match hidden_instances(cx, *def, text, bounds, &fields) {
            Ok(text) => hidden_insts.push_str(&text),
            Err(e) => hidden_insts.push_str(&missing(&format!("instances of {text}"), e)),
        }
    }
    // Types last in the work order, first in the file. Copying a definition can name more.
    let mut opaque = String::new();
    let mut open = Vec::new();
    let mut i = 0;
    while i < cx.ext_adts.borrow().len() {
        let def = cx.ext_adts.borrow()[i];
        i += 1;
        let name = cx.lean_name(def)?;
        if cx.provided.contains(&name) {
            continue;
        }
        if cx.open_adts.borrow().contains(&def) {
            open.push(crate::emit_types::emit_adt(cx, def)?);
        } else {
            opaque.push_str(&format!(
                "opaque {name}{} : Type\n",
                generic_binders(cx, def, '(', ')')?
            ));
            opaque.push_str(&stub_destruct(cx, def)?);
        }
        names.push(name);
    }
    // A trait object type has no content.
    for name in cx.ext_dyns.borrow().iter() {
        if !cx.provided.contains(name) {
            opaque.push_str(&format!("opaque {name} : Type\n"));
            // The drop of a trait object runs the destructor of a type it does not name.
            opaque.push_str(&crate::destructs::opaque("", name, true));
            names.push(name.clone());
        }
    }
    // The builtin impl Debug of a trait object calls the fmt of a type it does not name: the
    // class default, uninterpreted (builtin.rs).
    for object in cx.dyn_debugs.borrow().iter() {
        let inst = format!("{object}.instDebug");
        if !cx.provided.contains(&inst) {
            opaque.push_str(&format!(
                "instance {inst} : core.fmt.Debug {object} where\n"
            ));
            names.push(inst);
        }
    }
    // Copied definitions of external types all come before the types of the crate.
    let (first, rest) = crate::assemble::types(cx, open)?;
    let open = format!("{first}{rest}");
    // A class whose method types name an extracted type has to come after the extracted
    // types. Every other class comes before them, because a type can need one as a binder.
    let mut local_types: Vec<String> = Vec::new();
    for def in cx.adt_seen.borrow().iter() {
        local_types.push(cx.lean_name(*def)?);
    }
    let word = |c: char| c.is_alphanumeric() || c == '_' || c == '.' || c == '\u{27}';
    let mentions = |text: &str, name: &str| text.split(|c: char| !word(c)).any(|w| w == name);
    // A class follows the classes its fields name. One that names an extracted type, or
    // follows such a class, is late.
    let mut order: Vec<usize> = Vec::new();
    let mut is_late = vec![false; class_texts.len()];
    while order.len() < class_texts.len() {
        let before = order.len();
        for i in 0..class_texts.len() {
            if order.contains(&i) {
                continue;
            }
            let (name, text) = &class_texts[i];
            let needs: Vec<usize> = (0..class_texts.len())
                .filter(|j| {
                    *j != i && class_texts[*j].0 != *name && mentions(text, &class_texts[*j].0)
                })
                .collect();
            if needs.iter().all(|j| order.contains(j)) {
                is_late[i] = local_types.iter().any(|t| mentions(text, t))
                    || needs.iter().any(|j| is_late[*j]);
                order.push(i);
            }
        }
        if order.len() == before {
            // Classes that name each other. Lean reports the one that comes first.
            order.extend(
                (0..class_texts.len())
                    .filter(|i| !order.contains(i))
                    .collect::<Vec<_>>(),
            );
        }
    }
    let early: String = order
        .iter()
        .filter(|i| !is_late[**i])
        .map(|i| class_texts[*i].1.clone())
        .collect();
    let later: String = order
        .iter()
        .filter(|i| is_late[**i])
        .map(|i| class_texts[*i].1.clone())
        .collect();
    for i in (0..class_texts.len()).filter(|i| is_late[*i]) {
        names.retain(|n| *n != class_texts[i].0);
        late_names.push(class_texts[i].0.clone());
    }
    // A bound class is declared where its class is.
    for (class, bound) in bound_names.borrow().iter() {
        let late = (0..class_texts.len()).any(|i| is_late[i] && class_texts[i].0 == *class);
        if late {
            late_names.push(bound.clone())
        } else {
            names.push(bound.clone())
        }
    }
    Ok((
        format!("{opaque}{open}\n{early}"),
        format!("{later}\n{insts}\n{fns}{hidden_insts}"),
        names,
        late_names,
    ))
}
