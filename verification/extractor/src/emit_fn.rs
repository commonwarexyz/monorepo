//! One extracted function, closure or constant as a Lean definition.

use crate::{
    cx::Cx,
    emit::{Emit, local_names},
    ir::*,
    structure::Shape,
    types::mut_pointee,
};
use rustc_hir::def_id::DefId;
use rustc_middle::ty::{self, GenericArgs};

/// The pieces of a definition. Instance binders are added once all bodies are known.
pub struct FnOut<'tcx> {
    pub def: DefId,
    pub name: String,
    /// Implicit binders for the generic parameters.
    pub generics: String,
    pub params: String,
    pub ret: String,
    pub lines: Vec<(usize, String)>,
    pub deps: Vec<(DefId, GenericArgs<'tcx>)>,
    pub reqs: Vec<ty::TraitRef<'tcx>>,
    pub impl_deps: Vec<DefId>,
    /// Instances the definition builds itself, as letI terms. See pinned.
    pub pins: Vec<String>,
    /// Binders of the hand classes that stand for a bound with fixed associated types.
    pub pin_binders: Vec<String>,
    /// The bounds behind pin_binders. A caller has to ask for them too.
    pub pin_reqs: Vec<ty::TraitRef<'tcx>>,
    /// The types whose sizes the definition takes as binders (exact.rs size_need). Their
    /// binders are among pin_binders.
    pub sizes: Vec<ty::Ty<'tcx>>,
    /// The type parameters whose Cell instances the definition takes as binders (cells.rs
    /// settle). Their binders are among pin_binders.
    pub cells: Vec<ty::Ty<'tcx>>,
}

/// The instances a definition builds itself because a bound fixes their associated types,
/// as in I: Iterator<Item = T>. An instance binder could not tell Lean that type.
///
/// ```text
///  Rust   fn f<I: Iterator<Item = u8>>(i: I)
///  Lean   def f {I : Type} (i : I) : M .. := letI : Iterator I := { Item := U8 }; do ..
/// ```
///
/// Invariant: the instance built here equals the one a caller would pass, because the class
/// has no field besides the associated types and rustc checked the bound at the call. A
/// bound that leaves an associated type open stays an instance binder.
///
/// A hand-written class with methods cannot be built here. Its model declares a second
/// class for the bound, named after the fixed types, with the methods as fields and an
/// instance of the first class from it. The definition then takes that class as a binder.
/// Or the model declares the class Pinned of the trait for every such bound. It takes the
/// fixed types as arguments and has exactly the open types as fields, so a bound that
/// leaves IntoIter open takes it too:
///
/// ```text
///  Rust   fn f(items: impl IntoIterator<Item = C>)
///  Lean   def f {Impl0 : Type} [core.iter.traits.collect.IntoIterator.Pinned Impl0 C] ..
///  Lean   class core.iter.traits.collect.IntoIterator.Pinned (Self : Type) (Item : outParam Type)
///           IntoIter : Type ..
/// ```
///
/// ```text
///  Rust   fn f<K: Read<Cfg = ()>>()
///  Lean   def f {K : Type} [commonware_codec.codec.Read.Cfg_Unit K] : M ..
/// ```
///
/// The flag of an entry is true for such a binder and false for a letI term.
/// Whether `tr` bounds an open associated type of the pinned bound `pin`, and if so whether
/// the class of the pinned bound carries it: a bound the trait declares on that type
/// (IntoIter: Iterator<Item = Self::Item>) or its destructor. A caller could not pass such an
/// instance: Lean does not find instances through the projection, and the low-priority
/// fallback destructor would match it. A class that lacks one fails to elaborate.
fn on_open_type<'tcx>(
    cx: &Cx<'_, 'tcx>,
    pin: ty::TraitRef<'tcx>,
    tr: ty::TraitRef<'tcx>,
) -> Option<bool> {
    let ty::Alias(_, alias) = tr.self_ty().kind() else {
        return None;
    };
    let ty::AliasTyKind::Projection { def_id } = alias.kind else {
        return None;
    };
    let tcx = cx.tcx;
    if alias.trait_ref(tcx) != pin {
        return None;
    }
    let declared = tcx
        .explicit_item_bounds(def_id)
        .skip_binder()
        .iter()
        .any(|(c, _)| c.as_trait_clause().is_some_and(|t| t.def_id() == tr.def_id));
    Some(declared || cx.is_destruct(tr.def_id))
}

fn pinned<'tcx>(
    cx: &Cx<'_, 'tcx>,
    reqs: &[ty::TraitRef<'tcx>],
    span: rustc_span::Span,
) -> Res<Vec<(ty::TraitRef<'tcx>, String, bool)>> {
    let tcx = cx.tcx;
    let mut fixed: Vec<(ty::TraitRef<'tcx>, String, ty::Ty<'tcx>)> = Vec::new();
    for clause in cx.env.borrow().iter() {
        let Some(proj) = clause.as_projection_clause() else {
            continue;
        };
        let proj = tcx.instantiate_bound_regions_with_erased(proj);
        let ty::AliasTermKind::ProjectionTy { def_id } = proj.projection_term.kind else {
            continue;
        };
        // The hidden result type of a trait method has no name and is never a field.
        if tcx.is_impl_trait_in_trait(def_id) {
            continue;
        }
        let Some(term) = proj.term.as_type() else {
            continue;
        };
        let trait_id = tcx.parent(def_id);
        let args = proj
            .projection_term
            .args
            .iter()
            .take(tcx.generics_of(trait_id).count());
        fixed.push((
            ty::TraitRef::new(tcx, trait_id, args),
            crate::names::ident(tcx.item_name(def_id).as_str()),
            term,
        ));
    }
    let mut out = Vec::new();
    for tr in reqs {
        let mine: Vec<&(ty::TraitRef<'tcx>, String, ty::Ty<'tcx>)> =
            fixed.iter().filter(|f| f.0 == *tr).collect();
        if mine.is_empty() || out.iter().any(|(done, _, _)| done == tr) {
            continue;
        }
        let types = tcx
            .associated_items(tr.def_id)
            .in_definition_order()
            .filter(|a| a.is_type() && !tcx.is_impl_trait_in_trait(a.def_id));
        let mut fields = Vec::new();
        let mut tags = Vec::new();
        let mut fixed_types = Vec::new();
        let mut open = Vec::new();
        for item in types {
            let name = crate::names::ident(item.name().as_str());
            match mine.iter().find(|f| f.1 == name) {
                Some((_, _, t)) => {
                    let ty = cx.ty(*t, span)?;
                    // A type fixed to the type that has the bound is named Self, so the
                    // class of the bound does not depend on the name of a parameter.
                    if *t == tr.self_ty() {
                        tags.push(format!("{name}_Self"));
                        fixed_types.push((name.clone(), "Self".to_string()));
                    } else {
                        tags.push(format!(
                            "{name}_{}",
                            ty.replace(|c: char| !c.is_alphanumeric(), "_")
                        ));
                        fixed_types.push((name.clone(), ty.clone()));
                    }
                    fields.push(format!("{name} := {ty}"));
                }
                None => open.push(name),
            }
        }
        let class = cx.trait_name(tr.def_id)?;
        let pinned = format!("{class}.Pinned");
        let has_methods = cx.hand_classes.get(&class).is_some_and(|fs| {
            fs.iter().any(|(f, default)| {
                !default && !fields.iter().any(|x| x.starts_with(&format!("{f} :=")))
            })
        });
        if !open.is_empty() && !(has_methods && cx.provided.contains(&pinned)) {
            // Some associated type stays open, so only the caller knows the instance.
            continue;
        }
        let head = crate::assemble::instance_binder(cx, *tr, span)?;
        if has_methods {
            let bound = format!("{class}.{}", tags.join("_"));
            if open.is_empty() && cx.provided.contains(&bound) {
                out.push((*tr, head.replacen(&class, &bound, 1), true));
                continue;
            }
            // One class for every such bound, with the fixed types as arguments in the order
            // of the trait's associated types. Each open type is a field of that class.
            if !cx.provided.contains(&pinned) {
                return cx.err(span, format!("a bound fixes the associated types of {class}, a hand-written class with methods. Its model must declare the class {bound} or {pinned}"));
            }
            let decl = cx
                .hand_classes
                .get(&pinned)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let declares = |n: &String| decl.iter().any(|(f, _)| f == n);
            let fixed_fields: Vec<&String> = fixed_types
                .iter()
                .map(|(n, _)| n)
                .filter(|n| declares(n))
                .collect();
            let missing: Vec<&String> = open.iter().filter(|n| !declares(n)).collect();
            if !fixed_fields.is_empty() || !missing.is_empty() {
                return cx.err(span, format!("a bound of {class} fixes {:?} and leaves {open:?} open, but the hand class {pinned} has the fields {:?}: it must declare exactly the open associated types as fields", fixed_types.iter().map(|(n, _)| n).collect::<Vec<_>>(), decl.iter().map(|(f, _)| f).collect::<Vec<_>>()));
            }
            let mut binder = head.replacen(&class, &pinned, 1);
            for (_, t) in &fixed_types {
                let t = if t == "Self" {
                    cx.ty(tr.self_ty(), span)?
                } else {
                    t.clone()
                };
                let wrap = t.contains(' ') && !t.starts_with('(');
                binder.push_str(&if wrap {
                    format!(" ({t})")
                } else {
                    format!(" {t}")
                });
            }
            out.push((*tr, binder, true));
            continue;
        }
        if cx.class_has_methods(tr.def_id)? {
            // A generated class with methods: the bound is a generated class of its own.
            let bound = format!("{class}.{}", tags.join("_"));
            if !cx.provided.contains(&bound) {
                if !tr.def_id.is_local() {
                    return cx.err(span, format!("a bound fixes the associated types of {class}. The crate of that trait has to declare the class {bound}: a definition there must use the same bound"));
                }
                cx.pin_classes
                    .borrow_mut()
                    .entry(bound.clone())
                    .or_insert((tr.def_id, fixed_types));
            }
            out.push((*tr, head.replacen(&class, &bound, 1), true));
            continue;
        }
        out.push((
            *tr,
            format!("letI : {head} := {{ {} }}", fields.join(", ")),
            false,
        ));
    }
    Ok(out)
}

/// The class of the binder that the generated definition def takes for its bound tr, over the
/// parameters of def, when the bound fixes associated types (pinned): the class of the bound,
/// {class}.{tags}, generated or written by hand. None for a bound that def takes as its plain
/// class, as a .Pinned class (a bridge gives that from the plain class, guard.rs BRIDGES) or as
/// a structure that def builds itself.
pub fn pin_class<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    tr: ty::TraitRef<'tcx>,
    span: rustc_span::Span,
) -> Res<Option<String>> {
    let outer = cx.enter(def);
    let found = pinned(cx, &[tr], span);
    *cx.env.borrow_mut() = outer;
    let class = cx.trait_name(tr.def_id)?;
    Ok(found?
        .into_iter()
        .find(|(t, _, binder)| *t == tr && *binder)
        .and_then(|(_, text, _)| {
            let head = text.split_whitespace().next()?.to_string();
            (head != class && !head.ends_with(".Pinned")).then_some(head)
        }))
}

/// True when the generated def takes its bound tr: IntoIterator as the class of the bound
/// IntoIterator.Pinned I T: its where clauses fix the item type of tr's self type, which its
/// crate writes as that class (pinned). A use binds that class by name (Emit::iterate_pinned,
/// Emit::iterate_reference).
pub fn takes_pinned<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId, tr: ty::TraitRef<'tcx>) -> bool {
    let tcx = cx.tcx;
    if !tcx.is_diagnostic_item(rustc_span::sym::IntoIterator, tr.def_id) {
        return false;
    }
    use ty::CallerBoundsIterator as _;
    let root = tcx.typeck_root_def_id(def);
    tcx.param_env(root).caller_bounds().non_trait_clauses().iter().filter_map(|c| c.as_projection_clause()).any(|p| {
        let p = p.skip_binder();
        matches!(p.projection_term.kind, ty::AliasTermKind::ProjectionTy { def_id } if tcx.parent(def_id) == tr.def_id && tcx.item_name(def_id).as_str() == "Item")
            && p.projection_term.args.type_at(0) == tr.self_ty()
    })
}

/// Implicit binders for the generic parameters of the item that owns def.
pub fn generic_binders<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    open: char,
    close: char,
) -> Res<String> {
    Ok(binder_list(cx, def, open, close, false)?
        .iter()
        .map(|b| format!(" {b}"))
        .collect())
}

/// The binders one by one. With own_only, the parameters of enclosing items are left out,
/// as for a trait method inside the class of its trait.
pub fn binder_list<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    open: char,
    close: char,
    own_only: bool,
) -> Res<Vec<String>> {
    let tcx = cx.tcx;
    let root = tcx.typeck_root_def_id(def);
    let generics = tcx.generics_of(root);
    // A parameter of this crate's item that stands for an allocator: a caller could give one
    // whose code the models skip (Cx::custom_allocator).
    if root.is_local() {
        if let Some(i) = crate::types::allocator_params(tcx, root).first() {
            let name = generics.param_at(*i as usize, tcx).name;
            return cx.err(tcx.def_span(def), format!("the parameter {name} is bounded by Allocator: Lean writes a std type over any allocator as over the global one, whose models allocate and free without running code, so the allocate and deallocate of a caller's allocator, which Rust runs, would be skipped"));
        }
    }
    let shaped = cx.shaped_params(def);
    let first = if own_only { generics.parent_count } else { 0 };
    let mut out = Vec::new();
    for i in first..generics.count() {
        let p = generics.param_at(i, tcx);
        // A parameter that is a future or a callable by its bounds is not a Lean parameter.
        if shaped.iter().any(|(index, _)| *index == p.index) {
            continue;
        }
        match p.kind {
            ty::GenericParamDefKind::Lifetime => {}
            ty::GenericParamDefKind::Type { .. } => {
                out.push(format!(
                    "{open}{} : Type{close}",
                    crate::types::param_ident(p.name.as_str(), p.index)
                ));
            }
            ty::GenericParamDefKind::Const { .. } => {
                let name = crate::names::ident(p.name.as_str());
                let owner = tcx.parent(p.def_id);
                if erased_consts(cx, owner)?.contains(&name) {
                    continue;
                }
                let ty = tcx
                    .type_of(p.def_id)
                    .instantiate_identity()
                    .skip_normalization();
                out.push(format!(
                    "{open}{name} : {}{close}",
                    cx.ty_in(ty, tcx.def_span(def))?
                ));
            }
        }
    }
    Ok(out)
}

/// The const parameters of a trait impl that its Lean instance head does not name. An array
/// is an Array in Lean, without its length, so in impl<const N: usize> From<[u8; N]> for T
/// the head is From T (Array U8) and no use of the instance could give N. Such a parameter
/// is no binder of the instance or of its methods, and assemble.rs checks that no method
/// names it. Empty for any other item.
pub fn erased_consts<'tcx>(cx: &Cx<'_, 'tcx>, owner: DefId) -> Res<Vec<String>> {
    let tcx = cx.tcx;
    if !matches!(
        tcx.def_kind(owner),
        rustc_hir::def::DefKind::Impl { of_trait: true }
    ) {
        return Ok(Vec::new());
    }
    let generics = tcx.generics_of(owner);
    let consts: Vec<String> = generics
        .own_params
        .iter()
        .filter(|p| matches!(p.kind, ty::GenericParamDefKind::Const { .. }))
        .map(|p| crate::names::ident(p.name.as_str()))
        .collect();
    if consts.is_empty() {
        return Ok(consts);
    }
    let tr = tcx
        .impl_trait_ref(owner)
        .instantiate_identity()
        .skip_normalization();
    let head = crate::assemble::instance_binder(cx, tr, tcx.def_span(owner))?;
    Ok(consts
        .into_iter()
        .filter(|n| !names_word(&head, n))
        .collect())
}

/// True when the Lean text contains the identifier as a whole word.
pub fn names_word(text: &str, word: &str) -> bool {
    let part = |c: char| {
        c.is_alphanumeric() || c == '_' || c == '.' || c == '\'' || c == '\u{ab}' || c == '\u{bb}'
    };
    text.match_indices(word).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + word.len()..].chars().next();
        !before.is_some_and(part) && !after.is_some_and(part)
    })
}

pub fn emit_fn<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>, shape: &Shape) -> Res<FnOut<'tcx>> {
    let tcx = cx.tcx;
    let def = body.def_id;
    let names = local_names(cx, body);
    cx.proj_reqs.borrow_mut().clear();
    let mut params = String::new();
    // The captures of a closure or coroutine come first. A coroutine has no other
    // parameter: its resume argument only serves the await plumbing.
    let coroutine = body.resume.is_some();
    let mut held = 0;
    for c in &body.caps {
        let info = &body.locals[c.as_usize()];
        // A reference to a callable parameter is the function value, which a closure may hold,
        // unless it is the callable with state of the closure's variant 'lend.
        let lend = body.lend_param == Some(*c);
        let callable = mut_pointee(info.ty)
            .is_some_and(|p| crate::captures::callable_param(tcx, def, p))
            && !lend;
        // One mutable capture is the state of the closure (fnstate.rs): the body takes its
        // referent and returns the new value after the result.
        if mut_pointee(info.ty).is_some() && !coroutine && !callable {
            held += 1;
            if held > 1 {
                return cx.err(
                    body.span,
                    "a closure captures more than one mutable reference",
                );
            }
        }
        let ty = match (&info.lean_ty, lend) {
            (Some(t), true) => t.clone(),
            _ => cx.ty(info.ty, body.span)?,
        };
        params.push_str(&format!(" ({} : {})", names[c.as_usize()], ty));
    }
    let first = if body.env.is_some() { 2 } else { 1 };
    let last = if coroutine { 1 } else { body.arg_count };
    if body.env.is_some() && !coroutine && body.arg_count == 1 {
        // A closure without arguments is called with the unit value.
        params.push_str(" (_ : Unit)");
    }
    // The callable of a variant 'lend has the type of its state (fnstate.rs).
    let param_ty = |l: usize| -> Res<String> {
        match (&body.locals[l].lean_ty, body.lend_param) {
            (Some(t), Some(p)) if p.as_usize() == l => Ok(t.clone()),
            // A callable that takes lent over its &mut arguments (fnstate.rs arg_lent).
            (Some(t), _)
                if body
                    .arg_lent
                    .contains(&rustc_middle::mir::Local::from_usize(l)) =>
            {
                Ok(t.clone())
            }
            _ => cx.ty(body.locals[l].ty, body.span),
        }
    };
    for i in first..=last {
        // The task context of a poll is no Lean parameter (poll.rs).
        if crate::poll::is_context(tcx, body.locals[i].ty) {
            continue;
        }
        params.push_str(&format!(" ({} : {})", names[i], param_ty(i)?));
    }
    for (_, k) in &body.kept_caps {
        params.push_str(&format!(" ({} : Usize)", names[k.as_usize()]));
    }
    // The drops of the body that lends this future values by &mut, one function of those
    // values per destructor (drops_gen.rs lent_param). Its default runs nothing.
    if let Some(lent) = &body.lent {
        if names.iter().any(|n| n == "lent") {
            return cx.err(body.span, "a local is named lent, the name of the parameter that takes the drops of the lender");
        }
        params.push_str(&format!(" (lent : {} := [])", lent.ty));
    }
    // A result written impl Future whose hidden type is a data type: callers see a future of
    // the output (types.rs), so the body returns the await of the value (poll.rs).
    let hidden_future = crate::poll::returned_future(cx, def, body.locals[0].ty);
    // A generated poll returns Core's PollOut: it hands back its state at a panic (poll.rs).
    let hands_back = crate::poll::hands_back(tcx, def) && body.env.is_none();
    let polled = match body.locals[0].ty.kind() {
        ty::Adt(_, args) if hands_back => Some(args.type_at(0)),
        _ => None,
    };
    let mut ret = vec![match (&body.locals[0].lean_ty, hidden_future, polled) {
        (Some(t), _, _) => t.clone(),
        (None, Some(out), _) => format!("(Future {})", cx.ty_in(out, body.span)?),
        (None, None, Some(out)) => format!("(Commonware.PollOut {})", cx.ty_in(out, body.span)?),
        (None, None, None) => cx.ty(body.locals[0].ty, body.span)?,
    }];
    if let Some(lend) = &body.ret_lend {
        ret.push(lend.fn_ty.clone());
    }
    for l in crate::captures::returned_muts(tcx, body) {
        ret.push(param_ty(l.as_usize())?);
    }
    let ret = if ret.len() == 1 {
        ret.remove(0)
    } else {
        format!("({})", ret.join(" \u{d7} "))
    };
    let mut em = Emit {
        cx,
        body,
        shape,
        names,
        lines: Vec::new(),
        fresh: 0,
        deps: Vec::new(),
        reqs: Vec::new(),
        impl_deps: Vec::new(),
        extra: (Vec::new(), false, false),
        name_synthetic: None,
        ret_ty: ret.clone(),
        tenv: ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(def)),
        pinned: false,
        binds: Vec::new(),
        depth_base: 0,
        pin_bound: Some(false),
        binder_goals: Vec::new(),
        lent_arg: None,
        call_lent: None,
        size_lets: Vec::new(),
        in_head: false,
        unwind: None,
        ret_wrap: None,
        plan: None,
        hand: None,
        ctx_now: Vec::new(),
        check: None,
    };
    if polled.is_some() {
        em.ret_wrap = Some("Commonware.PollOut.ofPoll".to_string());
        em.plan = Some(crate::poll::hand_back_plan(cx, body)?);
    }
    if hidden_future.is_some() {
        let hidden = body.locals[0].ty;
        crate::exact::data_future_poll(cx, em.tenv, hidden, body.span)?;
        let poll = em.poll_term(hidden, body.span)?;
        cx.external(
            "core.mem.drop_glue",
            "helper: the destructor of a value whose drop is not modelled".into(),
        );
        let drop = em.drop_head("core.mem.drop_glue", hidden, body.span)?;
        em.ret_wrap = Some(format!("Commonware.Future.ofPoll {drop} {poll}"));
    }
    // The scope of the first poll: a drop of the unpolled future drops what it captured, one
    // stack entry per capture (drops_gen.rs).
    if let Some(entry) = &body.entry_drops {
        let entry: Vec<_> = entry.iter().map(|p| (None, *p)).collect();
        let parts = em.owed_parts(&entry, 1, body.span)?;
        em.line(1, format!("M.onDrops [{}] (pure ())", parts.join(", ")));
    }
    if shape.is_header[0] {
        em.jump(0, 1, &[])?;
    } else {
        em.block(0, 1, &[])?;
    }
    // A letI binds only the head of a call. An instance that no call took has no term to bind.
    if let Some(b) = em.binds.first() {
        return cx.err(b.span, format!("the goal {} needs an instance outside the head of a call, where no letI can bind it", b.goal));
    }
    // Associated types named anywhere in the definition come first: later binders use them.
    let projected: Vec<ty::TraitRef<'tcx>> = cx.proj_reqs.borrow_mut().drain(..).collect();
    let mut reqs = Vec::new();
    // An associated type of a type parameter takes the binder of its trait. One of a known type
    // is written as the type rustc normalizes it to (types.rs), so no instance is asked for it.
    let mut impl_deps = em.impl_deps;
    for tr in projected {
        let found = cx.need_all(tr, em.tenv, body.span)?;
        if let Some((goal, _)) = found.silent.first() {
            return cx.err(body.span, format!("the destructor {goal} behind an associated type runs no code in Rust, and the destructor of what it holds in Lean would"));
        }
        reqs.extend(found.binders);
        impl_deps.extend(found.impls);
    }
    // A method of an impl of a hand class whose header takes the instances of the trait's
    // supertraits follows the impls rustc chose for them, whose instances the head of its own
    // instance names (assemble.rs dependent_head). The trait is looked up by its name without
    // recording it (Cx::lean_name): a method is also emitted where its instance is not, and
    // visibility.txt lists the recorded traits as classes the generated files declare.
    if let Some(imp) = cx.tcx.trait_impl_of_assoc(body.def_id) {
        let tr = cx
            .tcx
            .impl_trait_ref(imp)
            .instantiate_identity()
            .skip_normalization();
        let class = crate::names::lean_path(&crate::names::path(cx.tcx, tr.def_id)?);
        if cx.dependent_classes.contains(&class) {
            for sup in cx.supertraits(tr) {
                impl_deps.extend(cx.need_all(sup, em.tenv, body.span)?.impls);
            }
        }
    }
    reqs.extend(em.reqs);
    let pins = pinned(cx, &reqs, body.span)?;
    let mut carried = Vec::new();
    for tr in &reqs {
        for (pin, text, _) in pins.iter().filter(|p| p.2) {
            match on_open_type(cx, *pin, *tr) {
                Some(true) => carried.push(*tr),
                Some(false) => return cx.err(body.span, format!("the bound {}: {} is on an open associated type of the bound {text}, whose class carries only the bounds the trait declares on that type and its destructor", tr.self_ty(), cx.tcx.def_path_str(tr.def_id))),
                None => {}
            }
        }
    }
    reqs.retain(|tr| !carried.contains(tr) && !pins.iter().any(|(pinned, _, _)| pinned == tr));
    Ok(FnOut {
        def,
        name: cx.lean_name(def)?,
        generics: match body.lend_param {
            Some(_) => format!(
                " {{{} : Type}}{}",
                crate::fnstate::STATE,
                generic_binders(cx, def, '{', '}')?
            ),
            None => generic_binders(cx, def, '{', '}')?,
        },
        params,
        ret,
        lines: em.lines,
        deps: em.deps,
        reqs,
        impl_deps,
        pins: pins.iter().filter(|p| !p.2).map(|p| p.1.clone()).collect(),
        pin_binders: pins.iter().filter(|p| p.2).map(|p| p.1.clone()).collect(),
        pin_reqs: pins.iter().filter(|p| p.2).map(|p| p.0).collect(),
        sizes: Vec::new(),
        cells: Vec::new(),
    })
}
