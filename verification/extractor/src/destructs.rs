//! The destructor of a type by name, decided by rustc's type and never by Lean's search.
//!
//! A drop in generated code runs core.mem.drop_glue with the instance of core.marker.Destruct
//! at the dropped type, bound by letI around the head (overlap.rs HeadGroup). The instance
//! follows rustc's type, part by part, deeper parts bound outside:
//!
//! ```text
//!  Rust type                     Lean destructor
//!  T, <T as Tr>::A (unknown)     the binder of the definition
//!  no drop glue, holding a       core.marker.Destruct.none (Lean writes a reference as its
//!  reference or code             referent, whose destructor would run)
//!  &T                            core.marker.Destruct.none
//!  Box<T>, Pin<T>, an Arc that   the destructor of T: Lean writes the wrapper as T
//!  does not count
//!  a generated data type D       D.instDestruct, with the destructors of its binders
//!  an external type without a    D.instDestruct, generated with the stub of D
//!  model, a trait object
//!  a hand-modelled type          the named hand instance whose head meets it, with the
//!                                destructors its binders ask for
//!  (A, B, ..)                    the hand instance of Prod at each tail
//! ```

use crate::{
    cx::Cx,
    emit::Emit,
    ir::Res,
    overlap::{Bind, Bound},
};
use rustc_middle::ty::{self, Ty};
use rustc_span::Span;

const CLASS: &str = "core.marker.Destruct";

/// The name of the destructor that the extractor generates for the Lean type named head.
pub fn name_for(head: &str) -> String {
    format!("{head}.instDestruct")
}

/// The opaque destructor of drops::opaque_destruct, with its name.
pub fn opaque(binders: &str, head: &str, runs: bool) -> String {
    let text = crate::drops::opaque_destruct(binders, head, runs);
    let name = name_for(head_constant(head));
    text.replacen("instance", &format!("instance {name}"), 1)
}

/// The constant at the head of a type text: Option in (Option T).
pub fn head_constant(text: &str) -> &str {
    text.trim_start_matches('(')
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_end_matches(')')
}

/// One instance a destructor needs: its depth, rustc's goal, the Lean goal and the term.
pub type Part<'tcx> = (usize, ty::TraitRef<'tcx>, String, String);

/// Where the walk stops at a binder: a type parameter, an associated type, and in the
/// destructor of a data type the types whose Drop impls it takes as binders (leaf).
pub struct Walk<'a, 'tcx> {
    pub tenv: ty::TypingEnv<'tcx>,
    pub leaf: &'a dyn Fn(Ty<'tcx>) -> bool,
    pub span: Span,
}

/// The destructor of ty: the instances it needs, deepest last, and the obligations of other
/// classes that its instances take (a binder of a data type over an associated type).
pub fn chain<'tcx>(
    cx: &Cx<'_, 'tcx>,
    walk: &Walk<'_, 'tcx>,
    ty: Ty<'tcx>,
    depth: usize,
    out: &mut Vec<Part<'tcx>>,
    others: &mut Vec<(ty::TraitRef<'tcx>, usize)>,
) -> Res<()> {
    let tcx = cx.tcx;
    let span = walk.span;
    if depth > 24 {
        return cx.err(span, format!("the destructor of {ty} is too deep"));
    }
    let ty = tcx
        .try_normalize_erasing_regions(walk.tenv, ty::Unnormalized::new_wip(ty))
        .unwrap_or(ty);
    // The impl Trait result of a generated function is its hidden type in Lean, also inside
    // another type: the destructor is decided at the type Lean writes, so that two routes to one
    // Lean goal decide alike.
    let ty = hidden(cx, ty)?;
    let Some(destruct) = tcx.lang_items().destruct_trait() else {
        return cx.err(span, "the Destruct trait is missing");
    };
    let tr = reveal(cx, ty::TraitRef::new(tcx, destruct, [ty]));
    let ty = tr.self_ty();
    // A future that is no type parameter (an async block, the impl Future result of a function)
    // is a computation in Lean, whose hand destructor (dropping it cancels it) names it below.
    let computation = cx.future_output(ty).is_some() && !matches!(ty.kind(), ty::Param(_));
    if (matches!(ty.kind(), ty::Param(_) | ty::Alias(..)) && !named_leaf(cx, ty)? && !computation)
        || (walk.leaf)(ty)
    {
        return Ok(());
    }
    // A type Lean has no type for (a mutable reference inside a value) has no destructor any
    // Lean code can ask for.
    let Ok(goal) = crate::assemble::instance_binder(cx, tr, span) else {
        return Ok(());
    };
    // A part Lean infers from a body (a closure inside an opaque type) cannot be named: Lean's
    // search decides that destructor.
    if crate::overlap::has_hole(&goal) {
        crate::stats::inst(cx, "hole", tr);
        return Ok(());
    }
    let push = |inst: String, out: &mut Vec<Part<'tcx>>| out.push((depth, tr, goal.clone(), inst));
    // A reference drops nothing. A type without drop glue drops nothing either, and is bound
    // so where its Lean type holds a part whose destructor would run code.
    if ty.is_ref() {
        push("core.marker.Destruct.none".into(), out);
        return Ok(());
    }
    if !ty.needs_drop(tcx, walk.tenv) {
        let mut held = crate::stats::erased(cx, tr).is_some();
        for part in ty.walk().filter_map(|a| a.as_type()).filter(|t| *t != ty) {
            held = held || crate::drops::runs_code(cx, walk.tenv, part, 0)?;
        }
        if held {
            push("core.marker.Destruct.none".into(), out);
            return Ok(());
        }
    }
    // Lean writes these wrappers as their content: the goal is the content's.
    if let Some(content) = crate::types::wrapper_content(tcx, ty) {
        let counted =
            crate::types::is_shared_pointer(tcx, ty) && crate::arcs::counted(cx, ty)?.is_some();
        if !counted {
            return chain(cx, walk, content, depth, out, others);
        }
    }
    match ty.kind() {
        ty::Tuple(parts) if !parts.is_empty() => {
            // (A, B, C) is A x (B x C): each part, then the instance of Prod at each tail.
            for p in parts.iter() {
                chain(cx, walk, p, depth + 1 + parts.len(), out, others)?;
            }
            let texts: Vec<String> = parts
                .iter()
                .map(|p| cx.ty_in(p, span))
                .collect::<Res<_>>()?;
            let Some((prod, _)) = hand(cx, &format!("{CLASS} ({} \u{d7} {})", texts[0], texts[0]))
            else {
                return cx.err(
                    span,
                    "no named hand instance of core.marker.Destruct for a pair",
                );
            };
            for k in (0..parts.len().saturating_sub(1)).rev() {
                let tail = texts[k..].join(" \u{d7} ");
                out.push((depth + k, tr, format!("{CLASS} ({tail})"), prod.clone()));
            }
            return Ok(());
        }
        ty::Adt(adt, args) => {
            let generated = (adt.did().is_local()
                && cx.class(adt.did())? == crate::cx::Class::Extract)
                || cx.is_imported_type(adt.did())?;
            if generated {
                // The destructor of a local type with a Drop impl is wired to the instance of
                // that impl, which exists only when the impl is extracted (a root).
                if adt.did().is_local() {
                    if let Some(imp) = crate::emit_types::wired_impl(cx, adt.did())? {
                        if !cx.impls.borrow().contains(&imp) {
                            return cx.err(span, format!("the destructor of {ty} runs its Drop impl, which is not extracted: extract that Drop impl (a root such as {}::Drop)", tcx.def_path_str(adt.did())));
                        }
                    }
                }
                if let Some(reqs) = generated_reqs(cx, adt.did())? {
                    let name = name_for(&cx.lean_name(adt.did())?);
                    push(name, out);
                    // The Cell instances its destructor takes, which Lean's search gives here.
                    crate::cells::destructor(cx, adt.did(), *args, ty, span)?;
                    for r in reqs {
                        let r = ty::EarlyBinder::bind(tcx, r)
                            .instantiate(tcx, *args)
                            .skip_normalization();
                        if cx.is_destruct(r.def_id) {
                            chain(cx, walk, r.self_ty(), depth + 1, out, others)?;
                        } else {
                            others.push((r, depth + 1));
                        }
                    }
                    return Ok(());
                }
            }
        }
        _ => {}
    }
    // The hidden result type of a declared function: the destructor its declaration gives it
    // (stubgen.rs hidden_instances).
    if let ty::Alias(
        _,
        ty::AliasTy {
            kind: ty::AliasTyKind::Opaque { def_id },
            ..
        },
    ) = ty.kind()
    {
        if let Some(hidden) = cx.declared_hidden(*def_id)? {
            push(name_for(head_constant(&hidden)), out);
            return Ok(());
        }
    }
    // A hand model of the type, else the destructor generated with its stub.
    let text = cx.ty_in(ty, span)?;
    if let Some((name, binders)) = hand(cx, &goal) {
        push(name, out);
        let parts: Vec<Ty<'tcx>> = ty
            .walk()
            .filter_map(|a| a.as_type())
            .filter(|t| *t != ty)
            .collect();
        for b in binders {
            let b = b
                .strip_prefix('(')
                .and_then(|x| x.strip_suffix(')'))
                .unwrap_or(&b);
            let Some(inner) = b.strip_prefix(CLASS).map(str::trim) else {
                // A class that stands for no Rust trait (Commonware.RawBytes.OwnerDrops) is
                // outside the rule: Lean's search fills it.
                if !crate::guard::rust_class(head_constant(b)) {
                    continue;
                }
                return cx.err(span, format!("the hand destructor of {text} takes the instance {b}: only destructors are bound for it"));
            };
            let mut found = false;
            for p in &parts {
                // A part Lean has no type for (a mutable reference inside a value) is none.
                let Ok(text) = cx.ty_in(*p, span) else {
                    continue;
                };
                if crate::overlap::same_type(cx, &text, inner) {
                    chain(cx, walk, *p, depth + 1, out, others)?;
                    found = true;
                }
            }
            if !found {
                return cx.err(span, format!("the hand destructor of {text} takes the instance {b}, and no part of {ty} is that type"));
            }
        }
        return Ok(());
    }
    match ty.kind() {
        ty::Adt(..) | ty::Dynamic(..) | ty::Foreign(..) => {
            push(name_for(head_constant(&text)), out);
            Ok(())
        }
        // A callable type parameter whose callers give only callables whose drop runs no code
        // is a plain function (discards.rs plain_callables): its drop runs nothing.
        ty::Param(p)
            if cx.fn_param(ty).is_some() && crate::discards::plain_callable(cx, p.index) =>
        {
            push("core.marker.Destruct.none".into(), out);
            Ok(())
        }
        // A fn pointer is the code of the function it points to, which drops nothing (fnptr.rs).
        ty::FnPtr(..) => {
            push("core.marker.Destruct.none".into(), out);
            Ok(())
        }
        // A callable that drops with code is a callable without state, whose hand destructor
        // runs the drop it carries (fnstate.rs callable_ty). Any other one drops without code.
        ty::Closure(..) | ty::FnDef(..) => cx.err(
            span,
            format!("a drop of the callable {ty}, whose Lean value {text} carries no destructor"),
        ),
        _ => cx.err(
            span,
            format!("no destructor has a name for {ty}, which Lean writes as {text}"),
        ),
    }
}

/// ty, or the hidden type of ty when ty is the impl Trait result of a generated function that is
/// no future: Lean writes that result as its hidden type, whose parts have destructors by name.
pub fn hidden<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> Res<Ty<'tcx>> {
    if cx.future_output(ty).is_some() {
        return Ok(ty);
    }
    Ok(crate::drops::hidden_type(cx, ty)?.unwrap_or(ty))
}

/// tr with each impl Trait result of a generated function that is no future replaced by its
/// hidden type (hidden): the type Lean writes, where rustc's codegen selects the impl.
pub fn reveal<'tcx>(cx: &Cx<'_, 'tcx>, tr: ty::TraitRef<'tcx>) -> ty::TraitRef<'tcx> {
    use rustc_middle::ty::TypeFoldable;
    let mut folder = ty::BottomUpFolder {
        tcx: cx.tcx,
        ty_op: |t| hidden(cx, t).unwrap_or(t),
        lt_op: |r| r,
        ct_op: |c| c,
    };
    tr.fold_with(&mut folder)
}

/// reveal, then rustc's normalization in tenv and reveal again while tr names the hidden
/// result type of a trait method (stubgen.rs rpitit_field). The hidden type of a forwarding
/// impl names the hidden result of the inner call, which normalizes to the inner impl's hidden
/// type, which reveal opens in turn.
///
/// ```text
///  <Wrap<Wrap<Base>> as Src>::items::{hidden}   normalize, reveal ->
///  <Wrap<Base> as Src>::items::{hidden}         normalize, reveal ->  ..  ->  Range<u64>
/// ```
pub fn reveal_all<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    tr: ty::TraitRef<'tcx>,
) -> ty::TraitRef<'tcx> {
    let tcx = cx.tcx;
    let names_hidden = |tr: ty::TraitRef<'tcx>| {
        tr.args
            .iter()
            .any(|a| a.as_type().is_some_and(|t| names_hidden_result(tcx, t)))
    };
    let mut tr = reveal(cx, tr);
    while names_hidden(tr) {
        let Ok(normal) = tcx.try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(tr))
        else {
            return tr;
        };
        let next = reveal(cx, normal);
        if next == tr {
            return tr;
        }
        tr = next;
    }
    tr
}

/// ty with the hidden result types of trait methods that it names opened as reveal_all opens
/// them, at the Destruct of ty. A type that names none is ty itself.
pub fn open_hidden_results<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    ty: Ty<'tcx>,
) -> Ty<'tcx> {
    match cx.tcx.lang_items().drop_trait() {
        Some(drop) if names_hidden_result(cx.tcx, ty) => {
            reveal_all(cx, tenv, ty::TraitRef::new(cx.tcx, drop, [ty])).self_ty()
        }
        _ => ty,
    }
}

/// True when ty names the hidden result type of a trait method (rustc's associated type of the
/// trait for a result declared with impl Trait).
fn names_hidden_result<'tcx>(tcx: ty::TyCtxt<'tcx>, ty: Ty<'tcx>) -> bool {
    ty.walk().any(|a| {
        matches!(a.as_type().map(|t| t.kind()), Some(ty::Alias(_, ty::AliasTy { kind: ty::AliasTyKind::Projection { def_id }, .. })) if tcx.is_impl_trait_in_trait(*def_id))
    })
}

/// True for a type parameter or alias whose destructor is no binder of a definition: a
/// parameter that is a future or a callable by its bounds, which Lean writes as a future or a
/// function with the hand destructor of those, and the hidden result type of a declared
/// function, whose declaration gives its destructor.
pub fn named_leaf<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> Res<bool> {
    match ty.kind() {
        ty::Param(_) => Ok(cx.future_output(ty).is_some() || cx.fn_param(ty).is_some()),
        ty::Alias(
            _,
            ty::AliasTy {
                kind: ty::AliasTyKind::Opaque { def_id },
                ..
            },
        ) => Ok(cx.future_output(ty).is_none() && cx.declared_hidden(*def_id)?.is_some()),
        _ => Ok(false),
    }
}

/// The named hand instance of default priority whose head meets the goal, and its binders
/// there. None when there is none, and an error is left to the caller when several meet.
fn hand(cx: &Cx<'_, '_>, goal: &str) -> Option<(String, Vec<String>)> {
    let mut found = crate::overlap::hand_matches(cx, goal);
    (found.len() == 1).then(|| found.remove(0))
}

/// The named hand instance of a class whose head meets goal, with the goal: for a binder that
/// a model of another class takes (IntoIterator.Ref for IntoIterator.ofRef).
pub fn hand_instance(cx: &Cx<'_, '_>, goal: &str, _prefix: &str) -> Option<(String, String)> {
    hand(cx, goal).map(|(name, _)| (name, goal.to_string()))
}

/// The binders of the destructor generated for a data type of this crate or an imported one,
/// over the type's own parameters. None when no destructor is generated for it.
fn generated_reqs<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: rustc_hir::def_id::DefId,
) -> Res<Option<Vec<ty::TraitRef<'tcx>>>> {
    if def.is_local() {
        return crate::emit_types::destructor_reqs(cx, def);
    }
    let name = cx.lean_name(def)?;
    let Some(texts) = cx.imported_drop_reqs.get(&name) else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for t in texts {
        if t == crate::xreqs::UNKNOWN {
            return cx.err(
                cx.tcx.def_span(def),
                format!("the crate of {name} could not write the binders of its destructor"),
            );
        }
        out.push(
            crate::xreqs::decode(cx.tcx, t)
                .map_err(|e| format!("destructor binders of {name}: {e}"))?,
        );
    }
    Ok(Some(out))
}

/// Binds the destructors that the named hand instance name takes as binders where a use binds
/// it for goal: each binder [core.marker.Destruct X], X a type that goal holds, one level deeper
/// by its Rust type. Its binders of Rust traits are the impl's where clauses, which rustc
/// resolves below it (cx.rs need_impl).
pub fn hand_binders<'tcx>(
    em: &mut Emit<'_, '_, 'tcx>,
    name: &str,
    goal: ty::TraitRef<'tcx>,
    depth: usize,
    span: Span,
) -> Res<()> {
    let cx = em.cx;
    // The parts as Lean writes them: an impl Trait result of a generated function is its hidden
    // type, as chain decides it.
    let goal = crate::overlap::revealed(cx, goal);
    let text = crate::assemble::instance_binder(cx, goal, span)?;
    let Some((_, binders)) = crate::overlap::matches_at(cx, &text, true)
        .into_iter()
        .find(|(n, _)| n == name)
    else {
        return Ok(());
    };
    let parts: Vec<Ty<'tcx>> = goal
        .args
        .iter()
        .filter_map(|a| a.as_type())
        .flat_map(|t| t.walk().filter_map(|a| a.as_type()).collect::<Vec<_>>())
        .collect();
    for b in binders {
        let b = b
            .strip_prefix('(')
            .and_then(|x| x.strip_suffix(')'))
            .unwrap_or(&b);
        let Some(inner) = b.strip_prefix(CLASS).map(str::trim) else {
            continue;
        };
        let found = parts.iter().copied().find(|p| {
            cx.ty_in(*p, span)
                .is_ok_and(|t| crate::overlap::same_type(cx, &t, inner))
        });
        match found {
            // A type parameter or an associated type: only a binder of the definition supplies
            // its destructor, which the definition asks for as for a model's drop.
            Some(p) if matches!(p.kind(), ty::Param(_) | ty::Alias(..)) => em.model_destructor(p, span)?,
            Some(p) => bind(em, p, depth + 1, span)?,
            None => return cx.err(span, format!("the hand instance {name} takes the instance {b}, and no part of {goal} is that type")),
        }
    }
    Ok(())
}

/// Binds the destructor of ty at the head of the next call of a body, at the given depth.
pub fn bind<'tcx>(em: &mut Emit<'_, '_, 'tcx>, ty: Ty<'tcx>, depth: usize, span: Span) -> Res<()> {
    let mut out = Vec::new();
    let mut others = Vec::new();
    let walk = Walk {
        tenv: em.tenv,
        leaf: &|_| false,
        span,
    };
    chain(em.cx, &walk, ty, depth, &mut out, &mut others)?;
    for (d, goal, text, inst) in out {
        crate::stats::inst(em.cx, "destructor", goal);
        em.binds.push(Bind {
            goal,
            text: Some(text),
            inst: Bound::Text(inst),
            depth: d,
            span,
        });
    }
    for (tr, d) in others {
        let base = std::mem::replace(&mut em.depth_base, d);
        let done = em.obligation(tr, span);
        em.depth_base = base;
        done?;
    }
    Ok(())
}

/// Binds the destructor of the output of the future fut at the Lean goal of a hand model's
/// binder [core.marker.Destruct (Commonware.Std.Awaitable.Output F)]: the destructor of the type
/// rustc normalizes <fut as Future>::Output to, by that type. Lean checks that the output of
/// the awaitable F is that type when it elaborates the letI.
///
/// ```text
///  F = Shared<Pin<Box<dyn Future<Output = Result<(), Error>>>>>
///  letI : Destruct (Awaitable.Output (Shared (Future (Result Unit Error)))) := instDestructResult
/// ```
pub fn output<'tcx>(
    em: &mut Emit<'_, '_, 'tcx>,
    fut: Ty<'tcx>,
    depth: usize,
    span: Span,
) -> Res<()> {
    let cx = em.cx;
    let tcx = cx.tcx;
    let Some(future) = tcx.lang_items().future_trait() else {
        return cx.err(span, "the Future trait is missing");
    };
    let Some(item) = crate::overlap::assoc_of(tcx, future, "Output") else {
        return cx.err(span, "the Future trait has no associated type Output");
    };
    let out = Ty::new_projection(tcx, ty::IsRigid::No, item, [fut]);
    let Ok(out) = tcx.try_normalize_erasing_regions(em.tenv, ty::Unnormalized::new_wip(out)) else {
        return cx.err(
            span,
            format!("the output of the future {fut} does not normalize"),
        );
    };
    let t = cx.ty_in(fut, span)?;
    let t = if t.contains(' ') && !t.starts_with('(') {
        format!("({t})")
    } else {
        t
    };
    let goal = format!("{CLASS} (Commonware.Std.Awaitable.Output {t})");
    let mut parts = Vec::new();
    let mut others = Vec::new();
    let walk = Walk {
        tenv: em.tenv,
        leaf: &|_| false,
        span,
    };
    chain(cx, &walk, out, depth, &mut parts, &mut others)?;
    let Some(top) = parts.iter().rposition(|p| p.0 == depth) else {
        return cx.err(span, format!("the destructor of {out}, the output of {fut}, is a binder of the definition: no letI can give it at {goal}"));
    };
    parts[top].2 = goal;
    for (d, g, text, inst) in parts {
        crate::stats::inst(cx, "destructor", g);
        em.binds.push(Bind {
            goal: g,
            text: Some(text),
            inst: Bound::Text(inst),
            depth: d,
            span,
        });
    }
    for (tr, d) in others {
        let base = std::mem::replace(&mut em.depth_base, d);
        let done = em.obligation(tr, span);
        em.depth_base = base;
        done?;
    }
    Ok(())
}

/// core.mem.drop_glue with the destructor of ty bound around it, outside a body: in the
/// destructor of a data type, where leaf says which types its binders give.
pub fn drop_head<'tcx>(cx: &Cx<'_, 'tcx>, walk: &Walk<'_, 'tcx>, ty: Ty<'tcx>) -> Res<String> {
    let (lets, n) = lets(cx, walk, ty)?;
    Ok(format!("{lets}core.mem.drop_glue{}", ")".repeat(n)))
}

/// The destructor of ty as a term, outside a body: the instances it takes bound around it.
pub fn term<'tcx>(cx: &Cx<'_, 'tcx>, walk: &Walk<'_, 'tcx>, ty: Ty<'tcx>) -> Res<String> {
    let mut out = Vec::new();
    let mut others = Vec::new();
    chain(cx, walk, ty, 0, &mut out, &mut others)?;
    let Some(top) = out.iter().position(|p| p.0 == 0) else {
        return cx.err(walk.span, format!("the destructor of {ty} is a binder"));
    };
    let (_, _, goal, inst) = out.remove(top);
    let (lets, n) = lets_of(cx, walk, ty, out, others)?;
    Ok(format!("{lets}({inst} : {goal}){}", ")".repeat(n)))
}

/// The letI of the destructor of ty, outermost first, and how many parentheses they open.
fn lets<'tcx>(cx: &Cx<'_, 'tcx>, walk: &Walk<'_, 'tcx>, ty: Ty<'tcx>) -> Res<(String, usize)> {
    let mut out = Vec::new();
    let mut others = Vec::new();
    chain(cx, walk, ty, 0, &mut out, &mut others)?;
    lets_of(cx, walk, ty, out, others)
}

fn lets_of<'tcx>(
    cx: &Cx<'_, 'tcx>,
    walk: &Walk<'_, 'tcx>,
    ty: Ty<'tcx>,
    mut out: Vec<Part<'tcx>>,
    others: Vec<(ty::TraitRef<'tcx>, usize)>,
) -> Res<(String, usize)> {
    // An instance over the type parameters is a binder of the destructor being written. Any
    // other one only a body can bind.
    use rustc_middle::ty::TypeVisitableExt;
    if let Some((tr, _)) = others.iter().find(|(tr, _)| !tr.has_param()) {
        return cx.err(
            walk.span,
            format!("the destructor of {ty} takes the instance {tr}, which only a body can bind"),
        );
    }
    out.sort_by(|a, b| b.0.cmp(&a.0));
    let mut kept: Vec<(String, String)> = Vec::new();
    for (_, _, text, inst) in out {
        if let Some((_, i)) = kept.iter().find(|(t, _)| *t == text) {
            if *i != inst {
                return cx.err(
                    walk.span,
                    format!("the destructor of {ty} needs {i} and {inst} at {text}"),
                );
            }
            continue;
        }
        kept.push((text, inst));
    }
    let n = kept.len();
    Ok((
        kept.iter()
            .map(|(t, i)| format!("(letI : {t} := {i}; "))
            .collect(),
        n,
    ))
}

/// The name of the instance generated with the class of the Future trait for the Lean type of
/// futures (stubgen.rs). It lies outside the class's namespace, where Future names the class.
pub const LEAN_FUTURE: &str = "instFutureFuture";

/// The instance generated for a type that Lean writes as a Lean future, at a goal of the
/// Future trait there (stubgen.rs).
pub fn lean_future<'tcx>(cx: &Cx<'_, 'tcx>, goal: ty::TraitRef<'tcx>) -> Option<String> {
    let future = cx.tcx.lang_items().future_trait()?;
    if goal.def_id != future || cx.future_output(goal.self_ty()).is_none() {
        return None;
    }
    let class = cx.lean_name(future).ok()?;
    // A hand model of the class has its own instance. Otherwise this crate or an imported one
    // generates the class with the instance (stubgen.rs).
    match hand(cx, &format!("{class} (Future _)")) {
        Some((name, _)) => Some(name),
        None => Some(LEAN_FUTURE.to_string()),
    }
}
