//! Local data types as Lean structures and inductives (DESIGN.md section 4.3).

use crate::{cx::Cx, emit_fn::generic_binders, ir::Res, names::ident};
use rustc_hir::def_id::DefId;
use rustc_middle::ty;

pub struct TypeOut {
    pub def: DefId,
    pub text: String,
    /// Extracted types named by the fields. They must be defined first.
    pub deps: Vec<DefId>,
}

/// True when the Lean type derives DecidableEq, Repr and Inhabited: the Rust type derives
/// PartialEq and Eq, has no parameter and at least one value, and every field is plain
/// data (integers, bool, arrays and tuples of them, and local types of the same kind).
/// Equality in Lean is then the equality that the derived Rust impls compute.
pub(crate) fn plain_eq<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId, depth: usize) -> bool {
    let tcx = cx.tcx;
    let adt = tcx.adt_def(def);
    if depth > 8
        || !def.is_local()
        || adt.is_union()
        || tcx.generics_of(def).count() != 0
        || adt.variants().is_empty()
    {
        return false;
    }
    if !matches!(cx.class(def), Ok(crate::cx::Class::Extract)) {
        return false;
    }
    let self_ty = tcx.type_of(def).instantiate_identity().skip_normalization();
    let derived = |tr: Option<DefId>| {
        tr.is_some_and(|t| {
            tcx.non_blanket_impls_for_ty(t, self_ty)
                .any(|i| tcx.is_automatically_derived(i))
        })
    };
    if !derived(tcx.lang_items().eq_trait())
        || !derived(tcx.get_diagnostic_item(rustc_span::sym::Eq))
    {
        return false;
    }
    fn plain<'tcx>(cx: &Cx<'_, 'tcx>, ty: ty::Ty<'tcx>, depth: usize) -> bool {
        match ty.kind() {
            ty::Bool | ty::Int(_) | ty::Uint(_) => true,
            ty::Tuple(ts) => ts.iter().all(|t| plain(cx, t, depth)),
            ty::Array(t, _) | ty::Slice(t) => plain(cx, *t, depth),
            ty::Adt(a, args) => args.is_empty() && plain_eq(cx, a.did(), depth + 1),
            _ => false,
        }
    }
    adt.all_fields().all(|f| {
        plain(
            cx,
            tcx.type_of(f.did)
                .instantiate_identity()
                .skip_normalization(),
            depth,
        )
    })
}

pub fn emit_adt<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId) -> Res<TypeOut> {
    let tcx = cx.tcx;
    let adt = tcx.adt_def(def);
    let span = tcx.def_span(def);
    let name = cx.lean_name(def)?;
    let mut binders = generic_binders(cx, def, '(', ')')?;
    if cx.class(def)? == crate::cx::Class::Extract {
        let (insts, _) = crate::assemble::binder_closure(cx, cx.adt_reqs(def)?, span)?;
        binders.extend(insts.iter().map(|b| format!(" [{b}]")));
    }
    let mut deps = Vec::new();
    let mut field = |f: &ty::FieldDef| -> Res<String> {
        let fty = tcx
            .type_of(f.did)
            .instantiate_identity()
            .skip_normalization();
        let mut walk = fty.walk();
        while let Some(arg) = walk.next() {
            // Types of other crates count too: a copied definition also needs its field
            // types declared first. A fn pointer is a code type, which names no other type
            // (fnptr.rs).
            match arg.as_type().map(|t| t.kind()) {
                Some(ty::FnPtr(..)) => walk.skip_current_subtree(),
                Some(ty::Adt(a, _)) if a.did() != def => deps.push(a.did()),
                _ => {}
            }
        }
        // A struct whose field is a mutable reference carries it out of the call that makes it,
        // as a tuple does: the field holds the referent (DESIGN.md 4.4, types.rs mut_refs).
        let carried = adt.is_struct()
            && crate::types::mut_pointee(fty)
                .is_some_and(|p| !matches!(p.kind(), ty::Slice(_) | ty::Str));
        let was = cx.carrier.get();
        cx.carrier.set(was || carried);
        let lean = cx.ty_in(fty, span);
        cx.carrier.set(was);
        Ok(format!("({} : {})", crate::fields::name(tcx, f)?, lean?))
    };
    let mut text = String::new();
    if adt.is_struct() {
        // A struct of verification/fields.toml has its fields in the order of its section.
        text.push_str(&format!("structure {name}{binders} where\n"));
        for idx in crate::fields::lean_order(tcx, def)? {
            let f = &adt.non_enum_variant().fields[idx];
            let binder = field(f)?;
            if crate::fields::renamed(tcx, f)?.is_some() {
                text.push_str(&format!(
                    "  /-- The Rust field `{}` (verification/fields.toml). -/\n",
                    f.name
                ));
            }
            // A structure field is written without the parentheses of a binder.
            text.push_str(&format!("  {}\n", &binder[1..binder.len() - 1]));
        }
    } else if adt.is_enum() {
        text.push_str(&format!("inductive {name}{binders} where\n"));
        for v in adt.variants() {
            let mut line = format!("  | {}", ident(v.name.as_str()));
            for f in &v.fields {
                line.push_str(&format!(" {}", field(f)?));
            }
            text.push_str(&line);
            text.push('\n');
        }
    } else {
        return cx.err(span, "unions are not supported");
    }
    if cx.class(def)? == crate::cx::Class::Extract && plain_eq(cx, def, 0) {
        text.push_str("  deriving DecidableEq, Repr, Inhabited\n");
    }
    // A struct of verification/fields.toml carries the tag that Core/FieldTable.lean reads. Only
    // the module that declares a structure can tag it.
    if adt.is_struct() && crate::fields::listed(tcx, def)? {
        text.push_str(&format!("\nattribute [fields_table] {name}\n"));
    }
    if cx.class(def)? == crate::cx::Class::Extract {
        text.push_str(&destructor(cx, def)?);
    }
    Ok(TypeOut { def, text, deps })
}

/// The destructor of an extracted data type as an instance of core.marker.Destruct: the
/// destructors of its fields in declaration order, each its own stack entry, as Rust runs them
/// (drop_chain).
///
/// ```text
///  struct Wrapper<B, K> { blob: B, version: u64, lengths: HashMap<K, Info>, .. }
///
///  instance {B K} [Destruct B] [Destruct K] : Destruct (Wrapper B K) where
///    drop_glue x := M.dropParts [core.mem.drop_glue x.blob, core.mem.drop_glue x.lengths]
///                                    version has no destructor and is left out
/// ```
///
/// A field whose drop runs no code the model could observe is left out, by the same rule
/// the drops pass uses. When no field is left, the destructor is `pure ()` and an instance
/// of Commonware.Std.QuietDrop follows. No instance is written for a type with a Drop impl
/// (assemble.rs wires it to the generated Drop::drop) and a type with a drop model, which
/// keeps its model. A type with a field that names it again and needs a drop is refused
/// (refuse_recursive_drop). A field whose drop reaches a
/// type with a Drop impl takes its destructor as a binder, so a use finds the wired one.
/// True when the drop of a field runs code. A drop that drops.rs refuses stops here, at
/// the field.
fn field_code<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    f: &ty::FieldDef,
    fty: ty::Ty<'tcx>,
) -> Res<bool> {
    match crate::drops::drop_code(cx, tenv, fty, 0)? {
        crate::drops::DropCode::Refused(why) => cx.err(cx.tcx.def_span(f.did), format!("the field {} of type {fty} is dropped with its value: {why}", f.name)),
        crate::drops::DropCode::None => Ok(false),
        crate::drops::DropCode::Code => match crate::drops::held_referent(cx, tenv, fty, 0)? {
            Some(r) => cx.err(cx.tcx.def_span(f.did), format!("the field {} of type {fty} is dropped with its value, and its drop would run in Lean the destructor of the value that {r} points to: Lean writes the reference as its referent", f.name)),
            None => Ok(true),
        },
    }
}

fn destructor<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId) -> Res<String> {
    let tcx = cx.tcx;
    let span = tcx.def_span(def);
    let Some(destruct) = tcx.lang_items().destruct_trait() else {
        return Ok(String::new());
    };
    let path = crate::names::rust_path(&crate::names::path(tcx, def)?);
    let own = tcx.type_of(def).instantiate_identity().skip_normalization();
    if crate::config::any_glob(&cx.cfg.unknown_drops, &path) {
        // A listed type whose destructor the model does not have.
        let outer = cx.enter(def);
        let text = generic_binders(cx, def, '{', '}').and_then(|b| {
            Ok(format!(
                "\n{}",
                crate::destructs::opaque(&b, &cx.ty_in(own, span)?, true)
            ))
        });
        *cx.env.borrow_mut() = outer;
        cx.generated_destructors.borrow_mut().push(def);
        return text;
    }
    let outer = cx.enter(def);
    let result = (|| -> Res<String> {
        let Some(plan) = destructor_plan(cx, def)? else {
            return Ok(String::new());
        };
        // The tables of the stored futures the body drops (dynfut.rs).
        let tables = crate::dynfut::table_binders(cx, &plan.body);
        let binders: String = plan
            .texts
            .iter()
            .chain(&tables)
            .map(|b| format!(" [{b}]"))
            .collect();
        let class = cx.trait_name(destruct)?;
        let generics = generic_binders(cx, def, '{', '}')?;
        let head = cx.ty_in(own, span)?;
        let name = crate::destructs::name_for(&cx.lean_name(def)?);
        let mut out = format!(
            "\ninstance {name}{generics}{binders} : {class} {head} where\n{}",
            plan.body
        );
        if plan.quiet {
            out.push_str(&format!("\ninstance{generics}{binders} : @Commonware.Std.QuietDrop {head} {name} :=\n  @Commonware.Std.QuietDrop.mk {head} {name} (fun _ => rfl)\n"));
        }
        cx.generated_destructors.borrow_mut().push(def);
        Ok(out)
    })();
    *cx.env.borrow_mut() = outer;
    result
}

/// What the destructor of a data type of this crate drops and asks for.
struct Plan<'tcx> {
    body: String,
    /// The body runs no code.
    quiet: bool,
    /// The binders, as Lean text and as the trait references they stand for.
    texts: Vec<String>,
    closed: Vec<ty::TraitRef<'tcx>>,
}

/// The destructor written for a data type of this crate, or None when the type keeps another
/// one: a type with a Drop impl (wired_destructor), a drop model, a type without variants. A
/// type whose drop reaches its own destructor is refused. The bounds of the type must be the
/// ones in scope (Cx::enter).
///
/// It takes no Cell instance as a binder (cells.rs): a field whose destructor keeps a value of
/// a type parameter in a cell is refused. A Drop impl of this crate is a binder here, so only a
/// destructor that an imported crate wires to its Drop impl can keep one.
fn destructor_plan<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId) -> Res<Option<Plan<'tcx>>> {
    let (plan, needs) = crate::cells::collect(cx, || destructor_plan_in(cx, def))?;
    if let Some(n) = needs.first() {
        return cx.err(n.span, format!("{} lives in a cell of the world, and {} is a type parameter: the destructor of {}, which has no Drop impl, takes no Cell instance as a binder", n.what, n.param, cx.tcx.def_path_str(def)));
    }
    Ok(plan)
}

fn destructor_plan_in<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId) -> Res<Option<Plan<'tcx>>> {
    let tcx = cx.tcx;
    let adt = tcx.adt_def(def);
    let span = tcx.def_span(def);
    let Some(destruct) = tcx.lang_items().destruct_trait() else {
        return Ok(None);
    };
    let path = crate::names::rust_path(&crate::names::path(tcx, def)?);
    let own = tcx.type_of(def).instantiate_identity().skip_normalization();
    let tenv = ty::TypingEnv::non_body_analysis(tcx, def);
    let modelled = crate::config::any_glob(&cx.cfg.drop_models, &path);
    let quiet = crate::config::any_glob(&cx.cfg.no_drop, &path);
    if !modelled && !quiet && adt.destructor(tcx).is_none() {
        refuse_recursive_drop(cx, tenv, def, |f| {
            tcx.type_of(f.did)
                .instantiate_identity()
                .skip_normalization()
        })?;
    }
    if adt.destructor(tcx).is_some() || modelled || adt.variants().is_empty() {
        return Ok(None);
    }
    // The types with Drop impls that the drop reaches: their destructors are binders, since
    // assemble.rs wires them after this file.
    let mut wired = Vec::new();
    crate::drops::drop_impls(cx, tenv, own, 0, &mut wired)?;
    // Each field is walked on its own too, as for the binders below: a quiet_drop entry stops
    // the walk of the type at its type arguments, while its body drops its fields.
    for f in adt.all_fields() {
        let fty = tcx
            .type_of(f.did)
            .instantiate_identity()
            .skip_normalization();
        crate::drops::drop_impls(cx, tenv, fty, 1, &mut wired)?;
    }
    // Compared as the walk of destructs.rs sees them: normalized, regions erased.
    let wired_tys: Vec<ty::Ty<'tcx>> = wired
        .iter()
        .map(|(_, t)| {
            tcx.try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(*t))
                .unwrap_or(*t)
        })
        .collect();
    let leaf = |t: ty::Ty<'tcx>| wired_tys.contains(&t);
    let walk = crate::destructs::Walk {
        tenv,
        leaf: &leaf,
        span,
    };
    // The types of the fields the body drops.
    let mut dropped = Vec::new();
    let runs = |f: &ty::FieldDef, dropped: &mut Vec<ty::Ty<'tcx>>| -> Res<Option<String>> {
        let fty = tcx
            .type_of(f.did)
            .instantiate_identity()
            .skip_normalization();
        let code = !quiet && field_code(cx, tenv, f, fty)?;
        if !code {
            return Ok(None);
        }
        crate::stats::drop(cx, "field", fty);
        dropped.push(fty);
        Ok(Some(crate::destructs::drop_head(cx, &walk, fty)?))
    };
    let mut body = String::new();
    let mut quiet_body = true;
    if adt.is_struct() {
        let mut steps = Vec::new();
        for f in &adt.non_enum_variant().fields {
            if let Some(head) = runs(f, &mut dropped)? {
                steps.push(format!("{head} x.{}", crate::fields::name(cx.tcx, f)?));
            }
        }
        quiet_body = steps.is_empty();
        match steps.len() {
            0 => body.push_str("  drop_glue _ := pure ()\n"),
            1 => body.push_str(&format!("  drop_glue x := do\n    {}\n", steps[0])),
            _ => body.push_str(&format!("  drop_glue x := {}\n", drop_chain(&steps))),
        }
    } else {
        body.push_str("  drop_glue x := match x with\n");
        for v in adt.variants() {
            let mut pats = Vec::new();
            let mut steps = Vec::new();
            for (i, f) in v.fields.iter().enumerate() {
                if let Some(head) = runs(f, &mut dropped)? {
                    pats.push(format!("a{i}"));
                    steps.push(format!("{head} a{i}"));
                } else {
                    pats.push("_".to_string());
                }
            }
            let pat: String = pats.iter().map(|p| format!(" {p}")).collect();
            quiet_body &= steps.is_empty();
            body.push_str(&format!(
                "    | .{}{pat} => {}\n",
                ident(v.name.as_str()),
                drop_chain(&steps)
            ));
        }
        if quiet_body {
            body = "  drop_glue _ := pure ()\n".to_string();
        }
    }
    // What the instance asks for: the instances the type itself needs, then the destructor
    // of every type parameter, associated type and type with a Drop impl that a drop of the
    // type or of a field the body drops reaches. A quiet_drop entry makes the callers of the
    // type skip its drop, and the walk of the type stop at its type arguments. The fields the
    // body drops still run their own destructors.
    let mut reqs = cx.adt_reqs(def)?;
    let mut leaves = Vec::new();
    let mut reached = Vec::new();
    for t in std::iter::once(own).chain(dropped) {
        let depth = usize::from(t != own);
        crate::drops::drop_leaves(cx, tenv, t, depth, &mut leaves)?;
        crate::drops::drop_impls(cx, tenv, t, depth, &mut reached)?;
    }
    reqs.extend(
        leaves
            .into_iter()
            .map(|t| ty::TraitRef::new(tcx, destruct, [t])),
    );
    reqs.extend(
        reached
            .into_iter()
            .map(|(_, t)| ty::TraitRef::new(tcx, destruct, [t])),
    );
    let (texts, closed) = crate::assemble::binder_closure(cx, reqs, span)?;
    Ok(Some(Plan {
        body,
        quiet: quiet_body,
        texts,
        closed,
    }))
}

/// The drops of the parts of one value as rustc's drop glue runs them: one drop call per part,
/// each its own stack entry (Core M.dropParts). When the drop of a part panics, the later parts
/// still drop, and a panic that leaves one of them aborts.
///
/// ```text
///  parts     text
///  none      pure ()
///  one       do d1
///  more      M.dropParts [d1, d2, ..]
/// ```
pub(crate) fn drop_chain(steps: &[String]) -> String {
    match steps {
        [] => "pure ()".to_string(),
        [one] => format!("do {one}"),
        _ => format!("M.dropParts [{}]", steps.join(", ")),
    }
}

/// The binders of the destructor generated for a data type of this crate, over its own
/// parameters, or None when it has none (destructs.rs): the destructor of destructor, or the
/// one wired to its Drop impl (wired_destructor), or the opaque one of an unknown_drops entry.
pub fn destructor_reqs<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
) -> Res<Option<Vec<ty::TraitRef<'tcx>>>> {
    let tcx = cx.tcx;
    let path = crate::names::rust_path(&crate::names::path(tcx, def)?);
    if crate::config::any_glob(&cx.cfg.unknown_drops, &path) {
        return Ok(Some(Vec::new()));
    }
    if let Some(imp) = wired_impl(cx, def)? {
        return Ok(Some(wired_reqs(cx, imp)?));
    }
    let outer = cx.enter(def);
    let plan = destructor_plan(cx, def);
    *cx.env.borrow_mut() = outer;
    Ok(plan?.map(|p| p.closed))
}

/// The Drop impl that the destructor generated for a data type of this crate is wired to
/// (wired_destructor). None for a type without one and for an unknown_drops entry, whose
/// destructor is the opaque one.
pub fn wired_impl(cx: &Cx<'_, '_>, def: DefId) -> Res<Option<DefId>> {
    let tcx = cx.tcx;
    let path = crate::names::rust_path(&crate::names::path(tcx, def)?);
    if crate::config::any_glob(&cx.cfg.unknown_drops, &path) {
        return Ok(None);
    }
    Ok(tcx.adt_def(def).destructor(tcx).map(|d| tcx.parent(d.did)))
}

/// The binders of the destructor wired to the Drop impl imp, beyond those of its instance:
/// the destructors of the type parameters and associated types its fields reach.
fn wired_leaves<'tcx>(cx: &Cx<'_, 'tcx>, imp: DefId) -> Res<Vec<ty::TraitRef<'tcx>>> {
    let tcx = cx.tcx;
    let Some(destruct) = tcx.lang_items().destruct_trait() else {
        return Ok(Vec::new());
    };
    let own = tcx.type_of(imp).instantiate_identity().skip_normalization();
    let ty::Adt(adt, args) = own.kind() else {
        return Ok(Vec::new());
    };
    let tenv = ty::TypingEnv::non_body_analysis(tcx, imp);
    let mut leaves = Vec::new();
    for f in adt.all_fields() {
        let fty = tcx
            .type_of(f.did)
            .instantiate(tcx, args)
            .skip_normalization();
        crate::drops::drop_leaves(cx, tenv, fty, 0, &mut leaves)?;
    }
    Ok(leaves
        .into_iter()
        .map(|t| ty::TraitRef::new(tcx, destruct, [t]))
        .collect())
}

/// Every binder of the destructor wired to the Drop impl imp, over the parameters of its type.
fn wired_reqs<'tcx>(cx: &Cx<'_, 'tcx>, imp: DefId) -> Res<Vec<ty::TraitRef<'tcx>>> {
    let mut out = cx.impl_reqs(imp, cx.tcx.def_span(imp))?;
    for l in wired_leaves(cx, imp)? {
        if !out.contains(&l) {
            out.push(l);
        }
    }
    Ok(out)
}

/// The Drop impls, other than imp, that the destructor of the self type of the Drop impl imp
/// reaches through its fields (reached_drop_impls). The wired destructor of imp resolves the
/// destructors of its fields where it is declared, so their instances come first
/// (assemble.rs functions).
pub fn field_drop_impls<'tcx>(cx: &Cx<'_, 'tcx>, imp: DefId) -> Res<Vec<DefId>> {
    let tcx = cx.tcx;
    let own = tcx.type_of(imp).instantiate_identity().skip_normalization();
    let ty::Adt(adt, args) = own.kind() else {
        return Ok(Vec::new());
    };
    let tenv = ty::TypingEnv::non_body_analysis(tcx, imp);
    let fields: Vec<ty::Ty<'tcx>> = adt
        .all_fields()
        .map(|f| {
            tcx.type_of(f.did)
                .instantiate(tcx, args)
                .skip_normalization()
        })
        .collect();
    let mut out = reached_drop_impls(cx, tenv, fields)?;
    out.retain(|i| *i != imp);
    Ok(out)
}

/// The Drop impls of this crate that a drop of a value of one of tys reaches
/// (drops::drop_impls), each once, but those whose destructor a hand model gives
/// (hand_dropped). A destructor that resolves the destructors of these types where it is
/// declared follows their instances (assemble.rs functions).
pub fn reached_drop_impls<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    tys: impl IntoIterator<Item = ty::Ty<'tcx>>,
) -> Res<Vec<DefId>> {
    let mut found = Vec::new();
    for t in tys {
        crate::drops::drop_impls(cx, tenv, t, 0, &mut found)?;
    }
    let mut out: Vec<DefId> = Vec::new();
    for (i, _) in found {
        if !out.contains(&i) && !hand_dropped(cx, i)? {
            out.push(i);
        }
    }
    Ok(out)
}

/// True for the Drop impl of a type that this crate does not generate and whose hand model has
/// a Destruct instance: that instance is the model of the drop glue rustc runs for the type
/// (its Drop impl, then its fields), as at every other drop of the type. It is imported, so it
/// comes before every generated destructor.
fn hand_dropped(cx: &Cx<'_, '_>, drop_impl: DefId) -> Res<bool> {
    let tcx = cx.tcx;
    let Some(adt) = tcx
        .type_of(drop_impl)
        .instantiate_identity()
        .skip_normalization()
        .ty_adt_def()
    else {
        return Ok(false);
    };
    let generated = adt.did().is_local() && cx.class(adt.did())? == crate::cx::Class::Extract;
    Ok(!generated && cx.has_instance("core.marker.Destruct", &cx.lean_name(adt.did())?))
}

/// The destructor of a local data type with a Drop impl whose drop method is generated: the
/// impl's Drop::drop, then the destructors of the fields in declaration order, each its own
/// stack entry (drop_chain), as rustc's drop glue runs them. When the method panics, the fields
/// still drop. The parts drop the fields of the value the destructor was given, which the method
/// leaves as they are (fields_kept), or, for a struct whose drop method takes them as lent, the
/// fields of the value the method returns (lent_destructor). It follows the instance of the impl
/// and the instances of the Drop impls its fields reach (field_drop_impls).
///
/// ```text
///  struct Guard { n: u64, inner: Loud }     impl Drop for Guard, and Loud has a destructor
///
///  instance : core.marker.Destruct Guard where
///    drop_glue x := M.dropParts [(do let _ <- core.ops.drop.Drop.drop x; pure ()),
///      core.mem.drop_glue x.inner]
/// ```
pub fn wired_destructor<'tcx>(cx: &Cx<'_, 'tcx>, imp: DefId, binders: &[String]) -> Res<String> {
    let tcx = cx.tcx;
    // Its Cell binders are those of the instance of the impl (cells.rs destructor_keeps). A
    // field whose destructor keeps a value of another type parameter in a cell is refused.
    let (text, needs) = crate::cells::collect(cx, || wired_destructor_in(cx, imp, binders))?;
    let own = tcx.type_of(imp).instantiate_identity().skip_normalization();
    if let ty::Adt(adt, args) = own.kind() {
        let keeps = crate::cells::destructor_keeps(cx, adt.did())?;
        let given: Vec<ty::Ty<'tcx>> = keeps.iter().map(|k| args.type_at(*k as usize)).collect();
        if let Some(n) = needs.iter().find(|n| !given.contains(&n.param)) {
            return cx.err(n.span, format!("{} lives in a cell of the world, and {} is a type parameter whose Cell instance the Drop impl of {own} does not take: its destructor takes only those of its Drop impl as binders", n.what, n.param));
        }
    }
    Ok(text)
}

fn wired_destructor_in<'tcx>(cx: &Cx<'_, 'tcx>, imp: DefId, binders: &[String]) -> Res<String> {
    let tcx = cx.tcx;
    let span = tcx.def_span(imp);
    let Some(destruct) = tcx.lang_items().destruct_trait() else {
        return Ok(String::new());
    };
    let own = tcx.type_of(imp).instantiate_identity().skip_normalization();
    let ty::Adt(adt, args) = own.kind() else {
        return Ok(String::new());
    };
    if !adt.did().is_local() || adt.is_union() {
        return Ok(String::new());
    }
    let tenv = ty::TypingEnv::non_body_analysis(tcx, imp);
    let path = crate::names::rust_path(&crate::names::path(tcx, adt.did())?);
    if crate::config::any_glob(&cx.cfg.unknown_drops, &path) {
        // Its instance is the uninterpreted one (destructor).
        return Ok(String::new());
    }
    let quiet = crate::config::any_glob(&cx.cfg.no_drop, &path);
    if !quiet {
        refuse_recursive_drop(cx, tenv, adt.did(), |f| {
            tcx.type_of(f.did)
                .instantiate(tcx, args)
                .skip_normalization()
        })?;
    }
    // Every destructor a field reaches is declared before this one (assemble.rs drop_deps).
    let walk = crate::destructs::Walk {
        tenv,
        leaf: &|_| false,
        span,
    };
    let runs = |f: &ty::FieldDef| -> Res<Option<String>> {
        let fty = tcx
            .type_of(f.did)
            .instantiate(tcx, args)
            .skip_normalization();
        let code = !quiet && field_code(cx, tenv, f, fty)?;
        if !code {
            return Ok(None);
        }
        crate::stats::drop(cx, "field", fty);
        Ok(Some(crate::destructs::drop_head(cx, &walk, fty)?))
    };
    // The Drop impl by the name of its instance. Its drop method is the first part, and a value
    // without a field to drop after it stays one call.
    let drop_inst = crate::overlap::local_instance_name(cx, imp);
    let call = format!("core.ops.drop.Drop.drop (self := {drop_inst}) x");
    let alone = format!("  drop_glue x := do\n    let (_, x) ← {call}\n    pure ()\n");
    let first = format!("(do let _ ← {call}; pure ())");
    let body = if adt.is_struct() {
        let mut steps = vec![first];
        let mut dropped = Vec::new();
        for (i, f) in adt.non_enum_variant().fields.iter().enumerate() {
            if let Some(head) = runs(f)? {
                dropped.push(i);
                steps.push(format!("{head} x.{}", crate::fields::name(cx.tcx, f)?));
            }
        }
        if dropped.is_empty() {
            alone
        } else if let Err(kept) = fields_kept(cx, imp, Some(&dropped)) {
            let hint = "A drop method that the targets key sync_lent names and unwind_edges selects takes the drops of the fields as lent instead";
            lent_destructor(cx, adt.did(), &steps[1..]).ok_or_else(|| format!("{kept}. {hint}"))?
        } else {
            format!("  drop_glue x := {}\n", drop_chain(&steps))
        }
    } else {
        let mut arms = String::new();
        let mut any = false;
        for v in adt.variants() {
            let mut pats = Vec::new();
            let mut steps = vec![first.clone()];
            for (i, f) in v.fields.iter().enumerate() {
                if let Some(head) = runs(f)? {
                    pats.push(format!(" a{i}"));
                    steps.push(format!("{head} a{i}"));
                } else {
                    pats.push(" _".to_string());
                }
            }
            any |= steps.len() > 1;
            arms.push_str(&format!(
                "    | .{}{} => {}\n",
                ident(v.name.as_str()),
                pats.concat(),
                drop_chain(&steps)
            ));
        }
        if any {
            fields_kept(cx, imp, None)?;
            format!("  drop_glue x := match x with\n{arms}")
        } else {
            alone
        }
    };
    let (insts, _) = crate::assemble::binder_closure(cx, wired_leaves(cx, imp)?, span)?;
    let mut all: Vec<String> = binders.to_vec();
    for b in insts {
        if !all.contains(&b) {
            all.push(b);
        }
    }
    let texts: String = all.iter().map(|b| format!(" [{b}]")).collect();
    let generics = crate::emit_fn::generic_binders(cx, imp, '{', '}')?;
    let class = cx.trait_name(destruct)?;
    let name = crate::destructs::name_for(&cx.lean_name(adt.did())?);
    cx.generated_destructors.borrow_mut().push(adt.did());
    Ok(format!(
        "\ninstance {name}{generics}{texts} : {class} {} where\n{body}",
        cx.ty_in(own, span)?
    ))
}

/// The destructor of a struct whose drop method may change the fields it drops after it, when
/// that method takes the drops of its caller's unwind edge as lent (drops_gen.rs
/// takes_sync_lent): the method gets the drops of the fields, which it runs at each of its
/// panics on self as it left it, and the fields of the value it returns drop after it. steps
/// are the drops of the fields, in their order. None when the method takes no lent.
///
/// ```text
///  fn drop(&mut self) { self.cached.take() .. }     cached drops after it
///
///  drop_glue x := do
///    let (_, x) <- S.Drop.drop x (lent := [fun x => core.mem.drop_glue x.cached])
///    do core.mem.drop_glue x.cached
/// ```
fn lent_destructor(cx: &Cx<'_, '_>, def: DefId, steps: &[String]) -> Option<String> {
    let tcx = cx.tcx;
    let method = tcx.adt_def(def).destructor(tcx)?.did;
    if !crate::drops_gen::takes_sync_lent(cx, method).ok()? {
        return None;
    }
    let name = cx.lean_name(method).ok()?;
    let lent: Vec<String> = steps.iter().map(|s| format!("fun x => {s}")).collect();
    Some(format!(
        "  drop_glue x := do\n    let (_, x) ← {name} x (lent := [{}])\n    {}\n",
        lent.join(", "),
        drop_chain(steps)
    ))
}

/// Refuses a destructor that reaches itself: a field whose type names the type again and needs
/// a drop. Its drop glue would be a recursive function, for which no fixed point is written,
/// and drops.rs counts the drop of such a type as code (its walk stops at a depth). A field that
/// names the type only behind a reference needs no drop and reaches no destructor.
fn refuse_recursive_drop<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    def: DefId,
    field_ty: impl Fn(&ty::FieldDef) -> ty::Ty<'tcx>,
) -> Res<()> {
    let tcx = cx.tcx;
    for f in tcx.adt_def(def).all_fields() {
        let fty = field_ty(f);
        let names = fty.walk().any(|a| matches!(a.as_type().map(|t| t.kind()), Some(ty::Adt(inner, _)) if inner.did() == def));
        if names && fty.needs_drop(tcx, tenv) {
            return cx.err(tcx.def_span(def), format!("the drop of {} reaches its own destructor again through its field {}: a destructor that reaches itself is refused (no fixed point is written for drop glue)", tcx.def_path_str(def), f.name));
        }
    }
    Ok(())
}

/// Refuses a Drop impl whose drop method may change a field that its destructor drops after it.
/// When the method panics, rustc's drop glue drops the fields as the method left them: the
/// unwind edge of the call leads to the drops of the fields. The destructor drops the fields of
/// the value it was given, so on every path the method leaves each of them as it found it: no
/// assignment, mutable or raw borrow, or discriminant write reaches one through self, and self
/// itself is passed nowhere. None stands for every field (an enum).
///
/// ```text
///  fn drop(&mut self)        the destructor drops inbox after the method
///    self.count += 1         count has no destructor: kept
///    self.inbox.take()       a mutable borrow of inbox: refused
///    self.helper()           helper takes &mut self and may change any field: refused
///    self.batch.lock()       a shared borrow: kept
/// ```
fn fields_kept<'tcx>(cx: &Cx<'_, 'tcx>, imp: DefId, fields: Option<&[usize]>) -> Res<()> {
    use rustc_middle::mir::{
        Body, Local, Location, Place, ProjectionElem, RawPtrKind, Rvalue,
        visit::{NonMutatingUseContext, PlaceContext, Visitor},
    };
    let tcx = cx.tcx;
    let span = tcx.def_span(imp);
    let own = tcx.type_of(imp).instantiate_identity().skip_normalization();
    let why = "when it panics, Rust drops the fields as it left them, and the destructor drops the fields of the value it was given";
    let Some(drop_fn) = own
        .ty_adt_def()
        .and_then(|a| a.destructor(tcx))
        .map(|d| d.did)
    else {
        return cx.err(
            span,
            format!("the Drop impl of {own} has no drop method to read"),
        );
    };
    let Some(local) = drop_fn.as_local() else {
        return cx.err(
            span,
            format!("the drop method of {own} is not in this crate"),
        );
    };
    let steal = tcx.mir_built(local);
    if steal.is_stolen() {
        return cx.err(
            span,
            format!("the drop method of {own} has no built MIR to read"),
        );
    }
    let mir = steal.borrow();
    // Each place reached through self that the method writes or borrows mutably or raw: the
    // field it starts with, or None for the whole value. A raw borrow that only reads the
    // length of a slice is no write.
    struct Writes<'b, 'tcx> {
        body: &'b Body<'tcx>,
        hits: Vec<(Option<usize>, rustc_span::Span)>,
    }
    impl<'tcx> Visitor<'tcx> for Writes<'_, 'tcx> {
        fn visit_rvalue(&mut self, rvalue: &Rvalue<'tcx>, location: Location) {
            if !matches!(rvalue, Rvalue::RawPtr(RawPtrKind::FakeForPtrMetadata, _)) {
                self.super_rvalue(rvalue, location);
            }
        }
        fn visit_place(&mut self, place: &Place<'tcx>, context: PlaceContext, location: Location) {
            if place.local != Local::from_usize(1) || matches!(context, PlaceContext::NonUse(_)) {
                return;
            }
            let span = self.body.source_info(location).span;
            match place.projection.as_slice() {
                [] => self.hits.push((None, span)),
                [ProjectionElem::Deref, rest @ ..] => {
                    let raw = matches!(
                        context,
                        PlaceContext::NonMutatingUse(NonMutatingUseContext::RawBorrow)
                    );
                    if context.is_mutating_use() || raw {
                        let field = match rest.first() {
                            Some(ProjectionElem::Field(f, _)) => Some(f.as_usize()),
                            _ => None,
                        };
                        self.hits.push((field, span));
                    }
                }
                _ => {}
            }
        }
    }
    let body: &Body<'tcx> = &mir;
    let mut writes = Writes {
        body,
        hits: Vec::new(),
    };
    writes.visit_body(body);
    for (field, at) in writes.hits {
        let hit = match (field, fields) {
            (Some(i), Some(dropped)) => dropped.contains(&i),
            _ => true,
        };
        if hit {
            let what = match (field, own.ty_adt_def()) {
                (Some(i), Some(adt)) if adt.is_struct() => format!(
                    "the field {}",
                    adt.non_enum_variant().fields[rustc_abi::FieldIdx::from_usize(i)].name
                ),
                _ => "self as a whole".to_string(),
            };
            return cx.err(at, format!("the drop method of {own} may change {what}, which its destructor drops after it: {why}"));
        }
    }
    Ok(())
}
