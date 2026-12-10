//! Drives one crate: finds the roots, runs the passes, writes the Lean files.

use crate::{
    config::{CrateConfig, glob},
    cx::Cx,
    emit_fn::FnOut,
    ir::Res,
    names,
};
use rustc_hir::{def::DefKind, def_id::DefId};
use rustc_middle::ty::TyCtxt;
use std::path::Path;

pub fn run<'tcx>(tcx: TyCtxt<'tcx>, krate: &str, cfg: &CrateConfig, out: &Path) -> Res<()> {
    if !tcx.sess.overflow_checks() {
        return Err("overflow checks are off: build with a profile that enables them".into());
    }
    // debug_assert! is a panic path of the extracted code. With it in place, a no-panic proof
    // also covers a build without it (DESIGN.md section 3.1).
    if !tcx.sess.opts.debug_assertions {
        return Err("debug assertions are off: build with a profile that enables them".into());
    }
    names::RAW_POINTER_IMPLS.store(cfg.raw(), std::sync::atomic::Ordering::Relaxed);
    crate::types::RAW_VALUE_REFS.store(cfg.raw(), std::sync::atomic::Ordering::Relaxed);
    let mut cx = Cx::new(tcx, cfg);
    // A #[global_allocator] of this crate runs its code at every allocation and free of the
    // program, which the models of Box, Vec and the collections skip: they allocate and free as
    // the global allocator does, running no code (types.rs Cx::custom_allocator).
    if tcx.has_global_allocator(rustc_hir::def_id::LOCAL_CRATE) {
        return cx.err(tcx.def_span(rustc_hir::def_id::CRATE_DEF_ID), "the crate sets a global allocator (#[global_allocator]): its code runs at every allocation and free, which the models of Box, Vec and the collections skip");
    }
    let models = crate::stubs::provided_names(cfg, out)?;
    cx.provided = models.names;
    cx.hand_classes = models.classes;
    cx.hand_instances = models.instances;
    cx.hand_heads = models.hand_heads;
    cx.hand_low = models.low_instances;
    cx.hand_default = models.default_instances;
    cx.dependent_classes = models.dependent_classes;
    cx.def_destructs = models.def_destructs;
    cx.def_callables = models.def_callables;
    cx.def_other_destructs = models.def_other_destructs;
    cx.def_open_destructs = models.def_open_destructs;
    cx.def_output_destructs = models.def_output_destructs;
    cx.def_pins = models.def_pins;
    cx.def_sizes = models.def_sizes;
    cx.imported_classes = models.imported_classes;
    cx.written = models.written;
    cx.imported_instances = models.imported_instances;
    cx.imported_funs = models.imported_funs;
    cx.imported_types = models.imported_types;
    let _ = crate::types::CARRIER_SCOPE.set(crate::types::CarrierScope {
        opaque: cfg.opaque.clone(),
        erase: cfg.erase.clone(),
        imported: cx.imported_types.clone(),
    });
    cx.imported_fn_reqs = models.imported_fn_reqs;
    cx.imported_sized = models.imported_sized;
    cx.imported_sizes = models.imported_sizes;
    cx.imported_impl_reqs = models.imported_impl_reqs;
    cx.imported_drop_reqs = models.imported_drop_reqs;
    cx.imported_cells = models.imported_cells;
    cx.imported_keeps = models.imported_keeps;
    cx.imported_drop_keeps = models.imported_drop_keeps;
    cx.imported_unknown_drops = models.imported_unknown_drops;
    cx.imported_lends = models.imported_lends;
    cx.imported_arg_lents = models.imported_arg_lents;
    cx.imported_plain = models.imported_plain;
    cx.imported_insts = models.imported_insts;
    cx.abbrevs = models.abbrevs;
    cx.class_names = std::cell::RefCell::new(
        cx.hand_classes
            .keys()
            .chain(cx.imported_classes.keys())
            .cloned()
            .collect(),
    );
    let cx = cx;
    let mut matched = vec![false; cfg.roots.len()];
    for local in tcx.hir_crate_items(()).definitions() {
        let def_id = local.to_def_id();
        let kind = tcx.def_kind(def_id);
        let is_fn = matches!(kind, DefKind::Fn | DefKind::AssocFn)
            && tcx.hir_maybe_body_owned_by(local).is_some();
        let is_trait_impl = matches!(kind, DefKind::Impl { of_trait: true });
        let is_const = matches!(kind, DefKind::Const | DefKind::AssocConst)
            && tcx.hir_maybe_body_owned_by(local).is_some();
        let is_adt = matches!(kind, DefKind::Struct | DefKind::Enum | DefKind::Union);
        if !is_fn && !is_trait_impl && !is_const && !is_adt {
            continue;
        }
        // An item without a Lean name cannot be a root.
        let Ok(parts) = names::path(tcx, def_id) else {
            continue;
        };
        let path = names::rust_path(&parts);
        for (i, pat) in cfg.roots.iter().enumerate() {
            // A constant or a data type is a root only when a pattern names it in full, so a
            // pattern with a wildcard keeps selecting functions and impls.
            if !glob(pat, &path) || ((is_const || is_adt) && pat.contains('*')) {
                continue;
            }
            matched[i] = true;
            // A root pattern does not override an opaque or erase pattern.
            if cx.class(def_id)? != crate::cx::Class::Extract {
                continue;
            }
            // A data type is generated with the types its fields name, and none of its
            // functions.
            if is_adt {
                cx.want_adt(def_id);
                continue;
            }
            // A trait impl is selected as a whole and becomes an instance.
            match (is_trait_impl, tcx.trait_impl_of_assoc(def_id)) {
                (true, _) => cx.want_impl(def_id),
                (false, Some(imp)) => cx.want_impl(imp),
                (false, None) => {
                    if cx.provided_extracted(def_id) {
                        cx.provided_is_final(def_id, tcx.def_span(def_id))?;
                    }
                    cx.want_fn(def_id)
                }
            }
        }
    }
    if let Some(i) = matched.iter().position(|m| !m) {
        return Err(format!(
            "root pattern {} matches nothing in {krate}",
            cfg.roots[i]
        ));
    }
    // A trait of this crate that an opaque pattern names in full is declared here for every
    // crate that uses it, also when no extracted code of this crate does.
    for local in tcx.hir_crate_items(()).definitions() {
        let def_id = local.to_def_id();
        if tcx.def_kind(def_id) != DefKind::Trait {
            continue;
        }
        let Ok(parts) = names::path(tcx, def_id) else {
            continue;
        };
        if cfg.opaque.contains(&names::rust_path(&parts)) {
            cx.trait_name(def_id)?;
        }
    }
    loop {
        while let Some(def_id) = {
            let d = cx.fn_queue.borrow_mut().pop();
            d
        } {
            ensure(&cx, def_id)?;
        }
        // The default body of every provided method of a generated class that an impl
        // replaces, for the instances of this crate and of the crates that import it.
        let traits: Vec<DefId> = cx
            .ext_traits
            .borrow()
            .iter()
            .copied()
            .filter(|t| t.is_local())
            .collect();
        for t in traits {
            if !cx.generated_class(t)? {
                continue;
            }
            for item in tcx.associated_items(t).in_definition_order() {
                if item.is_fn() && cx.provided_default(item.def_id) {
                    cx.want_fn(item.def_id);
                }
            }
        }
        // An instance that sets a field from a default body binds the supertrait instances
        // that body asks for at Self. Resolving them queues the impls rustc chose.
        let impls: Vec<DefId> = cx.impls.borrow().clone();
        for imp in &impls {
            crate::assemble::default_super_impls(&cx, *imp, tcx.def_span(*imp))?;
        }
        if cx.fn_queue.borrow().is_empty() && cx.impls.borrow().len() == impls.len() {
            break;
        }
    }
    if !cx.failures.borrow().is_empty() {
        crate::stats::write(&cx, krate)?;
        write_borrow_log(&cx)?;
        let done = cx.outs.borrow().len();
        // A survey can keep the Lean of the bodies that did extract, for reading.
        if let Some(path) = std::env::var_os("COMMONWARE_EXTRACT_SURVEY_FUNS") {
            let mut fns: Vec<FnOut<'tcx>> = std::mem::take(&mut *cx.outs.borrow_mut());
            // The two maps drain in no fixed order. Their bodies are listed by name.
            let mut extra: Vec<FnOut<'tcx>> =
                cx.companions.borrow_mut().drain().map(|(_, f)| f).collect();
            extra.extend(cx.lend_variants.borrow_mut().drain().map(|(_, (_, f))| f));
            extra.sort_by(|a, b| a.name.cmp(&b.name));
            fns.extend(extra);
            let mut text = String::new();
            for f in &fns {
                text.push_str(&format!(
                    "def {} {} {} : M {} := do\n",
                    f.name, f.generics, f.params, f.ret
                ));
                for (ind, line) in &f.lines {
                    text.push_str(&format!("{}{line}\n", "  ".repeat(*ind)));
                }
                text.push('\n');
            }
            std::fs::write(&path, text)
                .map_err(|e| format!("write {}: {e}", std::path::Path::new(&path).display()))?;
        }
        return Err(format!(
            "{} bodies failed, {done} extracted:\n{}",
            cx.failures.borrow().len(),
            cx.failures.borrow().join("\n")
        ));
    }
    let fns: Vec<FnOut<'tcx>> = std::mem::take(&mut *cx.outs.borrow_mut());
    // Early names are declared by Stubs.lean and Types.lean, late ones by Decls.lean. A
    // crate that imports one module of this crate sees the names up to that module.
    let fn_names: Vec<String> = fns.iter().map(|f| f.name.clone()).collect();
    let mut fn_defs: Vec<(String, DefId)> = fns.iter().map(|f| (f.name.clone(), f.def)).collect();
    let mut late: Vec<String> = Vec::new();
    let funs = crate::assemble::functions(&cx, fns)?;
    let mut early = Vec::new();
    let mut types = Vec::new();
    let (stubs, decls) = loop {
        while let Some(def_id) = {
            let d = cx.adt_queue.borrow_mut().pop();
            d
        } {
            early.push(cx.lean_name(def_id)?);
            cx.type_names.borrow_mut().push(cx.lean_name(def_id)?);
            // The translation of the fields names the type as the item being translated.
            let path = names::path(tcx, def_id)
                .map(|p| names::rust_path(&p))
                .unwrap_or_default();
            let before = cx.current.replace(path);
            let out = crate::emit_types::emit_adt(&cx, def_id);
            *cx.current.borrow_mut() = before;
            types.push(out?);
        }
        let (stubs, decls, stub_early, stub_late) = crate::stubgen::generate(&cx)?;
        // A generated declaration can name a type of this crate for the first time.
        if cx.adt_queue.borrow().is_empty() {
            early.extend(stub_early);
            late.extend(stub_late);
            break (stubs, decls);
        }
    };
    crate::cells::instances(&cx, &mut types)?;
    let adt_defs: Vec<DefId> = types.iter().map(|t| t.def).collect();
    let (base, types) = crate::assemble::types(&cx, types)?;
    // The code types of fn pointers name no other type, so they open the first file of types.
    crate::fnptr::check_exported(&cx)?;
    let codes = crate::fnptr::types_text(&cx);
    let (base, types) = if cx.cfg.base.is_empty() {
        (base, format!("{codes}{types}"))
    } else {
        (format!("{codes}{base}"), types)
    };
    crate::assemble::write(
        &cx,
        krate,
        out,
        [&stubs, &base, &types, &decls, &funs],
        [&early, &late, &fn_names],
    )?;
    // The companions and lend variants are definitions of their own, of the same Rust function.
    fn_defs.extend(
        cx.companions
            .borrow()
            .values()
            .map(|f| (f.name.clone(), f.def)),
    );
    fn_defs.extend(
        cx.lend_variants
            .borrow()
            .values()
            .map(|(_, f)| (f.name.clone(), f.def)),
    );
    // Counted before the coverage table runs the functions that were not extracted.
    crate::stats::write(&cx, krate)?;
    write_reqs(&cx, krate, out)?;
    write_borrow_log(&cx)?;
    // The coverage table tries functions that were not extracted, which adds to the list of
    // referenced items. The list of what is not generated is written before that.
    crate::coverage::write_unextracted(&cx, krate, out)?;
    crate::coverage::write(&cx, krate, out)?;
    crate::futcount::write(&cx, krate);
    // The checks of the crate's entries of targets.toml, after every rule has looked them up.
    crate::config_check::run(&cx, krate)?;
    // Last: rustc's effective visibilities type-check the opaque types of the crate, which
    // borrow-checks their defining bodies and steals the MIR that every pass above reads.
    crate::visibility::write(&cx, &out.join(krate), &fn_defs, &adt_defs)
}

/// Writes reqs.txt: the instance binders of every extracted definition and of the instance
/// of every extracted impl, for the crates that import this one (xreqs.rs).
fn write_reqs<'tcx>(cx: &Cx<'_, 'tcx>, krate: &str, out: &Path) -> Res<()> {
    let tcx = cx.tcx;
    let line = |kind: &str, key: String, reqs: &[rustc_middle::ty::TraitRef<'tcx>]| -> String {
        let mut text = format!("{kind}\t{key}");
        for tr in reqs {
            text.push('\t');
            text.push_str(
                &crate::xreqs::encode(tcx, *tr)
                    .unwrap_or_else(|| crate::xreqs::UNKNOWN.to_string()),
            );
        }
        text.push('\n');
        text
    };
    let mut lines = Vec::new();
    let fn_reqs: Vec<(DefId, Vec<rustc_middle::ty::TraitRef<'tcx>>)> = cx
        .fn_reqs
        .borrow()
        .iter()
        .map(|(d, r)| (*d, r.clone()))
        .collect();
    for (def, reqs) in fn_reqs {
        lines.push(line("fn", cx.lean_name(def)?, &reqs));
        // A root whose callable has state is written in the form of a variant 'lend under its
        // own name (captures.rs root_lend_param): an importer passes it an FnSt.
        if let Some(i) = crate::captures::root_lend_param(cx, def)? {
            lines.push(format!("lend\t{}\t{i}\n", cx.lean_name(def)?));
        }
        // A lent giver whose callable parameters take lent over their &mut arguments
        // (fnstate.rs arg_lent_params): an importer passes them a function that takes it.
        let given = crate::fnstate::arg_lent_params(cx, def)?;
        if !given.is_empty() {
            let params: String = given.iter().map(|i| format!("\t{i}")).collect();
            lines.push(format!("arglent\t{}{params}\n", cx.lean_name(def)?));
        }
        // A function whose callable type parameters are plain functions (discards.rs
        // plain_callables): an importer gives it the function there.
        let plain = crate::discards::plain_callables(cx, def);
        if !plain.is_empty() {
            let params: String = plain.iter().map(|i| format!("\t{i}")).collect();
            lines.push(format!("plain\t{}{params}\n", cx.lean_name(def)?));
        }
    }
    let impls: Vec<DefId> = cx.impls.borrow().clone();
    for imp in impls {
        let reqs = cx.impl_reqs(imp, tcx.def_span(imp))?;
        lines.push(line("impl", crate::xreqs::impl_key(tcx, imp), &reqs));
    }
    // The binders of each generated destructor, for the destructors of an importer (destructs.rs).
    let mut destructed: Vec<DefId> = Vec::new();
    for def in cx.generated_destructors.borrow().iter() {
        if !destructed.contains(def) {
            destructed.push(*def);
        }
    }
    for def in destructed {
        if let Some(reqs) = crate::emit_types::destructor_reqs(cx, def)? {
            lines.push(line("drop", cx.lean_name(def)?, &reqs));
        }
        // A destructor that stays uninterpreted (raw_rows.rs).
        if crate::config::any_glob(
            &cx.cfg.unknown_drops,
            &crate::names::rust_path(&crate::names::path(tcx, def)?),
        ) {
            lines.push(format!("unknown_drop\t{}\n", cx.lean_name(def)?));
        }
        // The type parameters whose Cell instances the destructor takes as binders (cells.rs).
        let keeps = crate::cells::destructor_keeps(cx, def)?;
        if !keeps.is_empty() {
            let params: String = keeps.iter().map(|i| format!("\t{i}")).collect();
            lines.push(format!("dropkeep\t{}{params}\n", cx.lean_name(def)?));
        }
    }
    // The default bodies that take the size of Self (process_default).
    for name in cx.sized_defaults.borrow().iter() {
        lines.push(format!("sized\t{name}\n"));
    }
    // The types whose sizes each definition takes as binders (exact.rs size_need).
    let sizes: Vec<(DefId, Vec<rustc_middle::ty::Ty<'tcx>>)> = cx
        .fn_sizes
        .borrow()
        .iter()
        .filter(|(_, ts)| !ts.is_empty())
        .map(|(d, ts)| (*d, ts.clone()))
        .collect();
    for (def, ts) in sizes {
        let texts: String = ts
            .iter()
            .map(|t| {
                format!(
                    "\t{}",
                    crate::xreqs::encode_ty(tcx, *t)
                        .unwrap_or_else(|| crate::xreqs::UNKNOWN.to_string())
                )
            })
            .collect();
        lines.push(format!("size\t{}{texts}\n", cx.lean_name(def)?));
    }
    // The type parameters whose Cell instances each definition takes as binders (cells.rs).
    let keeps: Vec<(DefId, Vec<rustc_middle::ty::Ty<'tcx>>)> = cx
        .fn_cells
        .borrow()
        .iter()
        .filter(|(_, ts)| !ts.is_empty())
        .map(|(d, ts)| (*d, ts.clone()))
        .collect();
    for (def, ts) in keeps {
        let params: String = ts
            .iter()
            .map(|t| match t.kind() {
                rustc_middle::ty::Param(p) => format!("\t{}", p.index),
                _ => format!("\t{}", crate::xreqs::UNKNOWN),
            })
            .collect();
        lines.push(format!("keep\t{}{params}\n", cx.lean_name(def)?));
    }
    // The type parameters whose Cell instances each Cell instance asks for (cells.rs).
    for (name, params) in cx.cell_params.borrow().iter() {
        let params: String = params.iter().map(|i| format!("\t{i}")).collect();
        lines.push(format!("cell\t{name}{params}\n"));
    }
    lines.sort();
    lines.insert(0, crate::provenance::list());
    let path = out.join(krate).join("reqs.txt");
    std::fs::write(&path, lines.concat()).map_err(|e| format!("write {}: {e}", path.display()))
}

/// Extracts a definition unless that already happened or is under way.
pub fn ensure<'tcx>(cx: &Cx<'_, 'tcx>, def_id: DefId) -> Res<()> {
    if cx.progress.borrow().contains_key(&def_id) {
        return Ok(());
    }
    cx.progress.borrow_mut().insert(def_id, None);
    let out = match process(cx, def_id) {
        Ok(out) => out,
        // Survey mode: note the failure and go on, so one run lists every body that fails.
        Err(e) if std::env::var_os("COMMONWARE_EXTRACT_KEEP_GOING").is_some() => {
            let path = names::path(cx.tcx, def_id)
                .map(|p| names::rust_path(&p))
                .unwrap_or_default();
            cx.failures.borrow_mut().push(format!("{path}: {e}"));
            return Ok(());
        }
        Err(e) => {
            // The entry goes away so that a later attempt reports the failure again.
            cx.progress.borrow_mut().remove(&def_id);
            return Err(e);
        }
    };
    cx.fn_reqs.borrow_mut().insert(
        def_id,
        out.reqs.iter().chain(&out.pin_reqs).copied().collect(),
    );
    cx.fn_pins.borrow_mut().insert(def_id, out.pin_reqs.clone());
    cx.fn_sizes.borrow_mut().insert(def_id, out.sizes.clone());
    cx.fn_cells.borrow_mut().insert(def_id, out.cells.clone());
    let mut outs = cx.outs.borrow_mut();
    outs.push(out);
    cx.progress
        .borrow_mut()
        .insert(def_id, Some(outs.len() - 1));
    Ok(())
}

/// The instance binders of an extracted definition. The definition is extracted first when
/// needed, so a caller always sees the full list. A definition that is still being
/// emitted, which means a recursive call, contributes nothing new.
pub fn reqs_of<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def_id: DefId,
) -> Res<Vec<rustc_middle::ty::TraitRef<'tcx>>> {
    ensure(cx, def_id)?;
    Ok(cx
        .fn_reqs
        .borrow()
        .get(&def_id)
        .cloned()
        .unwrap_or_default())
}

/// The types whose sizes a generated definition takes as binders, over its own parameters
/// (exact.rs size_need): of a local one once it is extracted, of one that an imported crate
/// generated from that crate's reqs.txt. Empty for any other function.
pub fn sizes_of<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def_id: DefId,
    span: rustc_span::Span,
) -> Res<Vec<rustc_middle::ty::Ty<'tcx>>> {
    if def_id.is_local() {
        ensure(cx, def_id)?;
        return Ok(cx
            .fn_sizes
            .borrow()
            .get(&def_id)
            .cloned()
            .unwrap_or_default());
    }
    if cx.imported_sizes.is_empty() {
        return Ok(Vec::new());
    }
    let name = cx.lean_name(def_id)?;
    let mut out = Vec::new();
    for text in cx.imported_sizes.get(&name).into_iter().flatten() {
        if text == crate::xreqs::UNKNOWN {
            return cx.err(span, format!("the crate of {name} could not write the types whose sizes it takes, so it cannot be used from here"));
        }
        match crate::xreqs::decode_ty(cx.tcx, text) {
            Ok(t) => out.push(t),
            Err(e) => return cx.err(span, format!("sizes of {name}: {e}")),
        }
    }
    Ok(out)
}

/// The type parameters whose Cell instances a generated function takes as binders (cells.rs
/// settle): of a local one once it is extracted, of one that an imported crate generated from
/// that crate's reqs.txt. Empty for any other function. Only the declaration a call names
/// decides, so a body that is not translated is never extracted here.
///
/// ```text
///  callee                                  Lean declaration               binders
///  local fn, selected                      def from its body              fn_cells
///  local fn, opaque or not selected        opaque or stub, no body        none
///  trait method (with or without body)     field of the class instance    none
///  function of an imported crate           def written there              its keep line
/// ```
///
/// A trait method takes none (takes_binders): the call runs the method of the impl it resolves
/// to, a definition of its own, or a provided method, which is refused where it would need one.
pub fn cells_of<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def_id: DefId,
    span: rustc_span::Span,
) -> Res<Vec<rustc_middle::ty::Ty<'tcx>>> {
    let tcx = cx.tcx;
    if tcx.trait_of_assoc(def_id).is_some() {
        return Ok(Vec::new());
    }
    if def_id.is_local() {
        if cx.class(def_id)? != crate::cx::Class::Extract {
            return Ok(Vec::new());
        }
        ensure(cx, def_id)?;
        return Ok(cx
            .fn_cells
            .borrow()
            .get(&def_id)
            .cloned()
            .unwrap_or_default());
    }
    let Some(indices) = cx.imported_keeps.get(&cx.lean_name(def_id)?) else {
        return Ok(Vec::new());
    };
    let generics = tcx.generics_of(def_id);
    let mut out = Vec::new();
    for i in indices {
        if *i as usize >= generics.count() {
            return cx.err(
                span,
                format!(
                    "the keep line of {} names its generic parameter {i}, which it does not have",
                    tcx.def_path_str(def_id)
                ),
            );
        }
        let p = generics.param_at(*i as usize, tcx);
        out.push(rustc_middle::ty::Ty::new_param(tcx, p.index, p.name));
    }
    Ok(out)
}

/// Runs the passes on one function without keeping the result. Used for the coverage table.
pub fn dry_run<'tcx>(cx: &Cx<'_, 'tcx>, def_id: DefId) -> Res<()> {
    process(cx, def_id).map(|_| ())
}

/// The companion as_ref_at of the as_ref method of an owner type that Bytes::from_owner
/// takes (raw_bytes.rs as_ref_at). It is made once, from the same MIR as as_ref, and written
/// right after as_ref, whose impl is queued here. Returns its Lean name.
pub fn companion<'tcx>(
    cx: &Cx<'_, 'tcx>,
    as_ref: DefId,
    owner: rustc_middle::ty::Ty<'tcx>,
    span: rustc_span::Span,
) -> Res<String> {
    let rustc_middle::ty::Adt(adt, _) = owner.kind() else {
        return cx.err(
            span,
            format!("from_owner of {owner}, which is not a data type"),
        );
    };
    let name = format!("{}.as_ref_at", cx.lean_name(adt.did())?);
    if cx.companions.borrow().contains_key(&as_ref) {
        return Ok(name);
    }
    if let Some(imp) = cx.tcx.impl_of_assoc(as_ref) {
        cx.want_impl(imp);
    }
    let mut out = process_at(cx, as_ref, Some(span), None)?;
    out.name = name.clone();
    cx.companions.borrow_mut().insert(as_ref, out);
    Ok(name)
}

/// The variant 'lend of a local function whose parameter number index is a callable that
/// keeps a mutable borrow (fnstate.rs). It is made once, from the same MIR as the function,
/// and written right after it, so the function is queued too. Returns its Lean name.
pub fn lend_variant<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    index: usize,
    span: rustc_span::Span,
) -> Res<String> {
    // A root whose callable has state is written in this form under its own name.
    if let Some(i) = crate::captures::root_lend_param(cx, def)? {
        if i != index {
            return cx.err(span, format!("{} is asked for with a callable at parameter {index}, and its callable with state is parameter {i}", cx.lean_name(def)?));
        }
        cx.want_fn(def);
        return cx.lean_name(def);
    }
    let name = crate::names::suffixed(&cx.lean_name(def)?, "'lend");
    if let Some((i, _)) = cx.lend_variants.borrow().get(&def) {
        if *i != index {
            return cx.err(
                span,
                format!("{name} is asked for with two different callable parameters"),
            );
        }
        return Ok(name);
    }
    cx.want_fn(def);
    cx.variant_lend.set(Some(index));
    let out = process(cx, def);
    cx.variant_lend.set(None);
    let mut out = out?;
    out.name = name.clone();
    cx.lend_variants.borrow_mut().insert(def, (index, out));
    Ok(name)
}

/// Runs every pass on one body.
fn process<'tcx>(cx: &Cx<'_, 'tcx>, def_id: DefId) -> Res<FnOut<'tcx>> {
    // A static of thread_local! is the key of its path and constant (tls.rs).
    if let Some(out) = crate::tls::key(cx, def_id)? {
        return Ok(out);
    }
    if cx.provided_default(def_id) {
        return process_default(cx, def_id);
    }
    process_at(cx, def_id, None, None)
}

/// The fields of the class of trait_id that its method m may use in a default body: the
/// associated types and the method fields declared before m, each with true for a type.
/// The default body of m is a function of exactly these (Cx::provided_default), so an
/// instance can set m from the fields it sets before it.
pub fn default_fields<'tcx>(
    cx: &Cx<'_, 'tcx>,
    trait_id: DefId,
    m: DefId,
) -> Res<Vec<(String, bool)>> {
    let tcx = cx.tcx;
    let class = cx.trait_name(trait_id)?;
    let imported = cx.imported_classes.get(&class);
    let mut out = Vec::new();
    for item in tcx.associated_items(trait_id).in_definition_order() {
        if item.def_id == m {
            return Ok(out);
        }
        if tcx.is_impl_trait_in_trait(item.def_id) {
            continue;
        }
        let field = names::ident(item.name().as_str());
        let is_field = match imported {
            Some(fields) => fields.iter().any(|(f, _)| *f == field),
            None => !item.is_fn() || !cx.provided_extracted(item.def_id),
        };
        if item.is_type() && tcx.generics_of(item.def_id).own_params.is_empty() && is_field {
            out.push((field, true));
        } else if item.is_fn() && is_field {
            out.push((field, false));
        }
    }
    cx.err(
        tcx.def_span(m),
        "a provided method that its trait does not declare",
    )
}

/// The default body of a provided method that an impl replaces (Cx::provided_default) as
/// Trait.method.default. The fields declared before the method are its first binders: the
/// associated types implicit, the methods explicit with the types of their fields.
///
/// ```text
///  def Read.read_vec.default {Self : Type} {Cfg : Type} {Impl1 : Type} [Buf Impl1] ..
///      (read_cfg : {Impl1 : Type} -> [Buf Impl1] -> .. -> Impl1 -> Cfg -> M ..)
///      (buf : Impl1) (len : Usize) (cfg : Cfg) : M .. := ..
/// ```
///
/// The body calls a method of its trait on Self through that parameter (Emit::plain_head). It
/// may not reach the instance of its trait at Self in any other way: the instance that sets
/// the field from this function is the one being defined.
fn process_default<'tcx>(cx: &Cx<'_, 'tcx>, def_id: DefId) -> Res<FnOut<'tcx>> {
    let tcx = cx.tcx;
    let span = tcx.def_span(def_id);
    let trait_id = tcx
        .trait_of_assoc(def_id)
        .expect("a provided method has a trait");
    let fields = default_fields(cx, trait_id, def_id)?;
    let mut types = String::new();
    let mut params = String::new();
    for (field, is_type) in &fields {
        if *is_type {
            types.push_str(&format!(" {{{field} : Type}}"));
            continue;
        }
        let method = tcx
            .associated_items(trait_id)
            .in_definition_order()
            .find(|a| a.is_fn() && names::ident(a.name().as_str()) == *field);
        let Some(method) = method else {
            return cx.err(
                span,
                format!("the field {field} of the class has no method"),
            );
        };
        params.push_str(&format!(
            " ({field} : {})",
            crate::stubgen::field_type(cx, trait_id, method.def_id)?
        ));
    }
    let names: Vec<String> = fields.into_iter().map(|(f, _)| f).collect();
    cx.default_sized.set(false);
    let out = process_at(cx, def_id, None, Some((trait_id, def_id, names)));
    let sized = cx.default_sized.replace(false);
    let mut out = out?;
    if sized {
        out.pin_binders
            .push("Commonware.Std.MemSize Self".to_string());
        cx.sized_defaults.borrow_mut().insert(cx.lean_name(def_id)?);
    }
    let own = rustc_middle::ty::GenericArgs::identity_for_item(tcx, trait_id);
    if let Some(tr) = out
        .reqs
        .iter()
        .chain(&out.pin_reqs)
        .find(|tr| tr.def_id == trait_id && tr.args == own)
    {
        return cx.err(span, format!("the default body of {} needs the instance {tr} beyond calling the methods of the class declared before it", tcx.def_path_str(def_id)));
    }
    // A binder at Self is bound at every instance that sets the field from this function. Two
    // kinds can be: a destructor, which needs no body of the impl (assemble.rs default_drops),
    // and a supertrait of the class, whose instance rustc chooses at the impl's type
    // (assemble.rs default_supers). No instance names any other binder at Self.
    let self_ty = rustc_middle::ty::GenericArg::from(tcx.types.self_param);
    let destruct = tcx.lang_items().destruct_trait();
    let class_params = tcx.generics_of(trait_id).count();
    let supers = cx.supertraits(rustc_middle::ty::TraitRef::new(tcx, trait_id, own));
    for tr in out.reqs.iter().chain(&out.pin_reqs) {
        let at_self = tr.args.iter().any(|a| a.walk().any(|g| g == self_ty));
        let of_method = tr.args.iter().flat_map(|a| a.walk()).any(|g| matches!(g.as_type().map(|t| t.kind()), Some(rustc_middle::ty::Param(p)) if p.index as usize >= class_params));
        let supertrait = supers.contains(tr) && !out.pin_reqs.contains(tr);
        if at_self && (of_method || !(Some(tr.def_id) == destruct || supertrait)) {
            return cx.err(span, format!("the default body of {} needs the instance {tr} at Self, which the instances that use it do not name", tcx.def_path_str(def_id)));
        }
    }
    out.name = format!("{}.default", cx.lean_name(def_id)?);
    // The associated types follow Self, the first binder.
    out.generics = match out.generics.split_once('}') {
        Some((first, rest)) if first.trim_start().starts_with("{Self ") => {
            format!("{first}}}{types}{rest}")
        }
        _ => {
            return cx.err(
                span,
                format!(
                    "the binders {} of a provided method do not start with Self",
                    out.generics
                ),
            );
        }
    };
    out.params = format!("{params}{}", out.params);
    Ok(out)
}

/// Runs every pass on one body. With companion set, the body becomes the as_ref_at of an
/// owner's as_ref, and the span is the from_owner call that needs it. With default set, the
/// body is the default of a class field (process_default): its trait, the method and the
/// fields before it. A callee extracted on the way runs without it.
fn process_at<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def_id: DefId,
    companion: Option<rustc_span::Span>,
    default: Option<(DefId, DefId, Vec<String>)>,
) -> Res<FnOut<'tcx>> {
    let class = cx.in_class.replace(default.as_ref().map(|d| d.0));
    let outer_default = cx.default_body.replace(default);
    let result = process_in(cx, def_id, companion);
    *cx.default_body.borrow_mut() = outer_default;
    *cx.in_class.borrow_mut() = class;
    result
}

fn process_in<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def_id: DefId,
    companion: Option<rustc_span::Span>,
) -> Res<FnOut<'tcx>> {
    let local = def_id.expect_local();
    if cx.bodiless(def_id) {
        return cx.err(
            cx.tcx.def_span(def_id),
            "an intrinsic or a foreign item has no body to translate",
        );
    }
    let kept = cx.failed_mir.borrow().get(&def_id).cloned();
    let mir = match kept {
        Some(mir) => mir,
        None => {
            let steal = cx.tcx.mir_built(local);
            if steal.is_stolen() {
                return cx.err(cx.tcx.def_span(def_id), "mir_built was already stolen");
            }
            steal.borrow().clone()
        }
    };
    // The passes run with the bounds of this item in scope. A callee extracted on the way
    // sets its own and puts these back.
    let outer = cx.enter(def_id);
    crate::futcount::record(cx, def_id, &mir);
    let path = names::path(cx.tcx, def_id)
        .map(|p| names::rust_path(&p))
        .unwrap_or_default();
    let before = cx.current.replace(path);
    // The caller may be in the middle of its own body. The associated types it named so
    // far are kept aside, because this body collects its own from an empty list.
    let named = std::mem::take(&mut *cx.proj_reqs.borrow_mut());
    let needs = std::mem::take(&mut *cx.size_needs.borrow_mut());
    let cell_needs = std::mem::take(&mut *cx.cell_needs.borrow_mut());
    let result = passes(cx, &mir, companion);
    if result.is_err() {
        cx.failed_mir.borrow_mut().entry(def_id).or_insert(mir);
    }
    *cx.cell_needs.borrow_mut() = cell_needs;
    *cx.size_needs.borrow_mut() = needs;
    *cx.proj_reqs.borrow_mut() = named;
    *cx.current.borrow_mut() = before;
    *cx.env.borrow_mut() = outer;
    result
}

fn passes<'tcx>(
    cx: &Cx<'_, 'tcx>,
    mir: &rustc_middle::mir::Body<'tcx>,
    companion: Option<rustc_span::Span>,
) -> Res<FnOut<'tcx>> {
    // Only this body is the variant. Callees that it extracts on the way are not.
    let mut lend = cx.variant_lend.take();
    let mut body = crate::lower::lower(cx, mir)?;
    crate::dynfut::run(cx, &mut body)?;
    // A root is called by code that is not extracted, which can pass a callable with state.
    // A root's callable type parameter is written as an FnSt that threads its state, in the
    // form of a variant 'lend under the root's own name (captures.rs root_lend_param). Any
    // other callable with hidden state is checked by fn_mut_params. Extracted callers pass
    // closures that the captures pass and the variants 'lend check.
    let root = names::path(cx.tcx, body.def_id)
        .is_ok_and(|p| crate::config::any_glob(&cx.cfg.roots, &names::rust_path(&p)));
    if root && lend.is_none() {
        lend = crate::captures::root_lend_param(cx, body.def_id)?;
        crate::captures::fn_mut_params(cx, &body, lend)?;
    }
    if let Some(index) = lend {
        crate::fnstate::callee(cx, &mut body, index)?;
    }
    crate::fnstate::arg_lent(cx, &mut body)?;
    if cx.cfg.raw() {
        crate::raw::run(cx, &mut body)?;
    }
    crate::erase::run(cx, &mut body)?;
    crate::await_::run(cx, &mut body)?;
    crate::dump::maybe(cx, &body, "after await");
    crate::select::run(cx, &mut body)?;
    crate::exact::run(cx, &body)?;
    crate::split::run(cx, &mut body)?;
    crate::forward::run(cx, &mut body)?;
    crate::poll::run(cx, &mut body)?;
    crate::borrows::run(cx, &mut body)?;
    crate::drops_gen::run(cx, &mut body)?;
    crate::simplify::tidy(&mut body);
    crate::simplify::dead_code(cx, &mut body)?;
    crate::simplify::tidy(&mut body);
    if let Some(span) = companion {
        crate::raw_bytes::as_ref_at(cx, &mut body, span)?;
    }
    let shape = crate::structure::analyze(cx, &mut body)?;
    let mut out = crate::emit_fn::emit_fn(cx, &body, &shape)?;
    // The sizes the body takes as binders, which its callers bind (exact.rs size_need).
    out.sizes = std::mem::take(&mut *cx.size_needs.borrow_mut());
    for t in &out.sizes {
        let binder = format!(
            "Commonware.Std.MemSize ({})",
            cx.ty_in(*t, cx.tcx.def_span(body.def_id))?
        );
        if !out.pin_binders.contains(&binder) {
            out.pin_binders.push(binder);
        }
    }
    // The Cell instances of type parameters that the body keeps in cells, which its users give
    // (cells.rs settle).
    let needs = std::mem::take(&mut *cx.cell_needs.borrow_mut());
    out.cells = crate::cells::settle(cx, body.def_id, needs)?;
    for t in &out.cells {
        let binder = format!(
            "Commonware.Cell {}",
            cx.ty_in(*t, cx.tcx.def_span(body.def_id))?
        );
        if !out.pin_binders.contains(&binder) {
            out.pin_binders.push(binder);
        }
    }
    Ok(out)
}

/// Appends where rules of the borrows pass fired to the file COMMONWARE_EXTRACT_BORROW_LOG
/// names. Used to audit which functions a rule touches.
fn write_borrow_log(cx: &Cx<'_, '_>) -> Res<()> {
    use std::io::Write;
    let Some(path) = std::env::var_os("COMMONWARE_EXTRACT_BORROW_LOG") else {
        return Ok(());
    };
    let mut lines = std::mem::take(&mut *cx.borrow_log.borrow_mut());
    lines.sort();
    lines.dedup();
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    for line in lines {
        writeln!(file, "{line}").map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    Ok(())
}
