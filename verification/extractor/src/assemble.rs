//! Orders definitions, computes instance binders and writes the output files.

use crate::{cx::Cx, emit_fn::FnOut, emit_types::TypeOut, ir::Res};
use rustc_hir::def_id::DefId;
use rustc_middle::ty::{self, TypeVisitableExt};
use std::{collections::HashMap, path::Path};

/// Depth-first postorder over deps, so every definition follows what it uses. A definition
/// that uses itself is left to its own emission (fixed_point). The error is a cycle of two or
/// more definitions, as their indices along it.
fn topo(
    n: usize,
    deps: &dyn Fn(usize) -> Vec<usize>,
    starts: &[usize],
) -> Result<Vec<usize>, Vec<usize>> {
    fn visit(
        i: usize,
        deps: &dyn Fn(usize) -> Vec<usize>,
        state: &mut [u8],
        path: &mut Vec<usize>,
        out: &mut Vec<usize>,
    ) -> Result<(), Vec<usize>> {
        match state[i] {
            2 => return Ok(()),
            1 => {
                let at = path.iter().position(|&j| j == i).unwrap_or(0);
                return Err(path[at..].to_vec());
            }
            _ => {}
        }
        state[i] = 1;
        path.push(i);
        for d in deps(i) {
            if d != i {
                visit(d, deps, state, path, out)?;
            }
        }
        path.pop();
        state[i] = 2;
        out.push(i);
        Ok(())
    }
    let mut state = vec![0u8; n];
    let mut path = Vec::new();
    let mut out = Vec::new();
    for &s in starts.iter().chain((0..n).collect::<Vec<_>>().iter()) {
        visit(s, deps, &mut state, &mut path, &mut out)?;
    }
    Ok(out)
}

/// The error of a cycle that topo found: located at its first definition, with the Rust path of
/// each one along it.
fn cycle_error(
    cx: &Cx<'_, '_>,
    cycle: &[usize],
    def: impl Fn(usize) -> DefId,
    why: &str,
) -> String {
    let tcx = cx.tcx;
    let mut path: Vec<String> = cycle.iter().map(|&i| tcx.def_path_str(def(i))).collect();
    path.extend(path.first().cloned());
    let span = cycle
        .first()
        .map(|&i| tcx.def_span(def(i)))
        .unwrap_or(rustc_span::DUMMY_SP);
    format!(
        "{}: mutual recursion through definitions {}: {why}",
        cx.loc(span),
        path.join(" -> ")
    )
}

/// Renders instance binders in an order Lean accepts. Rendering a bound can name
/// associated types, and the traits of those become earlier binders.
pub fn binder_closure<'tcx>(
    cx: &Cx<'_, 'tcx>,
    all: Vec<ty::TraitRef<'tcx>>,
    span: rustc_span::Span,
) -> Res<(Vec<String>, Vec<ty::TraitRef<'tcx>>)> {
    binder_closure_given(cx, all, &[], span)
}

/// binder_closure where the bounds in `given` are met by binders of their own (the classes
/// of pinned bounds, emit_fn.rs), so naming their associated types adds no binder.
pub fn binder_closure_given<'tcx>(
    cx: &Cx<'_, 'tcx>,
    all: Vec<ty::TraitRef<'tcx>>,
    given: &[ty::TraitRef<'tcx>],
    span: rustc_span::Span,
) -> Res<(Vec<String>, Vec<ty::TraitRef<'tcx>>)> {
    let mut texts = Vec::new();
    let mut closed: Vec<ty::TraitRef<'tcx>> = Vec::new();
    let mut work: Vec<ty::TraitRef<'tcx>> = all.into_iter().rev().collect();
    while let Some(tr) = work.pop() {
        cx.proj_reqs.borrow_mut().clear();
        let text = instance_binder(cx, tr, span)?;
        let extra: Vec<ty::TraitRef<'tcx>> = cx.proj_reqs.borrow_mut().drain(..).collect();
        let missing: Vec<_> = extra
            .into_iter()
            .filter(|e| !closed.contains(e) && *e != tr && !given.contains(e))
            .collect();
        if !missing.is_empty() {
            work.push(tr);
            work.extend(missing);
            continue;
        }
        // Two references that differ only in how rustc holds an associated type have one
        // text, and Lean needs the binder once.
        if !closed.contains(&tr) && !texts.contains(&text) {
            closed.push(tr);
            texts.push(text);
            texts.extend(evidence_binder(cx, tr, span)?);
        }
    }
    Ok((texts, closed))
}

/// The Lean class that stands for a pure std trait in the hand models of collections.
///
/// ```text
///  K: Ord    [core.cmp.Ord K] [_root_.Ord K]       a BTreeMap model compares keys with it
///  K: Eq     [core.cmp.Eq K] [DecidableEq K]       a HashMap model finds keys with it
/// ```
///
/// Stated assumption: for every type that is used as a key, the Lean instance agrees with
/// the Rust impl, and that impl is a pure total function.
pub fn evidence_binder<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tr: ty::TraitRef<'tcx>,
    span: rustc_span::Span,
) -> Res<Option<String>> {
    use rustc_span::sym;
    let class = if cx.tcx.is_diagnostic_item(sym::Ord, tr.def_id) {
        "_root_.Ord"
    } else if cx.tcx.is_diagnostic_item(sym::Eq, tr.def_id) {
        "DecidableEq"
    } else {
        return Ok(None);
    };
    Ok(Some(format!("{class} {}", cx.ty(tr.self_ty(), span)?)))
}

pub fn instance_binder<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tr: ty::TraitRef<'tcx>,
    span: rustc_span::Span,
) -> Res<String> {
    // A type argument may hold a mutable reference (Option<&mut V>). As a type it is the same
    // with the referent in place, as a call writes it (Emit::named_args).
    let was = cx.carrier.replace(true);
    let text = instance_binder_in(cx, tr, span);
    cx.carrier.set(was);
    text
}

fn instance_binder_in<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tr: ty::TraitRef<'tcx>,
    span: rustc_span::Span,
) -> Res<String> {
    let mut text = cx.trait_name(tr.def_id)?;
    for a in tr.args.iter() {
        match a.kind() {
            ty::GenericArgKind::Lifetime(_) => {}
            // A &mut [T] that is a trait argument itself is the value core.slice.MutSlice T, as a
            // call passes it (Emit::named_args).
            ty::GenericArgKind::Type(t)
                if crate::types::mut_pointee(t)
                    .is_some_and(|i| matches!(i.kind(), ty::Slice(_))) =>
            {
                let Some(ty::Slice(e)) = crate::types::mut_pointee(t).map(|i| i.kind()) else {
                    unreachable!()
                };
                cx.external(
                    "core.slice.MutSlice",
                    "helper: a &mut [T] used as a value (DESIGN.md 4.4)".into(),
                );
                text.push_str(&format!(" (core.slice.MutSlice {})", cx.ty_in(*e, span)?));
            }
            ty::GenericArgKind::Type(t) => text.push_str(&format!(" {}", cx.ty(t, span)?)),
            ty::GenericArgKind::Const(c) => text.push_str(&format!(" {}", cx.const_arg(c, span)?)),
        }
    }
    Ok(text)
}

/// The text of Funs.lean after the header.
///
/// Instance binders: a definition asks its caller for every trait obligation that only the
/// caller can resolve. The emitter already collected them, including those of its callees.
pub fn functions<'tcx>(cx: &Cx<'_, 'tcx>, mut fns: Vec<FnOut<'tcx>>) -> Res<String> {
    let tcx = cx.tcx;
    let impls: Vec<DefId> = cx.impls.borrow().clone();
    let impls = &impls[..];
    let index: HashMap<DefId, usize> = fns.iter().enumerate().map(|(i, f)| (f.def, i)).collect();
    // The Drop impls whose instances the wired destructor of each Drop impl resolves.
    let drop_trait = tcx.lang_items().drop_trait();
    let mut drop_deps: HashMap<DefId, Vec<DefId>> = HashMap::new();
    for imp in impls.iter().filter(|imp| {
        tcx.impl_opt_trait_ref(**imp)
            .map(|t| t.skip_binder().def_id)
            == drop_trait
    }) {
        drop_deps.insert(*imp, crate::emit_types::field_drop_impls(cx, *imp)?);
    }
    // A definition follows the items it names and every method of the impls whose
    // instances it uses, because an instance is emitted right after its last method. A
    // method of a Drop impl also follows the Drop impls its wired destructor resolves.
    // A method whose body uses the instance of its own impl reaches itself through the callee
    // that takes that instance: a knot. Its instance is built from its other fields and the
    // function of the method's fixed point, so it follows the other methods of its impl.
    let knots: Vec<Option<DefId>> = fns
        .iter()
        .map(|f| {
            tcx.trait_impl_of_assoc(f.def)
                .filter(|own| f.impl_deps.contains(own))
        })
        .collect();
    let deps = |i: usize| -> Vec<usize> {
        let mut out: Vec<usize> = fns[i]
            .deps
            .iter()
            .filter_map(|(d, _)| index.get(d).copied())
            .collect();
        if let Some(own) = knots[i] {
            let others = tcx
                .associated_items(own)
                .in_definition_order()
                .filter(|a| a.is_fn() && a.def_id != fns[i].def);
            out.extend(others.filter_map(|a| index.get(&a.def_id).copied()));
            out.extend(
                local_defaults(cx, own)
                    .iter()
                    .filter_map(|d| index.get(d).copied()),
            );
        }
        let own = tcx.trait_impl_of_assoc(fns[i].def);
        let wired = own
            .and_then(|imp| drop_deps.get(&imp))
            .into_iter()
            .flatten();
        for imp in fns[i]
            .impl_deps
            .iter()
            .filter(|imp| own != Some(**imp))
            .chain(wired)
        {
            let methods = tcx
                .associated_items(*imp)
                .in_definition_order()
                .filter(|a| a.is_fn());
            out.extend(methods.filter_map(|a| index.get(&a.def_id).copied()));
            out.extend(
                local_defaults(cx, *imp)
                    .iter()
                    .filter_map(|d| index.get(d).copied()),
            );
        }
        out
    };
    // Impl methods come first so their instances exist before other code uses the class.
    let starts: Vec<usize> = (0..fns.len())
        .filter(|i| tcx.trait_impl_of_assoc(fns[*i].def).is_some())
        .collect();
    // A fixed point is written for one function that reaches itself (fixed_point): two or more
    // that reach each other, also through a closure or an async body, have none.
    let order = topo(fns.len(), &deps, &starts).map_err(|c| {
        cycle_error(
            cx,
            &c,
            |i| fns[i].def,
            "a fixed point is written only for one function that reaches itself (Core/Fix.lean)",
        )
    })?;
    // The tables of stored futures that each definition takes as binders: those of the futures
    // its text names and those its callees take, callees first in order (dynfut.rs).
    let mut tables: Vec<Vec<String>> = Vec::new();
    for f in &fns {
        let lines: Vec<&str> = f.lines.iter().map(|(_, l)| l.as_str()).collect();
        tables.push(crate::dynfut::table_binders(
            cx,
            &format!(
                "{} {} {}\n{}",
                f.generics,
                f.params,
                f.ret,
                lines.join("\n")
            ),
        ));
    }
    for &i in &order {
        for j in deps(i) {
            for b in tables[j].clone() {
                if !tables[i].contains(&b) {
                    tables[i].push(b);
                }
            }
        }
    }
    for (f, t) in fns.iter_mut().zip(&tables) {
        f.pin_binders.extend(t.iter().cloned());
    }
    let mut reqs: Vec<Vec<String>> = vec![Vec::new(); fns.len()];
    let mut raw: Vec<Vec<ty::TraitRef<'tcx>>> = vec![Vec::new(); fns.len()];
    let mut out = String::new();
    let mut pending: HashMap<DefId, usize> = HashMap::new();
    let mut emitted: Vec<DefId> = Vec::new();
    // An instance also waits for the default bodies of this crate that it sets fields to.
    let mut users: HashMap<DefId, Vec<DefId>> = HashMap::new();
    for imp in impls {
        let extracted = tcx
            .associated_items(*imp)
            .in_definition_order()
            .filter(|a| a.is_fn() && index.contains_key(&a.def_id));
        let defaults: Vec<DefId> = local_defaults(cx, *imp)
            .into_iter()
            .filter(|d| index.contains_key(d))
            .collect();
        for d in &defaults {
            users.entry(*d).or_default().push(*imp);
        }
        let mut waits = extracted.count() + defaults.len();
        // It also follows the instances that its fields set from default bodies name: it waits
        // for every method of their impls, the last of which writes that instance first.
        for j in default_super_impls(cx, *imp, tcx.def_span(*imp))? {
            for a in tcx
                .associated_items(j)
                .in_definition_order()
                .filter(|a| a.is_fn() && index.contains_key(&a.def_id))
            {
                users.entry(a.def_id).or_default().push(*imp);
                waits += 1;
            }
        }
        pending.insert(*imp, waits);
    }
    for &i in &order {
        let f = &fns[i];
        let span = tcx.def_span(f.def);
        if let Some(imp) = tcx.trait_impl_of_assoc(f.def) {
            for n in crate::emit_fn::erased_consts(cx, imp)? {
                let used = crate::emit_fn::names_word(&f.params, &n)
                    || crate::emit_fn::names_word(&f.ret, &n)
                    || f.lines
                        .iter()
                        .any(|(_, l)| crate::emit_fn::names_word(l, &n));
                if used {
                    return cx.err(span, format!("the const parameter {n} of the impl does not occur in its Lean instance head (an array has no length in Lean), and {} uses it", f.name));
                }
            }
        }
        let mut all = f.reqs.clone();
        all.retain(|tr| tr.has_param() && !cx.is_marker(tr.def_id));
        let (texts, closed) = binder_closure_given(cx, all, &f.pin_reqs, span)?;
        reqs[i] = texts;
        raw[i] = closed;
        let all: Vec<String> = f.pin_binders.iter().chain(&reqs[i]).cloned().collect();
        let generics = tcx.generics_of(f.def);
        let params: Vec<String> = (0..generics.count())
            .map(|k| generics.param_at(k, tcx))
            .map(|p| crate::types::param_ident(p.name.as_str(), p.index))
            .collect();
        crate::overlap::binders_apart(cx, &all, &params, span)?;
        let binders: String = all.iter().map(|r| format!(" [{r}]")).collect();
        let hole = f
            .ret
            .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '.'))
            .any(|w| w == "_");
        let pins: String = f.pins.iter().map(|p| format!("{p}; ")).collect();
        let knot_imp = knots[i];
        if f.deps.iter().any(|(d, _)| *d == f.def) || knot_imp.is_some() {
            out.push_str(&fixed_point(cx, f, knot_imp, &binders, &pins, hole)?);
        } else if hole {
            // Lean fills the hidden result type from the body.
            out.push_str(&format!(
                "\ndef {}{}{binders}{} := {pins}show M {} from do\n",
                f.name, f.generics, f.params, f.ret
            ));
        } else {
            out.push_str(&format!(
                "\ndef {}{}{binders}{} : M {} := {pins}do\n",
                f.name, f.generics, f.params, f.ret
            ));
        }
        if !(f.deps.iter().any(|(d, _)| *d == f.def) || knot_imp.is_some()) {
            for (ind, line) in &f.lines {
                out.push_str(&format!("{}{line}\n", "  ".repeat(*ind)));
            }
        }
        // The companion of an owner's as_ref has the same body but its last row, so it asks
        // for the same instances (raw_bytes.rs as_ref_at).
        if let Some(c) = cx.companions.borrow().get(&f.def) {
            out.push_str(&format!(
                "\ndef {}{}{binders}{} : M {} := {pins}do\n",
                c.name, c.generics, c.params, c.ret
            ));
            for (ind, line) in &c.lines {
                out.push_str(&format!("{}{line}\n", "  ".repeat(*ind)));
            }
        }
        // The variant 'lend has the same body but for the calls of its callable, so it asks
        // for the same instances (fnstate.rs).
        if let Some((_, c)) = cx.lend_variants.borrow().get(&f.def) {
            if c.deps.iter().any(|(d, _)| *d == f.def) {
                return cx.err(span, format!("{} calls itself", c.name));
            }
            out.push_str(&format!(
                "\ndef {}{}{binders}{} : M {} := {pins}do\n",
                c.name, c.generics, c.params, c.ret
            ));
            for (ind, line) in &c.lines {
                out.push_str(&format!("{}{line}\n", "  ".repeat(*ind)));
            }
        }
        // A call may name an impl method directly (drops_gen.rs sync_lent_site): with no use
        // of its trait that asks for the instance, the method is a function of its own.
        let mut done: Vec<DefId> = tcx
            .trait_impl_of_assoc(f.def)
            .into_iter()
            .filter(|imp| pending.contains_key(imp))
            .collect();
        done.extend(users.get(&f.def).into_iter().flatten());
        for imp in done {
            let left = pending.get_mut(&imp).expect("impl of a queued method");
            *left -= 1;
            if *left == 0 {
                // The instance asks for what its methods ask for, as far as that only
                // mentions the parameters of the impl.
                let own = tcx.generics_of(imp).count() as u32;
                let mut binders: Vec<String> = Vec::new();
                for a in tcx
                    .associated_items(imp)
                    .in_definition_order()
                    .filter(|a| a.is_fn())
                {
                    let Some(j) = index.get(&a.def_id) else {
                        continue;
                    };
                    // A binder for a bound that fixes associated types is kept as text. It
                    // belongs to the instance unless it names a parameter of the method.
                    let own_names: Vec<String> = tcx
                        .generics_of(a.def_id)
                        .own_params
                        .iter()
                        .map(|p| crate::types::param_ident(p.name.as_str(), p.index))
                        .collect();
                    for pin in &fns[*j].pin_binders {
                        let of_method = pin
                            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                            .any(|w| own_names.iter().any(|n| n == w));
                        if !of_method && !binders.contains(pin) {
                            binders.push(pin.clone());
                        }
                    }
                    for tr in &raw[*j] {
                        let outer = tr.args.iter().flat_map(|g| g.walk()).all(|g| {
                            !matches!(g.as_type().map(|t| t.kind()), Some(ty::Param(p)) if p.index >= own)
                        });
                        let text = instance_binder(cx, *tr, span)?;
                        if outer && !binders.contains(&text) {
                            binders.push(text);
                            binders.extend(evidence_binder(cx, *tr, span)?);
                        }
                    }
                }
                for text in binder_closure(cx, default_reqs(cx, imp, span)?, span)?.0 {
                    if !binders.contains(&text) {
                        binders.push(text);
                    }
                }
                out.push_str(&instance(cx, imp, &binders)?);
                if let Some(wired) = drop_deps.get(&imp) {
                    // The destructor of a field never falls back to the uninterpreted one
                    // because the instance it needs comes later or is missing.
                    if let Some(late) = wired.iter().find(|w| !emitted.contains(*w)) {
                        let ty = tcx
                            .type_of(*late)
                            .instantiate_identity()
                            .skip_normalization();
                        return cx.err(span, format!("the destructor of {} drops a field that reaches {ty}, whose Drop impl is not extracted before it: extract that Drop impl (a root such as {}::Drop)", tcx.type_of(imp).instantiate_identity().skip_normalization(), tcx.def_path_str(ty.ty_adt_def().map(|a| a.did()).unwrap_or(*late))));
                    }
                    out.push_str(&crate::emit_types::wired_destructor(cx, imp, &binders)?);
                }
                emitted.push(imp);
                flush_late(cx, &emitted, &mut out);
            }
        }
    }
    // Impls without methods have nothing to wait for. Each goes before the text so far, so
    // one that names the instance of another of them would come first.
    let early: Vec<DefId> = impls
        .iter()
        .copied()
        .filter(|i| pending.get(i) == Some(&0) && !emitted.contains(i))
        .collect();
    for imp in &early {
        let span = tcx.def_span(*imp);
        if let Some(j) = default_super_impls(cx, *imp, span)?
            .into_iter()
            .find(|j| early.contains(j))
        {
            return cx.err(span, format!("the instance of {} names the instance of {}, and no method of either orders the two", tcx.def_path_str(*imp), tcx.def_path_str(j)));
        }
        let binders = binder_closure(cx, default_reqs(cx, *imp, span)?, span)?.0;
        out = format!("{}{out}", instance(cx, *imp, &binders)?);
    }
    // The destructors of associated types that wait for a Drop impl. One whose Drop impl was
    // never written would name an instance that does not exist.
    flush_late(cx, &emitted, &mut out);
    if let Some((imp, reached, _)) = cx.late_destructs.borrow().first() {
        let late = reached
            .iter()
            .find(|d| !emitted.contains(*d))
            .copied()
            .unwrap_or(*imp);
        let ty = tcx
            .type_of(late)
            .instantiate_identity()
            .skip_normalization();
        let root = tcx.def_path_str(ty.ty_adt_def().map(|a| a.did()).unwrap_or(late));
        return cx.err(tcx.def_span(*imp), format!("the destructor of an associated type of {} reaches {ty}, whose Drop impl is not extracted: extract that Drop impl (a root such as {root}::Drop)", tcx.def_path_str(*imp)));
    }
    // The tables of stored futures, after every body they run.
    let krate = tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE).to_string();
    let needs = |head: &str| {
        fns.iter()
            .zip(&tables)
            .any(|(f, t)| f.name == head && !t.is_empty())
    };
    out.push_str(&crate::dynfut::tables(cx, &krate, &needs)?);
    Ok(out)
}

/// Writes each destructor of an associated type that waits for Drop impls (instance_in) once
/// the instances of all of them are written, in the order the instances declared them.
///
/// ```text
///  impl Deref for Pane { type Target = Inner }     Inner holds a D, and impl Drop for D
///
///  instance Pane.Deref                  the methods of the impl, then its instance
///  instance D.Drop, D.instDestruct      after D's drop method, which comes later
///  instance Pane.Deref.destruct_Target  names D.instDestruct: written here
/// ```
fn flush_late(cx: &Cx<'_, '_>, emitted: &[DefId], out: &mut String) {
    let mut late = cx.late_destructs.borrow_mut();
    let (ready, wait): (Vec<_>, Vec<_>) = late
        .drain(..)
        .partition(|(_, reached, _)| reached.iter().all(|d| emitted.contains(d)));
    for (_, _, text) in ready {
        out.push_str(&text);
    }
    *late = wait;
}

/// The parameters of a definition as its text writes them: the name and the type of each
/// (name : type). None when the text holds anything else.
fn param_list(params: &str) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, c) in params.char_indices() {
        match c {
            '(' => {
                if depth == 0 {
                    start = i + 1;
                }
                depth += 1;
            }
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    let (name, ty) = params[start..i].split_once(" : ")?;
                    if ty.contains(":=") {
                        return None;
                    }
                    out.push((name.trim().to_string(), ty.trim().to_string()));
                }
            }
            c if depth == 0 && !c.is_whitespace() => return None,
            _ => {}
        }
    }
    (depth == 0).then_some(out)
}

/// The text with every call of the function name replaced by rec: the name as a whole word,
/// not the prefix of another name (name.closure_0).
fn replace_calls(text: &str, name: &str, rec: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(name) {
        let before = rest[..at].chars().last();
        let after = rest[at + name.len()..].chars().next();
        let word = |c: Option<char>| {
            c.is_some_and(|c| {
                c.is_alphanumeric() || c == '_' || c == '.' || c == '\'' || c == '\u{bb}'
            })
        };
        out.push_str(&rest[..at]);
        if word(before) || word(after) {
            out.push_str(name);
        } else {
            out.push_str(rec);
        }
        rest = &rest[at + name.len()..];
    }
    out.push_str(rest);
    out
}

/// A function that reaches itself, directly or through the instance of its own impl (knot),
/// as the least fixed point of its body (Core/Fix.lean). The body takes the function as fix'
/// and its parameters as one tuple args', names Rust cannot write. Inside the body the
/// instance of the impl is NAME.of over fix' (overlap.rs resolve), and a direct call is fix'.
///
/// ```text
///  def F.body (fix' : (A × B) → M R) (args' : A × B) : M R := do
///    let a : A := args'.1
///    let b : B := args'.2
///    ..
///  theorem F.body_mono : Commonware.M.FMono F.body := by ..
///  def F (a : A) (b : B) : M R := Commonware.M.fix F.body F.body_mono (a, b)
/// ```
fn fixed_point<'tcx>(
    cx: &Cx<'_, 'tcx>,
    f: &FnOut<'tcx>,
    knot: Option<DefId>,
    binders: &str,
    pins: &str,
    hole: bool,
) -> Res<String> {
    let tcx = cx.tcx;
    let span = tcx.def_span(f.def);
    let how = if knot.is_some() {
        "through the instance of its own impl"
    } else {
        "by a call of itself"
    };
    let refuse = |why: &str| {
        cx.err(
            span,
            format!("{} reaches itself {how}: {why}", tcx.def_path_str(f.def)),
        )
    };
    if !f.generics.is_empty() || !binders.is_empty() || !pins.is_empty() || hole {
        return refuse(
            "its fixed point is written for a function without type parameters, instance binders or a hidden result type",
        );
    }
    if crate::drops_gen::lent_method(cx, f.def).is_some() {
        return refuse(
            "its method takes the drops of its caller's unwind edge as lent (LENT_METHODS), which its fixed point does not thread",
        );
    }
    if f.params.contains(":=") {
        return refuse(
            "a parameter has a default value, as the drops that sync_lent lends it, and its fixed point takes its parameters as one tuple without defaults",
        );
    }
    // The drop of a value of its own type inside Drop::drop goes through the destructor of the
    // type, which the instance of the fixed point does not stand for.
    if knot
        .zip(tcx.lang_items().drop_trait())
        .is_some_and(|(imp, d)| {
            tcx.impl_trait_ref(imp)
                .instantiate_identity()
                .skip_normalization()
                .def_id
                == d
        })
    {
        return refuse(
            "its drop drops a value of its own type, a destructor that reaches itself, for which no fixed point is written",
        );
    }
    let Some(ps) = param_list(&f.params).filter(|ps| !ps.is_empty()) else {
        return refuse("its fixed point needs parameters written as (name : type)");
    };
    let tys: Vec<&str> = ps.iter().map(|(_, t)| t.as_str()).collect();
    let names: Vec<&str> = ps.iter().map(|(n, _)| n.as_str()).collect();
    let tuple = |xs: &[&str]| {
        if xs.len() == 1 {
            xs[0].to_string()
        } else {
            format!("({})", xs.join(", "))
        }
    };
    let arg_ty = if tys.len() == 1 {
        tys[0].to_string()
    } else {
        format!("({})", tys.join(" \u{d7} "))
    };
    let xs: Vec<String> = (0..ps.len()).map(|k| format!("x{k}'")).collect();
    let xr: Vec<&str> = xs.iter().map(|x| x.as_str()).collect();
    let rec = format!("(fun {} => fix' {})", xs.join(" "), tuple(&xr));
    let mut out = String::new();
    if let Some(imp) = knot {
        if tcx.generics_of(imp).count() > 0 {
            return refuse(
                "the impl has type parameters, and its instance over the fixed point is written for an impl without them",
            );
        }
        let at = crate::names::path(tcx, f.def)
            .map(|p| crate::names::rust_path(&p))
            .unwrap_or_default();
        cx.knots.borrow_mut().insert(at, (imp, rec.clone()));
        let field = crate::names::ident(tcx.item_name(f.def).as_str());
        let fn_ty = format!("{} \u{2192} M {}", tys.join(" \u{2192} "), f.ret);
        out.push_str(&instance_of(cx, imp, &field, &fn_ty)?);
    }
    let direct = f.deps.iter().any(|(d, _)| *d == f.def);
    let body = format!("{}.body", f.name);
    // Each parameter is its projection of the tuple: no match, which the tactic could not split
    // under the binders of the body.
    // The docs name the Rust function, so that a body whose monotonicity the tactic does not
    // prove fails the Lean build at a declaration that says where it comes from.
    let rust = format!("{} ({})", tcx.def_path_str(f.def), cx.loc(span));
    out.push_str(&format!(
        "\n/-- The body of {rust}, over the function of its fixed point. -/"
    ));
    out.push_str(&format!(
        "\ndef {body} (fix' : {arg_ty} \u{2192} M {}) (args' : {arg_ty}) : M {} := do\n",
        f.ret, f.ret
    ));
    for (k, (name, ty)) in ps.iter().enumerate() {
        let last = k + 1 == ps.len();
        let proj = format!("args'{}{}", ".2".repeat(k), if last { "" } else { ".1" });
        out.push_str(&format!("  let {name} : {ty} := {proj}\n"));
    }
    for (ind, line) in &f.lines {
        let line = if direct {
            replace_calls(line, &f.name, &rec)
        } else {
            line.clone()
        };
        out.push_str(&format!("{}{line}\n", "  ".repeat(*ind)));
    }
    out.push_str(&format!("\n/-- The body of {rust} is monotone. -/\ntheorem {body}_mono : Commonware.M.FMono {body} := by\n  intro n g g' hg a\n  unfold {body}\n  fmono_step\n"));
    out.push_str(&format!(
        "\ndef {}{} : M {} :=\n  Commonware.M.fix {body} {body}_mono {}\n",
        f.name,
        f.params,
        f.ret,
        tuple(&names)
    ));
    Ok(out)
}

/// The instance of imp as a function of the method whose field is field (a knot): the fields
/// of the instance, with that one the argument NAME.of takes.
fn instance_of<'tcx>(cx: &Cx<'_, 'tcx>, imp: DefId, field: &str, fn_ty: &str) -> Res<String> {
    let outer = cx.enter(imp);
    let out = instance_in(cx, imp, &[], Some((field, fn_ty)));
    *cx.env.borrow_mut() = outer;
    out
}

/// The default bodies of this crate that the instance of imp sets fields to: the provided
/// methods of its trait that it does not replace, when Cx::provided_default holds.
fn local_defaults(cx: &Cx<'_, '_>, imp: DefId) -> Vec<DefId> {
    let tcx = cx.tcx;
    let Some(tr) = tcx.impl_opt_trait_ref(imp) else {
        return Vec::new();
    };
    let trait_id = tr.skip_binder().def_id;
    let replaced: Vec<DefId> = tcx
        .associated_items(imp)
        .in_definition_order()
        .filter_map(|a| a.trait_item_def_id())
        .collect();
    tcx.associated_items(trait_id)
        .in_definition_order()
        .filter(|a| {
            a.is_fn()
                && !replaced.contains(&a.def_id)
                && a.def_id.is_local()
                && cx.provided_default(a.def_id)
        })
        .map(|a| a.def_id)
        .collect()
}

/// A local trait impl as an instance of the trait's class. Fields are the impl's items. The
/// head is written under the bounds of the impl, so that a type parameter that they make a
/// future is Future T, as in the binders and in the methods.
fn instance<'tcx>(cx: &Cx<'_, 'tcx>, imp: DefId, binders: &[String]) -> Res<String> {
    let outer = cx.enter(imp);
    let out = instance_in(cx, imp, binders, None);
    *cx.env.borrow_mut() = outer;
    out
}

/// The head of the instance of imp at a hand class whose header takes the instances of the
/// trait's supertraits (Cx::dependent_classes), with each of those by name: the instance of the
/// impl of this crate that rustc chose for it at the type of imp. Lean's search would find
/// none, because the guard hides every instance (guard.rs). The methods of imp follow that
/// impl (emit_fn.rs), so its instance comes first. Any other class: the head as it is.
///
/// ```text
///  impl DerefMut for Cached<T>    instance .. : @core.ops.deref.DerefMut (Cached T) D :=
///                                   letI : core.ops.deref.Deref (Cached T) := D
///                                   { deref_mut := .. }
///                                 D: the instance of impl Deref for Cached<T>
/// ```
///
/// Returns the head and, for the body, each supertrait's class head with its instance. None
/// for any other class.
fn dependent_head<'tcx>(
    cx: &Cx<'_, 'tcx>,
    imp: DefId,
    tr: ty::TraitRef<'tcx>,
    head: &str,
    span: rustc_span::Span,
) -> Res<Option<(String, Vec<(String, String)>)>> {
    if !cx.dependent_classes.contains(&cx.lean_name(tr.def_id)?) {
        return Ok(None);
    }
    let tenv = ty::TypingEnv::non_body_analysis(cx.tcx, imp);
    let mut out = format!("@{head}");
    let mut binds = Vec::new();
    for sup in cx.supertraits(tr) {
        match cx.need_all(sup, tenv, span)?.top {
            Some(i) if i.is_local() && cx.impls.borrow().contains(&i) => {
                let inst = crate::overlap::local_instance_name(cx, i);
                out.push_str(&format!(" {inst}"));
                binds.push((instance_binder(cx, sup, span)?, inst));
            }
            _ => return cx.err(span, format!("the instance of {} takes the instance of {sup}, which rustc resolves to no impl of this crate that is extracted", cx.tcx.def_path_str(imp))),
        }
    }
    Ok(Some((out, binds)))
}

/// The instance of imp. With knot (field, type), NAME.of instead: a function of the value of
/// that field (instance_of).
fn instance_in<'tcx>(
    cx: &Cx<'_, 'tcx>,
    imp: DefId,
    binders: &[String],
    knot: Option<(&str, &str)>,
) -> Res<String> {
    let tcx = cx.tcx;
    let span = tcx.def_span(imp);
    let tr = tcx
        .impl_trait_ref(imp)
        .instantiate_identity()
        .skip_normalization();
    let generics = crate::emit_fn::generic_binders(cx, imp, '{', '}')?;
    let insts: String = binders.iter().map(|b| format!(" [{b}]")).collect();
    let head = instance_binder(cx, tr, span)?;
    let params = tcx.generics_of(imp);
    let vars: Vec<String> = (0..params.count())
        .map(|i| params.param_at(i, tcx))
        .map(|p| crate::types::param_ident(p.name.as_str(), p.index))
        .collect();
    let shape = crate::stubs::head_shape(&head, &vars);
    // Two impls whose Lean heads unify would be one instance for Lean, which takes the last
    // one: [u8; N], &[u8; N], &[u8] and Vec<u8> are all Array U8 (overlap.rs).
    crate::overlap::binders_apart(cx, binders, &vars, span)?;
    let dependent = if knot.is_none() {
        dependent_head(cx, imp, tr, &head, span)?
    } else {
        None
    };
    let mut out = match knot {
        Some((field, ty)) => {
            let own = crate::overlap::local_instance_name(cx, imp);
            format!(
                "\n@[reducible] def {own}.of{generics}{insts} ({field}'fix : {ty}) : {head} where\n"
            )
        }
        None => {
            let keyword = crate::overlap::register(cx, imp, "instance", &head, &vars, binders);
            cx.instance_heads.borrow_mut().push(shape);
            format!(
                "\n{keyword}{generics}{insts} : {} where\n",
                dependent.as_ref().map_or(head.as_str(), |d| d.0.as_str())
            )
        }
    };
    let class_name = cx.trait_name(tr.def_id)?;
    let mut defined: Vec<String> = Vec::new();
    // The value of every field the impl gives.
    let mut given: Vec<(String, String)> = Vec::new();
    // The associated types, and the lines of the other fields.
    let mut types: Vec<(String, String)> = Vec::new();
    let mut others = String::new();
    for item in tcx.associated_items(imp).in_definition_order() {
        // The hidden result type of a method declared with impl Trait: the type the impl's
        // method returns, when the class has a field for it (stubgen.rs rpitit_field).
        if tcx.is_impl_trait_in_trait(item.def_id) {
            if let Some(field) = crate::stubgen::rpitit_field(cx, item.def_id) {
                let value = cx.ty_in(
                    tcx.type_of(item.def_id)
                        .instantiate_identity()
                        .skip_normalization(),
                    span,
                )?;
                out.push_str(&format!("  {field} := {value}\n"));
                given.push((field, value));
            }
            continue;
        }
        let field = crate::names::ident(item.name().as_str());
        // A method that the generated class has no field for stays out of the instance. A
        // call of it through the class is refused where it is made (Emit::callee_head).
        let trait_item = item.trait_item_def_id();
        // The poll of an impl of Future is the field of its Pollable instance below.
        if item.is_fn() && crate::poll::is_future_trait(tcx, tr.def_id) {
            continue;
        }
        if item.is_fn()
            && cx.generated_class(tr.def_id)?
            && trait_item.is_some_and(|m| crate::stubgen::no_field(cx, tr.def_id, m).is_some())
        {
            continue;
        }
        // A method declared with impl Future in its trait gives a future that the translation
        // writes as a computation at every type: this impl's must owe nothing once its poll
        // panicked, like every other impl's (drops_gen.rs rpitit_owes_nothing).
        if let Some(m) = trait_item.filter(|_| item.is_fn()) {
            let sig = tcx.instantiate_bound_regions_with_erased(
                tcx.fn_sig(m).instantiate_identity().skip_normalization(),
            );
            if let ty::Alias(_, alias) = sig.output().kind() {
                if let ty::AliasTyKind::Projection { def_id } = alias.kind {
                    if tcx.is_impl_trait_in_trait(def_id)
                        && cx.future_output(sig.output()).is_some()
                    {
                        if let Some(why) = crate::drops_gen::rpitit_owes_nothing(cx, def_id)? {
                            return cx.err(tcx.def_span(item.def_id), format!("the future of {} is written as a computation that owes nothing once its poll panicked, and {why}: Rust drops that future as its poll left it", tcx.def_path_str(m)));
                        }
                    }
                }
            }
        }
        // The field of a knot is the function of its fixed point (fixed_point refuses a knot on
        // LENT_METHODS, so that field takes no lent).
        let value = if knot.is_some_and(|(k, _)| k == field) {
            format!("{field}'fix")
        } else if item.is_fn() {
            let value = lending_field(
                cx,
                &class_name,
                item.def_id,
                const_params_by_name(cx, item.def_id, cx.lean_name(item.def_id)?),
            )?;
            crate::drops_gen::lent_field(cx, item.def_id, value)?
        } else if item.is_type() {
            cx.ty_in(
                tcx.type_of(item.def_id)
                    .instantiate_identity()
                    .skip_normalization(),
                span,
            )?
        } else {
            // A constant of a concrete impl is a value rustc can compute.
            let ty = tcx
                .type_of(item.def_id)
                .instantiate_identity()
                .skip_normalization();
            let val = tcx
                .const_eval_poly(item.def_id)
                .ok()
                .and_then(|v| v.try_to_scalar_int());
            match (crate::types::int_name(ty), val) {
                (Some(name), Some(s)) if !ty.is_signed() => {
                    format!("({} : {name})", s.to_uint(s.size()))
                }
                _ => return cx.err(span, format!("unsupported associated constant {field}")),
            }
        };
        out.push_str(&format!("  {field} := {value}\n"));
        given.push((field.clone(), value.clone()));
        if item.is_type() {
            types.push((field.clone(), value));
        } else {
            others.push_str(&format!("  {field} := {value}\n"));
        }
        defined.push(field);
    }
    // A provided method that the impl does not replace and whose field has no default in the
    // class: the generated default body, applied to the fields of this instance.
    for item in tcx
        .associated_items(tr.def_id)
        .in_definition_order()
        .filter(|a| a.is_fn())
    {
        let field = crate::names::ident(item.name().as_str());
        if defined.contains(&field) {
            continue;
        }
        if let Some(value) = default_value(cx, imp, tr, item.def_id, &given, span)? {
            out.push_str(&format!("  {field} := {value}\n"));
            others.push_str(&format!("  {field} := {value}\n"));
            given.push((field.clone(), value));
            defined.push(field);
        }
    }
    // A hand-written class can have a field that stands for no item of the Rust trait. The
    // impl says nothing about it, so the instance leaves it uninterpreted.
    let class = cx.trait_name(tr.def_id)?;
    for (field, has_default) in cx.hand_classes.get(&class).map(|f| &f[..]).unwrap_or(&[]) {
        let item = tcx
            .associated_items(tr.def_id)
            .in_definition_order()
            .any(|a| crate::names::ident(a.name().as_str()) == *field);
        if !has_default && !item && !defined.contains(field) {
            let tag = format!("{}::{field}", tcx.def_path_str(imp));
            out.push_str(&format!(
                "  {field} := {}\n",
                crate::drops_gen::opaque_field(cx, tr.def_id, field, &tag)
            ));
        }
    }
    if knot.is_some() {
        return Ok(out);
    }
    // Lean's structure instance asks the search for the instance parameters of the class's
    // constructor even where the head gives them, and the guard leaves the search empty: a letI
    // gives each.
    if let Some((_, binds)) = &dependent {
        let Some((first, fields)) = out.split_once(" where\n") else {
            return cx.err(span, "the head of an instance does not end in where");
        };
        let lets: String = binds
            .iter()
            .map(|(h, i)| format!("  letI : {h} := {i}\n"))
            .collect();
        let body: String = fields.lines().map(|l| format!("  {l}\n")).collect();
        out = format!("{first} :=\n{lets}  {{\n{body}  }}\n");
    }
    // A future with a hand-written poll: the state, its Output and its poll (poll.rs).
    if crate::poll::is_future_trait(tcx, tr.def_id) {
        let output = types
            .iter()
            .find(|(n, _)| n == "Output")
            .map(|(_, t)| t.clone());
        let (Some(output), Some(poll)) = (output, crate::poll::poll_method(tcx, imp)) else {
            return cx.err(span, "an impl of Future without its Output or its poll");
        };
        let self_ty = cx.ty_in(tr.self_ty(), span)?;
        out.push_str(&format!("\ninstance{generics}{insts} : Commonware.Std.Pollable {self_ty} where\n  Output := {output}\n  poll_step := {}\n", cx.lean_name(poll)?));
    }
    if types.is_empty() {
        return Ok(out);
    }
    // A generated class for the bound that fixes these associated types gets its instance
    // too, so a definition under that bound accepts this type.
    let tags: Vec<String> = types
        .iter()
        .map(|(n, t)| format!("{n}_{}", t.replace(|c: char| !c.is_alphanumeric(), "_")))
        .collect();
    let bound = format!("{class}.{}", tags.join("_"));
    let generated = cx.pin_classes.borrow().contains_key(&bound)
        || (cx.provided.contains(&bound) && !cx.hand_classes.contains_key(&bound));
    let own = crate::overlap::local_instance_name(cx, imp);
    if generated {
        out.push_str(&format!(
            "\ninstance {own}.bound{generics}{insts} : {} where\n{others}",
            head.replacen(&class, &bound, 1)
        ));
    }
    // The destructor of each associated type, by the type the impl gives it, for the proofs
    // and hand models that drop a value of the associated type.
    if cx.provided.contains("core.marker.Destruct") {
        let tenv = ty::TypingEnv::non_body_analysis(tcx, imp);
        let walk = crate::destructs::Walk {
            tenv,
            leaf: &|_| false,
            span,
        };
        for item in tcx
            .associated_items(imp)
            .in_definition_order()
            .filter(|a| a.is_type() && !tcx.is_impl_trait_in_trait(a.def_id))
        {
            let field = crate::names::ident(item.name().as_str());
            let Some((_, text)) = types.iter().find(|(n, _)| *n == field) else {
                continue;
            };
            let rust = tcx
                .type_of(item.def_id)
                .instantiate_identity()
                .skip_normalization();
            // A type parameter's destructor is a binder of the instance, found where it is.
            let value = match crate::destructs::term(cx, &walk, rust) {
                Ok(term) => term,
                Err(_) => format!("inferInstanceAs (core.marker.Destruct {text})"),
            };
            // The associated type of this impl's own instance, by name.
            let projected = head.replacen(&class, &format!("{class}.{field} (self := {own})"), 1);
            let drops = value_drop_binders(cx, imp, rust, binders, span)?;
            let text = format!(
                "\ninstance {own}.destruct_{field}{generics}{insts}{drops} : core.marker.Destruct ({projected}) :=\n  {value}\n"
            );
            // A value that reaches a Drop impl of this crate names the instance of its wired
            // destructor, which functions writes after the methods of that impl, so it waits
            // there for that instance.
            let reached = crate::emit_types::reached_drop_impls(cx, tenv, [rust])?;
            if reached.is_empty() {
                out.push_str(&text);
            } else {
                cx.late_destructs.borrow_mut().push((imp, reached, text));
            }
        }
    }
    Ok(out)
}

/// The value of the field of a provided method m at the impl of tr when m's default body is
/// generated (Cx::provided_default): Trait.m.default applied to the impl's values of the fields
/// before m, a field the impl leaves to its default by the same rule. None when m's field is
/// not set that way.
///
/// ```text
///  read_array := fun {c0} => Read.read_array.default (Self := U16) (Cfg := Unit)
///    (read_cfg := U16.Read.read_cfg)
///    (read_vec := Read.read_vec.default (Self := U16) (Cfg := Unit) (read_cfg := ..)) (N := c0)
/// ```
pub fn default_value<'tcx>(
    cx: &Cx<'_, 'tcx>,
    imp: DefId,
    tr: ty::TraitRef<'tcx>,
    m: DefId,
    given: &[(String, String)],
    span: rustc_span::Span,
) -> Res<Option<String>> {
    let tcx = cx.tcx;
    if !generated_default(cx, m)? {
        return Ok(None);
    }
    let name = format!("{}.default", cx.lean_name(m)?);
    // The destructors the default body asks for at Self, bound by name at this instance's types.
    let tenv = ty::TypingEnv::non_body_analysis(tcx, imp);
    let walk = crate::destructs::Walk {
        tenv,
        leaf: &|_| false,
        span,
    };
    let mut lets = String::new();
    let mut close = String::new();
    for t in default_drops(cx, imp, m, span)? {
        let term = crate::destructs::term(cx, &walk, t)?;
        lets.push_str(&format!(
            "(letI : core.marker.Destruct {} := {term}; ",
            cx.ty_in(t, span)?
        ));
        close.push(')');
    }
    // The size of Self, where the default body allocates a vector of it (exact.rs): rustc's
    // layout of the impl's type, or an unknown size when the type has none here.
    let key = cx.lean_name(m)?;
    if cx.sized_defaults.borrow().contains(&key) || cx.imported_sized.contains(&key) {
        let self_ty = tr.self_ty();
        let lean = cx.ty_in(self_ty, span)?;
        let size = match crate::exact::layout_size(cx, tenv, self_ty) {
            Some(bytes) => bytes.to_string(),
            None => format!("Commonware.Std.unknownSize ({lean})"),
        };
        lets.push_str(&format!(
            "(letI : Commonware.Std.MemSize ({lean}) := ⟨{size}⟩; "
        ));
        close.push(')');
    }
    let mut text = format!("{lets}{name} (Self := {})", cx.ty_in(tr.self_ty(), span)?);
    for (field, _) in crate::extract::default_fields(cx, tr.def_id, m)? {
        let value = match given.iter().find(|(f, _)| *f == field) {
            Some((_, v)) => v.clone(),
            None => {
                // Fields before m only: the recursion ends.
                let method = tcx
                    .associated_items(tr.def_id)
                    .in_definition_order()
                    .find(|a| a.is_fn() && crate::names::ident(a.name().as_str()) == field);
                match method.map(|a| default_value(cx, imp, tr, a.def_id, given, span)).transpose()?.flatten() {
                    Some(v) => format!("({v})"),
                    None => return cx.err(span, format!("the default body of {} takes the field {field}, which the impl does not set", tcx.def_path_str(m))),
                }
            }
        };
        text.push_str(&format!(" ({field} := {value})"));
    }
    let text = const_params_by_name(cx, m, text);
    let (open, shut) = super_binds(cx, imp, m, tenv, span)?;
    Ok(Some(format!("{open}{text}{close}{shut}")))
}

/// The marks that bind, around the field set from the default body of m at the impl imp, the
/// instance of each supertrait that default_supers asks for: the instance of the impl rustc
/// chose at this impl's type and the instances that one takes, deeper ones outside, as the
/// head of a call binds them (overlap.rs HeadGroup).
///
/// ```text
///  impl Buf for Copying {}   take_owned := (letI : bytes.Buf Copying := <impl bytes::Buf for
///                                Copying>; Buf.take_owned.default (Self := Copying))
/// ```
///
/// A choice that no generated instance and no row of NAMED stands for is refused.
fn super_binds<'tcx>(
    cx: &Cx<'_, 'tcx>,
    imp: DefId,
    m: DefId,
    tenv: ty::TypingEnv<'tcx>,
    span: rustc_span::Span,
) -> Res<(String, String)> {
    use crate::overlap::{Bind, Bound};
    let tcx = cx.tcx;
    let mut binds: Vec<Bind<'tcx>> = Vec::new();
    let mut given = Vec::new();
    for goal in default_supers(cx, imp, m, span)? {
        let found = cx.need_all(goal, tenv, span)?;
        let refuse = |why: String| {
            cx.err(
                span,
                format!(
                    "the default body of {} asks for {goal} at {}: {why}",
                    tcx.def_path_str(m),
                    tcx.def_path_str(imp)
                ),
            )
        };
        if found.top.is_none() && !found.binders.contains(&goal) {
            return refuse("rustc chose no impl that Lean has an instance of".into());
        }
        if let Some((g, _)) = found
            .silent
            .iter()
            .chain(&found.destructs)
            .chain(&found.builtins)
            .next()
        {
            return refuse(format!(
                "its instance takes {g}, a destructor or builtin instance that no field binds"
            ));
        }
        given.extend(found.binders.iter().copied());
        for (i, g, asked, depth) in found.selected {
            if !asked {
                continue;
            }
            let inst = match crate::overlap::named_model(cx, i, || {
                instance_binder(cx, crate::overlap::revealed(cx, g), span)
            }) {
                Some(named) => Bound::Text(named.or_else(|e| cx.err(span, e))?.0.to_string()),
                None if found.impls.contains(&i) || has_imported_instance(cx, i) => {
                    Bound::Use(crate::overlap::lean_use(cx, span, i, g))
                }
                None => {
                    return refuse(format!(
                        "rustc chose {}, which no generated instance and no row of NAMED stands for",
                        tcx.def_path_str(i)
                    ));
                }
            };
            binds.push(Bind {
                goal: g,
                text: None,
                inst,
                depth: depth + 1,
                span,
            });
        }
    }
    if binds.is_empty() {
        return Ok((String::new(), String::new()));
    }
    Ok(crate::overlap::group(cx, binds, given))
}

/// True when an imported crate wrote an instance for imp (instance-terms.txt), which generated
/// code passes by its name.
fn has_imported_instance(cx: &Cx<'_, '_>, imp: DefId) -> bool {
    let key = crate::overlap::key_of(cx, imp);
    !imp.is_local()
        && cx
            .imported_insts
            .iter()
            .any(|i| i.key == key && i.name.is_some())
}

/// Whether the field of the provided method m is set from its generated default body: in
/// this crate by Cx::provided_default, in an imported one by the name of that body.
pub fn generated_default(cx: &Cx<'_, '_>, m: DefId) -> Res<bool> {
    if m.is_local() {
        return Ok(cx.provided_default(m));
    }
    Ok(cx
        .provided
        .contains(&format!("{}.default", cx.lean_name(m)?)))
}

/// The types at the impl imp whose destructors the default body of m asks for at Self: its
/// binders of core.marker.Destruct over the parameters of the trait, with the impl's types
/// in their place. The instance binds each by name (default_value) and asks for the
/// destructors that one takes in turn (default_reqs).
pub fn default_drops<'tcx>(
    cx: &Cx<'_, 'tcx>,
    imp: DefId,
    m: DefId,
    span: rustc_span::Span,
) -> Res<Vec<ty::Ty<'tcx>>> {
    let tcx = cx.tcx;
    let Some(destruct) = tcx.lang_items().destruct_trait() else {
        return Ok(Vec::new());
    };
    let reqs = match cx.imported_reqs(m, span)? {
        Some(reqs) => reqs,
        None => crate::extract::reqs_of(cx, m)?,
    };
    let trait_ref = tcx
        .impl_trait_ref(imp)
        .instantiate_identity()
        .skip_normalization();
    let class_params = tcx.generics_of(trait_ref.def_id).count();
    let mut out = Vec::new();
    for tr in reqs {
        let only_class = tr.args.iter().flat_map(|a| a.walk()).all(|g| !matches!(g.as_type().map(|t| t.kind()), Some(ty::Param(p)) if p.index as usize >= class_params));
        if tr.def_id != destruct || !only_class {
            continue;
        }
        let t = ty::EarlyBinder::bind(tcx, tr.self_ty())
            .instantiate(tcx, trait_ref.args)
            .skip_normalization();
        if !out.contains(&t) {
            out.push(t);
        }
    }
    Ok(out)
}

/// The supertraits of the class that the default body of m asks for at Self, at the impl imp:
/// its binders of a supertrait, with the impl's types in their place. The instance binds each
/// by name (super_binds) and asks for the binders their instances take (default_reqs).
pub fn default_supers<'tcx>(
    cx: &Cx<'_, 'tcx>,
    imp: DefId,
    m: DefId,
    span: rustc_span::Span,
) -> Res<Vec<ty::TraitRef<'tcx>>> {
    let tcx = cx.tcx;
    let reqs = match cx.imported_reqs(m, span)? {
        Some(reqs) => reqs,
        None => crate::extract::reqs_of(cx, m)?,
    };
    let trait_ref = tcx
        .impl_trait_ref(imp)
        .instantiate_identity()
        .skip_normalization();
    let own = ty::GenericArgs::identity_for_item(tcx, trait_ref.def_id);
    let supers = cx.supertraits(ty::TraitRef::new(tcx, trait_ref.def_id, own));
    let mut out = Vec::new();
    for tr in reqs.into_iter().filter(|tr| supers.contains(tr)) {
        let t = ty::EarlyBinder::bind(tcx, tr)
            .instantiate(tcx, trait_ref.args)
            .skip_normalization();
        if !out.contains(&t) {
            out.push(t);
        }
    }
    Ok(out)
}

/// The provided methods whose fields the instance of imp sets from generated default bodies:
/// those it does not replace (generated_default).
fn defaulted(cx: &Cx<'_, '_>, imp: DefId) -> Res<Vec<DefId>> {
    let tcx = cx.tcx;
    let Some(tr) = tcx.impl_opt_trait_ref(imp) else {
        return Ok(Vec::new());
    };
    let replaced: Vec<DefId> = tcx
        .associated_items(imp)
        .in_definition_order()
        .filter_map(|a| a.trait_item_def_id())
        .collect();
    let mut out = Vec::new();
    for m in tcx
        .associated_items(tr.skip_binder().def_id)
        .in_definition_order()
        .filter(|a| a.is_fn() && !replaced.contains(&a.def_id))
    {
        if generated_default(cx, m.def_id)? {
            out.push(m.def_id);
        }
    }
    Ok(out)
}

/// The impls of this crate whose instances the fields of the instance of imp name
/// (default_supers). Resolving them queues those impls for extraction.
pub fn default_super_impls(cx: &Cx<'_, '_>, imp: DefId, span: rustc_span::Span) -> Res<Vec<DefId>> {
    let tenv = ty::TypingEnv::non_body_analysis(cx.tcx, imp);
    let mut out = Vec::new();
    for m in defaulted(cx, imp)? {
        for goal in default_supers(cx, imp, m, span)? {
            for j in cx.need_all(goal, tenv, span)?.impls {
                if j != imp && !out.contains(&j) {
                    out.push(j);
                }
            }
        }
    }
    Ok(out)
}

/// The binders that the instance of imp asks for so that its fields set from default bodies
/// can bind what those bodies ask for at Self: the destructors of the leaves of default_drops,
/// the type parameters and associated types they reach, and the binders that the supertrait
/// instances of default_supers leave to their user.
pub fn default_reqs<'tcx>(
    cx: &Cx<'_, 'tcx>,
    imp: DefId,
    span: rustc_span::Span,
) -> Res<Vec<ty::TraitRef<'tcx>>> {
    let tcx = cx.tcx;
    let Some(destruct) = tcx.lang_items().destruct_trait() else {
        return Ok(Vec::new());
    };
    let tenv = ty::TypingEnv::non_body_analysis(tcx, imp);
    let mut out: Vec<ty::TraitRef<'tcx>> = Vec::new();
    for m in defaulted(cx, imp)? {
        let mut reqs = Vec::new();
        for t in default_drops(cx, imp, m, span)? {
            let mut leaves = Vec::new();
            crate::drops::drop_leaves(cx, tenv, t, 0, &mut leaves)?;
            reqs.extend(
                leaves
                    .into_iter()
                    .map(|leaf| ty::TraitRef::new(tcx, destruct, [leaf])),
            );
        }
        for goal in default_supers(cx, imp, m, span)? {
            reqs.extend(cx.need_all(goal, tenv, span)?.binders);
        }
        for req in reqs {
            if !out.contains(&req) {
                out.push(req);
            }
        }
    }
    Ok(out)
}

/// The binders that the destructor of an associated type's value asks for beyond those of
/// its impl: the destructor of every type parameter and associated type that a drop of the
/// value reaches (drops::drop_leaves), as the destructor of a data type asks for them.
///
/// ```text
///  impl<F, T, E> Future for Indexed<F> { type Output = Result<(usize, T), E>; .. }
///  instance {T E} [Destruct T] [Destruct E] : Destruct (Future.Output (Indexed ..))
/// ```
fn value_drop_binders<'tcx>(
    cx: &Cx<'_, 'tcx>,
    imp: DefId,
    value: ty::Ty<'tcx>,
    given: &[String],
    span: rustc_span::Span,
) -> Res<String> {
    let tcx = cx.tcx;
    let Some(destruct) = tcx.lang_items().destruct_trait() else {
        return Ok(String::new());
    };
    let tenv = ty::TypingEnv::non_body_analysis(tcx, imp);
    let mut leaves = Vec::new();
    crate::drops::drop_leaves(cx, tenv, value, 0, &mut leaves)?;
    let reqs = leaves
        .into_iter()
        .map(|t| ty::TraitRef::new(tcx, destruct, [t]))
        .collect();
    let (texts, _) = binder_closure(cx, reqs, span)?;
    Ok(texts
        .iter()
        .filter(|b| !given.contains(b))
        .map(|b| format!(" [{b}]"))
        .collect())
}

/// The field of a hand-written class for an impl method that lends a part of self, as
/// AsMut::as_mut does. A call through the class gets the referent and its write-back. The
/// generated method returns self after them too. While the borrow lives Rust lets nothing
/// read self, and the write-back already holds it, so the field drops it:
///
/// ```text
///  generated   as_mut : Self -> M (T x (T -> M Self) x Self)
///  class       as_mut : Self -> M (T x (T -> M Self))
///  field       fun a0 => do let (r, wb, _) <- as_mut a0; pure (r, wb)
/// ```
///
/// A referent whose Lean value is a region (types::value_ref) has no write-back, and both
/// conventions are (referent, self).
fn lending_field<'tcx>(
    cx: &Cx<'_, 'tcx>,
    class: &str,
    method: DefId,
    value: String,
) -> Res<String> {
    let tcx = cx.tcx;
    if !cx.hand_classes.contains_key(class) {
        return Ok(value);
    }
    let sig = tcx.fn_sig(method).skip_binder().skip_binder();
    let (Some(first), ty::Ref(_, inner, ty::Mutability::Mut)) =
        (sig.inputs().first(), sig.output().kind())
    else {
        return Ok(value);
    };
    if !matches!(first.kind(), ty::Ref(_, _, ty::Mutability::Mut))
        || crate::types::value_ref(*inner)
    {
        return Ok(value);
    }
    if !tcx.generics_of(method).own_params.is_empty() {
        return cx.err(
            tcx.def_span(method),
            "a generic method that lends a part of self, as a field of a hand-written class",
        );
    }
    let args: Vec<String> = (0..sig.inputs().len()).map(|i| format!("a{i}")).collect();
    let args = args.join(" ");
    Ok(format!(
        "fun {args} => do let (r, wb, _) \u{2190} {value} {args}; pure (r, wb)"
    ))
}

/// The value of an instance field for a method with const parameters. A const parameter
/// does not show in a Lean type, so the field passes it on by name.
///
/// ```text
///  read_array := fun {c0} => U64.Read.read_array (N := c0)
/// ```
pub fn const_params_by_name<'tcx>(cx: &Cx<'_, 'tcx>, method: DefId, name: String) -> String {
    let tcx = cx.tcx;
    let shaped = cx.shaped_params(method);
    let own: Vec<&ty::GenericParamDef> = tcx
        .generics_of(method)
        .own_params
        .iter()
        .filter(|p| {
            !matches!(p.kind, ty::GenericParamDefKind::Lifetime)
                && !shaped.iter().any(|(i, _)| *i == p.index)
        })
        .collect();
    let Some(last) = own
        .iter()
        .rposition(|p| matches!(p.kind, ty::GenericParamDefKind::Const { .. }))
    else {
        return name;
    };
    let mut binders = String::new();
    let mut named = String::new();
    for (i, p) in own[..=last].iter().enumerate() {
        binders.push_str(&format!(" {{c{i}}}"));
        if matches!(p.kind, ty::GenericParamDefKind::Const { .. }) {
            named.push_str(&format!(
                " ({} := c{i})",
                crate::names::ident(p.name.as_str())
            ));
        }
    }
    format!("fun{binders} => {name}{named}")
}

/// The text of Types.lean after the header.
/// The text of Base.lean and of Types.lean after their headers.
///
/// ```text
///  Stubs.lean -> Base.lean -> hand models (type_imports) -> Types.lean
///                Error        Std/Handle.lean                a struct with a Handle field
/// ```
///
/// Base.lean holds the types that the base patterns of targets.toml name and every type
/// those need. A hand model can then use them and be used by the other types.
pub fn types<'tcx>(cx: &Cx<'_, 'tcx>, types: Vec<TypeOut>) -> Res<(String, String)> {
    let index: HashMap<DefId, usize> = types.iter().enumerate().map(|(i, t)| (t.def, i)).collect();
    let deps = |i: usize| -> Vec<usize> {
        types[i]
            .deps
            .iter()
            .filter_map(|d| index.get(d).copied())
            .collect()
    };
    let order = topo(types.len(), &deps, &[]).map_err(|c| {
        cycle_error(
            cx,
            &c,
            |i| types[i].def,
            "a type is written after the types its fields name",
        )
    })?;
    let mut in_base = vec![false; types.len()];
    let mut work: Vec<usize> = Vec::new();
    for (i, t) in types.iter().enumerate() {
        let path = crate::names::rust_path(&crate::names::path(cx.tcx, t.def)?);
        if crate::config::any_glob(&cx.cfg.base, &path) {
            work.push(i);
        }
    }
    while let Some(i) = work.pop() {
        if !std::mem::replace(&mut in_base[i], true) {
            work.extend(deps(i));
        }
    }
    let text = |base: bool| -> String {
        order
            .iter()
            .filter(|i| in_base[**i] == base)
            .map(|i| format!("\n{}", types[*i].text))
            .collect()
    };
    Ok((text(true), text(false)))
}

/// The OwnerDrops table of a crate that calls Bytes::from_owner: the destructor of each owner
/// type, chosen by its tag. Empty for a crate that calls it on no type.
///
/// ```text
///  tag of the Bytes               what its last drop runs
///  an owner type of the crate     the generated destructor of the decoded owner
///  any other tag                  the table other: an owner type of a caller or of a crate
///                                 that is not generated
///  a Bytes that an owner's        other, at every tag
///  destructor drops
///
///  {krate}.ownerDropsOver other   the table over the destructors of the other owner types
///  {krate}.ownerDrops             ownerDropsOver callerOwners (Std/BytesRaw.lean): the other
///                                 destructors are uninterpreted (Std.unknown_drop)
/// ```
///
/// A theorem whose run reaches the table takes the other destructors as a premise
/// (LawProof/WithinCalc.lean OwnerDropsRun), which the crate's own owner types meet whenever
/// the other ones do. The table does not run its own owner types under an owner's destructor,
/// which would need it as a fixed point of itself. A value whose tag names an owner type is that
/// type's encoding (typeTag is injective), so the none branch is never reached.
fn owner_drops(cx: &Cx<'_, '_>, krate: &str) -> String {
    let owners = cx.bytes_owners.borrow();
    if owners.is_empty() {
        return String::new();
    }
    let class = "Commonware.RawBytes.OwnerDrops";
    let mut out = format!(
        "\ndef {krate}.ownerDropsOver (other : {class}) : {class} := \u{27e8}fun tag v =>\n  letI : {class} := other\n"
    );
    for (ty, (tag, drop)) in owners.iter() {
        out.push_str(&format!("  if tag = {tag} then\n    match (Commonware.Cell.dec v : Option {ty}) with\n    | some o => {drop} o\n    | none => M.ub\n  else\n"));
    }
    out.push_str(&format!(
        "  {class}.dropOwner (self := other) tag v\u{27e9}\n"
    ));
    out.push_str(&format!("\ninstance {krate}.ownerDrops : {class} :=\n  {krate}.ownerDropsOver Commonware.RawBytes.callerOwners\n"));
    out
}

/// The equations that the drops pass relies on where it gives a std model a value with a
/// drop model (drops.rs lost_drop): the Destruct instance of each such type runs its drop
/// model. Lean checks each one, so a hand instance that does anything else fails the build.
fn drop_checks(cx: &Cx<'_, '_>) -> Res<String> {
    let tcx = cx.tcx;
    let mut items = Vec::new();
    for def in cx.destruct_models.borrow().iter() {
        let name = cx.lean_name(*def)?;
        let rust = tcx
            .type_of(*def)
            .instantiate_identity()
            .skip_normalization();
        let binders = crate::emit_fn::generic_binders(cx, *def, '{', '}')?;
        let ty = cx.ty_in(rust, tcx.def_span(*def))?;
        // The destructor that generated code names for the type (destructs.rs).
        let walk = crate::destructs::Walk {
            tenv: ty::TypingEnv::non_body_analysis(tcx, *def),
            leaf: &|_| false,
            span: tcx.def_span(*def),
        };
        let inst = crate::destructs::term(cx, &walk, rust)?;
        items.push(format!(
            "
example{binders} (x : {ty}) :
    core.marker.Destruct.drop_glue (self := {inst}) x = {name}.drop x := rfl
"
        ));
    }
    if items.is_empty() {
        return Ok(String::new());
    }
    items.sort();
    let head = "
-- A std model drops a value through core.marker.Destruct. For each type below, that
-- instance runs the drop model of the type.
";
    Ok(std::iter::once(head.to_string()).chain(items).collect())
}

/// Writes the files of one crate, in import order: Stubs.lean (generated types and classes
/// of external items), Types.lean, Decls.lean (generated instances and function
/// declarations), Funs.lean. Also externals.txt and the Lean names these modules define:
/// names.txt for Stubs.lean and Types.lean, names-decls.txt and names-funs.txt.
pub fn write(
    cx: &Cx<'_, '_>,
    krate: &str,
    out: &Path,
    texts: [&str; 5],
    names: [&[String]; 3],
) -> Res<()> {
    let [stubs, base, types, decls, funs] = crate::overlap::resolve(cx, krate, texts)?;
    let dir = out.join(krate);
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let banner = format!(
        "-- Generated by commonware-extractor from {krate}. Do not edit.\n{}",
        crate::provenance::lean()
    );
    let mut imports =
        String::from("import Commonware.Core.Prelude\nimport Commonware.Std.Prelude\n");
    if crate::guard::ON {
        imports.push_str(crate::guard::IMPORT);
    }
    // The terms of rustc's builtin impls (builtin.rs).
    if [&stubs, &base, &types, &decls, &funs]
        .iter()
        .any(|t| t.contains(crate::builtin::MODULE_PREFIX))
    {
        imports.push_str("import Commonware.Core.BuiltinImpls\n");
    }
    for module in cx.cfg.memory_imports() {
        imports.push_str(&format!("import {module}\n"));
    }
    for dep in &cx.cfg.imports {
        imports.push_str(&format!("import {dep}\n"));
    }
    // Drops push lists of cleanups (drops_gen.rs).
    imports.push_str("import Commonware.Core.Drops\n");
    // A statement whose unwind edge drops values runs them when it panics (drops_gen.rs).
    if funs.contains("M.unwinding") {
        imports.push_str("import Commonware.Core.Unwind\n");
    }
    // A drop of a Bytes runs the destructor of its owner by its tag (raw_bytes.rs). Lean adds
    // the instance exactly to the definitions that use it.
    // A drop resolves to an instance of the type it drops or does not build: the fallback
    // destructor is not visible here (drops.rs opaque_destruct).
    let erase = if crate::guard::ON {
        format!("\nerase_fallback_destructor\n{}", crate::guard::start())
    } else {
        "\nerase_fallback_destructor\n".to_string()
    };
    let options = if cx.cfg.raw_bytes() {
        format!(
            "\nset_option linter.unusedVariables false\n{erase}\nvariable [Commonware.RawBytes.OwnerDrops]\n"
        )
    } else {
        format!("\nset_option linter.unusedVariables false\n{erase}")
    };
    let module = "Commonware.Extracted";
    let stubs_text = format!("{banner}{imports}{options}\n{stubs}");
    // Base.lean exists when targets.toml names base types. Types.lean then follows it and
    // the hand models that use it.
    let has_base = !cx.cfg.base.is_empty();
    let base_text = format!("{banner}import {module}.{krate}.Stubs\n{options}{base}");
    let before_types = if has_base { "Base" } else { "Stubs" };
    let mid: String = cx
        .cfg
        .type_imports
        .iter()
        .map(|m| format!("import {m}\n"))
        .collect();
    let types_text =
        format!("{banner}import {module}.{krate}.{before_types}\n{mid}{options}{types}");
    let list = |items: &mut dyn Iterator<Item = String>| -> String {
        std::iter::once(crate::provenance::list())
            .chain(items.map(|n| format!("{n}\n")))
            .collect()
    };
    let [names_text, decls_names, funs_names] = names.map(|names| list(&mut names.iter().cloned()));
    let decls_text = format!("{banner}import {module}.{krate}.Types\n{options}\n{decls}");
    let funs_text = format!(
        "{banner}import {module}.{krate}.Decls\n{options}{funs}{}{}",
        owner_drops(cx, krate),
        drop_checks(cx)?
    );
    let mut ext = crate::provenance::list();
    ext.push_str("# Items referenced by the extracted code that are not extracted.\n# Each needs a hand-written model with this Lean name.\n");
    for (lean, rust) in cx.externals.borrow().iter() {
        ext.push_str(&format!("{lean}\t{rust}\n"));
    }
    let files = [
        ("Stubs.lean", stubs_text),
        ("Types.lean", types_text),
        ("Decls.lean", decls_text),
        ("Funs.lean", funs_text),
        ("externals.txt", cx.portable(&ext)),
        ("names.txt", names_text),
        ("names-decls.txt", decls_names),
        ("names-funs.txt", funs_names),
        (
            "instances.txt",
            list(&mut cx.instance_heads.borrow().iter().cloned()),
        ),
        (
            "instance-terms.txt",
            list(&mut cx.overlap_insts.borrow().iter().map(|(_, i, _)| i.line())),
        ),
        (
            "types.txt",
            list(&mut cx.type_names.borrow().iter().cloned()),
        ),
    ];
    for (name, text) in files {
        let guarded = crate::guard::ON && name.ends_with(".lean");
        if guarded {
            crate::stats::count(cx, crate::guard::FILES.to_string());
        }
        let text = if guarded {
            format!(
                "{}{}",
                crate::guard::hide_instances(&text)?,
                crate::guard::END
            )
        } else {
            text
        };
        let path = dir.join(name);
        std::fs::write(&path, text).map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    let base_path = dir.join("Base.lean");
    if has_base {
        if crate::guard::ON {
            crate::stats::count(cx, crate::guard::FILES.to_string());
        }
        let base_text = if crate::guard::ON {
            format!(
                "{}{}",
                crate::guard::hide_instances(&base_text)?,
                crate::guard::END
            )
        } else {
            base_text
        };
        std::fs::write(&base_path, base_text)
            .map_err(|e| format!("write {}: {e}", base_path.display()))?;
    } else if base_path.exists() {
        std::fs::remove_file(&base_path)
            .map_err(|e| format!("remove {}: {e}", base_path.display()))?;
    }
    eprintln!("commonware-extractor: wrote {}", dir.display());
    Ok(())
}
