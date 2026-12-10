//! A census of the futures that generated code boxes, polls, drops and keeps, for the design
//! of futures that live in a cell. It is off unless COMMONWARE_FUTURES_CENSUS names a file, and
//! it changes no generated text: it only appends rows to that file.
//!
//! ```text
//!  row kind      where                                   detail
//!  coerce        an unsizing cast to a dyn Future        what is unsized, its output, its captures
//!  boxed         a call of FutureExt::boxed or           the future boxed, its output, captures
//!                boxed_local (the cast is inside futures)
//!  await-dyn     IntoFuture::into_future of a dyn future the dyn type
//!  poll-dyn      Future::poll or poll_unpin of one       the dyn type
//!  drop-dyn      a Drop terminator of a place that       its type
//!                holds a dyn future
//!  share         Shared::new or FutureExt::shared        the shared future's type
//!  lock-future   a lock or atomic constructed with a     the value type and the path to the future
//!                value that holds a future
//!  field-future  a field of a data type of this crate    the field type and the path to the future,
//!                that holds a future                     marked when a lock or atomic is on it
//! ```
//!
//! A capture is first-order when Core's Cell instances or the extractor's (cells.rs) can encode
//! it. Each capture that cannot is listed with the reason cells.rs gives.

use crate::cx::Cx;
use rustc_hir::def_id::DefId;
use rustc_middle::{
    mir::{Body, CastKind, Rvalue, StatementKind, TerminatorKind},
    ty::{self, Ty, adjustment::PointerCoercion},
};
use std::sync::Mutex;

/// Rows of this crate's run: the body they came from and the row text.
static ROWS: Mutex<Vec<(DefId, String)>> = Mutex::new(Vec::new());

thread_local! {
    /// The item whose type parameters are in scope, for their Future bounds.
    static OWNER: std::cell::Cell<Option<DefId>> = const { std::cell::Cell::new(None) };
}

/// True when the item in scope bounds the type parameter p by Future.
fn param_is_future<'tcx>(cx: &Cx<'_, 'tcx>, p: Ty<'tcx>) -> bool {
    let Some(owner) = OWNER.with(|o| o.get()) else {
        return false;
    };
    let tcx = cx.tcx;
    let Some(future) = tcx.lang_items().future_trait() else {
        return false;
    };
    let root = tcx.typeck_root_def_id(owner);
    use ty::CallerBoundsIterator as _;
    tcx.param_env(root)
        .caller_bounds()
        .trait_clauses(tcx)
        .iter()
        .any(|t| t.def_id() == future && t.skip_binder().self_ty() == p)
}

/// True when the census is on.
pub fn on() -> bool {
    std::env::var_os("COMMONWARE_FUTURES_CENSUS").is_some()
        && std::env::var_os("COMMONWARE_DROPS2_WRITE").is_none()
}

fn path_of(cx: &Cx<'_, '_>, def: DefId) -> String {
    crate::names::path(cx.tcx, def)
        .map(|p| crate::names::rust_path(&p))
        .unwrap_or_else(|_| cx.tcx.def_path_str(def))
}

/// The output type when ty, under references, Box and Pin, is a dyn Future.
fn dyn_output<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> Option<Ty<'tcx>> {
    match crate::types::peel(ty).kind() {
        ty::Dynamic(..) => cx.future_output(ty),
        _ => None,
    }
}

/// Where a future lies inside ty, as a path of type constructors, or None.
fn future_in<'tcx>(
    cx: &Cx<'_, 'tcx>,
    ty: Ty<'tcx>,
    seen: &mut Vec<DefId>,
    depth: usize,
) -> Option<String> {
    if depth > 12 {
        return None;
    }
    let tcx = cx.tcx;
    match ty.kind() {
        ty::Dynamic(..) if cx.future_output(ty).is_some() => Some("dyn Future".into()),
        ty::Coroutine(..) => Some("coroutine".into()),
        ty::Alias(..) if cx.future_output(ty).is_some() => Some("impl Future".into()),
        ty::Param(_) if cx.future_output(ty).is_some() || param_is_future(cx, ty) => {
            Some(format!("{ty}: Future"))
        }
        ty::Ref(_, t, _) | ty::Array(t, _) | ty::Slice(t) | ty::RawPtr(t, _) => {
            future_in(cx, *t, seen, depth + 1)
        }
        ty::Tuple(ts) => ts.iter().find_map(|t| future_in(cx, t, seen, depth + 1)),
        ty::Adt(adt, args) => {
            let def = adt.did();
            let name = tcx.def_path_str(def);
            let short = name.rsplit("::").next().unwrap_or(&name).to_string();
            if def.is_local() && !adt.is_box() {
                if seen.contains(&def) {
                    return None;
                }
                seen.push(def);
                let found = adt.all_fields().find_map(|f| {
                    let fty = tcx
                        .type_of(f.did)
                        .instantiate(tcx, args)
                        .skip_normalization();
                    future_in(cx, fty, seen, depth + 1).map(|p| format!("{short}.{} > {p}", f.name))
                });
                seen.pop();
                return found;
            }
            args.types()
                .find_map(|t| future_in(cx, t, seen, depth + 1).map(|p| format!("{short}<{p}>")))
        }
        _ => None,
    }
}

/// The hidden type of an opaque type, from type checking alone (no borrow check).
fn hidden<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> Option<Ty<'tcx>> {
    let tcx = cx.tcx;
    let ty::Alias(_, alias) = ty.kind() else {
        return None;
    };
    let ty::AliasTyKind::Opaque { def_id } = alias.kind else {
        return None;
    };
    let local = def_id.as_local()?;
    let owner = tcx.parent(def_id).as_local()?;
    let hidden = tcx.typeck(owner).hidden_types.get(&local)?;
    Some(hidden.ty.instantiate(tcx, alias.args).skip_normalization())
}

/// What a boxed or unsized future is, and its captures with the reason each one is not
/// first-order data.
fn describe<'tcx>(cx: &Cx<'_, 'tcx>, ty: Ty<'tcx>) -> String {
    let tcx = cx.tcx;
    let ty = crate::types::peel(ty);
    let ty = hidden(cx, ty).unwrap_or(ty);
    match ty.kind() {
        ty::Coroutine(def, args) => {
            let ups = args.as_coroutine().upvar_tys();
            let mut bad = Vec::new();
            for u in ups.iter() {
                if let Some(why) = crate::cells::blocker_of(cx, u) {
                    bad.push(format!("{u}: {why}"));
                }
            }
            let verdict = if bad.is_empty() {
                "all first-order".to_string()
            } else {
                format!("NOT first-order: {}", bad.join("; "))
            };
            format!(
                "coroutine {} | captures {} | {verdict}",
                path_of(cx, *def),
                ups.len()
            )
        }
        ty::Adt(adt, _) => {
            let why = crate::cells::blocker_of(cx, ty);
            format!(
                "data {} | {}",
                tcx.def_path_str(adt.did()),
                why.map(|w| format!("NOT first-order: {w}"))
                    .unwrap_or_else(|| "first-order".into())
            )
        }
        _ => format!("other {ty}"),
    }
}

/// Records the rows of one body that the extractor translates or tries.
pub fn record<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId, mir: &Body<'tcx>) {
    if !on() {
        return;
    }
    let before = OWNER.with(|o| o.replace(Some(def)));
    record_in(cx, def, mir);
    OWNER.with(|o| o.set(before));
}

fn record_in<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId, mir: &Body<'tcx>) {
    let tcx = cx.tcx;
    let mut rows = Vec::new();
    let lang = tcx.lang_items();
    for block in mir.basic_blocks.iter() {
        for s in &block.statements {
            let StatementKind::Assign(assign) = &s.kind else {
                continue;
            };
            let Rvalue::Cast(CastKind::PointerCoercion(PointerCoercion::Unsize, _), op, to) =
                &assign.1
            else {
                continue;
            };
            if let Some(out) = dyn_output(cx, *to) {
                let from = op.ty(&mir.local_decls, tcx);
                rows.push(format!(
                    "coerce\t{}\t{out}\t{}",
                    cx.loc(s.source_info.span),
                    describe(cx, from)
                ));
            }
        }
        let Some(term) = &block.terminator else {
            continue;
        };
        let span = term.source_info.span;
        match &term.kind {
            TerminatorKind::Call { func, args, .. } => {
                let ty::FnDef(callee, gargs) = *func.ty(&mir.local_decls, tcx).kind() else {
                    continue;
                };
                let gargs = gargs.skip_binder();
                let name = path_of(cx, callee);
                let self_ty = args.first().map(|a| a.node.ty(&mir.local_decls, tcx));
                if name.ends_with("FutureExt::boxed") || name.ends_with("FutureExt::boxed_local") {
                    let f = gargs.types().next();
                    let out = f
                        .and_then(|f| cx.future_output(f))
                        .map(|o| o.to_string())
                        .unwrap_or_default();
                    rows.push(format!(
                        "boxed\t{}\t{out}\t{}",
                        cx.loc(span),
                        f.map(|f| describe(cx, f)).unwrap_or_default()
                    ));
                } else if Some(callee) == lang.into_future_fn()
                    || Some(callee) == lang.future_poll_fn()
                    || name.ends_with("FutureExt::poll_unpin")
                {
                    let Some(st) = self_ty else { continue };
                    if let Some(out) = dyn_output(cx, st) {
                        let kind = if Some(callee) == lang.into_future_fn() {
                            "await-dyn"
                        } else {
                            "poll-dyn"
                        };
                        rows.push(format!(
                            "{kind}\t{}\t{out}\t{}",
                            cx.loc(span),
                            crate::types::peel(st)
                        ));
                    }
                } else if name.ends_with("shared::Shared::new")
                    || name.ends_with("FutureExt::shared")
                {
                    let f = self_ty.map(|t| t.to_string()).unwrap_or_default();
                    rows.push(format!("share\t{}\t\t{name} of {f}", cx.loc(span)));
                } else if name.ends_with("Mutex::new") || name.ends_with("RwLock::new") {
                    if let Some(st) = self_ty {
                        if let Some(p) = future_in(cx, st, &mut Vec::new(), 0) {
                            rows.push(format!(
                                "lock-future\t{}\t\t{name} of {st} | {p}",
                                cx.loc(span)
                            ));
                        }
                    }
                }
            }
            TerminatorKind::Drop { place, .. } => {
                let ty = place.ty(&mir.local_decls, tcx).ty;
                if let Some(p) =
                    future_in(cx, ty, &mut Vec::new(), 0).filter(|p| p.contains("dyn Future"))
                {
                    rows.push(format!("drop-dyn\t{}\t\t{ty} | {p}", cx.loc(span)));
                }
            }
            _ => {}
        }
    }
    let mut all = ROWS.lock().unwrap_or_else(|e| e.into_inner());
    all.extend(rows.into_iter().map(|r| (def, r)));
}

/// Appends the rows of this crate's run, with the fields of its data types that hold a future.
/// A row's status is gen when the body is in the generated output, tried otherwise.
pub fn write(cx: &Cx<'_, '_>, krate: &str) {
    use std::io::Write;
    let Some(file) = std::env::var_os("COMMONWARE_FUTURES_CENSUS") else {
        return;
    };
    if !on() {
        return;
    }
    let tcx = cx.tcx;
    let run = std::env::var("COMMONWARE_EXTRACT_TARGETS")
        .ok()
        .and_then(|t| t.rsplit('/').next().map(str::to_string))
        .unwrap_or_default();
    let mut lines = Vec::new();
    let rows = std::mem::take(&mut *ROWS.lock().unwrap_or_else(|e| e.into_inner()));
    for (def, row) in rows {
        let status = if cx.progress.borrow().get(&def).is_some_and(|o| o.is_some()) {
            "gen"
        } else {
            "tried"
        };
        let lean = cx.lean_name(def).unwrap_or_default();
        lines.push(format!(
            "{krate}\t{run}\t{status}\t{}\t{lean}\t{row}",
            path_of(cx, def)
        ));
    }
    for id in tcx.hir_crate_items(()).definitions() {
        let def = id.to_def_id();
        if !matches!(
            tcx.def_kind(def),
            rustc_hir::def::DefKind::Struct | rustc_hir::def::DefKind::Enum
        ) {
            continue;
        }
        let adt = tcx.adt_def(def);
        let outer = cx.enter(def);
        OWNER.with(|o| o.set(Some(def)));
        for f in adt.all_fields() {
            let fty = tcx
                .type_of(f.did)
                .instantiate_identity()
                .skip_normalization();
            let Some(p) = future_in(cx, fty, &mut vec![def], 0) else {
                continue;
            };
            let locked = lock_on_path(cx, fty, &mut vec![def], 0);
            let mark = if locked {
                "UNDER A LOCK"
            } else {
                "not under a lock"
            };
            lines.push(format!(
                "{krate}\t{run}\ttype\t{}\t\tfield-future\t{}\t\t{fty} | {p} | {mark}",
                path_of(cx, def),
                f.name
            ));
        }
        *cx.env.borrow_mut() = outer;
        OWNER.with(|o| o.set(None));
    }
    lines.sort();
    lines.dedup();
    let Ok(mut out) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&file)
    else {
        return;
    };
    for l in lines {
        let _ = writeln!(out, "{l}");
    }
}

/// True when a lock or an atomic lies on the way from ty to a future in it.
fn lock_on_path<'tcx>(
    cx: &Cx<'_, 'tcx>,
    ty: Ty<'tcx>,
    seen: &mut Vec<DefId>,
    depth: usize,
) -> bool {
    if depth > 12 {
        return false;
    }
    if let Some(content) = crate::cells::content(cx, ty) {
        return future_in(cx, content, seen, depth + 1).is_some();
    }
    let tcx = cx.tcx;
    match ty.kind() {
        ty::Ref(_, t, _) | ty::Array(t, _) | ty::Slice(t) => lock_on_path(cx, *t, seen, depth + 1),
        ty::Tuple(ts) => ts.iter().any(|t| lock_on_path(cx, t, seen, depth + 1)),
        ty::Adt(adt, args) => {
            let def = adt.did();
            if def.is_local() && !adt.is_box() {
                if seen.contains(&def) {
                    return false;
                }
                seen.push(def);
                let found = adt.all_fields().any(|f| {
                    lock_on_path(
                        cx,
                        tcx.type_of(f.did)
                            .instantiate(tcx, args)
                            .skip_normalization(),
                        seen,
                        depth + 1,
                    )
                });
                seen.pop();
                return found;
            }
            args.types().any(|t| lock_on_path(cx, t, seen, depth + 1))
        }
        _ => false,
    }
}
