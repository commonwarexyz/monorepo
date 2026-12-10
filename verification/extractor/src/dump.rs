//! A plain-text view of the IR, for reading what a pass sees.
//!
//! COMMONWARE_EXTRACT_DUMP=text prints, to stderr, the IR of every body whose Rust path
//! contains text, as it is after the await pass.

use crate::{cx::Cx, ir::*};

fn rv<'tcx>(r: &Rv<'tcx>) -> String {
    match r {
        Rv::Mir(r) => format!("{r:?}"),
        Rv::Use(o) => format!("use {o:?}"),
        Rv::Checked(op, a, b) => format!("checked {op:?}({a:?}, {b:?})"),
        Rv::Model(name, ops) => format!("{name}{ops:?}"),
        Rv::Apply(f, v) => format!("apply {f:?} {v:?}"),
        Rv::RetWb(wb, target) => format!("ret_wb {wb:?} {target:?}"),
        Rv::Finish(h) => format!("lends {h:?}"),
        Rv::WbPart(wb, part) => format!("wb_part {wb:?} {part:?}"),
        Rv::DropGlue(v) => format!("drop_glue {v:?}"),
        Rv::DropGlueIf(f, v) => format!("drop_glue_if {f:?} {v:?}"),
        Rv::Row(text, ops) => format!("row {text} {ops:?}"),
        Rv::RefProj(p, k) => format!("ref_proj {p:?} at {k}"),
    }
}

/// Prints the body when its path is asked for.
pub fn maybe<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>, stage: &str) {
    let Ok(want) = std::env::var("COMMONWARE_EXTRACT_DUMP") else {
        return;
    };
    let path = crate::names::path(cx.tcx, body.def_id)
        .map(|p| crate::names::rust_path(&p))
        .unwrap_or_default();
    if !path.contains(&want) {
        return;
    }
    eprintln!("== {path} ({stage})");
    for (i, l) in body.locals.iter().enumerate() {
        eprintln!(
            "  _{i}: {:?}{}",
            l.ty,
            l.name
                .as_ref()
                .map(|n| format!("  // {n}"))
                .unwrap_or_default()
        );
    }
    for b in crate::cfg::rpo(body) {
        eprintln!("bb{b}:");
        for s in &body.blocks[b].stmts {
            let text = match &s.kind {
                StmtKind::Assign(d, r) => format!("{d:?} = {}", rv(r)),
                StmtKind::Call {
                    dest,
                    func: Callee::Fn(def, _),
                    args,
                    ..
                } => format!("{dest:?} = call {}{args:?}", cx.tcx.def_path_str(*def)),
                StmtKind::Call {
                    dest,
                    func: Callee::Value(f),
                    args,
                    ..
                } => format!("{dest:?} = call ({f:?}){args:?}"),
                StmtKind::Assert { cond, expected } => format!("assert {cond:?} == {expected}"),
                StmtKind::Await { dest, fut, .. } => format!("{dest:?} = await {fut:?}"),
                StmtKind::Drop(p) => format!("drop {p:?}"),
                StmtKind::StorageDead(l) => format!("dead {l:?}"),
                StmtKind::Unwind(ds, hs) => format!("unwind {ds:?} {hs:?}"),
            };
            let from_macro = if s.span.from_expansion() { "  [m]" } else { "" };
            eprintln!("    {text}{from_macro}");
        }
        let term = match &body.blocks[b].term {
            Term::Goto(t) => format!("goto bb{t}"),
            Term::Switch {
                discr,
                values,
                targets,
            } => format!("switch {discr:?} {values:?} -> {targets:?}"),
            Term::Match {
                place,
                arms,
                otherwise,
            } => format!("match {place:?} {arms:?} else {otherwise:?}"),
            Term::Return => "return".to_string(),
            Term::Unreachable => "unreachable".to_string(),
            Term::Panic => "panic".to_string(),
            Term::Yield { .. } => "yield".to_string(),
            Term::Unsupported(what) => format!("unsupported {what}"),
        };
        eprintln!("    {term}");
    }
}
