//! Pass 6: prune and tidy the CFG. No rewrite here changes what the body computes.

use crate::{
    cx::Cx,
    ir::*,
    visit::{stmt_defs, stmt_reads, term_reads},
};
use rustc_middle::mir::Rvalue;

/// Redirects edges through empty goto blocks and merges a block into its only predecessor.
pub fn tidy(body: &mut Body<'_>) {
    let n = body.blocks.len();
    // A drop of plain data does nothing, and no type has a modelled destructor yet.
    for b in &mut body.blocks {
        b.stmts
            .retain(|s| !matches!(s.kind, StmtKind::Drop(_) | StmtKind::StorageDead(_)));
    }
    // Follow chains of empty goto blocks. The hop bound stops on an empty infinite loop.
    let resolve = |body: &Body<'_>, mut t: usize| {
        for _ in 0..n {
            match (&body.blocks[t].stmts[..], &body.blocks[t].term) {
                ([], Term::Goto(next)) if *next != t => t = *next,
                _ => break,
            }
        }
        t
    };
    for b in 0..n {
        let mut term = body.blocks[b].term.clone();
        for s in term.successors_mut() {
            *s = resolve(body, *s);
        }
        body.blocks[b].term = term;
    }
    loop {
        let preds = crate::cfg::preds(body);
        let mut merged = false;
        for b in crate::cfg::rpo(body) {
            let Term::Goto(t) = body.blocks[b].term else {
                continue;
            };
            if t == 0 || t == b || preds[t].len() != 1 {
                continue;
            }
            let tail = std::mem::take(&mut body.blocks[t].stmts);
            let term = std::mem::replace(&mut body.blocks[t].term, Term::Unreachable);
            body.blocks[b].stmts.extend(tail);
            body.blocks[b].term = term;
            body.blocks[b].term_span = body.blocks[t].term_span;
            merged = true;
            break;
        }
        if !merged {
            break;
        }
    }
}

/// Removes pure assignments whose result is never read.
///
/// Invariant: a removed statement cannot panic, has no effect besides its result, and no
/// reachable statement reads that result. Parameters and the return place always count as
/// read.
pub fn dead_code<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    let tcx = cx.tcx;
    loop {
        let mut read = vec![false; body.locals.len()];
        read.iter_mut()
            .take(body.arg_count + 1)
            .for_each(|r| *r = true);
        if let Some(lend) = &body.ret_lend {
            read[lend.wb.as_usize()] = true;
        }
        // A lent site reads its guards and places where its future is made (drops_gen.rs).
        for (guard, p) in body.lent_sites.values().flat_map(|s| s.drops.iter()) {
            guard
                .iter()
                .chain([&p.local])
                .for_each(|l| read[l.as_usize()] = true);
        }
        let reach = crate::cfg::rpo(body);
        for &b in &reach {
            let blk = &mut body.blocks[b];
            for s in &mut blk.stmts {
                stmt_reads(tcx, s)
                    .into_iter()
                    .for_each(|l| read[l.as_usize()] = true);
            }
            term_reads(tcx, &mut blk.term)
                .into_iter()
                .for_each(|l| read[l.as_usize()] = true);
        }
        let mut removed = false;
        for &b in &reach {
            let mut keep = Vec::new();
            for s in std::mem::take(&mut body.blocks[b].stmts) {
                let dead =
                    stmt_defs(&s).iter().all(|l| !read[l.as_usize()]) && !stmt_defs(&s).is_empty();
                if dead && is_pure(cx, &s)? {
                    removed = true;
                    // The cleanups of its unwind edge go with it (drops_gen.rs unwinds).
                    if matches!(
                        keep.last().map(|k: &Stmt<'_>| &k.kind),
                        Some(StmtKind::Unwind(..))
                    ) {
                        keep.pop();
                    }
                } else {
                    keep.push(s);
                }
            }
            body.blocks[b].stmts = keep;
        }
        if !removed {
            return Ok(());
        }
    }
}

fn is_pure<'tcx>(cx: &Cx<'_, 'tcx>, s: &Stmt<'tcx>) -> Res<bool> {
    Ok(match &s.kind {
        StmtKind::Assign(_, Rv::Use(_) | Rv::Model(..) | Rv::RetWb(..) | Rv::WbPart(..)) => true,
        // Division and shifts can panic. Checked arithmetic can panic.
        StmtKind::Assign(_, Rv::Mir(rv)) => {
            !matches!(rv, Rvalue::BinaryOp(..) | Rvalue::UnaryOp(..))
        }
        StmtKind::Assign(
            _,
            Rv::Checked(..)
            | Rv::Apply(..)
            | Rv::Finish(..)
            | Rv::DropGlue(..)
            | Rv::DropGlueIf(..),
        ) => false,
        // Building format arguments has no effect. Only their consumer does.
        StmtKind::Call {
            func: Callee::Fn(def, _),
            outs,
            ..
        } if outs.is_empty() => {
            let path = crate::names::rust_path(&crate::names::path(cx.tcx, *def)?);
            path.starts_with("core::fmt::Arguments::")
                || path.starts_with("core::fmt::rt::Argument::")
        }
        _ => false,
    })
}
