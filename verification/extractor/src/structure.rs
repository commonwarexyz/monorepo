//! Pass 7: dominators, loops and liveness (DESIGN.md section 5, step 7).
//!
//! Invariant: every retreating edge is a back edge, that is, its target dominates its
//! source. Then each cycle has one entry block (its header), every block of a loop is
//! dominated by the header, and a merge point is dominated by the block that defines its
//! local function. An irreducible CFG is an error.

use crate::{
    cx::Cx,
    ir::*,
    visit::{stmt_defs, stmt_reads, term_reads},
};
use rustc_middle::mir::Local;
use std::collections::BTreeSet;

pub struct Shape {
    pub is_header: Vec<bool>,
    /// Headers of the loops that contain a block, outermost first.
    pub loops_of: Vec<Vec<usize>>,
    /// True when two or more forward edges enter the block.
    pub is_join: Vec<bool>,
    /// Merge points defined at a block: those it immediately dominates, later ones first.
    pub joins_at: Vec<Vec<usize>>,
    /// Locals live on entry, in index order.
    pub live_in: Vec<Vec<Local>>,
}

pub fn analyze<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<Shape> {
    let n = body.blocks.len();
    let rpo = crate::cfg::rpo(body);
    let preds = crate::cfg::preds(body);
    let idom = crate::cfg::idoms(body);
    let mut pos = vec![usize::MAX; n];
    rpo.iter().enumerate().for_each(|(i, b)| pos[*b] = i);
    if let Some((u, _)) = crate::cfg::irreducible_edge(&crate::cfg::succs(body)) {
        return cx.err(body.blocks[u].term_span, "irreducible control flow");
    }
    // Every retreating edge is now a back edge. Its target is a loop header.
    let mut is_header = vec![false; n];
    let mut latches: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &u in &rpo {
        for v in body.blocks[u].term.successors() {
            if pos[v] <= pos[u] {
                is_header[v] = true;
                latches[v].push(u);
            }
        }
    }
    // Natural loop of h: h plus every block that reaches a latch without passing h.
    let mut loops_of: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &h in rpo.iter().filter(|h| is_header[**h]) {
        let mut members = BTreeSet::from([h]);
        let mut stack = latches[h].clone();
        while let Some(b) = stack.pop() {
            if members.insert(b) {
                stack.extend(preds[b].iter().copied());
            }
        }
        // Headers are visited in reverse postorder, so outer loops are pushed first.
        members.into_iter().for_each(|b| loops_of[b].push(h));
    }
    let mut is_join = vec![false; n];
    let mut joins_at: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &t in rpo.iter().rev() {
        let forward = preds[t].iter().filter(|p| !latches[t].contains(p)).count();
        if forward >= 2 {
            is_join[t] = true;
            joins_at[idom[t]].push(t);
        }
    }
    let live_in = liveness(cx, body, &rpo);
    Ok(Shape {
        is_header,
        loops_of,
        is_join,
        joins_at,
        live_in,
    })
}

/// Backward liveness. Return reads the return place and every &mut parameter.
fn liveness<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>, rpo: &[usize]) -> Vec<Vec<Local>> {
    let tcx = cx.tcx;
    let mut live_in: Vec<BTreeSet<Local>> = vec![BTreeSet::new(); body.blocks.len()];
    let mut returned = vec![Local::from_usize(0)];
    returned.extend(crate::captures::returned_muts(tcx, body));
    // A result that holds a reference is returned with its write-back, which is applied
    // to the final value of the parameter it borrows.
    if let Some(lend) = &body.ret_lend {
        returned.extend([lend.wb, lend.param]);
    }
    loop {
        let mut changed = false;
        for &b in rpo.iter().rev() {
            let mut live: BTreeSet<Local> = BTreeSet::new();
            for s in body.blocks[b].term.successors() {
                live.extend(live_in[s].iter().copied());
            }
            if matches!(body.blocks[b].term, Term::Return) {
                live.extend(returned.iter().copied());
            }
            let blk = &mut body.blocks[b];
            live.extend(term_reads(tcx, &mut blk.term));
            for s in blk.stmts.iter_mut().rev() {
                stmt_defs(s).iter().for_each(|l| {
                    live.remove(l);
                });
                live.extend(stmt_reads(tcx, s));
            }
            if live != live_in[b] {
                live_in[b] = live;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    live_in
        .into_iter()
        .map(|s| s.into_iter().collect())
        .collect()
}
