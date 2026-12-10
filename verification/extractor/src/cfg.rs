//! Control-flow graph queries. Block 0 is the entry. The algorithms work on successor lists
//! so they can be tested without a compiler session.

use crate::ir::Body;

pub fn succs(body: &Body<'_>) -> Vec<Vec<usize>> {
    body.blocks.iter().map(|b| b.term.successors()).collect()
}

pub fn rpo(body: &Body<'_>) -> Vec<usize> {
    rpo_of(&succs(body))
}

pub fn preds(body: &Body<'_>) -> Vec<Vec<usize>> {
    preds_of(&succs(body))
}

pub fn idoms(body: &Body<'_>) -> Vec<usize> {
    idoms_of(&succs(body))
}

/// Reverse postorder of the blocks reachable from the entry.
pub fn rpo_of(succs: &[Vec<usize>]) -> Vec<usize> {
    let mut seen = vec![false; succs.len()];
    let mut post = Vec::new();
    // Iterative depth-first search. The stack holds a block and its next successor index.
    let mut stack = vec![(0usize, 0usize)];
    seen[0] = true;
    while let Some((b, i)) = stack.pop() {
        if i < succs[b].len() {
            stack.push((b, i + 1));
            let s = succs[b][i];
            if !seen[s] {
                seen[s] = true;
                stack.push((s, 0));
            }
        } else {
            post.push(b);
        }
    }
    post.reverse();
    post
}

/// Predecessors of every block, counting only edges from reachable blocks.
pub fn preds_of(succs: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let mut out = vec![Vec::new(); succs.len()];
    for b in rpo_of(succs) {
        for &s in &succs[b] {
            if !out[s].contains(&b) {
                out[s].push(b);
            }
        }
    }
    out
}

/// Immediate dominators (Cooper, Harvey, Kennedy). The entry and unreachable blocks map to
/// themselves.
pub fn idoms_of(succs: &[Vec<usize>]) -> Vec<usize> {
    let order = rpo_of(succs);
    let preds = preds_of(succs);
    let n = succs.len();
    let mut pos = vec![usize::MAX; n];
    for (i, b) in order.iter().enumerate() {
        pos[*b] = i;
    }
    let mut idom = vec![usize::MAX; n];
    idom[0] = 0;
    let mut changed = true;
    while changed {
        changed = false;
        for &b in order.iter().skip(1) {
            let mut new = usize::MAX;
            for &p in &preds[b] {
                if idom[p] == usize::MAX {
                    continue;
                }
                new = if new == usize::MAX {
                    p
                } else {
                    intersect(&idom, &pos, p, new)
                };
            }
            if idom[b] != new {
                idom[b] = new;
                changed = true;
            }
        }
    }
    for (b, d) in idom.iter_mut().enumerate() {
        if *d == usize::MAX {
            *d = b;
        }
    }
    idom
}

fn intersect(idom: &[usize], pos: &[usize], mut a: usize, mut b: usize) -> usize {
    while a != b {
        while pos[a] > pos[b] {
            a = idom[a];
        }
        while pos[b] > pos[a] {
            b = idom[b];
        }
    }
    a
}

/// For each block, true when it lies on a cycle: a path of one or more edges leads from it
/// back to it. A statement in such a block can run more than once in one run of the body.
pub fn on_cycle(succs: &[Vec<usize>]) -> Vec<bool> {
    let n = succs.len();
    (0..n)
        .map(|b| {
            let mut seen = vec![false; n];
            let mut stack = succs[b].clone();
            while let Some(x) = stack.pop() {
                if x == b {
                    return true;
                }
                if !std::mem::replace(&mut seen[x], true) {
                    stack.extend(succs[x].iter().copied());
                }
            }
            false
        })
        .collect()
}

/// True when a dominates b.
pub fn dominates(idom: &[usize], a: usize, mut b: usize) -> bool {
    loop {
        if a == b {
            return true;
        }
        if idom[b] == b {
            return false;
        }
        b = idom[b];
    }
}

/// A retreating edge whose target does not dominate its source, if there is one. Such an
/// edge enters a cycle beside its header, which rustLoop cannot express.
pub fn irreducible_edge(succs: &[Vec<usize>]) -> Option<(usize, usize)> {
    let order = rpo_of(succs);
    let idom = idoms_of(succs);
    let mut pos = vec![usize::MAX; succs.len()];
    order.iter().enumerate().for_each(|(i, b)| pos[*b] = i);
    for &u in &order {
        for &v in &succs[u] {
            if pos[v] <= pos[u] && !dominates(&idom, v, u) {
                return Some((u, v));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn natural_loop_is_reducible() {
        // 0 -> 1 -> 2 -> 1, 1 -> 3
        let succs = vec![vec![1], vec![2, 3], vec![1], vec![]];
        assert_eq!(irreducible_edge(&succs), None);
        assert_eq!(idoms_of(&succs), vec![0, 0, 1, 1]);
    }

    #[test]
    fn cycle_with_two_entries_is_rejected() {
        // 0 -> 1, 0 -> 2, 1 <-> 2: neither 1 nor 2 dominates the other.
        let succs = vec![vec![1, 2], vec![2], vec![1]];
        assert!(irreducible_edge(&succs).is_some());
    }

    #[test]
    fn unreachable_blocks_are_ignored() {
        let succs = vec![vec![1], vec![], vec![0]];
        assert_eq!(rpo_of(&succs), vec![0, 1]);
        assert_eq!(irreducible_edge(&succs), None);
    }
}
