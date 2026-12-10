//! The parts of a type that a value of it holds, walked closed under wrapping.
//!
//! ```text
//!  type                     parts walked
//!  struct, enum, union      every field of every variant, at its instantiated type, and
//!                           every type argument (a field may hide one behind a pointer)
//!  tuple, array, slice      every element type
//!  closure                  every capture
//!  coroutine                every capture and every local it may keep across a suspension
//!                           point (saved_locals): a future polled part way owns them
//!  &T, &mut T               T, when the walk follows references
//!  impl Trait               its hidden type, when the defining function is generated
//!  anything else            nothing: a leaf (parameter, trait object, raw pointer, scalar)
//! ```
//!
//! A rule that asks "does a value of this type hold X" walks here, so wrapping X in a struct,
//! an enum, a tuple, a closure or a generic container does not hide it. The visitor sees every
//! node, the leaves included, and decides at each one. A type too large or too deep to walk
//! counts as found, so every rule that uses the walk refuses when it cannot decide. So does a
//! coroutine whose body cannot be read.

use crate::{cx::Cx, ir::Res};
use rustc_middle::{
    mir::{StatementKind, TerminatorKind},
    ty::{self, Ty},
};
use std::collections::HashSet;

/// What the visitor decides at one node.
pub enum Step {
    /// The node is what the rule looks for. The walk stops and returns it.
    Found,
    /// The rule has decided this node. Its parts are not walked.
    Skip,
    /// Walk the parts of this node.
    Descend,
}

/// Nodes walked before the walk gives up and reports the type as found.
const LIMIT: usize = 20_000;

/// Walks ty and returns the first node the visitor marks Found. With refs set, the referent
/// of a reference is a part. Raw pointers are never followed: they own nothing.
pub fn find<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    ty: Ty<'tcx>,
    refs: bool,
    visit: &mut dyn FnMut(Ty<'tcx>) -> Res<Step>,
) -> Res<Option<Ty<'tcx>>> {
    let tcx = cx.tcx;
    let mut seen: HashSet<Ty<'tcx>> = HashSet::new();
    let mut stack = vec![(ty, 0usize)];
    while let Some((t, depth)) = stack.pop() {
        let t = tcx
            .try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(t))
            .unwrap_or(t);
        if !seen.insert(t) {
            continue;
        }
        if seen.len() > LIMIT || depth > 64 {
            return Ok(Some(t));
        }
        match visit(t)? {
            Step::Found => return Ok(Some(t)),
            Step::Skip => continue,
            Step::Descend => {}
        }
        if let ty::Adt(adt, args) = t.kind() {
            args.types().for_each(|p| stack.push((p, depth + 1)));
            for f in adt.all_fields() {
                stack.push((
                    tcx.type_of(f.did)
                        .instantiate(tcx, *args)
                        .skip_normalization(),
                    depth + 1,
                ));
            }
            continue;
        }
        if matches!(t.kind(), ty::Ref(..)) && !refs {
            continue;
        }
        match parts(cx, t)? {
            Some(ps) => ps.into_iter().for_each(|p| stack.push((p, depth + 1))),
            None => return Ok(Some(t)),
        }
    }
    Ok(None)
}

/// The parts of a value of type t that are not fields of a data type: elements, captures,
/// the locals a coroutine may keep, the referent of a reference, the hidden type of a
/// generated impl Trait. Empty for a leaf and for a data type. None when a coroutine body
/// cannot be read: the caller must count the type as unknown.
pub fn parts<'tcx>(cx: &Cx<'_, 'tcx>, t: Ty<'tcx>) -> Res<Option<Vec<Ty<'tcx>>>> {
    let tcx = cx.tcx;
    Ok(Some(match t.kind() {
        ty::Tuple(ps) => ps.iter().collect(),
        ty::Array(elem, _) | ty::Slice(elem) => vec![*elem],
        ty::Closure(_, args) => args.as_closure().upvar_tys().to_vec(),
        ty::CoroutineClosure(_, args) => vec![args.as_coroutine_closure().tupled_upvars_ty()],
        ty::Coroutine(def, args) => {
            let Some(saved) = saved_locals(cx, *def)? else {
                return Ok(None);
            };
            let mut out = args.as_coroutine().upvar_tys().to_vec();
            out.extend(saved.into_iter().map(|s| {
                ty::EarlyBinder::bind(tcx, s)
                    .instantiate(tcx, *args)
                    .skip_normalization()
            }));
            out
        }
        ty::Ref(_, inner, _) => vec![*inner],
        ty::Alias(..) => crate::drops::hidden_type(cx, t)?.into_iter().collect(),
        _ => vec![],
    }))
}

/// The types of the locals a coroutine may hold at a suspension point, in the generics of its
/// body. A partly polled future owns them, and dropping it drops them.
///
/// ```text
///  local coroutine     every local of its built MIR, other than its arguments and its return
///                      place, whose storage may be live at a yield (forward over the CFG:
///                      StorageLive adds, StorageDead removes, a local with neither marker is
///                      live at every yield). A superset of what rustc keeps.
///  other crate         the saved locals rustc recorded in that crate's metadata
///  no body to read     None
/// ```
pub fn saved_locals<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: rustc_hir::def_id::DefId,
) -> Res<Option<Vec<Ty<'tcx>>>> {
    let tcx = cx.tcx;
    if let Some(done) = cx.saved_locals.borrow().get(&def) {
        return Ok(done.clone());
    }
    let found = match def.as_local() {
        None => tcx
            .mir_coroutine_witnesses(def)
            .map(|layout| layout.field_tys.iter().map(|s| s.ty).collect()),
        Some(local) => {
            let steal = tcx.mir_built(local);
            if steal.is_stolen() {
                None
            } else {
                Some(live_at_yields(&steal.borrow()))
            }
        }
    };
    cx.saved_locals.borrow_mut().insert(def, found.clone());
    Ok(found)
}

/// The types of the locals of a coroutine body whose storage may be live at a yield.
fn live_at_yields<'tcx>(mir: &rustc_middle::mir::Body<'tcx>) -> Vec<Ty<'tcx>> {
    use rustc_middle::mir::Local;
    let n = mir.local_decls.len();
    let mut marked = vec![false; n];
    for bb in mir.basic_blocks.iter() {
        for s in &bb.statements {
            if let StatementKind::StorageLive(l) | StatementKind::StorageDead(l) = s.kind {
                marked[l.as_usize()] = true;
            }
        }
    }
    // Live on entry to each block, joined over its predecessors.
    let blocks = mir.basic_blocks.len();
    let mut entry: Vec<Vec<bool>> = vec![vec![false; n]; blocks];
    let mut work: Vec<usize> = (0..blocks).collect();
    let mut at_yield = vec![false; n];
    let mut any_yield = false;
    while let Some(b) = work.pop() {
        let data = &mir.basic_blocks[rustc_middle::mir::BasicBlock::from_usize(b)];
        let mut live = entry[b].clone();
        for s in &data.statements {
            match s.kind {
                StatementKind::StorageLive(l) => live[l.as_usize()] = true,
                StatementKind::StorageDead(l) => live[l.as_usize()] = false,
                _ => {}
            }
        }
        if matches!(data.terminator().kind, TerminatorKind::Yield { .. }) {
            any_yield = true;
            live.iter()
                .enumerate()
                .filter(|(_, l)| **l)
                .for_each(|(i, _)| at_yield[i] = true);
        }
        for succ in data.terminator().successors() {
            let into = &mut entry[succ.as_usize()];
            let mut changed = false;
            for i in 0..n {
                if live[i] && !into[i] {
                    into[i] = true;
                    changed = true;
                }
            }
            if changed && !work.contains(&succ.as_usize()) {
                work.push(succ.as_usize());
            }
        }
    }
    (mir.arg_count + 1..n)
        .filter(|i| at_yield[*i] || (any_yield && !marked[*i]))
        .map(|i| mir.local_decls[Local::from_usize(i)].ty)
        .collect()
}

/// True when a value of ty holds a node for which pred holds, with the walk of find.
pub fn holds<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    ty: Ty<'tcx>,
    refs: bool,
    pred: &mut dyn FnMut(Ty<'tcx>) -> Res<bool>,
) -> Res<Option<Ty<'tcx>>> {
    find(cx, tenv, ty, refs, &mut |t| {
        Ok(if pred(t)? { Step::Found } else { Step::Descend })
    })
}
