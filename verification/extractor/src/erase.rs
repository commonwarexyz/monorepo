//! Pass 2: erase observability (DESIGN.md section 5, step 2).
//!
//! ```text
//!        pred                      pred
//!         |                         |
//!   +-----v------+                  |
//!   | E  region  |   becomes        |
//!   |   blocks   |                  |
//!   +-----+------+                  |
//!         v                         v
//!         X                         X
//! ```
//!
//! A region is every statement that an erased macro call expanded to, plus the argument
//! expressions written inside that call. Invariant: control enters the region at one block
//! and leaves it to one block, no local assigned inside is read outside, and the code that
//! runs whether or not the event is enabled does nothing but build the event and hand it to
//! erased code (region_effects). Then skipping the region equals running it with the event
//! disabled. Anything else is an error.
//!
//! Code that runs only when the event is enabled (event_guarded) may have effects of its
//! own: an argument such as pages - 1 can panic. A function listed under events covers both
//! runs, a function under quiet_events skips that code for the reason its entry gives, and
//! anywhere else such an effect is an error.
//!
//! ```text
//!  events         en <- draw, then if en { the effects of the arguments, once }, then X
//!  quiet_events   X
//! ```

use crate::{cx::Cx, ir::*};
use rustc_middle::{
    mir::{Local, Operand, Place, Rvalue},
    ty,
};
use rustc_span::Span;
use std::collections::{BTreeMap, BTreeSet};

/// One oracle answer: whether an erased event is enabled.
const EVENT_ENABLED: &str = "(M.draw >>= fun d => pure (d % 2 == 1))";

/// The call site of the outermost erased macro that produced span.
fn erased_call_site(cx: &Cx<'_, '_>, span: Span) -> Option<Span> {
    let mut site = None;
    for expn in span.macro_backtrace() {
        let Some(def) = expn.macro_def_id else {
            continue;
        };
        let path = format!(
            "{}::{}",
            cx.tcx.crate_name(def.krate),
            cx.tcx.item_name(def)
        );
        if crate::config::any_glob(&cx.cfg.erase, &path) {
            site = Some(expn.call_site);
        }
    }
    site
}

/// Splits blocks so that each block lies inside one region or outside all of them.
/// Returns the region key of every block.
fn split<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Vec<Option<Span>> {
    // First the statements that come from an erased macro, then the argument expressions
    // that sit inside one of those call sites.
    let mut sites: Vec<Span> = Vec::new();
    for b in &body.blocks {
        for sp in b.stmts.iter().map(|s| s.span).chain([b.term_span]) {
            if let Some(site) = erased_call_site(cx, sp) {
                if !sites.contains(&site) {
                    sites.push(site);
                }
            }
        }
    }
    let key = |sp: Span| -> Option<Span> {
        erased_call_site(cx, sp).or_else(|| sites.iter().copied().find(|site| site.contains(sp)))
    };
    let mut keys: Vec<Option<Span>> = Vec::new();
    let mut b = 0;
    while b < body.blocks.len() {
        let blk = &body.blocks[b];
        let term_key = key(blk.term_span);
        // Index of the first statement where the key changes, if any.
        let first = blk.stmts.first().map(|s| key(s.span)).unwrap_or(term_key);
        let cut = blk.stmts.iter().position(|s| key(s.span) != first);
        let cut = cut.or((first != term_key).then_some(blk.stmts.len()));
        if let Some(i) = cut {
            // Move the tail into a new block and chain to it.
            let tail = body.blocks[b].stmts.split_off(i);
            let next = body.blocks.len();
            let term = std::mem::replace(&mut body.blocks[b].term, Term::Goto(next));
            let term_span = body.blocks[b].term_span;
            if let Some(last) = body.blocks[b].stmts.last() {
                body.blocks[b].term_span = last.span;
            }
            body.blocks.push(Block {
                stmts: tail,
                term,
                term_span,
            });
            body.split_from.insert(next, b);
        }
        keys.push(first);
        b += 1;
    }
    keys
}

/// The blocks of a region that run only when the event is enabled. A switch on a value that
/// the region computes from erased calls and constants alone decides whether the event is
/// enabled. A block that such a switch reaches, and that does not run on every path from it
/// to the exit, runs only on one side of that decision.
///
/// ```text
///  let enabled = level_enabled!() && __is_enabled(..);    erased calls only
///  if enabled { dispatch(valueset!(page = pages - 1)) }   guarded: runs only when enabled
///  else { log compat }                                    guarded
///  my_trace!({ a.fetch_add(1); 7 })                       runs on every path: checked
/// ```
fn event_guarded<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    region: &[usize],
    exit: usize,
) -> Res<BTreeSet<usize>> {
    let tcx = cx.tcx;
    let inside: BTreeSet<usize> = region.iter().copied().collect();
    // The locals of the region whose every assignment is an erased call, or an operation on
    // constants and such locals.
    let mut defs: BTreeMap<Local, Vec<Stmt<'tcx>>> = BTreeMap::new();
    for &b in region {
        for s in &body.blocks[b].stmts {
            for l in crate::visit::stmt_defs(s) {
                defs.entry(l).or_default().push(s.clone());
            }
        }
    }
    let mut derived: BTreeSet<Local> = defs.keys().copied().collect();
    loop {
        let before = derived.clone();
        for (l, ss) in &defs {
            let mut keep = true;
            for s in ss {
                keep &= match &s.kind {
                    StmtKind::Call {
                        func: Callee::Fn(def, gargs),
                        dest,
                        ..
                    } => dest.local == *l && erased_call(cx, *def, *gargs)?,
                    StmtKind::Assign(
                        _,
                        Rv::Use(_)
                        | Rv::Mir(Rvalue::Use(..) | Rvalue::BinaryOp(..) | Rvalue::UnaryOp(..)),
                    ) => crate::visit::stmt_reads(tcx, &mut s.clone())
                        .iter()
                        .all(|r| before.contains(r)),
                    _ => false,
                };
            }
            if !keep {
                derived.remove(l);
            }
        }
        if derived == before {
            break;
        }
    }
    // Post-dominators inside the region: the blocks on every path from a block to the exit.
    let all: BTreeSet<usize> = inside.iter().copied().chain([exit]).collect();
    let mut pdom: BTreeMap<usize, BTreeSet<usize>> =
        region.iter().map(|b| (*b, all.clone())).collect();
    pdom.insert(exit, BTreeSet::from([exit]));
    loop {
        let mut changed = false;
        for &b in region {
            let mut meet: Option<BTreeSet<usize>> = None;
            for s in body.blocks[b].term.successors() {
                let Some(p) = pdom.get(&s) else { continue };
                meet = Some(match meet {
                    None => p.clone(),
                    Some(m) => m.intersection(p).copied().collect(),
                });
            }
            let mut next = meet.unwrap_or_else(|| all.clone());
            next.insert(b);
            if pdom[&b] != next {
                pdom.insert(b, next);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut guarded = BTreeSet::new();
    for &s in region {
        let Term::Switch { discr, .. } = &body.blocks[s].term else {
            continue;
        };
        if !discr
            .place()
            .and_then(|p| p.as_local())
            .is_some_and(|l| derived.contains(&l))
        {
            continue;
        }
        let mut stack: Vec<usize> = body.blocks[s].term.successors();
        let mut seen = BTreeSet::new();
        while let Some(b) = stack.pop() {
            if !inside.contains(&b) || !seen.insert(b) {
                continue;
            }
            if !pdom[&s].contains(&b) {
                guarded.insert(b);
            }
            stack.extend(body.blocks[b].term.successors());
        }
    }
    Ok(guarded)
}

/// Checks that skipping an erased macro region equals running it with the event disabled.
/// The blocks in guarded run only when the event is enabled. Their effects are judged by
/// guarded_effects and enabled_slice.
///
/// ```text
///  allowed in the region                      why skipping it loses nothing
///  assign to a local of the region            the value is not read outside (checked
///   (no write through a reference)            below), so only the region sees it
///  a drop whose destructor runs no code       nothing to run
///  a call of an erased item, or of a trait    observability code, trusted by the erase
///   method on an erased value                 entry that names it
///  core::fmt::rt::*, fmt::Arguments::new*     builds the arguments of a message from
///                                             references, calls nothing
///  a call of a closure that the erased        its body is checked by these rules
///   macro itself defines
///  a call of core, alloc or std whose type    acts on the event's own values only. It can
///   arguments are all erased types            panic (Option::expect on a field of the
///                                             event), and that panic belongs to the
///                                             machinery the erase entry trusts
///  anything else                              hard error: a call, a checked operation,
///                                             an assert, an await or a panic of the
///                                             message's own arguments would vanish
/// ```
fn region_effects<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    region: &[usize],
    guarded: &BTreeSet<usize>,
) -> Res<()> {
    for &b in region.iter().filter(|b| !guarded.contains(b)) {
        for s in &body.blocks[b].stmts {
            if let Some(what) = stmt_effect(cx, body, s)? {
                return cx.err(
                    s.span,
                    format!(
                        "an erased macro region {what}: skipping the region would drop that effect"
                    ),
                );
            }
        }
        if matches!(body.blocks[b].term, Term::Panic) {
            return cx.err(
                body.blocks[b].term_span,
                "an erased macro region can panic: skipping the region would drop that panic",
            );
        }
    }
    Ok(())
}

/// What a statement of an erased macro region does that skipping it would lose, by the table
/// of region_effects. None for a statement that is allowed there.
fn stmt_effect<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>, s: &Stmt<'tcx>) -> Res<Option<String>> {
    let tcx = cx.tcx;
    let tenv = ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(body.def_id));
    Ok(Some(match &s.kind {
        StmtKind::StorageDead(_) => return Ok(None),
        StmtKind::Unwind(..) => unreachable!("unwind markers come after this pass (drops_gen.rs)"),
        StmtKind::Assign(place, rv) => {
            if place
                .projection
                .iter()
                .any(|e| matches!(e, rustc_middle::mir::PlaceElem::Deref))
            {
                "writes through a reference".to_string()
            } else if matches!(rv, Rv::Mir(_) | Rv::Use(_) | Rv::Model(..)) {
                return Ok(None);
            } else {
                "computes a value that can panic (a checked operation)".to_string()
            }
        }
        StmtKind::Drop(p) => {
            let ty = body.place_ty(tcx, *p).ty;
            if !crate::drops::runs_code(cx, tenv, ty, 0)? {
                return Ok(None);
            }
            format!("drops a value of type {ty}, whose destructor runs code")
        }
        StmtKind::Call { func, .. } if macro_closure(cx, body, func).is_some() => {
            let def = macro_closure(cx, body, func).expect("checked");
            closure_effects(cx, def)?;
            return Ok(None);
        }
        StmtKind::Call {
            func: Callee::Fn(def, gargs),
            ..
        } => {
            if erased_call(cx, *def, *gargs)? {
                erased_args(cx, body, s)?;
                return Ok(None);
            }
            if format_builder(cx, *def) {
                return Ok(None);
            }
            // A call of core::panicking that formats its message never returns (lower.rs).
            if panic_call(cx, *def)? {
                return Ok(Some("panics".to_string()));
            }
            let std_on_erased = crate::drops::is_std_item(tcx, *def)
                && gargs.types().next().is_some()
                && gargs
                    .types()
                    .map(|t| cx.is_erased_ty(t))
                    .collect::<Res<Vec<bool>>>()?
                    .into_iter()
                    .all(|e| e);
            if std_on_erased {
                return Ok(None);
            }
            format!("calls {}", tcx.def_path_str(*def))
        }
        StmtKind::Call { .. } => "calls a callable value".to_string(),
        StmtKind::Assert { .. } => "asserts, which can panic".to_string(),
        StmtKind::Await { .. } => "awaits a future".to_string(),
    }))
}

/// True for a function of core::panicking: lower.rs keeps a call of one only when its message
/// formats a value, and the call then ends its block in a panic.
fn panic_call(cx: &Cx<'_, '_>, def: rustc_hir::def_id::DefId) -> Res<bool> {
    Ok(crate::names::rust_path(&crate::names::path(cx.tcx, def)?).starts_with("core::panicking::"))
}

/// How a function treats the code of its erased macros that runs only when an event is
/// enabled, by the lists events and quiet_events of targets.toml.
#[derive(Clone, Copy, PartialEq)]
enum Events {
    /// One oracle answer decides whether the event is enabled. When it is, the effects of
    /// the event's arguments run (enabled_slice).
    Draw,
    /// Skipped. The entry's reason says why that loses nothing.
    Quiet,
    /// Such code with an effect is a hard error.
    Refuse,
}

fn events_mode(cx: &Cx<'_, '_>, body: &Body<'_>) -> Res<Events> {
    let path = crate::names::rust_path(&crate::names::path(cx.tcx, body.def_id)?);
    Ok(if crate::config::any_glob(&cx.cfg.events, &path) {
        Events::Draw
    } else if crate::config::any_glob(&cx.cfg.quiet_events, &path) {
        Events::Quiet
    } else {
        Events::Refuse
    })
}

/// The effects of the guarded blocks of a region (stmt_effect), each with its location, in
/// reverse postorder. A panicking terminator counts as one.
fn guarded_effects<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    region: &[usize],
    guarded: &BTreeSet<usize>,
) -> Res<Vec<(Span, String)>> {
    let mut out = Vec::new();
    for &b in region.iter().filter(|b| guarded.contains(b)) {
        for s in &body.blocks[b].stmts {
            if let Some(what) = stmt_effect(cx, body, s)? {
                out.push((s.span, what));
            }
        }
        if matches!(body.blocks[b].term, Term::Panic) {
            out.push((body.blocks[b].term_span, "panics".to_string()));
        }
    }
    Ok(out)
}

/// The statements that run the effects of an event's arguments once, in order, for the run
/// in which the event is enabled. The guarded blocks fall into arms: the groups of guarded
/// blocks that edges join. Rust runs at most one arm per run of the region. Every arm that
/// has effects must have the same effects, by source location, and one of them must be a
/// straight line. That arm's effects are taken, with every statement of the region that
/// computes a value they read.
///
/// ```text
///  if enabled {                              arm 1, a straight line: taken
///      dispatch(valueset!(page = pages - 1))
///  } else if log_enabled() {                 arm 2: the same effects, under its own
///      log(valueset!(page = pages - 1))       branches
///  }
///  model   en <- draw
///          if en { t = pages - 1 }           the effects once, when the event is enabled
/// ```
///
/// Each value the taken statements read is either assigned once in the region, by a
/// statement without an effect of its own, or comes from before the region. Effects other
/// than a checked operation, an assertion or a call that takes no mutable reference are
/// refused, and so is a panicking terminator.
fn enabled_slice<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    region: &[usize],
    guarded: &BTreeSet<usize>,
    site: Span,
) -> Res<Vec<Stmt<'tcx>>> {
    let tcx = cx.tcx;
    let order: BTreeMap<usize, usize> = region.iter().enumerate().map(|(k, b)| (*b, k)).collect();
    // The arms, as groups of guarded blocks joined by edges in either direction.
    let mut arm: BTreeMap<usize, usize> = BTreeMap::new();
    for &b in region.iter().filter(|b| guarded.contains(b)) {
        if arm.contains_key(&b) {
            continue;
        }
        let mut stack = vec![b];
        while let Some(x) = stack.pop() {
            if !guarded.contains(&x) || arm.insert(x, b).is_some() {
                continue;
            }
            stack.extend(body.blocks[x].term.successors());
            stack.extend(
                region
                    .iter()
                    .copied()
                    .filter(|p| body.blocks[*p].term.successors().contains(&x)),
            );
        }
    }
    let mut arms: BTreeMap<usize, (Vec<(usize, usize)>, bool)> = BTreeMap::new();
    for &b in region.iter().filter(|b| guarded.contains(b)) {
        let entry = arms.entry(arm[&b]).or_insert((Vec::new(), true));
        entry.1 &= body.blocks[b].term.successors().len() <= 1;
        if matches!(body.blocks[b].term, Term::Panic) {
            return cx.err(body.blocks[b].term_span, "code of an erased macro that runs only when its event is enabled panics: its effects cannot be drawn");
        }
        for (i, s) in body.blocks[b].stmts.iter().enumerate() {
            if matches!(&s.kind, StmtKind::Call { func: Callee::Fn(def, _), .. } if panic_call(cx, *def)?)
            {
                return cx.err(s.span, "code of an erased macro that runs only when its event is enabled panics: its effects cannot be drawn");
            }
            if stmt_effect(cx, body, s)?.is_some() {
                entry.0.push((b, i));
            }
        }
    }
    let spans = |effects: &[(usize, usize)]| {
        let mut v: Vec<(rustc_span::BytePos, rustc_span::BytePos)> = effects
            .iter()
            .map(|(b, i)| body.blocks[*b].stmts[*i].span)
            .map(|s| (s.lo(), s.hi()))
            .collect();
        v.sort();
        v
    };
    let with_effects: Vec<&(Vec<(usize, usize)>, bool)> =
        arms.values().filter(|a| !a.0.is_empty()).collect();
    let Some(taken) = with_effects.iter().find(|a| a.1) else {
        return cx.err(
            site,
            "every arm of an erased event that has effects branches: its effects cannot be drawn",
        );
    };
    if with_effects.iter().any(|a| spans(&a.0) != spans(&taken.0)) {
        return cx.err(
            site,
            "the arms of an erased event run different effects: they cannot be drawn as one",
        );
    }
    let taken_arm = arm[&taken.0[0].0];
    for &(b, i) in &taken.0 {
        let s = &body.blocks[b].stmts[i];
        let allowed = match &s.kind {
            StmtKind::Assign(p, Rv::Checked(..)) => p.projection.is_empty(),
            StmtKind::Assert { .. } => true,
            StmtKind::Call {
                func: Callee::Fn(..),
                outs,
                mut_generic,
                lend,
                extra,
                ..
            } => outs.is_empty() && !mut_generic && !lend && extra.is_empty(),
            _ => false,
        };
        if !allowed {
            let what = stmt_effect(cx, body, s)?.unwrap_or_default();
            return cx.err(s.span, format!("code of an erased macro that runs only when its event is enabled {what}: only checked operations, assertions and calls without mutable references can be drawn"));
        }
    }
    // Every statement of the region that writes each local, and the backward slice.
    let mut writes: BTreeMap<Local, Vec<(usize, usize)>> = BTreeMap::new();
    for &b in region {
        for (i, s) in body.blocks[b].stmts.iter().enumerate() {
            let mut written = crate::visit::stmt_defs(s);
            if let StmtKind::Assign(p, _)
            | StmtKind::Call { dest: p, .. }
            | StmtKind::Await { dest: p, .. } = &s.kind
            {
                written.push(p.local);
            }
            written.sort();
            written.dedup();
            for l in written {
                writes.entry(l).or_default().push((b, i));
            }
        }
    }
    let mut taken_stmts: BTreeSet<(usize, usize)> = taken.0.iter().copied().collect();
    let mut todo: Vec<(usize, usize)> = taken.0.clone();
    while let Some((b, i)) = todo.pop() {
        let mut s = body.blocks[b].stmts[i].clone();
        for l in crate::visit::stmt_reads(tcx, &mut s) {
            let Some(ws) = writes.get(&l) else { continue };
            let span = body.blocks[b].stmts[i].span;
            let &[(wb, wi)] = &ws[..] else {
                return cx.err(span, format!("an argument of an erased event reads local {l:?}, which the event assigns more than once: its effects cannot be drawn"));
            };
            let w = &body.blocks[wb].stmts[wi];
            let in_arm = !guarded.contains(&wb) || arm[&wb] == taken_arm;
            let whole = crate::visit::stmt_defs(w).contains(&l);
            let plain = taken_stmts.contains(&(wb, wi))
                || (stmt_effect(cx, body, w)?.is_none() && matches!(w.kind, StmtKind::Assign(..)));
            if !in_arm || !whole || !plain {
                return cx.err(span, format!("an argument of an erased event reads local {l:?}, which is not computed by plain code of the event: its effects cannot be drawn"));
            }
            if taken_stmts.insert((wb, wi)) {
                todo.push((wb, wi));
            }
        }
    }
    let mut taken_stmts: Vec<(usize, usize)> = taken_stmts.into_iter().collect();
    taken_stmts.sort_by_key(|(b, i)| (order[b], *i));
    Ok(taken_stmts
        .into_iter()
        .map(|(b, i)| body.blocks[b].stmts[i].clone())
        .collect())
}

/// Checks that every argument of an erased call is inert (gate.rs): the call vanishes, and
/// with it whatever the callee would do with its arguments. A closure or future it would run
/// (Span::in_scope), state it could change through a mutable reference or a cell, and a drop
/// that runs code would all be lost. The rule is the same inside and outside a macro region.
/// A callee that an erase_params entry names may take values that are not inert, for the
/// reason of that entry, which must cover what the callee does with them and their drops.
fn erased_args<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>, s: &Stmt<'tcx>) -> Res<()> {
    let tcx = cx.tcx;
    let StmtKind::Call {
        func: Callee::Fn(def, _),
        args,
        ..
    } = &s.kind
    else {
        return Ok(());
    };
    let tenv = ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(body.def_id));
    let path = crate::names::rust_path(&crate::names::path(tcx, *def)?);
    if crate::config::any_glob(&cx.cfg.erase_params, &path) {
        return Ok(());
    }
    for a in args {
        if let Some(why) = crate::gate::not_inert(cx, tenv, body.operand_ty(tcx, a))? {
            return cx.err(
                s.span,
                format!(
                    "erased call {} takes a value that is not inert: {why}",
                    tcx.def_path_str(*def)
                ),
            );
        }
    }
    Ok(())
}

/// The closure a call runs when that closure is written inside an erased macro (tracing's
/// event! hands its value set to one).
fn macro_closure<'tcx>(
    cx: &Cx<'_, 'tcx>,
    body: &Body<'tcx>,
    func: &Callee<'tcx>,
) -> Option<rustc_hir::def_id::DefId> {
    let tcx = cx.tcx;
    let callee = match func {
        Callee::Fn(def, gargs) if tcx.trait_of_assoc(*def).is_some_and(|t| tcx.is_fn_trait(t)) => {
            gargs.type_at(0)
        }
        Callee::Value(op) => body.operand_ty(tcx, op),
        _ => return None,
    };
    let ty::Closure(def, _) = crate::types::peel(callee).kind() else {
        return None;
    };
    (def.is_local() && erased_call_site(cx, tcx.def_span(*def)).is_some()).then_some(*def)
}

/// Checks the whole body of a closure that an erased macro defines with region_effects.
fn closure_effects<'tcx>(cx: &Cx<'_, 'tcx>, def: rustc_hir::def_id::DefId) -> Res<()> {
    let tcx = cx.tcx;
    let steal = tcx.mir_built(def.expect_local());
    if steal.is_stolen() {
        return cx.err(
            tcx.def_span(def),
            "the body of a closure in an erased macro is not available to check",
        );
    }
    let mir = steal.borrow().clone();
    let outer = cx.enter(def);
    let lowered = crate::lower::lower(cx, &mir);
    *cx.env.borrow_mut() = outer;
    let body = lowered?;
    let all: Vec<usize> = crate::cfg::rpo(&body);
    region_effects(cx, &body, &all, &BTreeSet::new())
}

/// True for a call that vanishes with erased observability: an item an erase entry names, or
/// a method of any trait called on erased state (Deref on a registered metric).
fn erased_call<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: rustc_hir::def_id::DefId,
    gargs: ty::GenericArgs<'tcx>,
) -> Res<bool> {
    let on_erased = cx.tcx.trait_of_assoc(def).is_some()
        && gargs
            .types()
            .next()
            .map(|t| cx.is_erased_ty(t))
            .transpose()?
            .unwrap_or(false);
    Ok(on_erased || cx.class(def)? == crate::cx::Class::Erased)
}

/// True for a function of core that builds the arguments of a formatted message
/// (format_args!): the items of core::fmt::rt and the constructors of fmt::Arguments. They
/// store references and call nothing.
fn format_builder(cx: &Cx<'_, '_>, def: rustc_hir::def_id::DefId) -> bool {
    let tcx = cx.tcx;
    if !crate::drops::is_std_item(tcx, def) {
        return false;
    }
    let path = crate::names::path(tcx, def)
        .map(|p| crate::names::rust_path(&p))
        .unwrap_or_default();
    let name = tcx.item_name(def);
    path.starts_with("core::fmt::rt::")
        || (path.starts_with("core::fmt::Arguments::")
            && (name.as_str().starts_with("new") || name.as_str() == "from_str"))
}

pub fn run<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    let tcx = cx.tcx;
    let mut keys = split(cx, body);
    // MIR building gives some glue blocks no source position. Such a block belongs to the
    // region that all its predecessors are in.
    loop {
        let preds = crate::cfg::preds(body);
        let mut changed = false;
        for b in 0..body.blocks.len() {
            let blk = &body.blocks[b];
            let dummy = blk.term_span.is_dummy() && blk.stmts.iter().all(|s| s.span.is_dummy());
            let Some(first) = preds[b].first() else {
                continue;
            };
            let k = keys[*first];
            if keys[b].is_none() && dummy && k.is_some() && preds[b].iter().all(|p| keys[*p] == k) {
                keys[b] = k;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut sites: Vec<Span> = Vec::new();
    for site in keys.iter().flatten() {
        if !sites.contains(site) {
            sites.push(*site);
        }
    }
    for site in sites {
        // Blocks added for earlier regions have no key and lie outside every region.
        let inside = |b: usize| keys.get(b).copied().flatten() == Some(site);
        let preds = crate::cfg::preds(body);
        let reach = crate::cfg::rpo(body);
        let region: Vec<usize> = reach.iter().copied().filter(|b| inside(*b)).collect();
        if region.is_empty() {
            continue;
        }
        let entries: Vec<usize> = region
            .iter()
            .copied()
            .filter(|b| *b == 0 || preds[*b].iter().any(|p| !inside(*p)))
            .collect();
        let mut exits = BTreeSet::new();
        for &b in &region {
            if matches!(body.blocks[b].term, Term::Return | Term::Yield { .. }) {
                return cx.err(site, "erased region returns or yields");
            }
            exits.extend(
                body.blocks[b]
                    .term
                    .successors()
                    .into_iter()
                    .filter(|s| !inside(*s)),
            );
        }
        let (&[entry], Some(&exit), 1) = (&entries[..], exits.iter().next(), exits.len()) else {
            return cx.err(
                site,
                format!(
                    "erased region is not single-entry single-exit ({} entries, {} exits)",
                    entries.len(),
                    exits.len()
                ),
            );
        };
        let guarded = event_guarded(cx, body, &region, exit)?;
        region_effects(cx, body, &region, &guarded)?;
        // The effects of the blocks that run only when the event is enabled are drawn,
        // skipped for the reason of a quiet_events entry, or refused.
        let effects = guarded_effects(cx, body, &region, &guarded)?;
        let drawn = match (effects.first(), events_mode(cx, body)?) {
            (None, _) | (_, Events::Quiet) => None,
            (Some(_), Events::Draw) => Some(enabled_slice(cx, body, &region, &guarded, site)?),
            (Some((span, what)), Events::Refuse) => {
                return cx.err(*span, format!("code of an erased macro that runs only when its event is enabled {what}: list the function under events, where the model draws whether the event is enabled, or under quiet_events with the reason that skipping it loses nothing"));
            }
        };
        // A value computed for the event must not leak into the rest of the body.
        let mut defined = BTreeSet::new();
        for &b in &region {
            for s in &body.blocks[b].stmts {
                defined.extend(crate::visit::stmt_defs(s));
            }
        }
        // A local of type () or of an erased type has one possible value. Skipping the
        // region must not leave it unbound, so the bypass binds it. Any other local that
        // the region assigns must not be read outside. A return reads the return place.
        let mut rebind = Vec::new();
        for l in &defined {
            let ty = body.locals[l.as_usize()].ty;
            if ty.is_unit() {
                rebind.push((*l, "Unit.unit"));
            } else if cx.is_erased_ty(ty)? && crate::types::mut_pointee(ty).is_none() {
                // A mutable reference has no value to rebind. It must not be read outside.
                rebind.push((*l, "Commonware.Erased.mk"));
            }
        }
        defined.retain(|l| !rebind.iter().any(|(r, _)| r == l));
        for &b in reach.iter().filter(|b| !inside(**b)) {
            let blk = &mut body.blocks[b];
            let mut reads = Vec::new();
            for s in &mut blk.stmts {
                reads.extend(crate::visit::stmt_reads(tcx, s));
            }
            reads.extend(crate::visit::term_reads(tcx, &mut blk.term));
            if matches!(blk.term, Term::Return) {
                reads.push(Local::from_usize(0));
            }
            if let Some(l) = reads.iter().find(|l| defined.contains(l)) {
                return cx.err(
                    site,
                    format!("local {l:?} is assigned inside an erased region and read outside"),
                );
            }
        }
        let bypass = body.blocks.len();
        let mut stmts: Vec<Stmt<'tcx>> = rebind
            .iter()
            .map(|(l, value)| Stmt {
                kind: StmtKind::Assign(Place::from(*l), Rv::Model(value, vec![])),
                span: site,
            })
            .collect();
        let mut term = Term::Goto(exit);
        if drawn.is_some() {
            // The block after the bypass runs the drawn effects.
            let en = body.fresh(tcx.types.bool);
            stmts.push(Stmt {
                kind: StmtKind::Assign(Place::from(en), Rv::Row(EVENT_ENABLED.into(), vec![])),
                span: site,
            });
            term = Term::Switch {
                discr: Operand::Copy(Place::from(en)),
                values: vec![0],
                targets: vec![exit, bypass + 1],
            };
        }
        body.blocks.push(Block {
            stmts,
            term,
            term_span: site,
        });
        if let Some(slice) = drawn {
            body.blocks.push(Block {
                stmts: slice,
                term: Term::Goto(exit),
                term_span: site,
            });
        }
        if entry == 0 {
            body.blocks[0].stmts.clear();
            body.blocks[0].term = Term::Goto(bypass);
        }
        for blk in &mut body.blocks {
            blk.term
                .successors_mut()
                .into_iter()
                .filter(|s| **s == entry)
                .for_each(|s| *s = bypass);
        }
    }
    // Calls to erased items outside a macro region. The call vanishes. A unit result stays
    // bound, a result of an erased type becomes the one value of Commonware.Erased, and any
    // other result must be unused.
    let reach = crate::cfg::rpo(body);
    let mut read = vec![false; body.locals.len()];
    for &b in &reach {
        let blk = &mut body.blocks[b];
        for s in &mut blk.stmts {
            crate::visit::stmt_reads(tcx, s)
                .into_iter()
                .for_each(|l| read[l.as_usize()] = true);
        }
        crate::visit::term_reads(tcx, &mut blk.term)
            .into_iter()
            .for_each(|l| read[l.as_usize()] = true);
    }
    for b in reach {
        let mut keep = Vec::new();
        for mut s in std::mem::take(&mut body.blocks[b].stmts) {
            let StmtKind::Call {
                func: Callee::Fn(def, gargs),
                dest,
                ..
            } = &s.kind
            else {
                keep.push(s);
                continue;
            };
            if !erased_call(cx, *def, *gargs)? {
                keep.push(s);
                continue;
            }
            erased_args(cx, body, &s)?;
            let ty = body.place_ty(tcx, *dest).ty;
            if ty.is_unit() {
                s.kind = StmtKind::Assign(*dest, Rv::Model("Unit.unit", vec![]));
            } else if cx.is_erased_ty(ty)? {
                s.kind = StmtKind::Assign(*dest, Rv::Model("Commonware.Erased.mk", vec![]));
            } else if dest.projection.is_empty() && !read[dest.local.as_usize()] {
                continue;
            } else {
                return cx.err(
                    s.span,
                    format!(
                        "the result of erased call {} is used",
                        tcx.def_path_str(*def)
                    ),
                );
            }
            keep.push(s);
        }
        body.blocks[b].stmts = keep;
    }
    Ok(())
}
