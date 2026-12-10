//! Callables with state, and callables without state that carry their drop (DESIGN.md 4.4).
//!
//! A closure that captures a `&mut` keeps that borrow: each call can change the captured
//! place. The callable parameter of a root, a type parameter bounded by `FnMut` or `Fn`, can
//! hold any state its caller gives it. Both are a `Commonware.Std.FnSt`: the function, which
//! takes the state first and returns its new value right after the result, the current state,
//! and the destructor of the closure. A closure is a handle on the captured place
//! (borrows.rs), and `Lends.lends` reads the place back from the state.
//!
//! ```text
//!  Rust                                    Lean
//!  let c = |x| out.put(x);                 let c := FnSt.mk (fun s_ => closure_0 s_) out
//!  bufs.for_each(c);                       let (r, c) ← for_each'lend bufs c
//!                                          let out ← Lends.lends c
//!
//!  fn for_each(&self, mut f: impl FnMut(T))   for_each'lend self (f : FnSt S (S → T → M (Unit × S)))
//!      f(x);                                    let (r, f) ← FnSt.run f x
//!                                               pure (ret, f)
//! ```
//!
//! A callee that receives such a value by value gets a variant 'lend, made from the same MIR
//! (extract.rs lend_variant). A root whose parameter is a callable with state is written in
//! that form under its own name (captures.rs root_lend_param). This pass prepares the body:
//! the callable gets the FnSt type, and every call through it, directly or through a
//! reference to it, calls it itself. The borrows pass writes it back after each call, and the
//! variant returns it after its result in parameter order (captures.rs returned_muts). Its
//! drop runs the destructor of the FnSt where Rust drops the callable.
//!
//! Besides a call and its drop, the callable may go by value to an extracted function, whose
//! own variant 'lend gives it back, and a reference to it may be captured by a closure, which
//! keeps the callable as its state. The variant 'lend of that closure takes the callable as its
//! capture:
//!
//! ```text
//!  Rust                                    Lean
//!  inner.retain(f)                         let (r, inner, f) ← Inner.retain'lend inner f
//!  map.retain(|k, v| f(k, v))              let c := FnSt.mk (fun s_ => closure_0'lend s_) f
//!                                          let (r, map, c) ← BTreeMap.retain'lend map c
//!                                          let f ← Lends.lends c
//!  f(k, v)          (inside closure_0)     let (r, f) ← FnSt.run2 f k v
//! ```
//!
//! Why this equals Rust: while a closure that keeps a borrow lives, the borrow checker lets
//! nothing else reach the captured place, and each call of an FnMut sees what the call before
//! left. Here the callable can only be called, dropped, handed to an extracted function or
//! borrowed by a closure (any other use is a hard error), each call threads the state, and the
//! final state comes back to the caller.
//!
//! A call through the callable can panic. Rust then runs the drops of the unwind edge of the
//! call, the callable among them, on the values as the call left them, and the call gives no
//! state back. So the call hands those drops to the callable as lent, each a function of the
//! callable (drops_gen.rs sync_lent_site, Std/FnState.lean FnSt.run), and the callable runs
//! them where it panics, after its own drops, on its state there. A closure runs them at its
//! own unwind edges when its maker hands it to a root with the maker's drops, which may read
//! the place it borrows (closure_takes_lent), and around its call otherwise:
//!
//! ```text
//!  Rust                                       Lean
//!  Pair { key: K::default(), value: make() }  let key <- K.default
//!                                             let (v, make) <- FnSt.run make () (lent := l)
//!  make() panics: drop key, then make         l = [fun m => drop key, fun m => drop m]
//!  let mut v = ..;                            let c := FnSt.mkLent1
//!  fill(|| { v.push(x); panic!() })             (fun s_ a_ lent_ => closure_0 s_ a_ lent_) v
//!                                             fill c (lent := [fun c => drop (lends c)])
//!                                             closure_0 v () lent: push, then each entry of
//!                                             lent on v with x in it, then the panic
//! ```
//!
//! Every other callable that drops with code is a callable without state (callable_ty): a
//! callable type parameter that no variant 'lend threads and that is no plain function
//! (discards.rs plain_callables), and a closure that owns a value whose drop runs code. Its
//! value carries that drop, which Rust's drop glue of a closure runs on its captures and which
//! a generic callee gets from its caller.

use crate::{
    cx::{Class, Cx},
    ir::*,
    types::mut_pointee,
};
use rustc_hir::def_id::DefId;
use rustc_middle::{
    mir::{AggregateKind, BorrowKind, Local, Operand, Place, PlaceElem, Rvalue},
    ty::TyCtxt,
};
use std::collections::BTreeSet;

/// The type variable of the state in a variant 'lend.
pub const STATE: &str = "Lend_S";

/// Prepares the body of the variant 'lend whose callable is parameter number index of a
/// function, or capture number index of a closure that keeps the callable of its parent.
pub fn callee<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>, index: usize) -> Res<()> {
    let tcx = cx.tcx;
    let not_callable = "a value that keeps a mutable borrow goes to an extracted function at a parameter that is not a callable type parameter";
    // A closure holds the callable of its parent through a capture by &mut.
    let capture = body.env.is_some();
    let p = if capture {
        if body.resume.is_some() || index >= body.caps.len() {
            return cx.err(
                body.span,
                "a coroutine or a capture that does not exist keeps a callable with state",
            );
        }
        body.caps[index]
    } else {
        if index >= body.arg_count {
            return cx.err(body.span, not_callable);
        }
        Local::from_usize(index + 1)
    };
    let pty = body.locals[p.as_usize()].ty;
    let fty = if capture {
        match mut_pointee(pty) {
            Some(t) => t,
            None => return cx.err(body.span, "a closure keeps a callable with state through a capture that is not a mutable reference"),
        }
    } else {
        pty
    };
    let Some((inputs, output)) = cx.fn_param(fty) else {
        return cx.err(body.span, not_callable);
    };
    if inputs.len() > 2 {
        return cx.err(
            body.span,
            "a callable with state takes more than two arguments",
        );
    }
    // References to the callable: r = &mut p or r = &p of a parameter, r = &mut *p of a
    // capture.
    let borrows_p = |src: &Place<'tcx>| {
        src.local == p
            && if capture {
                matches!(src.projection[..], [PlaceElem::Deref])
            } else {
                src.projection.is_empty()
            }
    };
    let mut refs: BTreeSet<Local> = BTreeSet::new();
    let mut shared: BTreeSet<Local> = BTreeSet::new();
    for blk in &body.blocks {
        for s in &blk.stmts {
            let (d, src, is_mut) = match &s.kind {
                StmtKind::Assign(d, Rv::Mir(Rvalue::Ref(_, kind, src))) => {
                    (d, src, matches!(kind, BorrowKind::Mut { .. }))
                }
                StmtKind::Assign(d, Rv::Mir(Rvalue::Reborrow(_, m, src))) => (d, src, m.is_mut()),
                _ => continue,
            };
            if borrows_p(src) {
                let Some(l) = d.as_local() else {
                    return cx.err(
                        s.span,
                        "a reference to a callable with state is stored in a part of a value",
                    );
                };
                refs.insert(l);
                if !is_mut {
                    shared.insert(l);
                }
            }
        }
    }
    // A reference that a closure captures stays: the closure keeps the callable as its state
    // (borrows.rs stateful_closure). It may have no other use.
    let mut captured: BTreeSet<Local> = BTreeSet::new();
    for blk in &body.blocks {
        for s in &blk.stmts {
            if let StmtKind::Assign(_, Rv::Mir(Rvalue::Aggregate(kind, ops))) = &s.kind {
                if matches!(**kind, AggregateKind::Closure(..)) {
                    for op in ops {
                        if let Some(l) = op
                            .place()
                            .and_then(|q| q.as_local())
                            .filter(|l| refs.contains(l))
                        {
                            // Only a capture by &mut makes the closure keep the callable as its
                            // state (borrows.rs stateful_closure).
                            if shared.contains(&l) {
                                return cx.err(s.span, "a closure captures a shared reference to a callable with state: only a capture by &mut keeps it as the state of the closure");
                            }
                            if capture || !captured.insert(l) {
                                return cx.err(s.span, "a closure captures a reference to a callable with state that is captured or used elsewhere");
                            }
                        }
                    }
                }
            }
        }
    }
    // A temporary that takes the callable by a move, as rustc makes for an argument: it may
    // only go on to an extracted function.
    let mut aliases: BTreeSet<Local> = BTreeSet::new();
    if !capture {
        for blk in &body.blocks {
            for s in &blk.stmts {
                if let StmtKind::Assign(
                    d,
                    Rv::Use(Operand::Move(src)) | Rv::Mir(Rvalue::Use(Operand::Move(src), _)),
                ) = &s.kind
                {
                    if *src == Place::from(p) {
                        match d.as_local() {
                            Some(t) if aliases.insert(t) => {}
                            _ => {
                                return cx.err(
                                    s.span,
                                    "a callable with state is moved into a part of a value",
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    let through = |op: &Operand<'tcx>| {
        op.place().is_some_and(|q| {
            q.projection.is_empty()
                && (q.local == p || (refs.contains(&q.local) && !captured.contains(&q.local)))
        })
    };
    // An extracted function of this crate whose parameter i is a callable type parameter.
    let me = body.def_id;
    let takes_callable = |def: rustc_hir::def_id::DefId, i: usize| -> Res<bool> {
        if !def.is_local()
            || def == me
            || tcx.trait_of_assoc(def).is_some()
            || !tcx.def_kind(def).is_fn_like()
            || cx.class(def)? != Class::Extract
        {
            return Ok(false);
        }
        let declared = tcx.fn_sig(def).skip_binder().skip_binder().inputs();
        Ok(declared
            .get(i)
            .is_some_and(|t| crate::captures::callable_param(tcx, def, *t)))
    };
    let mut calls = 0usize;
    let mut passed = 0usize;
    let mut passed_aliases = 0usize;
    for blk in &mut body.blocks {
        let mut keep = Vec::new();
        for mut s in std::mem::take(&mut blk.stmts) {
            match &mut s.kind {
                StmtKind::Assign(
                    d,
                    Rv::Mir(Rvalue::Ref(_, _, src) | Rvalue::Reborrow(_, _, src)),
                ) if borrows_p(src)
                    && d.as_local()
                        .is_some_and(|l| refs.contains(&l) && !captured.contains(&l)) =>
                {
                    continue;
                }
                StmtKind::Call {
                    func: Callee::Value(op),
                    ..
                } if through(op) => {
                    *op = Operand::Copy(Place::from(p));
                    calls += 1;
                }
                StmtKind::Call {
                    func: Callee::Fn(def, _),
                    args,
                    ..
                } if tcx.trait_of_assoc(*def).is_some_and(|t| tcx.is_fn_trait(t))
                    && args.first().is_some_and(&through) =>
                {
                    args[0] = Operand::Copy(Place::from(p));
                    calls += 1;
                }
                // The callable goes by value to an extracted function, whose variant 'lend
                // gives it back (borrows.rs).
                StmtKind::Call {
                    func: Callee::Fn(def, _),
                    args,
                    ..
                } if !capture => {
                    for (i, a) in args.iter().enumerate() {
                        let Operand::Move(q) = a else { continue };
                        let alias = q.as_local().is_some_and(|l| aliases.contains(&l));
                        if *q == Place::from(p) || alias {
                            if !takes_callable(*def, i)? {
                                return cx.err(s.span, "a callable with state is handed to a function that is not an extracted function taking a callable type parameter");
                            }
                            if alias {
                                passed_aliases += 1;
                            } else {
                                passed += 1;
                            }
                        }
                    }
                }
                _ => {}
            }
            keep.push(s);
        }
        blk.stmts = keep;
    }
    // Every other use of the callable or of a reference to it is an error: a move into a
    // value, a copy, a return. A drop runs its destructor.
    let mut uses = 0usize;
    crate::visit::body_places(
        tcx,
        body,
        &mut |q: &mut Place<'tcx>, u: crate::visit::Use| {
            if (q.local == p || refs.contains(&q.local) || aliases.contains(&q.local))
                && u != crate::visit::Use::Drop
            {
                uses += 1;
            }
        },
    );
    // A captured reference has three uses: the borrow of the callable, the write of the
    // reference and its move into the closure. A temporary has three too: the move of the
    // callable, its write and its move into the call.
    if uses != calls + passed + 3 * passed_aliases + 3 * captured.len()
        || passed_aliases != aliases.len()
    {
        return cx.err(body.span, "a callable with state is used other than by a call, a drop, a move into an extracted function or a capture by a closure");
    }
    let ty = cx.fnst_ty(inputs, output, STATE, body.span)?;
    for t in &aliases {
        body.locals[t.as_usize()].lean_ty = Some(ty.clone());
    }
    body.lend_param = Some(p);
    body.locals[p.as_usize()].lean_ty = Some(ty);
    Ok(())
}

/// True when func(args) calls the callable in local p: its value, or a method of FnOnce,
/// FnMut or Fn on it, as callee leaves each such call.
pub fn calls_through<'tcx>(
    tcx: TyCtxt<'tcx>,
    func: &Callee<'tcx>,
    args: &[Operand<'tcx>],
    p: Local,
) -> bool {
    match func {
        Callee::Value(op) => op.place() == Some(Place::from(p)),
        Callee::Fn(def, _) => {
            tcx.trait_of_assoc(*def).is_some_and(|t| tcx.is_fn_trait(t))
                && args.first().and_then(|a| a.place()) == Some(Place::from(p))
        }
    }
}

/// The capture of a closure body that is the state of the closure as an FnSt: its one capture
/// by &mut of a value that is no callable, or the callable of its parent that its variant 'lend
/// keeps (callee). The closure's maker makes it an FnSt by the same rule (emit_expr.rs). None
/// for any other body.
pub fn state_capture<'tcx>(cx: &Cx<'_, 'tcx>, body: &Body<'tcx>) -> Option<Local> {
    if body.env.is_none() || body.resume.is_some() {
        return None;
    }
    let held: Vec<Local> = body
        .caps
        .iter()
        .copied()
        .filter(|c| {
            mut_pointee(body.locals[c.as_usize()].ty)
                .is_some_and(|p| cx.fn_param(p).is_none() || body.lend_param == Some(*c))
        })
        .collect();
    match held[..] {
        [c] => Some(c),
        _ => None,
    }
}

thread_local! {
    /// The closures that their maker hands to a root by a lent site (hand_lent).
    static LENT_CLOSURES: std::cell::RefCell<std::collections::HashSet<DefId>> = Default::default();
}

/// Records that the maker of the closure def hands it, by a call that hands the maker's drops
/// on as lent (drops_gen.rs sync_lent_site), to a root that takes it as its callable with
/// state. Those drops may read the place the closure borrows, so the closure runs them at its
/// own unwind edges, on that place as it is there (closure_takes_lent). The maker's drops pass
/// that call before its body is emitted, and the closure's body comes after.
pub fn hand_lent(def: DefId) {
    LENT_CLOSURES.with(|l| l.borrow_mut().insert(def));
}

/// True when the closure def, made an FnSt, runs the drops its caller lends it at its own
/// unwind edges (Std/FnState.lean mkLent1, drops_gen.rs lent_param): its maker hands it to a
/// root by a lent site (hand_lent). Any other such closure runs them where it panics, on its
/// state at the call (mkPlain1). That is exact: a drop that reads the place a closure borrows
/// comes from a frame that owns or lends that place, and reaches the closure only through such
/// a call of its maker. A model and a function that is no root take no drops of their caller
/// with a callable (sync_lent_refusal), and the drop of a closure runs nothing.
pub fn closure_takes_lent(def: DefId) -> bool {
    LENT_CLOSURES.with(|l| l.borrow().contains(&def))
}

thread_local! {
    /// The closures that their maker hands to a parameter whose callable takes lent over its &mut
    /// arguments (arg_lent).
    static ARG_LENT_CLOSURES: std::cell::RefCell<std::collections::HashSet<DefId>> = Default::default();
}

/// True when the closure def takes the drops of its caller's unwind edge as lent over its &mut
/// arguments: its maker hands it to a parameter that arg_lent_params names. Its body runs them at
/// its own unwind edges (drops_gen.rs lent_param), or has no unwind edge.
pub fn closure_takes_arg_lent(def: DefId) -> bool {
    ARG_LENT_CLOSURES.with(|l| l.borrow().contains(&def))
}

/// The parameters of def whose callable takes the drops of def's unwind edges as lent over its
/// &mut arguments (Cx::arg_lent_ty), as a generated function takes them over its &mut parameters.
/// def is a lent giver: a generated function that the targets key sync_lent names and whose body
/// unwind_edges selects. The parameter's type is a type parameter bounded by FnOnce, FnMut or Fn
/// with a &mut input, which no other part of the signature names, and which is not the callable
/// with state of a root (captures.rs root_lend_param). The rule reads the signature and the
/// targets file only, so the definition and every call site, also in another crate, agree.
///
/// ```text
///  fn take<F: FnOnce(&mut T)>(reset: F)   take (reset : T → List (T → M Unit) → M (Unit × T))
///      let mut v = ..; reset(&mut v)          reset v lent_t   (edge of the call: drop v)
///  take(|v| { v.x = 5; panic!() })        take (fun a lent => closure_0 a (lent := lent))
///                                         closure_0: v.x := 5, then each entry of lent on v
/// ```
pub fn arg_lent_params<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId) -> Res<Vec<usize>> {
    use rustc_hir::def::DefKind;
    use rustc_middle::ty::{self, Ty};
    let tcx = cx.tcx;
    if !matches!(tcx.def_kind(def), DefKind::Fn | DefKind::AssocFn)
        || tcx.trait_of_assoc(def).is_some()
    {
        return Ok(Vec::new());
    }
    // A function of an imported extracted crate: that crate's targets decide, and it lists its
    // lent givers in reqs.txt ("arglent" lines).
    if !def.is_local() {
        return Ok(cx
            .lean_name(def)
            .ok()
            .and_then(|n| cx.imported_arg_lents.get(&n).cloned())
            .unwrap_or_default());
    }
    let Ok(path) = crate::names::path(tcx, def) else {
        return Ok(Vec::new());
    };
    let path = crate::names::rust_path(&path);
    if !crate::config::any_glob(&cx.cfg.sync_lent, &path)
        || !crate::config::any_glob(&cx.cfg.unwind_edges, &path)
    {
        return Ok(Vec::new());
    }
    if def.is_local() && !cx.is_generated(def)? {
        return Ok(Vec::new());
    }
    let state = crate::captures::lend_param_of(cx, def)?;
    let sig = tcx.fn_sig(def).skip_binder().skip_binder();
    let inputs = sig.inputs();
    let outer = cx.enter(def);
    let mut out = Vec::new();
    for (i, t) in inputs.iter().enumerate() {
        if state == Some(i) || !matches!(t.kind(), ty::Param(_)) {
            continue;
        }
        let Some((ins, _)) = cx.fn_param(*t) else {
            continue;
        };
        if !ins.iter().any(|x| mut_pointee(*x).is_some()) {
            continue;
        }
        let names = |u: Ty<'tcx>| u.walk().any(|a| a.as_type() == Some(*t));
        if inputs.iter().enumerate().any(|(j, u)| j != i && names(*u)) || names(sig.output()) {
            continue;
        }
        out.push(i);
    }
    *cx.env.borrow_mut() = outer;
    Ok(out)
}

/// Gives the callables that take lent over their &mut arguments their Lean type and checks
/// their uses (arg_lent_params). In a lent giver, such a parameter and the temporaries and
/// references that carry it may be called, each call passing lent last, dropped, or moved into
/// such a parameter of another lent giver. In any body, the value at such a parameter of a callee
/// is a closure made in the body that goes nowhere else, which then takes lent
/// (closure_takes_arg_lent), or such a parameter of the body. Any other use is a hard error: the
/// Lean value there would take no lent, or the lent would not reach the callable.
pub fn arg_lent<'tcx>(cx: &Cx<'_, 'tcx>, body: &mut Body<'tcx>) -> Res<()> {
    use rustc_middle::ty;
    use std::collections::BTreeMap;
    let tcx = cx.tcx;
    let mut typed: BTreeMap<Local, String> = BTreeMap::new();
    if body.env.is_none() && body.resume.is_none() {
        for i in arg_lent_params(cx, body.def_id)? {
            let p = Local::from_usize(i + 1);
            let Some((ins, out)) = cx.fn_param(body.locals[p.as_usize()].ty) else {
                return cx.err(body.span, "a callable parameter that takes lent over its &mut arguments has no bound in scope");
            };
            // Its caller gives its destructor with it (callable_ty), unless it is a plain
            // function (discards.rs plain_callables).
            let f = cx.arg_lent_ty(&ins, out, body.span)?;
            let plain = matches!(body.locals[p.as_usize()].ty.kind(), ty::Param(q) if crate::discards::plain_callable(cx, q.index));
            typed.insert(p, if plain { f } else { callable_ty(&f) });
        }
    }
    // The closures this body makes, and the plain moves between locals, by destination.
    let mut made: BTreeMap<Local, DefId> = BTreeMap::new();
    let mut moved: BTreeMap<Local, Local> = BTreeMap::new();
    for blk in &body.blocks {
        for s in &blk.stmts {
            match &s.kind {
                StmtKind::Assign(d, Rv::Mir(Rvalue::Aggregate(kind, _))) => {
                    if let (AggregateKind::Closure(c, _), Some(l)) = (&**kind, d.as_local()) {
                        made.insert(l, *c);
                    }
                }
                StmtKind::Assign(
                    d,
                    Rv::Use(Operand::Move(src)) | Rv::Mir(Rvalue::Use(Operand::Move(src), _)),
                ) => {
                    if let (Some(l), Some(r)) = (d.as_local(), src.as_local()) {
                        moved.insert(l, r);
                    }
                }
                _ => {}
            }
        }
    }
    // The value at each such parameter of a callee.
    let not_closure = "the callable passed here goes to a parameter whose callable takes the drops of its callee's unwind edges as lent over its &mut arguments (fnstate.rs arg_lent_params), and it is no closure made in this body nor such a parameter of this body";
    let mut handed: Vec<Local> = Vec::new();
    for blk in &body.blocks {
        for s in &blk.stmts {
            let StmtKind::Call {
                func: Callee::Fn(def, _),
                args,
                ..
            } = &s.kind
            else {
                continue;
            };
            for i in arg_lent_params(cx, *def)? {
                let Some(mut l) = args.get(i).and_then(|a| match a {
                    Operand::Move(q) => q.as_local(),
                    _ => None,
                }) else {
                    return cx.err(s.span, not_closure);
                };
                let mut chain = vec![l];
                while let Some(r) = moved.get(&l).copied().filter(|r| !chain.contains(r)) {
                    chain.push(r);
                    l = r;
                }
                if typed.contains_key(&l) {
                    continue;
                }
                let Some(c) = made.get(&l).copied() else {
                    return cx.err(s.span, not_closure);
                };
                let cty = body.locals[l.as_usize()].ty;
                let ty::Closure(_, cargs) = cty.kind() else {
                    return cx.err(s.span, not_closure);
                };
                if cargs
                    .as_closure()
                    .upvar_tys()
                    .iter()
                    .any(|u| mut_pointee(u).is_some())
                {
                    return cx.err(s.span, "a closure that keeps a mutable borrow goes to a parameter whose callable takes lent over its &mut arguments: its Lean value is a callable with state, which takes lent over its state");
                }
                let Some((ins, out)) = cx.callable_sig(cty) else {
                    return cx.err(s.span, not_closure);
                };
                let t = cx.arg_lent_ty(&ins, out, s.span)?;
                let t = if closure_owns_drop(cx, c)? {
                    callable_ty(&t)
                } else {
                    t
                };
                for k in &chain {
                    typed.insert(*k, t.clone());
                }
                ARG_LENT_CLOSURES.with(|h| h.borrow_mut().insert(c));
                handed.push(l);
            }
        }
    }
    if typed.is_empty() {
        return Ok(());
    }
    // The temporaries and references that carry a typed callable.
    loop {
        let mut grew = false;
        for blk in &body.blocks {
            for s in &blk.stmts {
                let (d, src) = match &s.kind {
                    StmtKind::Assign(
                        d,
                        Rv::Use(Operand::Move(src) | Operand::Copy(src))
                        | Rv::Mir(Rvalue::Use(Operand::Move(src) | Operand::Copy(src), _)),
                    ) => (d, src),
                    StmtKind::Assign(
                        d,
                        Rv::Mir(Rvalue::Ref(_, _, src) | Rvalue::Reborrow(_, _, src)),
                    ) => (d, src),
                    _ => continue,
                };
                let (Some(dl), Some(t)) = (
                    d.as_local(),
                    src.as_local().and_then(|r| typed.get(&r).cloned()),
                ) else {
                    continue;
                };
                if !typed.contains_key(&dl) {
                    typed.insert(dl, t);
                    grew = true;
                }
            }
        }
        if !grew {
            break;
        }
    }
    // Every use of a typed local is one of the forms above.
    let bad = "a callable that takes the drops of its caller's unwind edge as lent over its &mut arguments (fnstate.rs arg_lent) is used other than by a call, a drop or a move into a parameter whose callable takes that lent";
    let is_typed = |op: &Operand<'tcx>| {
        op.place()
            .is_some_and(|q| q.projection.is_empty() && typed.contains_key(&q.local))
    };
    for blk in &body.blocks {
        for s in &blk.stmts {
            let mut seen = Vec::new();
            crate::visit::stmt_places(tcx, &mut s.clone(), &mut |q: &mut Place<'tcx>, _| {
                if typed.contains_key(&q.local) {
                    seen.push(*q);
                }
            });
            if seen.is_empty() {
                continue;
            }
            let ok = match &s.kind {
                StmtKind::Assign(
                    d,
                    Rv::Use(Operand::Move(src) | Operand::Copy(src))
                    | Rv::Mir(Rvalue::Use(Operand::Move(src) | Operand::Copy(src), _)),
                )
                | StmtKind::Assign(
                    d,
                    Rv::Mir(Rvalue::Ref(_, _, src) | Rvalue::Reborrow(_, _, src)),
                ) => {
                    d.as_local().is_some_and(|l| typed.contains_key(&l))
                        && src.projection.is_empty()
                }
                StmtKind::Assign(d, Rv::Mir(Rvalue::Aggregate(kind, _))) => {
                    matches!(**kind, AggregateKind::Closure(..))
                        && d.as_local().is_some_and(|l| handed.contains(&l))
                        && seen.iter().all(|q| q.local == d.local)
                }
                StmtKind::Call {
                    func: Callee::Value(op),
                    args,
                    ..
                } => is_typed(op) && !args.iter().any(is_typed),
                StmtKind::Call {
                    func: Callee::Fn(def, _),
                    args,
                    ..
                } if tcx.trait_of_assoc(*def).is_some_and(|t| tcx.is_fn_trait(t)) => {
                    args.first().is_some_and(is_typed) && !args[1..].iter().any(is_typed)
                }
                StmtKind::Call {
                    func: Callee::Fn(def, _),
                    args,
                    ..
                } => {
                    let params = arg_lent_params(cx, *def)?;
                    args.iter().enumerate().all(|(i, a)| {
                        !is_typed(a) || (params.contains(&i) && matches!(a, Operand::Move(_)))
                    })
                }
                StmtKind::Drop(p) => p.projection.is_empty(),
                StmtKind::StorageDead(_) => true,
                _ => false,
            };
            if !ok {
                return cx.err(s.span, bad);
            }
        }
        let mut term = blk.term.clone();
        let mut hit = false;
        crate::visit::term_places(tcx, &mut term, &mut |q: &mut Place<'tcx>, _| {
            hit |= typed.contains_key(&q.local)
        });
        if hit {
            return cx.err(body.span, bad);
        }
    }
    for (l, t) in typed {
        body.locals[l.as_usize()].lean_ty = Some(t);
        body.arg_lent.insert(l);
    }
    Ok(())
}

/// The Lean name of the carrier of a callable without state (Std/FnState.lean Callable).
pub const CALLABLE: &str = "Commonware.Std.Callable";

/// The Lean type of a callable without state whose function has the Lean type f: a callable type
/// parameter that no variant 'lend threads and that is no plain function (types.rs,
/// discards.rs plain_callables), or a closure that owns a value whose drop runs code
/// (closure_owns_drop). The value carries its drop, which the caller gives:
///
/// ```text
///  Rust                                   Lean
///  fn maybe<F: FnOnce() -> R>(c, f: F)    maybe c (f : Callable (Unit → M R))
///      if c { f() } else { .. }             if c then Callable.call f () else ..
///  f dropped at the end, uncalled           core.mem.drop_glue f        (runs f.drop)
///  maybe(c, move || { let x = d; .. })    maybe c ⟨closure_0 d, drop d⟩
///  maybe(c, || 0)                         maybe c (Callable.plain closure_0)
/// ```
///
/// Under an FnOnce bound the call uses the callable up, under FnMut or Fn it borrows it. A value
/// whose call borrows it, handed to a parameter bounded by FnOnce only or called through
/// FnOnce::call_once, gets Rust's shim: the call, then the drop (handed, Callable.shim).
pub fn callable_ty(f: &str) -> String {
    format!("({CALLABLE} {f})")
}

/// True for the Lean type text of a callable without state.
pub fn is_callable_text(t: &str) -> bool {
    t.starts_with(&format!("({CALLABLE} "))
}

thread_local! {
    /// closure_owns_drop, by closure definition.
    static OWNS_DROP: std::cell::RefCell<std::collections::HashMap<DefId, bool>> = Default::default();
}

/// True when the closure def can own a value whose drop runs code (drops.rs runs_code), at its
/// own generic arguments in the typing environment of the function that makes it. Its Lean
/// value is then a callable without state that carries the drop of its captures. Any other
/// closure is its function: dropping it runs nothing. The answer is one per closure definition,
/// so every body that names the closure type, also through an impl Trait result, gives it one
/// Lean type. A closure that keeps a mutable borrow is an FnSt (borrows.rs stateful_closure).
/// A captured callable type parameter that the function making the closure takes as a plain
/// function (discards.rs plain_callables) owns nothing: every caller gives one without a drop.
pub fn closure_owns_drop<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId) -> Res<bool> {
    use rustc_middle::ty;
    if let Some(v) = OWNS_DROP.with(|m| m.borrow().get(&def).copied()) {
        return Ok(v);
    }
    // A closure type that a walk of its own captures reaches again owns nothing there.
    OWNS_DROP.with(|m| m.borrow_mut().insert(def, false));
    let tcx = cx.tcx;
    let ty::Closure(_, args) = tcx
        .type_of(def)
        .instantiate_identity()
        .skip_normalization()
        .kind()
    else {
        return Ok(false);
    };
    let tenv = ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(def));
    let ups = args.as_closure().upvar_tys();
    let plain = crate::discards::plain_callables(cx, tcx.typeck_root_def_id(def));
    let mut owns = false;
    if !ups.iter().any(|u| mut_pointee(u).is_some()) {
        for u in ups.iter() {
            // A callable parameter that every caller gives without a drop is a plain function.
            if matches!(u.kind(), ty::Param(p) if plain.contains(&p.index) && crate::discards::callable_param(cx, tcx.typeck_root_def_id(def), p.index))
            {
                continue;
            }
            if crate::drops::runs_code(cx, tenv, u, 0)? {
                owns = true;
                break;
            }
        }
    }
    OWNS_DROP.with(|m| m.borrow_mut().insert(def, owns));
    Ok(owns)
}

/// The callable that a value of type ty calls: behind its references, and the hidden type of
/// the impl Trait result of a generated function, which Lean writes as that type.
pub fn callable_of<'tcx>(
    cx: &Cx<'_, 'tcx>,
    ty: rustc_middle::ty::Ty<'tcx>,
) -> Res<rustc_middle::ty::Ty<'tcx>> {
    use rustc_middle::ty;
    let mut ty = ty;
    while let ty::Ref(_, inner, _) = ty.kind() {
        ty = *inner;
    }
    crate::destructs::hidden(cx, ty)
}

/// True when the Lean value of a callable of type ty is a callable without state: a callable
/// type parameter that is no plain function (discards.rs plain_callables), or a closure that
/// owns a value whose drop runs code (callable_of reads ty). The callable of a variant 'lend
/// and its aliases are FnSt values, which callee types itself.
pub fn is_carrier<'tcx>(cx: &Cx<'_, 'tcx>, ty: rustc_middle::ty::Ty<'tcx>) -> Res<bool> {
    use rustc_middle::ty;
    let ty = callable_of(cx, ty)?;
    match ty.kind() {
        ty::Param(p) => Ok(cx.future_output(ty).is_none()
            && cx.fn_param(ty).is_some()
            && !crate::discards::plain_callable(cx, p.index)),
        ty::Closure(def, _) => closure_owns_drop(cx, *def),
        _ => Ok(false),
    }
}

/// True when a call of a callable of type ty borrows it: a closure of kind Fn or FnMut, or a type
/// parameter of the item owner that its bounds make an FnMut or an Fn. Its call through
/// FnOnce::call_once is Rust's shim, which drops it after the call (Std/FnState.lean
/// Callable.shim).
pub fn call_borrows<'tcx>(tcx: TyCtxt<'tcx>, owner: DefId, ty: rustc_middle::ty::Ty<'tcx>) -> bool {
    use rustc_middle::ty;
    match ty.kind() {
        ty::Closure(_, args) => !matches!(args.as_closure().kind(), ty::ClosureKind::FnOnce),
        ty::Param(_) => crate::captures::stateful_callable(tcx, owner, ty),
        _ => false,
    }
}

/// The Lean value of the FnOnce call of the callable without state v that borrows it: its call
/// on the arguments args, then its drop, also where the call panics (Std/FnState.lean
/// Callable.shim). lent is the lent of a callable that takes the drops of its caller's unwind
/// edge over its &mut arguments (arg_lent) with the number of those arguments: the drop of v
/// goes first in it, so it runs where the call panics, before the drops of the caller.
pub fn shim_call(v: &str, args: &[String], lent: Option<(&str, usize)>) -> String {
    let call = format!(
        "{CALLABLE}.call {v}{}",
        args.iter().map(|a| format!(" {a}")).collect::<String>()
    );
    match lent {
        None => format!("({CALLABLE}.shim {v} ({call}))"),
        Some((lent, muts)) => {
            let blanks = vec!["_"; muts.max(1)].join(" ");
            format!(
                "({CALLABLE}.shimLent {v} (fun l_ => {call} l_) {lent} (fun {blanks} => {CALLABLE}.drop {v}))"
            )
        }
    }
}

/// The Lean value an argument gives to a callable type parameter of a generated callee:
///
/// ```text
///  argument                                    parameter    value
///  callable without state                      any          v
///  one whose call borrows it (call_borrows)    FnOnce only  the shim: each call is shim_call
///  plain: a closure that owns nothing whose    any          Callable.plain v
///  drop runs code, a function item
/// ```
///
/// arity is the number of Lean arguments of the function, muts the number of &mut arguments
/// when it takes lent over them (arg_lent).
pub fn handed(v: &str, carrier: bool, shim: bool, arity: usize, muts: Option<usize>) -> String {
    if !carrier {
        return format!("({CALLABLE}.plain {v})");
    }
    if !shim {
        return v.to_string();
    }
    let mut params: Vec<String> = (0..arity.max(1)).map(|k| format!("a{k}_")).collect();
    let body = match muts {
        None => shim_call("cv_", &params, None),
        Some(k) => {
            let b = shim_call("cv_", &params, Some(("lent_", k)));
            params.push("lent_".into());
            b
        }
    };
    format!(
        "(let cv_ := {v}; {CALLABLE}.mk (fun {} => {body}) ({CALLABLE}.drop cv_))",
        params.join(" ")
    )
}
