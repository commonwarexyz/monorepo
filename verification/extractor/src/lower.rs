//! Pass 1: MIR to IR.
//!
//! Invariant: every MIR statement and terminator kind is either translated, or named here as
//! having no runtime effect in the model, or rejected. Cleanup blocks are unreachable in the
//! IR because every unwind edge is dropped: a panic ends the computation.

use crate::{cx::Cx, ir::*};
use rustc_middle::{
    mir::{
        self, AssertKind, BinOp, Local, Operand, Place, PlaceElem, Rvalue, StatementKind,
        TerminatorKind, VarDebugInfoContents,
    },
    ty,
};
use std::collections::BTreeMap;

pub fn lower<'tcx>(cx: &Cx<'_, 'tcx>, mir: &mir::Body<'tcx>) -> Res<Body<'tcx>> {
    let mut locals: Vec<LocalInfo<'tcx>> = mir
        .local_decls
        .iter()
        .map(|d| LocalInfo {
            ty: d.ty,
            name: None,
            lean_ty: None,
        })
        .collect();
    for info in &mir.var_debug_info {
        if let VarDebugInfoContents::Place(p) = info.value {
            if let Some(l) = p.as_local() {
                locals[l.as_usize()].name = Some(info.name.to_string());
            }
        }
    }
    let mut lw = Lower {
        cx,
        mir,
        locals,
        checked: BTreeMap::new(),
    };
    let mut blocks = Vec::new();
    for (bb, data) in mir.basic_blocks.iter_enumerated() {
        let term = data.terminator();
        let span = term.source_info.span;
        if data.is_cleanup {
            // No edge leads here once unwind edges are dropped.
            blocks.push(Block {
                stmts: vec![],
                term: Term::Unreachable,
                term_span: span,
            });
            continue;
        }
        let _ = bb;
        let mut stmts = Vec::new();
        for s in &data.statements {
            lw.stmt(s, &mut stmts)?;
        }
        let term = lw.term(term, &mut stmts)?;
        blocks.push(Block {
            stmts,
            term,
            term_span: span,
        });
    }
    let mut body = Body {
        def_id: mir.source.def_id(),
        span: mir.span,
        locals: lw.locals,
        arg_count: mir.arg_count,
        caps: Vec::new(),
        env: None,
        resume: None,
        blocks,
        ret_lend: None,
        raw_roots: Default::default(),
        kept_caps: Vec::new(),
        lend_param: None,
        arg_lent: Default::default(),
        entry_drops: None,
        lent: None,
        lent_sites: Default::default(),
        cursor_of: Default::default(),
        split_from: Default::default(),
        view_ends: Default::default(),
        views: Vec::new(),
        selects: Default::default(),
        ref_lents: Default::default(),
    };
    crate::captures::rewrite(cx, &mut body, mir)?;
    crate::peephole::checked_results(cx, &mut body, &lw.checked)?;
    crate::peephole::discriminant_values(cx, &mut body);
    crate::peephole::enum_switches(cx, &mut body)?;
    crate::peephole::slice_lengths(&mut body);
    crate::arcs::calls(cx, &mut body)?;
    crate::peephole::wrapper_calls(cx, &mut body);
    crate::peephole::array_conversions(cx, &mut body);
    crate::peephole::owned_claims(cx, &mut body)?;
    crate::peephole::explicit_drops(cx, &mut body);
    crate::peephole::closure_arguments(cx, &mut body);
    crate::peephole::ticket_sources(cx, &body)?;
    Ok(body)
}

struct Lower<'c, 'a, 'tcx> {
    cx: &'c Cx<'a, 'tcx>,
    mir: &'c mir::Body<'tcx>,
    locals: Vec<LocalInfo<'tcx>>,
    /// Pair local of a WithOverflow op to the local that holds its checked result.
    checked: BTreeMap<Local, Local>,
}

impl<'c, 'a, 'tcx> Lower<'c, 'a, 'tcx> {
    fn stmt(&mut self, s: &mir::Statement<'tcx>, out: &mut Vec<Stmt<'tcx>>) -> Res<()> {
        let span = s.source_info.span;
        let kind = match &s.kind {
            StatementKind::Assign(b) => StmtKind::Assign(b.0, Rv::Mir(b.1.clone())),
            StatementKind::StorageDead(l) => StmtKind::StorageDead(*l),
            // These carry no runtime effect. They exist for borrowck, lints and coverage.
            StatementKind::StorageLive(_)
            | StatementKind::FakeRead(_)
            | StatementKind::PlaceMention(_)
            | StatementKind::AscribeUserType(..)
            | StatementKind::Coverage(_)
            | StatementKind::ConstEvalCounter
            | StatementKind::BackwardIncompatibleDropHint { .. }
            | StatementKind::Nop => return Ok(()),
            other => {
                return self
                    .cx
                    .err(span, format!("unsupported MIR statement {other:?}"));
            }
        };
        out.push(Stmt { kind, span });
        Ok(())
    }
}

impl<'c, 'a, 'tcx> Lower<'c, 'a, 'tcx> {
    fn term(&mut self, t: &mir::Terminator<'tcx>, out: &mut Vec<Stmt<'tcx>>) -> Res<Term<'tcx>> {
        let span = t.source_info.span;
        let tcx = self.cx.tcx;
        Ok(match &t.kind {
            TerminatorKind::Goto { target, .. } => Term::Goto(target.as_usize()),
            // The imaginary edges only widen borrowck's view of the CFG.
            TerminatorKind::FalseEdge { real_target, .. }
            | TerminatorKind::FalseUnwind { real_target, .. } => Term::Goto(real_target.as_usize()),
            TerminatorKind::Return => Term::Return,
            TerminatorKind::Unreachable => Term::Unreachable,
            TerminatorKind::SwitchInt { discr, targets } => {
                let mut values = Vec::new();
                let mut tgts = Vec::new();
                for (v, bb) in targets.iter() {
                    values.push(v);
                    tgts.push(bb.as_usize());
                }
                tgts.push(targets.otherwise().as_usize());
                Term::Switch {
                    discr: discr.clone(),
                    values,
                    targets: tgts,
                }
            }
            TerminatorKind::Drop { place, target, .. } => {
                out.push(Stmt {
                    kind: StmtKind::Drop(*place),
                    span,
                });
                Term::Goto(target.as_usize())
            }
            TerminatorKind::Assert {
                cond,
                expected,
                msg,
                target,
                ..
            } => {
                if !self.checked_op(cond, *expected, msg, out) {
                    let kind = StmtKind::Assert {
                        cond: cond.clone(),
                        expected: *expected,
                    };
                    out.push(Stmt { kind, span });
                }
                Term::Goto(target.as_usize())
            }
            TerminatorKind::Call {
                func,
                args,
                destination,
                target,
                ..
            } => {
                let callee = match func.const_fn_def() {
                    Some((def_id, args)) => {
                        let (def_id, args) = self.own_impl_method(def_id, args);
                        Callee::Fn(def_id, args)
                    }
                    None => Callee::Value(func.clone()),
                };
                if let Callee::Fn(def_id, gargs) = &callee {
                    self.unsafe_call(*def_id, span)?;
                    crate::tls::check_call(self.cx, *def_id, *gargs, span)?;
                }
                if target.is_none() {
                    if let Callee::Fn(def_id, gargs) = &callee {
                        let path = crate::names::rust_path(&crate::names::path(tcx, *def_id)?);
                        let ops: Vec<Operand<'tcx>> = args.iter().map(|a| a.node.clone()).collect();
                        if path.starts_with("core::panicking::") {
                            never_unwinds(self.cx, *def_id, &path, span)?;
                            if !self.message_runs_code(&path, *def_id, *gargs, &ops, span)? {
                                return Ok(Term::Panic);
                            }
                        }
                    }
                }
                let args = args.iter().map(|a| a.node.clone()).collect();
                let kind = StmtKind::Call {
                    dest: *destination,
                    func: callee,
                    args,
                    outs: vec![],
                    mut_generic: false,
                    lend: false,
                    extra: vec![],
                    handle_wb: false,
                    of_fn: false,
                };
                out.push(Stmt { kind, span });
                match target {
                    Some(t) => Term::Goto(t.as_usize()),
                    // A call that never returns. The model of the callee decides the outcome.
                    None => Term::Unreachable,
                }
            }
            TerminatorKind::Yield {
                value,
                resume,
                resume_arg,
                drop,
            } => {
                let Some(drop) = drop else {
                    return self.cx.err(span, "a Yield without a drop path");
                };
                let path = self.drop_path(*drop, span)?;
                Term::Yield {
                    value: value.clone(),
                    resume: resume.as_usize(),
                    resume_arg: *resume_arg,
                    path,
                }
            }
            // The drop path of a coroutine runs when its future is cancelled. No edge of the
            // IR leads there, because the drop targets of Drop and Yield are not followed.
            TerminatorKind::CoroutineDrop => Term::Unsupported("coroutine drop path"),
            other => {
                return self
                    .cx
                    .err(span, format!("unsupported MIR terminator {other:?}"));
            }
        })
    }

    /// The places that the drop path of a Yield drops, in order: what Rust drops when the
    /// future is dropped while it is suspended there. Built MIR drops each place that is in
    /// scope there, initialised or not, and the drops pass decides which drops run.
    ///
    /// ```text
    ///  _23 = yield(move _24) -> [resume: bb17, drop: bb52]
    ///  bb52: drop(_10) -> bb53      the awaitee
    ///  bb53: drop(_6) -> bb54       locals in scope, innermost scope first
    ///  bb54: drop(_1) -> bb55       the environment: what is left of the captures
    ///  bb55: coroutine_drop
    /// ```
    ///
    /// A step that is not a drop, a jump or a statement without effect is a hard error.
    fn drop_path(&self, start: mir::BasicBlock, span: rustc_span::Span) -> Res<Vec<Place<'tcx>>> {
        let mut out = Vec::new();
        let mut cur = start;
        for _ in 0..=self.mir.basic_blocks.len() {
            let data = &self.mir.basic_blocks[cur];
            for s in &data.statements {
                match &s.kind {
                    StatementKind::StorageLive(_)
                    | StatementKind::StorageDead(_)
                    | StatementKind::FakeRead(_)
                    | StatementKind::PlaceMention(_)
                    | StatementKind::AscribeUserType(..)
                    | StatementKind::Coverage(_)
                    | StatementKind::ConstEvalCounter
                    | StatementKind::BackwardIncompatibleDropHint { .. }
                    | StatementKind::Nop => {}
                    other => {
                        return self.cx.err(
                            s.source_info.span,
                            format!(
                                "the drop path of an await runs {other:?}, which is not a drop"
                            ),
                        );
                    }
                }
            }
            match &data.terminator().kind {
                TerminatorKind::Drop { place, target, .. } => {
                    out.push(*place);
                    cur = *target;
                }
                TerminatorKind::Goto { target, .. } => cur = *target,
                TerminatorKind::CoroutineDrop => return Ok(out),
                other => {
                    return self.cx.err(
                        data.terminator().source_info.span,
                        format!("the drop path of an await ends in {other:?}, which is not a drop"),
                    );
                }
            }
        }
        self.cx.err(span, "the drop path of an await does not end")
    }

    /// A trait method call that rustc resolves to a method of the impl being extracted is a
    /// call of that definition. Through the class it would need the instance of the impl,
    /// which only exists after all its methods.
    ///
    /// ```text
    ///  impl<T: FixedSize> EncodeSize for T {
    ///      fn encode_size_slice(v: &[Self]) -> usize { .. }
    ///      fn encode_inline_size_slice(v: &[Self]) -> usize { Self::encode_size_slice(v) }
    ///  }                                                 calls T.EncodeSize.encode_size_slice
    /// ```
    fn own_impl_method(
        &self,
        def: rustc_hir::def_id::DefId,
        args: ty::GenericArgs<'tcx>,
    ) -> (rustc_hir::def_id::DefId, ty::GenericArgs<'tcx>) {
        let tcx = self.cx.tcx;
        let root = tcx.typeck_root_def_id(self.mir.source.def_id());
        let Some(own) = tcx.trait_impl_of_assoc(root) else {
            return (def, args);
        };
        if tcx.trait_of_assoc(def).is_none() {
            return (def, args);
        }
        let tenv = ty::TypingEnv::non_body_analysis(tcx, root);
        match ty::Instance::try_resolve(tcx, tenv, def, args) {
            Ok(Some(found)) if tcx.trait_impl_of_assoc(found.def_id()) == Some(own) => {
                (found.def_id(), found.args)
            }
            _ => (def, args),
        }
    }

    /// A call of an unsafe function is only accepted when a hand model owns its safety
    /// condition: the functions named under unsafe_models. The exceptions are calls that the
    /// compiler itself emits: the pin and context of the await plumbing, which the await
    /// pass checks and removes, and the format argument constructors.
    fn unsafe_call(&self, def_id: rustc_hir::def_id::DefId, span: rustc_span::Span) -> Res<()> {
        let tcx = self.cx.tcx;
        // With raw memory on, the raw pass decides every unsafe call (raw.rs).
        if self.cx.cfg.raw()
            || !tcx.def_kind(def_id).is_fn_like()
            || tcx.fn_sig(def_id).skip_binder().safety().is_safe()
        {
            return Ok(());
        }
        let path = crate::names::rust_path(&crate::names::path(tcx, def_id)?);
        let plumbing = ["core::pin::Pin::new_unchecked", "core::future::get_context"];
        let built_in = plumbing.contains(&path.as_str()) || path.starts_with("core::fmt::");
        if built_in || crate::config::any_glob(&self.cx.cfg.unsafe_models, &path) {
            return Ok(());
        }
        self.cx.err(
            span,
            format!("call of unsafe function {path}, which is not listed under unsafe_models"),
        )
    }

    /// True when a call of core::panicking formats a value into its message whose formatting
    /// can run code the model sees. Rust formats the message once, before the unwind starts
    /// (std panicking.rs begin_panic_handler), so such a call is a call of its model, which
    /// runs that formatting and then panics. A message that formats only values whose type
    /// text_type admits, or nothing, is a plain panic. A model the hand models lack is a hard
    /// error.
    ///
    /// ```text
    ///  panic!("{e:?}")      e: E      panic_fmt(args): the model call
    ///  assert_eq!(a, b)     a: u64    assert_failed::<u64, u64>(..): a plain panic
    ///  panic!("lit")                  panic_fmt(Arguments::from_str("lit")): a plain panic
    /// ```
    fn message_runs_code(
        &self,
        path: &str,
        def: rustc_hir::def_id::DefId,
        gargs: ty::GenericArgs<'tcx>,
        args: &[Operand<'tcx>],
        span: rustc_span::Span,
    ) -> Res<bool> {
        let tcx = self.cx.tcx;
        let shown = match self.message_types(path, gargs, args) {
            Some(tys) => match tys.into_iter().find(|t| !text_type(tcx, *t)) {
                None => return Ok(false),
                Some(t) => format!("a value of type {t}"),
            },
            None => "a value this pass does not follow to its type".to_string(),
        };
        let name = self.cx.lean_name(def)?;
        if !self.cx.provided.contains(&name) {
            return self.cx.err(span.source_callsite(), format!("this panic formats {shown} into its message, which Rust does before the unwind starts, and {path} has no model to run it (lower.rs message_runs_code)"));
        }
        Ok(true)
    }

    /// The types of the values that the message of a call of core::panicking formats, or None
    /// when a value reaches the message by a way this pass does not follow: a parameter, a
    /// constant, or a call other than a constructor of fmt::Arguments or fmt::rt::Argument.
    /// The arguments of a message are followed back to the constructors of fmt::rt::Argument,
    /// whose type argument is the type of the value each formats.
    ///
    /// ```text
    ///  call                                     values formatted
    ///  panic_fmt(args)                          the arguments of args
    ///  assert_failed::<T, U>(k, l, r, args)     T, U, the arguments of args
    ///  assert_matches_failed::<T>(l, p, args)   T, the arguments of args
    ///  panic_display::<T>(x)                    T
    ///  panic(msg) and the others                none
    ///
    ///  _7 = Argument::new_debug::<E>(_10)       E
    ///  _6 = [move _7]
    ///  _9 = &_6
    ///  _3 = Arguments::new::<2, 1>(_8, _9)      _8 the template, a constant
    ///  panic_fmt(move _3)
    /// ```
    fn message_types(
        &self,
        path: &str,
        gargs: ty::GenericArgs<'tcx>,
        args: &[Operand<'tcx>],
    ) -> Option<Vec<ty::Ty<'tcx>>> {
        use rustc_middle::mir::visit::{PlaceContext, Visitor};
        let tcx = self.cx.tcx;
        let mut out: Vec<ty::Ty<'tcx>> = Vec::new();
        let name = path.trim_start_matches("core::panicking::");
        if matches!(
            name,
            "assert_failed" | "assert_matches_failed" | "panic_display" | "unreachable_display"
        ) {
            out.extend(gargs.types());
        }
        let fmt_path = |d: rustc_hir::def_id::DefId| {
            crate::names::path(tcx, d)
                .map(|p| crate::names::rust_path(&p))
                .unwrap_or_default()
        };
        let holds_fmt = |t: ty::Ty<'tcx>| {
            t.walk().any(|a| match a.as_type().map(|t| t.kind()) {
                Some(ty::Adt(adt, _)) => matches!(
                    fmt_path(adt.did()).as_str(),
                    "core::fmt::Arguments" | "core::fmt::rt::Argument"
                ),
                _ => false,
            })
        };
        // The operands that carry formatted text: the Arguments of the message. The values of
        // assert_failed are references, whose types are its type arguments.
        let mut todo: Vec<Local> = Vec::new();
        for a in args {
            if !holds_fmt(a.ty(self.mir, tcx)) {
                continue;
            }
            todo.push(a.place()?.local);
        }
        struct Reads(Vec<Local>);
        impl<'tcx> Visitor<'tcx> for Reads {
            fn visit_local(&mut self, local: Local, _: PlaceContext, _: mir::Location) {
                self.0.push(local);
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        while let Some(l) = todo.pop() {
            if !seen.insert(l) {
                continue;
            }
            if (1..=self.mir.arg_count).contains(&l.as_usize()) {
                return None;
            }
            let mut defined = false;
            for data in self.mir.basic_blocks.iter().filter(|d| !d.is_cleanup) {
                for s in &data.statements {
                    let StatementKind::Assign(b) = &s.kind else {
                        continue;
                    };
                    if b.0.local != l {
                        continue;
                    }
                    defined = true;
                    if !b.0.projection.is_empty() {
                        return None;
                    }
                    let mut reads = Reads(Vec::new());
                    reads.visit_rvalue(&b.1, mir::Location::START);
                    todo.extend(reads.0);
                }
                let TerminatorKind::Call {
                    func,
                    args,
                    destination,
                    ..
                } = &data.terminator().kind
                else {
                    continue;
                };
                if destination.local != l {
                    continue;
                }
                defined = true;
                let (callee, cargs) = func.const_fn_def()?;
                let callee_path = fmt_path(callee);
                if callee_path.starts_with("core::fmt::rt::Argument::") {
                    // The value of from_usize is a count (a width or a precision). Any other
                    // constructor names the type of its value, or is not followed.
                    match cargs.types().next() {
                        Some(t) => out.push(t),
                        None if callee_path.ends_with("::from_usize") => out.push(tcx.types.usize),
                        None => return None,
                    }
                } else if callee_path.starts_with("core::fmt::Arguments::") {
                    for a in args.iter() {
                        if let Some(p) = a.node.place() {
                            todo.push(p.local);
                        }
                    }
                } else {
                    return None;
                }
            }
            if !defined {
                return None;
            }
        }
        Some(out)
    }

    /// Folds a WithOverflow operation and the Assert on its flag into one checked operation.
    fn checked_op(
        &mut self,
        cond: &Operand<'tcx>,
        expected: bool,
        msg: &mir::AssertMessage<'tcx>,
        out: &mut Vec<Stmt<'tcx>>,
    ) -> bool {
        let (AssertKind::Overflow(..), false, Some(flag)) = (msg, expected, cond.place()) else {
            return false;
        };
        let [PlaceElem::Field(f, _)] = flag.projection.as_slice() else {
            return false;
        };
        let Some(Stmt {
            kind: StmtKind::Assign(dest, Rv::Mir(Rvalue::BinaryOp(op, ops))),
            ..
        }) = out.last()
        else {
            return false;
        };
        let base = match op {
            BinOp::AddWithOverflow => BinOp::Add,
            BinOp::SubWithOverflow => BinOp::Sub,
            BinOp::MulWithOverflow => BinOp::Mul,
            _ => return false,
        };
        if f.as_usize() != 1 || dest.as_local() != Some(flag.local) {
            return false;
        }
        let ty::Tuple(parts) = self.locals[flag.local.as_usize()].ty.kind() else {
            return false;
        };
        let (a, b) = (ops.0.clone(), ops.1.clone());
        let fresh = Local::from_usize(self.locals.len());
        self.locals.push(LocalInfo {
            ty: parts[0],
            name: None,
            lean_ty: None,
        });
        self.checked.insert(flag.local, fresh);
        let span = out.last().expect("stmt").span;
        *out.last_mut().expect("stmt") = Stmt {
            kind: StmtKind::Assign(Place::from(fresh), Rv::Checked(base, a, b)),
            span,
        };
        let _ = self.mir;
        true
    }
}

/// Refuses a function of core::panicking that never unwinds (#[rustc_nounwind]: panic_nounwind,
/// panic_nounwind_fmt, panic_cannot_unwind and the others). Rust aborts the process at such a
/// call, after the hook, and runs no destructor, where the panic of the IR unwinds and runs the
/// drops of the unwind edge. Every other function of core::panicking unwinds.
fn never_unwinds(
    cx: &Cx<'_, '_>,
    def: rustc_hir::def_id::DefId,
    path: &str,
    span: rustc_span::Span,
) -> Res<()> {
    use rustc_middle::middle::codegen_fn_attrs::CodegenFnAttrFlags;
    if cx
        .tcx
        .codegen_fn_attrs(def)
        .flags
        .contains(CodegenFnAttrFlags::NEVER_UNWIND)
    {
        return cx.err(span, format!("a call of {path}, which never unwinds: Rust aborts the process there and runs no destructor, and a panic of the translation unwinds (lower.rs never_unwinds)"));
    }
    Ok(())
}

/// True for a type whose Display and Debug write text only: an integer, bool, char, str or
/// String, behind references. Their impls are std's, since the orphan rule keeps every other
/// crate from implementing a std trait for them, and they write the message, end and never
/// panic. So formatting one into a panic message runs nothing the model sees.
fn text_type<'tcx>(tcx: ty::TyCtxt<'tcx>, mut t: ty::Ty<'tcx>) -> bool {
    while let ty::Ref(_, inner, _) = t.kind() {
        t = *inner;
    }
    match t.kind() {
        ty::Bool | ty::Char | ty::Int(_) | ty::Uint(_) | ty::Str => true,
        ty::Adt(adt, _) => tcx.get_diagnostic_item(rustc_span::sym::String) == Some(adt.did()),
        _ => false,
    }
}
