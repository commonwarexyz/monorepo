//! Statements, calls and the structured control flow of one body.

use crate::{cx::Class, emit::Emit, ir::*, names::ident};
use rustc_middle::{
    mir::{Local, Operand, Place},
    ty,
};
use rustc_span::Span;

impl<'c, 'a, 'tcx> Emit<'c, 'a, 'tcx> {
    pub fn stmt(&mut self, s: &Stmt<'tcx>, ind: usize) -> Res<()> {
        let span = s.span;
        match &s.kind {
            // A drop of plain data does nothing. No type has a modelled destructor yet.
            StmtKind::StorageDead(_) | StmtKind::Drop(_) => Ok(()),
            // The cleanups of the unwind edge of the next statement (drops_gen.rs unwinds). A body
            // that was lent drops runs them after its own, on the values it borrows as the chain
            // leaves them: its lender's frame drops those values next, as this frame left them.
            StmtKind::Unwind(drops, holders) => {
                if self.unwind.is_some() {
                    return self.cx.err(span, "two unwind edges for one statement");
                }
                let parts = self.owed_parts(drops, ind, span)?;
                let own = format!("[{}]", parts.join(", "));
                self.unwind = Some(match self.lent_entries(&[], holders) {
                    Some(lent) if parts.is_empty() => format!("({lent})"),
                    Some(lent) => format!("({own} ++ {lent})"),
                    None => own,
                });
                Ok(())
            }
            StmtKind::Assert { cond, expected } => {
                let cs = self.unwind.take();
                let c = self.operand(cond, ind, span)?;
                let a = if *expected {
                    format!("massert {c}")
                } else {
                    format!("massert (!{c})")
                };
                match self.hand.take() {
                    Some(h) => self.line(
                        ind,
                        format!("M.handBack {h} ({}) fun _ => do", unwound(cs, a)),
                    ),
                    None => self.line(ind, unwound(cs, a)),
                }
                Ok(())
            }
            StmtKind::Assign(place, Rv::RetWb(wb, target)) => {
                // fun v_ p_: write the new referent v_ into the parameter value p_.
                let name = self.names[place.local.as_usize()].clone();
                let ty = self.local_ty(place.local, span)?;
                self.line(ind, format!("let {name} : {ty} := fun v_ p_ => do"));
                let new = match wb {
                    Some(wb) => {
                        let wb = self.operand(wb, ind + 1, span)?;
                        self.line(ind + 1, format!("let x_ \u{2190} {wb} v_"));
                        "x_".to_string()
                    }
                    None => "v_".to_string(),
                };
                let whole = match target {
                    Some(target) => {
                        let pty = rustc_middle::mir::PlaceTy::from_ty(
                            self.body.locals[target.local.as_usize()].ty,
                        );
                        self.update("p_".to_string(), pty, *target, 0, new, ind + 1, span)?
                    }
                    None => "p_".to_string(),
                };
                self.line(ind + 1, format!("pure {whole}"));
                Ok(())
            }
            StmtKind::Assign(place, Rv::WbPart(wb, part)) => {
                // fun v_: the referent of w with the part replaced by v_, through the
                // write-back of w.
                let name = self.names[place.local.as_usize()].clone();
                let ty = self.local_ty(place.local, span)?;
                self.line(ind, format!("let {name} : {ty} := fun v_ => do"));
                let base = self.names[part.local.as_usize()].clone();
                let pty =
                    rustc_middle::mir::PlaceTy::from_ty(self.body.locals[part.local.as_usize()].ty)
                        .projection_ty(self.cx.tcx, rustc_middle::mir::PlaceElem::Deref);
                let new = self.update(base, pty, *part, 1, "v_".to_string(), ind + 1, span)?;
                let wb = self.operand(wb, ind + 1, span)?;
                self.line(ind + 1, format!("{wb} ({new})"));
                Ok(())
            }
            StmtKind::Assign(place, rv) => {
                let cs = self.unwind.take();
                self.lent_arg = self.lent_arg_for(*place, rv, ind, span)?;
                let (e, monadic) = match rv {
                    Rv::Finish(h) => self.finish(h, Some(*place), ind, span)?,
                    _ => self.rvalue(rv, ind, span)?,
                };
                self.lent_arg = None;
                if cs.is_some() && !monadic {
                    return self
                        .cx
                        .err(span, "an unwind edge on a statement that cannot panic");
                }
                self.bind(*place, unwound(cs, e), monadic, ind, span)
            }
            StmtKind::Call {
                dest,
                func,
                args,
                outs,
                mut_generic,
                lend,
                extra,
                handle_wb,
                of_fn,
            } => {
                // A handle goes by value to the callee: used up (lend) or kept in the result. A
                // function used as a value has the Lean type of its signature, which gives
                // nothing back for the place the handle borrows.
                if *lend || *handle_wb {
                    match func {
                        Callee::Fn(def, _) => leaks_handle(self.cx, *def, span)?,
                        Callee::Value(op)
                            if !self
                                .body
                                .lend_param
                                .is_some_and(|p| op.place() == Some(Place::from(p))) =>
                        {
                            return self.cx.err(span, "a value that keeps a mutable borrow goes by value to a function used as a value (a function item or pointer in a local), whose Lean type gives back nothing for the place it borrows");
                        }
                        Callee::Value(_) => {}
                    }
                }
                // The write-backs a lent function replays are statements of their own.
                let cs = self.unwind.take();
                self.extra = (extra.clone(), *handle_wb, *of_fn);
                let lent = self.lent_site_fn(*dest, ind, span)?;
                self.call_lent = lent;
                let mut call = self.call(func, *mut_generic, *lend, args, ind, span)?;
                if let Some(name) = self.call_lent.take() {
                    call = format!("{call} (lent := {name})");
                }
                // A poll, and a function whose model hands back what it borrows, come back
                // with the state they left. It is written back first (the statements after the
                // call with its span), then the outcome is checked (flush_check), so a panic
                // there leaves the state as Rust does.
                let check = match func {
                    Callee::Fn(def, _) if crate::poll::polls_out(self.cx.tcx, *def) => {
                        Some("Commonware.PollOut.check")
                    }
                    Callee::Fn(def, _) => match crate::poll::hand_back_model(self.cx, *def)? {
                        Some((name, companion)) => {
                            if call.matches(name.as_str()).count() != 1 {
                                return self.cx.err(span, format!("the call of {name} does not name it once, so its hand-back companion cannot take its place"));
                            }
                            call = call.replacen(name.as_str(), companion, 1);
                            Some("M.rethrow")
                        }
                        None => None,
                    },
                    Callee::Value(_) => None,
                };
                if let Some(check) = check {
                    let r = self.tmp("p");
                    let mut pat = vec![r.clone()];
                    pat.extend(outs.iter().map(|o| self.names[o.as_usize()].clone()));
                    let pat = if pat.len() == 1 {
                        r.clone()
                    } else {
                        format!("({})", pat.join(", "))
                    };
                    self.bind_m(ind, &pat, &pat, unwound(cs.clone(), call));
                    self.check = Some((*dest, r, cs, check, span));
                    return Ok(());
                }
                self.bind_with_outs(*dest, unwound(cs, call), outs, ind, span)
            }
            StmtKind::Await {
                dest,
                fut,
                outs,
                drops,
                views,
                ..
            } => {
                let cs = self.unwind.take();
                // The tuple of branch futures of a select! is awaited as the select over its
                // fields (select.rs).
                let select = self
                    .body
                    .selects
                    .get(&fut.local)
                    .copied()
                    .filter(|_| fut.projection.is_empty());
                let awaited = match select {
                    Some(adt) => self.select_term(*fut, adt, ind, span)?,
                    None => self.await_head(*fut, ind, span)?,
                };
                // A drop of the future while it waits here runs these drops, then the drops of
                // the body that lent this one what it borrows, on those values as they are now.
                // A future made with this body's drops as its lent runs them itself.
                let lent_await = self
                    .body
                    .lent_sites
                    .values()
                    .any(|s| s.fut == Some(fut.local));
                let parts = if lent_await {
                    Vec::new()
                } else {
                    self.owed_parts(drops, ind, span)?
                };
                // A region of UninitSlice::new that is live here: the lender's cleanups get its
                // bytes, then the borrow ends, after every cleanup (views.rs at_awaits).
                // A future made with the lent of this body runs them itself (lent_list_fn).
                if views
                    .iter()
                    .any(|(c, _, _)| self.body.cursor_of.contains_key(c))
                {
                    return self.cx.err(span, "an await while UninitSlice::new borrows a slice that a cursor took over: the lender's cleanups would get neither the region nor the window");
                }
                let frees: Vec<String> = if lent_await {
                    Vec::new()
                } else {
                    views.iter().map(|(_, _, e)| self.free_view(*e)).collect()
                };
                // One stack entry per destructor (drops_gen.rs).
                let call = if lent_await {
                    None
                } else {
                    self.lent_entries(views, &[])
                };
                let mut segs: Vec<String> = Vec::new();
                if !parts.is_empty() {
                    segs.push(format!("[{}]", parts.join(", ")));
                }
                if let Some(c) = call {
                    segs.push(if frees.is_empty() {
                        c
                    } else {
                        format!("({c})")
                    });
                }
                if !frees.is_empty() {
                    segs.push(format!("[{}]", frees.join(", ")));
                }
                let cleanup = match segs.len() {
                    0 => None,
                    1 if parts.is_empty() && frees.is_empty() => Some(format!("({})", segs[0])),
                    1 => Some(segs.remove(0)),
                    _ => Some(format!("({})", segs.join(" ++ "))),
                };
                let awaited = match cleanup {
                    Some(c) => format!("M.withDrops {c} ({awaited})"),
                    None => awaited,
                };
                self.bind_with_outs(*dest, unwound(cs, awaited), outs, ind, span)
            }
        }
    }

    /// The head that awaits the future at fut, applied to it: a computation runs, a data type
    /// whose poll is generated runs the loop of its poll, and another data type (Handle,
    /// Shared, Join) runs the await of its model.
    fn await_head(&mut self, fut: Place<'tcx>, ind: usize, span: Span) -> Res<String> {
        let f = self.read_place(fut, ind, span)?;
        // A coroutine or an impl Future value is a computation in M. A future that is
        // a data type (Handle, Shared, Join) is awaited by the model of that type.
        let fty = self
            .cx
            .future_peel(self.body.place_ty(self.cx.tcx, fut).ty, span)?;
        let own =
            self.body.locals[fut.local.as_usize()].lean_ty.is_some() && fut.projection.is_empty();
        let head = match fty.kind() {
            // A stored future runs its body after the answers it received (dynfut.rs).
            _ if crate::dynfut::stored(self.cx, fty) => "Commonware.DynFut.await".to_string(),
            _ if own || self.cx.future_output(fty).is_some() => "Future.await".to_string(),
            // A data type whose poll is generated: the loop of its poll, which drops the
            // state the last poll left when it is ready (poll.rs, Core Future.ofPoll).
            ty::Adt(..) if crate::poll::rule_impl(self.cx, self.tenv, fty)?.is_some() => {
                crate::exact::data_future_poll(self.cx, self.tenv, fty, span)?;
                let poll = self.poll_term(fty, span)?;
                self.cx.external(
                    "core.mem.drop_glue",
                    "helper: the destructor of a value whose drop is not modelled".into(),
                );
                let drop = self.drop_head("core.mem.drop_glue", fty, span)?;
                format!("Commonware.Future.ofPoll {drop} {poll}")
            }
            ty::Adt(adt, args) => {
                let name = format!("{}.await", self.cx.lean_name(adt.did())?);
                self.cx.external(
                    &name,
                    "helper: await of a future that is a data type".into(),
                );
                self.cx.ext_awaits.borrow_mut().insert(adt.did());
                self.cx
                    .ext_use_spans
                    .borrow_mut()
                    .entry(name.clone())
                    .or_insert(span);
                self.output_destructors(&name, *adt, *args, span)?
            }
            _ => return self.cx.err(span, format!("await on a value of type {fty}")),
        };
        Ok(format!("{head} {f}"))
    }

    /// The drops a future owes at a suspension point, in order, one computation each. A drop
    /// with a flag runs when the flag is up.
    pub(crate) fn owed_parts(
        &mut self,
        places: &[(Option<rustc_middle::mir::Local>, Place<'tcx>)],
        ind: usize,
        span: Span,
    ) -> Res<Vec<String>> {
        let mut parts = Vec::new();
        for (flag, p) in places {
            let rv = match flag {
                Some(f) => Rv::DropGlueIf(Operand::Copy(Place::from(*f)), Operand::Copy(*p)),
                None => Rv::DropGlue(Operand::Copy(*p)),
            };
            let (e, _) = self.rvalue(&rv, ind, span)?;
            parts.push(e);
        }
        Ok(parts)
    }

    /// The entries of lent applied to the values this body borrows, as they are now (ir.rs
    /// LentParam). A capture that a cursor took over is the function of the cursor's window to
    /// the whole slice, which each entry runs (ir.rs cursor_of). A capture with a holder is the
    /// value of the holder (ir.rs StmtKind::Unwind).
    ///
    /// ```text
    ///  lent.map fun lent_e => lent_e self                   a capture
    ///  lent.map fun lent_e => w buf_1 >>= fun lent_x0 =>    a capture that a cursor took over
    ///    lent_e lent_x0
    /// ```
    fn lent_entries(
        &self,
        views: &[(Local, Local, Local)],
        holders: &[(Local, Local)],
    ) -> Option<String> {
        Some(format!(
            "lent.map fun lent_e => {}",
            self.lent_apply(views, holders)?
        ))
    }

    /// One entry lent_e of lent applied to the values this body borrows, as they are now. A
    /// capture that a live region of UninitSlice::new borrows is the bytes of the region.
    fn lent_apply(
        &self,
        views: &[(Local, Local, Local)],
        holders: &[(Local, Local)],
    ) -> Option<String> {
        let lent = self.body.lent.as_ref().filter(|l| !l.caps.is_empty())?;
        let mut binds = String::new();
        let mut args = Vec::new();
        for (i, c) in lent.caps.iter().enumerate() {
            if let Some((_, h)) = holders.iter().find(|(cap, _)| cap == c) {
                args.push(self.names[h.as_usize()].clone());
                continue;
            }
            let view = views.iter().find(|(cap, _, _)| cap == c);
            match (self.body.cursor_of.get(c), view) {
                (_, Some((_, region, _))) => {
                    let v = format!("lent_x{i}");
                    binds.push_str(&format!(
                        "Commonware.Raw.UninitSlice.peek {} >>= fun {v} => ",
                        self.names[region.as_usize()]
                    ));
                    args.push(v);
                }
                (Some((cursor, w)), None) => {
                    let v = format!("lent_x{i}");
                    binds.push_str(&format!(
                        "{} {} >>= fun {v} => ",
                        self.names[w.as_usize()],
                        self.names[cursor.as_usize()]
                    ));
                    args.push(v);
                }
                (None, None) => args.push(self.names[c.as_usize()].clone()),
            }
        }
        Some(format!("{binds}lent_e {}", args.join(" ")))
    }

    /// The end of the borrow of a region of UninitSlice::new as a cleanup: it reads the bytes
    /// back and frees the region (Core/RawUninit.lean ofMutSlice).
    fn free_view(&self, end: Local) -> String {
        format!("({} >>= fun _ => pure ())", self.names[end.as_usize()])
    }

    /// The regions of UninitSlice::new that are live where the future in fut is awaited.
    fn await_views(&self, fut: Local) -> Vec<(Local, Local, Local)> {
        self.body
            .blocks
            .iter()
            .flat_map(|b| &b.stmts)
            .find_map(|s| match &s.kind {
                StmtKind::Await { fut: f, views, .. }
                    if f.local == fut && f.projection.is_empty() =>
                {
                    Some(views.clone())
                }
                _ => None,
            })
            .unwrap_or_default()
    }

    /// When the local made is where the future of a lent await is made (ir.rs LentSite), binds
    /// the lent of that future and returns its name.
    fn lent_site_fn(&mut self, made: Place<'tcx>, ind: usize, span: Span) -> Res<Option<String>> {
        if !made
            .as_local()
            .is_some_and(|l| self.body.lent_sites.contains_key(&l))
        {
            return Ok(None);
        }
        // Named after the local of the future, so the numbering of other names stays as it is.
        let name = format!("lent_{}", self.names[made.local.as_usize()]);
        self.lent_list_fn(made, &name, ind, span)?;
        Ok(Some(name))
    }

    /// The lent of a lent await (drops_gen.rs): what a drop of the whole
    /// future runs after the future's own drops, one function of the values the future holds
    /// per destructor. Each entry replays the write-backs it reads, then drops one value. The
    /// entries of the lent of this body come last, each on the values this body borrows with
    /// the new ones written in. A write-back may run code: each entry runs it.
    ///
    /// ```text
    ///  let lent_f_e0 : X -> M Unit := fun o => do      an entry: write-backs, then one drop
    ///    let x := o
    ///    core.mem.drop_glue x
    ///  let lent_f : List (X -> M Unit) := [lent_f_e0] ++ lent.map fun lent_e o => do
    ///    let s <- wb o                                  what the lent of this body reads
    ///    lent_e s
    /// ```
    ///
    /// When the future holds the borrowed values themselves, the entries of lent take them as
    /// they are: [lent_f_e0] ++ lent.
    fn lent_list_fn(&mut self, made: Place<'tcx>, name: &str, ind: usize, span: Span) -> Res<()> {
        let site = &self.body.lent_sites[&made.local];
        let (outs, drops, replay, needs, cap_needs) = (
            site.outs.clone(),
            site.drops.clone(),
            site.replay.clone(),
            site.needs.clone(),
            site.cap_needs.clone(),
        );
        let views = site.fut.map(|f| self.await_views(f)).unwrap_or_default();
        let mut tys = Vec::new();
        let mut vars = Vec::new();
        for o in &outs {
            let t = self.local_ty(*o, span)?;
            tys.push(if t.contains(' ') && !t.starts_with('(') {
                format!("({t})")
            } else {
                t
            });
            vars.push(self.names[o.as_usize()].clone());
        }
        tys.push("M Unit".to_string());
        let fn_ty = tys.join(" → ");
        let params = if vars.is_empty() {
            "_".to_string()
        } else {
            vars.join(" ")
        };
        let mut entries = Vec::new();
        for (k, (drop, need)) in drops.iter().zip(&needs).enumerate() {
            let entry = format!("{name}_e{k}");
            self.line(ind, format!("let {entry} : {fn_ty} := fun {params} => do"));
            for j in need {
                self.stmt(&replay[*j], ind + 1)?;
            }
            let part = self.owed_parts(std::slice::from_ref(drop), ind + 1, span)?;
            self.line(ind + 1, part.join(""));
            entries.push(entry);
        }
        // The end of each borrow of UninitSlice::new that is live at the await runs after
        // every other entry.
        let mut frees = Vec::new();
        for (k, (_, _, e)) in views.iter().enumerate() {
            let entry = format!("{name}_v{k}");
            let unused = vec!["_"; vars.len().max(1)].join(" ");
            self.line(
                ind,
                format!(
                    "let {entry} : {fn_ty} := fun {unused} => {}",
                    self.free_view(*e)
                ),
            );
            frees.push(entry);
        }
        let suffix = if frees.is_empty() {
            String::new()
        } else {
            format!(" ++ [{}]", frees.join(", "))
        };
        let head = format!("let {name} : List ({fn_ty}) :=");
        let list = format!("[{}]", entries.join(", "));
        let prefix = if entries.is_empty() {
            String::new()
        } else {
            format!("{list} ++ ")
        };
        let Some(lent) = self.body.lent.as_ref().filter(|l| !l.caps.is_empty()) else {
            self.line(ind, format!("{head} {list}{suffix}"));
            return Ok(());
        };
        // Each capture gets the value at its own place in the future, as a whole: lent as it
        // is. A &mut capture stands for its referent.
        let caps = lent.caps.clone();
        let whole_of = |p: &Place<'tcx>, c: rustc_middle::mir::Local| {
            p.local == c
                && p.projection
                    .iter()
                    .all(|e| matches!(e, rustc_middle::mir::PlaceElem::Deref))
        };
        let moved = |j: &usize, i: usize| matches!(&replay[*j].kind, StmtKind::Assign(p, Rv::Use(Operand::Move(o))) if whole_of(p, caps[i]) && o.as_local() == Some(outs[i]));
        let whole = views.is_empty()
            && caps.len() == outs.len()
            && cap_needs.len() == caps.len()
            && caps.iter().all(|c| !self.body.cursor_of.contains_key(c))
            && (0..caps.len()).all(|i| cap_needs.iter().any(|j| moved(j, i)));
        if whole {
            self.line(ind, format!("{head} {prefix}lent"));
            return Ok(());
        }
        let mapped = format!("{name}_l");
        if frees.is_empty() {
            self.line(
                ind,
                format!("{head} {prefix}lent.map fun lent_e {params} => do"),
            );
        } else {
            self.line(
                ind,
                format!("let {mapped} : List ({fn_ty}) := lent.map fun lent_e {params} => do"),
            );
        }
        for j in &cap_needs {
            self.stmt(&replay[*j], ind + 1)?;
        }
        let apply = self.lent_apply(&views, &[]).expect("a body with lent");
        self.line(ind + 1, apply);
        if !frees.is_empty() {
            self.line(ind, format!("{head} {prefix}{mapped}{suffix}"));
        }
        Ok(())
    }

    /// The lent that a coroutine value assigned to place takes: the lent bound for a lent
    /// await that polls it, or this body's own lent when the coroutine is the one this body
    /// returns and takes lent (drops.rs lent_param).
    fn lent_arg_for(
        &mut self,
        place: Place<'tcx>,
        rv: &Rv<'tcx>,
        ind: usize,
        span: Span,
    ) -> Res<Option<String>> {
        use rustc_middle::mir::{AggregateKind, Rvalue};
        let Rv::Mir(Rvalue::Aggregate(kind, _)) = rv else {
            return Ok(None);
        };
        let AggregateKind::Coroutine(c, args) = **kind else {
            return Ok(None);
        };
        if let Some(name) = self.lent_site_fn(place, ind, span)? {
            return Ok(Some(name));
        }
        let wrapper = self.body.lent.as_ref().is_some_and(|l| l.caps.is_empty());
        let returned =
            crate::drops::returned_coroutine(self.cx, self.body.def_id).is_some_and(|r| r.0 == c);
        Ok(
            (wrapper && returned && crate::drops_gen::takes_lent(self.cx, c, args))
                .then(|| "lent".to_string()),
        )
    }

    /// Binds the result of a computation that also returns the new values of mutable borrows.
    fn bind_with_outs(
        &mut self,
        dest: Place<'tcx>,
        call: String,
        outs: &[rustc_middle::mir::Local],
        ind: usize,
        span: Span,
    ) -> Res<()> {
        if outs.is_empty() {
            return self.bind(dest, call, true, ind, span);
        }
        // The result comes first, then the new value of each borrowed place.
        let direct = dest.projection.is_empty();
        let r = if direct {
            self.names[dest.local.as_usize()].clone()
        } else {
            self.tmp("v")
        };
        let mut pat = vec![r.clone()];
        pat.extend(outs.iter().map(|o| self.names[o.as_usize()].clone()));
        let pat = format!("({})", pat.join(", "));
        self.bind_m(ind, &pat, &pat, call);
        if !direct {
            self.write_place(dest, r, ind, span)?;
        }
        Ok(())
    }

    /// Binds place to an expression. A projected place goes through a write.
    fn bind(
        &mut self,
        place: Place<'tcx>,
        e: String,
        monadic: bool,
        ind: usize,
        span: Span,
    ) -> Res<()> {
        let arrow = if monadic { "\u{2190}" } else { ":=" };
        if place.projection.is_empty() {
            let name = self.names[place.local.as_usize()].clone();
            let ty = self.local_ty(place.local, span)?;
            if monadic {
                self.bind_m(
                    ind,
                    &format!("{name} : {ty}"),
                    &format!("({name} : {ty})"),
                    e,
                );
            } else {
                self.line(ind, format!("let {name} : {ty} {arrow} {e}"));
            }
            return Ok(());
        }
        let v = if monadic {
            let v = self.tmp("v");
            self.bind_m(ind, &v, &v, e);
            v
        } else {
            e
        };
        self.write_place(place, v, ind, span)
    }

    /// Binds the monadic e to a pattern: pat as a let, fun_pat as the parameter of a function.
    /// At a hand-back site (hand), the binding is the continuation of M.handBack, and the rest
    /// of the block follows at the same column, inside that function.
    ///
    /// ```text
    ///  let x : T <- e                  M.handBack h (e) fun (x : T) => do
    ///  rest                            rest
    /// ```
    fn bind_m(&mut self, ind: usize, pat: &str, fun_pat: &str, e: String) {
        match self.hand.take() {
            Some(h) => self.line(ind, format!("M.handBack {h} ({e}) fun {fun_pat} => do")),
            None => self.line(ind, format!("let {pat} \u{2190} {e}")),
        }
    }

    /// Binds the outcome of the poll before (self.check), checked, once the write-backs after
    /// the call ran: a hand-back site with the state as it is now.
    fn flush_check(&mut self, ind: usize) -> Res<()> {
        let Some((dest, r, cs, check, span)) = self.check.take() else {
            return Ok(());
        };
        if self.plan.is_some() {
            self.hand = Some(self.handler_now());
        }
        self.bind(dest, unwound(cs, format!("{check} {r}")), true, ind, span)
    }

    /// The value a body that hands back its state returns at a panic, from inside the loops
    /// around the statements being emitted: Panicked with the state as it is now.
    fn handler_value(&self) -> String {
        inr(
            self.ret_tuple("Commonware.PollOut.Panicked".to_string()),
            self.ctx_now.len(),
        )
    }

    fn handler_now(&self) -> String {
        format!("(pure {})", self.handler_value())
    }

    /// The handler of a hand-back site (poll.rs SelfAt): the state as it is, or as it is once
    /// the statements at js of the block ran, bound to a name in front of the site. The unwind
    /// marker in front of the site belongs to the site: the replayed statements run after its
    /// cleanups, so they are emitted without it.
    fn handler(
        &mut self,
        at: &crate::poll::SelfAt,
        stmts: &[Stmt<'tcx>],
        ind: usize,
    ) -> Res<String> {
        let crate::poll::SelfAt::Replay(js) = at else {
            return Ok(self.handler_now());
        };
        let name = self.tmp("hb");
        let ctx = self.ctx_now.clone();
        let ty = self.depth_ty(&ctx)?;
        self.line(ind, format!("let {name} : M {ty} := do"));
        let site_unwind = self.unwind.take();
        for j in js {
            self.stmt(&stmts[*j], ind + 1)?;
        }
        if self.unwind.is_some() {
            return self.cx.err(
                stmts[js[0]].span,
                "an unwind edge inside the replay of a hand-back site",
            );
        }
        self.unwind = site_unwind;
        let v = self.handler_value();
        self.line(ind + 1, format!("pure {v}"));
        Ok(name)
    }

    /// The application of a callee to its arguments. The result is in M.
    fn call(
        &mut self,
        func: &Callee<'tcx>,
        by_mut: bool,
        lend: bool,
        args: &[Operand<'tcx>],
        ind: usize,
        span: Span,
    ) -> Res<String> {
        let tcx = self.cx.tcx;
        // The lent of the call is for its head, not for a function item among its arguments.
        let lent = self.call_lent.take();
        let mut argv = Vec::new();
        for a in args {
            argv.push(if self.cx.cfg.raw() {
                self.raw_arg(a, ind, span)?
            } else {
                self.operand(a, ind, span)?
            });
        }
        self.call_lent = lent;
        let (def, gargs) = match func {
            Callee::Value(op) => {
                let f = self.operand(op, ind, span)?;
                if self
                    .body
                    .lend_param
                    .is_some_and(|p| op.place() == Some(rustc_middle::mir::Place::from(p)))
                {
                    return self.run_lend(&f, argv, span);
                }
                // A callable passed by value is called through FnOnce::call_once, one behind a
                // reference through FnMut or Fn (peephole.rs closure_arguments).
                let fty = self.body.operand_ty(tcx, op);
                return self.call_value(op, &f, argv, !fty.is_ref(), span);
            }
            Callee::Fn(def, gargs) => (*def, *gargs),
        };
        // A closure without state goes to a root whose callable has state as an FnSt over the
        // state () (ir.rs of_fn, Std/FnState.lean ofFn1).
        if self.extra.2 {
            let [i] = self.extra.0[..] else {
                return self.cx.err(
                    span,
                    "a call passes more than one callable to a root whose callable has state",
                );
            };
            let ty::Closure(_, cargs) = self.body.operand_ty(tcx, &args[i]).kind() else {
                return self.cx.err(span, "a callable without state that is no closure goes to a root whose callable has state");
            };
            let sig = tcx.instantiate_bound_regions_with_erased(cargs.as_closure().sig());
            let inputs: Vec<ty::Ty<'tcx>> = match sig.inputs()[0].kind() {
                ty::Tuple(ts) => ts.iter().collect(),
                _ => vec![sig.inputs()[0]],
            };
            if inputs
                .iter()
                .any(|t| crate::types::mut_pointee(*t).is_some())
            {
                return self.cx.err(span, "a closure without state that takes a mutable reference goes to a root whose callable has state");
            }
            // A closure without arguments takes Unit.
            let n = inputs.len().max(1);
            if n > 2 {
                return self
                    .cx
                    .err(span, "a callable with state takes more than two arguments");
            }
            argv[i] = format!("(Commonware.Std.FnSt.ofFn{n} {})", argv[i]);
        }
        // One poll step of a pinned future outside a coroutine (poll.rs). The task context is
        // no argument.
        if Some(def) == tcx.lang_items().future_poll_fn() {
            let head = self.poll_call_term(gargs.type_at(0), span)?;
            return Ok(format!("{head} {}", argv[0]));
        }
        if let Some(t) = crate::weak::call(self.cx, self.body, def, gargs, args, &argv, span)? {
            return Ok(t);
        }
        if self.cx.cfg.raw() {
            match crate::raw_rows::row(self.cx, def, gargs, span)? {
                Some(crate::raw_rows::Row::Text(t)) => {
                    return Ok(crate::raw_rows::render(&t, &argv));
                }
                Some(crate::raw_rows::Row::Dep(t, named)) => {
                    // Only the item orders the definitions: the arguments are the call's.
                    self.deps.push((named, gargs));
                    return Ok(crate::raw_rows::render(&t, &argv));
                }
                Some(crate::raw_rows::Row::Drop(t)) => {
                    self.cx.external(
                        "core.mem.drop_glue",
                        "helper: the destructor of a value whose drop is not modelled".into(),
                    );
                    let drop = self.drop_head("core.mem.drop_glue", gargs.type_at(0), span)?;
                    return Ok(crate::raw_rows::render(&t.replace("{drop}", &drop), &argv));
                }
                Some(crate::raw_rows::Row::Site) => {
                    return self.cx.err(
                        span,
                        "a row that needs its call site was not rewritten by the raw pass",
                    );
                }
                Some(crate::raw_rows::Row::Model(name)) => {
                    if by_mut {
                        return self.cx.err(span, format!("{} of a mutable reference through its type parameter: its model {name}'lend gives back a writer around references, not the reference", tcx.def_path_str(def)));
                    }
                    return self.row_model(&name, def, gargs, lend, &argv, span);
                }
                None => {}
            }
        }
        // A parameter that is a future by its bounds takes a computation in M. A future that
        // is a data type becomes one through the await of its model.
        let declared = tcx.fn_sig(def).skip_binder().skip_binder().inputs();
        let shaped = self.cx.shaped_params(def);
        for (i, a) in args.iter().enumerate() {
            let Some(ty::Param(p)) = declared.get(i).map(|t| t.kind()) else {
                continue;
            };
            if !shaped.contains(&(p.index, true)) {
                continue;
            }
            let aty = self.cx.future_peel(self.body.operand_ty(tcx, a), span)?;
            if let (ty::Adt(adt, _), None) = (aty.kind(), self.cx.future_output(aty)) {
                let name = format!("{}.await", self.cx.lean_name(adt.did())?);
                self.cx.external(
                    &name,
                    "helper: await of a future that is a data type".into(),
                );
                self.cx.ext_awaits.borrow_mut().insert(adt.did());
                self.cx
                    .ext_use_spans
                    .borrow_mut()
                    .entry(name.clone())
                    .or_insert(span);
                argv[i] = format!("({name} {})", argv[i]);
            }
        }
        if !self.cx.is_generated(def)? {
            crate::exact::data_future_to_model(self.cx, self.tenv, def, gargs, &shaped, span)?;
        }
        self.embed_items(def, gargs, &mut argv, &shaped, span)?;
        if !tcx.trait_of_assoc(def).is_some_and(|t| tcx.is_fn_trait(t)) {
            crate::fnptr::embed_codes(self, def, args, &mut argv, span)?;
            self.embed_callables(def, gargs, args, &mut argv, span)?;
        }
        let head = match tcx.trait_of_assoc(def) {
            Some(trait_id) if tcx.is_fn_trait(trait_id) => {
                // Calling a closure value: the second argument is the tuple of its arguments.
                let ty::Tuple(ts) = self.body.operand_ty(tcx, &args[1]).kind() else {
                    return self.cx.err(span, "closure call without an argument tuple");
                };
                let parts: Vec<String> = (0..ts.len())
                    .map(|k| Self::tuple_proj(&argv[1], k, ts.len()))
                    .collect();
                if self
                    .body
                    .lend_param
                    .is_some_and(|p| args[0].place() == Some(rustc_middle::mir::Place::from(p)))
                {
                    return self.run_lend(&argv[0].clone(), parts, span);
                }
                let once = tcx.lang_items().fn_once_trait() == Some(trait_id);
                return self.call_value(&args[0], &argv[0].clone(), parts, once, span);
            }
            _ => self.callee_head(def, gargs, by_mut, lend, span)?,
        };
        // The task context of a poll is no Lean argument (poll.rs).
        let passed = argv.iter().enumerate().filter(|(i, _)| {
            !declared
                .get(*i)
                .is_some_and(|t| crate::poll::is_context(tcx, *t))
        });
        Ok(format!(
            "{head}{}",
            passed.map(|(_, a)| format!(" {a}")).collect::<String>()
        ))
    }

    /// A call through the callable of a variant 'lend (fnstate.rs): Commonware.Std.FnSt.run
    /// gives the result and the callable with its new state, then the new value of each
    /// mutable argument (FnSt.run' when there is one). A call with two arguments is run2 or
    /// run2'.
    fn run_lend(&mut self, f: &str, argv: Vec<String>, span: Span) -> Res<String> {
        if argv.len() > 2 {
            return self.cx.err(
                span,
                "a callable with state is called with more than two arguments",
            );
        }
        let p = self.body.lend_param.expect("checked");
        // The callable of a closure's variant 'lend is a capture by &mut.
        let pty = self.body.locals[p.as_usize()].ty;
        let fty = if self.body.caps.contains(&p) {
            crate::types::mut_pointee(pty).unwrap_or(pty)
        } else {
            pty
        };
        let inputs = self.cx.fn_param(fty).map(|(i, _)| i).unwrap_or_default();
        let muts = inputs
            .iter()
            .any(|t| crate::types::mut_pointee(*t).is_some());
        let run = match (argv.len() == 2, muts) {
            (false, false) => "Commonware.Std.FnSt.run",
            (false, true) => "Commonware.Std.FnSt.run'",
            (true, false) => "Commonware.Std.FnSt.run2",
            (true, true) => "Commonware.Std.FnSt.run2'",
        };
        self.cx.external(
            run,
            "helper: a call of a callable with state (DESIGN.md 4.4)".into(),
        );
        let args = if argv.is_empty() {
            "()".to_string()
        } else {
            argv.join(" ")
        };
        Ok(format!("{run} {f} {args}"))
    }

    /// True when the Lean value of the operand is a callable without state (fnstate.rs
    /// is_carrier): by the Lean type its local has, or by its Rust type.
    fn operand_carrier(&self, op: &Operand<'tcx>) -> Res<bool> {
        let local = op
            .place()
            .filter(|q| q.projection.is_empty())
            .map(|q| q.local);
        match local.and_then(|l| self.body.locals[l.as_usize()].lean_ty.clone()) {
            Some(t) => Ok(crate::fnstate::is_callable_text(&t)),
            None => crate::fnstate::is_carrier(self.cx, self.body.operand_ty(self.cx.tcx, op)),
        }
    }

    /// True when the Lean value of the operand is a callable with state (Std/FnState.lean FnSt):
    /// the callable of this variant 'lend, a local fnstate.rs typed so, or a closure that keeps a
    /// mutable borrow. A variant 'lend of the callee threads it (fnstate.rs).
    fn operand_fnst(&self, op: &Operand<'tcx>) -> bool {
        let local = op
            .place()
            .filter(|q| q.projection.is_empty())
            .map(|q| q.local);
        if local.is_some() && local == self.body.lend_param {
            return true;
        }
        if local
            .and_then(|l| self.body.locals[l.as_usize()].lean_ty.clone())
            .is_some_and(|t| t.starts_with("(Commonware.Std.FnSt "))
        {
            return true;
        }
        match self.body.operand_ty(self.cx.tcx, op).kind() {
            ty::Closure(_, a) => a
                .as_closure()
                .upvar_tys()
                .iter()
                .any(|u| crate::types::mut_pointee(u).is_some()),
            _ => false,
        }
    }

    /// The call of the callable value op, whose Lean text is f, on the arguments argv. A
    /// callable that takes lent over its &mut arguments gets it last: the drops of this call's
    /// unwind edge (drops_gen.rs sync_lent_site), or none. A callable without state is called
    /// through its function, and its call through FnOnce::call_once (once), when the call
    /// borrows it, is Rust's shim (fnstate.rs call_borrows, shim_call).
    fn call_value(
        &mut self,
        op: &Operand<'tcx>,
        f: &str,
        mut argv: Vec<String>,
        once: bool,
        span: Span,
    ) -> Res<String> {
        let tcx = self.cx.tcx;
        // A call through a fn pointer runs the function its code names (fnptr.rs).
        let fty = crate::types::peel(self.body.operand_ty(tcx, op));
        if let ty::FnPtr(..) = fty.kind() {
            if self.call_lent.is_some() {
                return self.cx.err(span, "a call through a function pointer hands it the drops of its unwind edge, and the functions it may call take no lent");
            }
            let head = crate::fnptr::dispatch(self, fty, f, span)?;
            if argv.is_empty() {
                argv.push("()".into());
            }
            return Ok(format!("{head} {}", argv.join(" ")));
        }
        let lent_taking = op
            .place()
            .is_some_and(|q| q.projection.is_empty() && self.body.arg_lent.contains(&q.local));
        let carrier = self.operand_carrier(op)?;
        let callable = crate::fnstate::callable_of(self.cx, self.body.operand_ty(tcx, op))?;
        if carrier && once && crate::fnstate::call_borrows(tcx, self.body.def_id, callable) {
            if argv.is_empty() {
                argv.push("()".into());
            }
            if !lent_taking {
                return Ok(crate::fnstate::shim_call(f, &argv, None));
            }
            let Some((inputs, _)) = self.cx.callable_sig(callable) else {
                return self.cx.err(
                    span,
                    "a callable that takes lent over its &mut arguments has no signature here",
                );
            };
            let muts = inputs
                .iter()
                .filter(|t| crate::types::mut_pointee(**t).is_some())
                .count();
            let lent = self.call_lent.take().unwrap_or_else(|| "[]".to_string());
            return Ok(crate::fnstate::shim_call(f, &argv, Some((&lent, muts))));
        }
        if lent_taking {
            argv.push(self.call_lent.take().unwrap_or_else(|| "[]".to_string()));
        }
        let args = if argv.is_empty() {
            "()".to_string()
        } else {
            argv.join(" ")
        };
        if carrier {
            return Ok(format!("{}.call {f} {args}", crate::fnstate::CALLABLE));
        }
        Ok(format!("{f} {args}"))
    }

    /// The callables a call gives (DESIGN.md 4.4, callables without state). At a callable type
    /// parameter of a generated callee: the value fnstate.rs handed makes, Rust's shim included.
    /// To a hand model: the function of a callable without state, which the model calls but
    /// cannot drop, so only behind a reference or to a model that calls it once on every path
    /// (discards.rs CALLS_ONCE). Any other callable without state at a hand model is a hard
    /// error: where the model drops it, its destructor would not run.
    fn embed_callables(
        &mut self,
        def: rustc_hir::def_id::DefId,
        gargs: ty::GenericArgs<'tcx>,
        args: &[Operand<'tcx>],
        argv: &mut [String],
        span: Span,
    ) -> Res<()> {
        let tcx = self.cx.tcx;
        let declared = tcx.fn_sig(def).skip_binder().skip_binder().inputs();
        let peel = |mut t: ty::Ty<'tcx>| {
            while let ty::Ref(_, inner, _) = t.kind() {
                t = *inner;
            }
            t
        };
        let cx = self.cx;
        let callable_of = |t: ty::Ty<'tcx>| crate::fnstate::callable_of(cx, t);
        if self.cx.is_generated(def)? {
            let shaped = self.cx.shaped_params(def);
            let callable = |t: ty::Ty<'tcx>| matches!(t.kind(), ty::Param(p) if shaped.contains(&(p.index, false)));
            let plain = crate::discards::plain_callables(self.cx, def);
            let state = crate::captures::lend_param_of(self.cx, def)?;
            let lent = crate::fnstate::arg_lent_params(self.cx, def)?;
            for (i, a) in args.iter().enumerate() {
                let Some(d) = declared.get(i) else { continue };
                if state == Some(i) || self.operand_fnst(a) {
                    continue;
                }
                let slot = peel(*d);
                // A plain callable type parameter of the callee, also inside another type: its
                // callers give a callable whose drop runs no code (discards.rs check_closures),
                // whose Lean value is the function on both sides.
                for g in d
                    .walk()
                    .filter_map(|g| g.as_type())
                    .filter(|t| callable(*t))
                {
                    let ty::Param(p) = g.kind() else { continue };
                    if !plain.contains(&p.index) {
                        continue;
                    }
                    let at = gargs.get(p.index as usize).and_then(|a| a.as_type());
                    if at
                        .map(|t| crate::fnstate::is_carrier(cx, t))
                        .transpose()?
                        .unwrap_or(false)
                    {
                        return self.cx.err(span, format!("{} takes its callable type parameter {g} as a plain function, and this call gives there a callable that carries a destructor", tcx.def_path_str(def)));
                    }
                }
                if !callable(slot)
                    || matches!(slot.kind(), ty::Param(p) if plain.contains(&p.index))
                {
                    continue;
                }
                let carrier = self.operand_carrier(a)?;
                let value = callable_of(self.body.operand_ty(tcx, a))?;
                // The callee's bound decides whether its call uses the callable up.
                let slot_once = !d.is_ref() && !crate::captures::stateful_callable(tcx, def, slot);
                let shim = carrier
                    && slot_once
                    && crate::fnstate::call_borrows(tcx, self.body.def_id, value);
                let inputs = self
                    .cx
                    .callable_sig(value)
                    .map(|(i, _)| i)
                    .unwrap_or_default();
                let muts = lent.contains(&i).then(|| {
                    inputs
                        .iter()
                        .filter(|t| crate::types::mut_pointee(**t).is_some())
                        .count()
                });
                argv[i] = crate::fnstate::handed(&argv[i], carrier, shim, inputs.len(), muts);
            }
            return Ok(());
        }
        // A model that takes a callable without state runs its drop: it gets one, as a
        // generated callee does (stubs.rs def_callables).
        let name = self.cx.lean_name(def).ok();
        let taken = name
            .as_ref()
            .and_then(|n| self.cx.def_callables.get(n))
            .cloned()
            .unwrap_or_default();
        for (i, a) in args.iter().enumerate() {
            if i >= argv.len() {
                continue;
            }
            if taken.contains(&i) {
                let carrier = self.operand_carrier(a)?;
                let value = callable_of(self.body.operand_ty(tcx, a))?;
                let slot = declared.get(i).copied().map(peel);
                let slot_once = declared.get(i).is_some_and(|d| !d.is_ref())
                    && slot.is_some_and(|s| !crate::captures::stateful_callable(tcx, def, s));
                let shim = carrier
                    && slot_once
                    && crate::fnstate::call_borrows(tcx, self.body.def_id, value);
                let arity = self
                    .cx
                    .callable_sig(value)
                    .map(|(i, _)| i.len())
                    .unwrap_or(1);
                argv[i] = crate::fnstate::handed(&argv[i], carrier, shim, arity, None);
                continue;
            }
            if !self.operand_carrier(a)? {
                continue;
            }
            let ty = self.body.operand_ty(tcx, a);
            let call = |v: &str| format!("({}.call {v})", crate::fnstate::CALLABLE);
            if ty.is_ref() {
                argv[i] = call(&argv[i]);
                continue;
            }
            if !name
                .as_ref()
                .is_some_and(|n| crate::discards::CALLS_ONCE.iter().any(|(m, _)| m == n))
            {
                return self.cx.err(span, format!("a callable that carries a destructor goes by value to {}, whose hand model cannot run that destructor where it drops it", tcx.def_path_str(def)));
            }
            let value = callable_of(ty)?;
            let shim = crate::fnstate::call_borrows(tcx, self.body.def_id, value);
            let arity = self
                .cx
                .callable_sig(value)
                .map(|(i, _)| i.len())
                .unwrap_or(1);
            argv[i] = call(&crate::fnstate::handed(&argv[i], true, shim, arity, None));
        }
        Ok(())
    }

    /// The Lean name of a function item with its generic arguments, ready to be applied, with
    /// the instances its call binds around it (bound_head).
    pub fn callee_head(
        &mut self,
        def: rustc_hir::def_id::DefId,
        gargs: ty::GenericArgs<'tcx>,
        by_mut: bool,
        lend: bool,
        span: Span,
    ) -> Res<String> {
        if let Some(b) = self.binds.first() {
            return self.cx.err(b.span, format!("the goal {} needs an instance outside the head of a call, where no letI can bind it", b.goal));
        }
        self.binder_goals.clear();
        let outer = (
            std::mem::replace(&mut self.in_head, true),
            std::mem::take(&mut self.size_lets),
        );
        let head = self.plain_head(def, gargs, by_mut, lend, span);
        self.in_head = outer.0;
        let lets = std::mem::replace(&mut self.size_lets, outer.1);
        let mut head = head?;
        let mut sizes = crate::exact::bound_sizes(self.cx, self.tenv, def, gargs, span)?;
        sizes.extend(lets);
        // Lean elaborates a letI term with the optional parameter lent at its default, so the
        // lent of a call goes inside the letI that binds its head.
        if !self.binds.is_empty() || !sizes.is_empty() {
            if let Some(name) = self.call_lent.take() {
                head = format!("{head} (lent := {name})");
            }
        }
        let mut head = self.bound_head(head);
        // A model that takes the size of a type, and a generated callee that takes it as a
        // binder, get rustc's size (exact.rs size_need).
        for (elem, bytes) in sizes {
            let t = self.cx.ty_in(elem, span)?;
            head = format!("(letI : Commonware.Std.MemSize ({t}) := ⟨{bytes}⟩; {head})");
        }
        Ok(head)
    }

    /// The call of the hand model name of a trait method at a type that a row covers
    /// (raw_rows.rs Row::Model): the method's own type arguments by name, the instances of its
    /// bounds and the destructors of its own type parameters bound around it, and the suffix
    /// 'lend when the call uses up a value that wraps mutable references.
    fn row_model(
        &mut self,
        name: &str,
        def: rustc_hir::def_id::DefId,
        gargs: ty::GenericArgs<'tcx>,
        lend: bool,
        argv: &[String],
        span: Span,
    ) -> Res<String> {
        let tcx = self.cx.tcx;
        if let Some(b) = self.binds.first() {
            return self.cx.err(b.span, format!("the goal {} needs an instance outside the head of a call, where no letI can bind it", b.goal));
        }
        self.binder_goals.clear();
        self.external_reqs(def, gargs, span)?;
        let parents = tcx.generics_of(def).parent_count;
        for t in gargs.iter().skip(parents).filter_map(|a| a.as_type()) {
            self.model_destructor(t, span)?;
        }
        let head = crate::names::suffixed(name, if lend { "'lend" } else { "" });
        let what = if lend {
            "the model of a trait method at a type with rows, which uses up a handle and returns its final state"
        } else {
            "the model of a trait method at a type with rows"
        };
        self.cx
            .external(&head, format!("helper: {what}, {}", tcx.def_path_str(def)));
        // The arguments of the trait's own parameters (Self) are fixed by the row.
        let mut own = String::new();
        let generics = tcx.generics_of(def);
        for k in parents..gargs.len() {
            let p = generics.param_at(k, tcx);
            if let Some(t) = gargs[k].as_type() {
                let was = self.cx.carrier.replace(true);
                let text = self.cx.ty_in(t, span);
                self.cx.carrier.set(was);
                own.push_str(&format!(
                    " ({} := {})",
                    crate::types::param_ident(p.name.as_str(), p.index),
                    text?
                ));
            }
        }
        let head = self.bound_head(format!("{head}{own}"));
        Ok(format!("{head} {}", argv.join(" ")))
    }

    /// Wraps head in the letI of the instances that the obligations resolved since the last
    /// head asked to bind (overlap.rs HeadGroup):
    ///
    /// ```text
    ///  Rust   dup::<&Counted>(&c)          rustc chose impl Clone for &T, which copies
    ///  Lean   (letI : core.clone.Clone Counted := core.clone.Clone.ofRef; dup (T := Counted)) c
    /// ```
    ///
    /// Lean takes a local instance before any other, and letI inlines it, so every instance
    /// argument of the head at that goal is the bound term.
    /// head, the await model of a future that is the data type adt at args, with the destructor
    /// of the output of each future it takes as a binder bound around it (destructs::output).
    /// The model names those futures by the type parameters of adt.
    fn output_destructors(
        &mut self,
        head: &str,
        adt: ty::AdtDef<'tcx>,
        args: ty::GenericArgs<'tcx>,
        span: Span,
    ) -> Res<String> {
        let tcx = self.cx.tcx;
        let Some(params) = self.cx.def_output_destructs.get(head).cloned() else {
            return Ok(head.to_string());
        };
        if let Some(b) = self.binds.first() {
            return self.cx.err(b.span, format!("the goal {} needs an instance outside the head of a call, where no letI can bind it", b.goal));
        }
        self.binder_goals.clear();
        let generics = tcx.generics_of(adt.did());
        for name in &params {
            let found = generics
                .own_params
                .iter()
                .find(|p| crate::types::param_ident(p.name.as_str(), p.index) == *name);
            let Some(fut) = found
                .and_then(|p| args.get(p.index as usize))
                .and_then(|a| a.as_type())
            else {
                return self.cx.err(span, format!("the hand model {head} takes the destructor of the output of {name}, which is no type parameter of {}", tcx.def_path_str(adt.did())));
            };
            crate::destructs::output(self, fut, self.depth_base + 1, span)?;
        }
        Ok(self.bound_head(head.to_string()))
    }

    pub fn bound_head(&mut self, head: String) -> String {
        let binds = std::mem::take(&mut self.binds);
        let goals = std::mem::take(&mut self.binder_goals);
        if binds.is_empty() {
            return head;
        }
        let (open, close) = crate::overlap::group(self.cx, binds, goals);
        format!("{open}{head}{close}")
    }

    /// The head of callee_head before the local instances are bound.
    fn plain_head(
        &mut self,
        def: rustc_hir::def_id::DefId,
        gargs: ty::GenericArgs<'tcx>,
        by_mut: bool,
        lend: bool,
        span: Span,
    ) -> Res<String> {
        let tcx = self.cx.tcx;
        crate::weak::item_use(self.cx, self.body, def, gargs, span)?;
        crate::weak::instantiation(self.cx, def, gargs, span)?;
        if let Some(field) = self.default_field(def, gargs, by_mut || lend, span)? {
            return Ok(field);
        }
        if let rustc_hir::def::DefKind::Ctor(..) = tcx.def_kind(def) {
            // A tuple struct or variant constructor used as a function (map_err(Error::Codec)).
            // It has no body. It is the Lean constructor, returned in M.
            let sig = tcx.fn_sig(def).skip_binder().skip_binder();
            let ty::Adt(adt, _) = sig.output().kind() else {
                return self.cx.err(span, "constructor of a non-data type");
            };
            let name = if adt.is_enum() {
                self.ctor(*adt, adt.variant_index_with_ctor_id(def), span)?
                    .0
            } else {
                self.cx.ty_in(
                    tcx.type_of(adt.did())
                        .instantiate_identity()
                        .skip_normalization(),
                    span,
                )?;
                self.cx.open_adts.borrow_mut().insert(adt.did());
                format!("{}.mk", self.cx.lean_name(adt.did())?)
            };
            let vars: Vec<String> = (0..sig.inputs().len()).map(|i| format!("a{i}")).collect();
            // The constructor of a struct takes the fields in the order of its Lean structure.
            let args = if adt.is_enum() {
                vars.clone()
            } else {
                crate::fields::in_lean_order(tcx, adt.did(), &vars)?
            };
            return Ok(format!(
                "(fun {} => pure ({name} {}))",
                vars.join(" "),
                args.join(" ")
            ));
        }
        // The impl rustc chose for a trait method, and whether the method is a field of the
        // class, which takes the instance by name as self.
        let mut top: Option<(rustc_hir::def_id::DefId, ty::TraitRef<'tcx>, bool)> = None;
        let head = match tcx.trait_of_assoc(def) {
            Some(trait_id) => {
                // A trait method goes through the class of its trait. The class of a trait of
                // this crate is generated, and a method without a field in it has no Lean
                // name. A stub class of another crate instead asks for a hand model.
                if trait_id.is_local()
                    && self.cx.generated_class(trait_id)?
                    && !self.cx.provided_extracted(def)
                {
                    if let Some(why) = crate::stubgen::no_field(self.cx, trait_id, def) {
                        return self.cx.err(span, format!("call of {} through the class of its trait, which has no field for it: {why}", tcx.def_path_str(def)));
                    }
                }
                let field = !self.cx.provided_extracted(def)
                    && !self.cx.provided.contains(&self.cx.lean_name(def)?);
                top = self
                    .trait_use(trait_id, gargs, true, span)?
                    .map(|(imp, goal)| (imp, goal, field));
                self.external_reqs(def, gargs, span)?;
                if !def.is_local() {
                    self.model_drops(def, gargs, span)?;
                }
                if self.cx.provided_extracted(def) {
                    // A provided method that is extracted is a function over any instance
                    // of the class. It has the name a field would have.
                    self.cx.provided_is_final(def, span)?;
                    self.cx.want_fn(def);
                    self.deps.push((def, gargs));
                    self.callee_reqs(def, gargs, span)?;
                }
                format!(
                    "{}.{}",
                    self.cx.trait_name(trait_id)?,
                    ident(tcx.item_name(def).as_str())
                )
            }
            None => self.item_ref(def, gargs, span)?,
        };
        if !lend && crate::captures::lend_param_of(self.cx, def)?.is_some() {
            return self.cx.err(span, format!("{} is a root whose callable has state, written as a variant 'lend (fnstate.rs), and this call passes it no callable that the extractor follows", tcx.def_path_str(def)));
        }
        if lend && !def.is_local() {
            // A root of an imported crate whose callable has state, written in the form of a
            // variant 'lend under its own name (reqs.txt "lend" lines).
            if let Some(i) = crate::captures::lend_param_of(self.cx, def)? {
                if self.extra.0[..] != [i] {
                    return self.cx.err(span, format!("{} takes its callable with state at parameter {i}, and this call passes another value that keeps a mutable borrow", tcx.def_path_str(def)));
                }
                let targs = self.named_args(def, gargs, false, span)?;
                return Ok(format!("{head}{targs}"));
            }
        }
        if lend && self.cx.class(def)? == Class::Extract && def.is_local() {
            // A closure that keeps a mutable borrow goes to an extracted function, which is
            // written once more as the variant 'lend that threads its state (fnstate.rs).
            let [index] = self.extra.0[..] else {
                return self.cx.err(span, "a call passes more than one value that keeps a mutable borrow to an extracted function");
            };
            let name = crate::extract::lend_variant(self.cx, def, index, span)?;
            self.deps.push((def, gargs));
            let targs = self.named_args(def, gargs, false, span)?;
            let inst = self.instance_arg(top, false, span);
            return Ok(format!("{name}{targs}{inst}"));
        }
        if (by_mut || lend) && self.cx.class(def)? == Class::Extract {
            return self.cx.err(
                span,
                "a mutable borrow enters an extracted function through a type parameter",
            );
        }
        let suffix = match (by_mut, lend) {
            (true, false) => "'mut",
            (false, true) => "'lend",
            (false, false) => "",
            (true, true) => {
                return self.cx.err(
                    span,
                    "a call takes both a &mut through a type parameter and a handle",
                );
            }
        };
        if by_mut {
            let what = format!(
                "fn {} with a &mut passed through a type parameter",
                tcx.def_path_str(def)
            );
            self.cx
                .external(&crate::names::suffixed(&head, "'mut"), what);
        }
        if lend {
            let what = format!(
                "fn {} that uses up a handle and returns its final state",
                tcx.def_path_str(def)
            );
            self.cx
                .external(&crate::names::suffixed(&head, "'lend"), what);
        }
        if self.cx.class(def)? == Class::External {
            // Remember the item for the generated declarations. One name has one shape.
            let name = crate::names::suffixed(&head, suffix);
            let entry = (def, self.extra.0.clone(), self.extra.1);
            let mut fns = self.cx.ext_fns.borrow_mut();
            if fns.get(&name).is_some_and(|old| *old != entry) {
                return self.cx.err(
                    span,
                    format!("{name} is called with two different conventions"),
                );
            }
            self.cx
                .ext_use_spans
                .borrow_mut()
                .entry(name.clone())
                .or_insert(span);
            fns.insert(name, entry);
        }
        let targs = self.named_args(def, gargs, by_mut, span)?;
        let inst = self.instance_arg(top, suffix.is_empty(), span);
        Ok(format!(
            "{}{targs}{inst}",
            crate::names::suffixed(&head, suffix)
        ))
    }

    /// In the default body of a provided method (Cx::provided_default), a method of the same
    /// trait at Self is the parameter that stands for its field, with the method's own
    /// arguments by name. None for any other callee.
    fn default_field(
        &mut self,
        def: rustc_hir::def_id::DefId,
        gargs: ty::GenericArgs<'tcx>,
        by_ref: bool,
        span: Span,
    ) -> Res<Option<String>> {
        let tcx = self.cx.tcx;
        let Some((trait_id, method, fields)) = self.cx.default_body.borrow().clone() else {
            return Ok(None);
        };
        if tcx.trait_of_assoc(def) != Some(trait_id) {
            return Ok(None);
        }
        let own = ty::GenericArgs::identity_for_item(tcx, trait_id);
        if gargs.len() < own.len() || gargs.iter().zip(own.iter()).any(|(a, b)| a != b) {
            return Ok(None);
        }
        let field = ident(tcx.item_name(def).as_str());
        if def == method {
            return self.cx.err(
                span,
                format!(
                    "the default body of {} calls itself through its trait",
                    tcx.def_path_str(method)
                ),
            );
        }
        if !fields.contains(&field) {
            return self.cx.err(span, format!("the default body of {} calls {}, which is no field the class declares before it", tcx.def_path_str(method), tcx.def_path_str(def)));
        }
        if by_ref {
            return self.cx.err(
                span,
                format!(
                    "the default body of {} passes a borrow through a type parameter to {}",
                    tcx.def_path_str(method),
                    tcx.def_path_str(def)
                ),
            );
        }
        // The parameter has the type of the field, whose binders are the method's own.
        let class_params = tcx
            .generics_of(trait_id)
            .own_params
            .iter()
            .filter(|p| !matches!(p.kind, ty::GenericParamDefKind::Lifetime))
            .count();
        if class_params != 1 {
            return self.cx.err(
                span,
                format!(
                    "the default body of {} calls a method of a trait with parameters besides Self",
                    tcx.def_path_str(method)
                ),
            );
        }
        // The bounds of the method's own parameters are the binders of the field's type.
        self.external_reqs(def, gargs, span)?;
        let targs = self.named_args(def, gargs, false, span)?;
        let Some(rest) = targs.strip_prefix(" (Self := Self)") else {
            return self.cx.err(
                span,
                format!("the arguments{targs} of a method of the class do not start with Self"),
            );
        };
        Ok(Some(format!("{field}{rest}")))
    }

    /// The instance argument of a call, chosen once every instance of the crate is known
    /// (overlap.rs resolve): (self := N) at a method that is a field of the class when N is
    /// generated for the impl, else a letI that the head of the call binds.
    fn instance_arg(
        &mut self,
        top: Option<(rustc_hir::def_id::DefId, ty::TraitRef<'tcx>, bool)>,
        plain: bool,
        span: Span,
    ) -> String {
        let Some((imp, goal, field)) = top else {
            return String::new();
        };
        let (mark, n) = crate::overlap::call(self.cx, span, imp, goal, field && plain);
        self.binds.push(crate::overlap::Bind {
            goal,
            text: None,
            inst: crate::overlap::Bound::Call(n),
            depth: 0,
            span,
        });
        mark
    }
}

/// Wraps a value in .inr once per loop that the jump leaves.
fn inr(mut v: String, times: usize) -> String {
    for _ in 0..times {
        v = format!("(.inr {v})");
    }
    v
}

impl<'c, 'a, 'tcx> Emit<'c, 'a, 'tcx> {
    /// The state of loop h: its live-in locals as one tuple value, and that tuple's type.
    fn state(&self, h: usize) -> Res<(String, String)> {
        let live = &self.shape.live_in[h];
        let names: Vec<String> = live
            .iter()
            .map(|l| self.names[l.as_usize()].clone())
            .collect();
        let mut tys = Vec::new();
        for l in live {
            tys.push(self.local_ty(*l, self.body.span)?);
        }
        Ok(match names.len() {
            0 => ("()".into(), "Unit".into()),
            1 => (names[0].clone(), tys[0].clone()),
            _ => (
                format!("({})", names.join(", ")),
                format!("({})", tys.join(" \u{d7} ")),
            ),
        })
    }

    /// The result type of code that runs inside the loops of ctx, outermost first.
    ///
    /// ```text
    ///  depth 0   R                  the function result
    ///  depth k   Sum S_k T_(k-1)    continue loop k with a state, or leave it with a T_(k-1)
    /// ```
    fn depth_ty(&self, ctx: &[usize]) -> Res<String> {
        let mut t = self.ret_ty.clone();
        for h in ctx {
            t = format!("({} \u{2295} {t})", self.state(*h)?.1);
        }
        Ok(t)
    }

    /// The loops that contain t once control is inside t. A header counts its own loop.
    fn ctx_of(&self, t: usize) -> Vec<usize> {
        self.shape.loops_of[t]
            .iter()
            .copied()
            .filter(|h| *h != t)
            .collect()
    }

    /// Emits the transfer of control to block t from code that runs inside ctx.
    pub fn jump(&mut self, t: usize, ind: usize, ctx: &[usize]) -> Res<()> {
        if let Some(i) = ctx.iter().position(|h| *h == t) {
            // A back edge: continue loop t, leaving the loops nested inside it.
            let v = format!("(.inl {})", self.state(t)?.0);
            self.line(ind, format!("pure {}", inr(v, ctx.len() - 1 - i)));
            return Ok(());
        }
        let inner = self.ctx_of(t);
        if !ctx.starts_with(&inner) {
            return self.cx.err(
                self.body.blocks[t].term_span,
                "jump into a loop that bypasses its header",
            );
        }
        let exits = ctx.len() - inner.len();
        if exits == 0 {
            return self.enter(t, ind, &inner);
        }
        // The code after the loops runs here and its result leaves them.
        let r = self.tmp("r");
        let ty = self.depth_ty(&inner)?;
        self.line(ind, format!("let {r} : {ty} \u{2190} do"));
        self.enter(t, ind + 1, &inner)?;
        self.line(ind, format!("pure {}", inr(r, exits)));
        Ok(())
    }

    /// Emits block t itself: a call of its local function, a loop, or its code inline.
    fn enter(&mut self, t: usize, ind: usize, ctx: &[usize]) -> Res<()> {
        if self.shape.is_join[t] {
            let args: Vec<String> = self.shape.live_in[t]
                .iter()
                .map(|l| self.names[l.as_usize()].clone())
                .collect();
            self.line(
                ind,
                format!(
                    "bb{t} {}",
                    if args.is_empty() {
                        "()".into()
                    } else {
                        args.join(" ")
                    }
                ),
            );
            Ok(())
        } else if self.shape.is_header[t] {
            self.loop_(t, ind, ctx)
        } else {
            self.block(t, ind, ctx)
        }
    }

    /// rustLoop over the live-in locals of header h.
    fn loop_(&mut self, h: usize, ind: usize, ctx: &[usize]) -> Res<()> {
        let (val, ty) = self.state(h)?;
        let r = self.depth_ty(ctx)?;
        self.line(ind, format!("rustLoop (S := {ty}) (R := {r}) (fun s => do"));
        if val != "()" {
            self.line(ind + 2, format!("let {val} := s"));
        }
        let mut inner = ctx.to_vec();
        inner.push(h);
        self.block(h, ind + 2, &inner)?;
        self.lines
            .last_mut()
            .expect("loop body")
            .1
            .push_str(&format!(") {val}"));
        Ok(())
    }
}

impl<'c, 'a, 'tcx> Emit<'c, 'a, 'tcx> {
    /// Defines the local function of merge point t. It takes every local that is live on
    /// entry, so it does not depend on what is in scope where it is defined.
    fn join_def(&mut self, t: usize, ind: usize) -> Res<()> {
        let ctx = self.ctx_of(t);
        let live = self.shape.live_in[t].clone();
        let mut tys = Vec::new();
        for l in &live {
            tys.push(self.local_ty(*l, self.body.span)?);
        }
        let names: Vec<String> = live
            .iter()
            .map(|l| self.names[l.as_usize()].clone())
            .collect();
        let (tys, names) = if live.is_empty() {
            (vec!["Unit".to_string()], vec!["_".to_string()])
        } else {
            (tys, names)
        };
        let ret = self.depth_ty(&ctx)?;
        self.line(
            ind,
            format!(
                "let bb{t} : {} \u{2192} M {ret} := fun {} => do",
                tys.join(" \u{2192} "),
                names.join(" ")
            ),
        );
        if self.shape.is_header[t] {
            self.loop_(t, ind + 1, &ctx)
        } else {
            self.block(t, ind + 1, &ctx)
        }
    }

    /// The value a return produces: the return place, then the final value of every
    /// mutable borrow that ends with the body.
    fn ret_value(&self) -> String {
        self.ret_tuple(match &self.ret_wrap {
            Some(wrap) => format!("({wrap} {})", self.names[0]),
            None => self.names[0].clone(),
        })
    }

    /// head, then the final value of every mutable borrow that ends with the body, as a return
    /// writes them.
    fn ret_tuple(&self, head: String) -> String {
        let mut parts = vec![head];
        if let Some(lend) = &self.body.ret_lend {
            parts.push(format!(
                "(fun v_ => {} v_ {})",
                self.names[lend.wb.as_usize()],
                self.names[lend.param.as_usize()]
            ));
        }
        for l in crate::captures::returned_muts(self.cx.tcx, self.body) {
            parts.push(self.names[l.as_usize()].clone());
        }
        if parts.len() == 1 {
            parts.remove(0)
        } else {
            format!("({})", parts.join(", "))
        }
    }

    /// Emits block b in tail position.
    pub fn block(&mut self, b: usize, ind: usize, ctx: &[usize]) -> Res<()> {
        for t in self.shape.joins_at[b].clone() {
            self.join_def(t, ind)?;
        }
        let body = self.body;
        self.ctx_now = ctx.to_vec();
        let stmts = &body.blocks[b].stmts;
        for (i, s) in stmts.iter().enumerate() {
            // The check of a poll follows the write-backs of its call, which have its span.
            if self
                .check
                .as_ref()
                .is_some_and(|c| !(s.span == c.4 && matches!(s.kind, StmtKind::Assign(..))))
            {
                self.flush_check(ind)?;
            }
            if let Some(at) = self.plan.as_ref().and_then(|p| p.get(&(b, i))).cloned() {
                self.hand = Some(self.handler(&at, stmts, ind)?);
            }
            self.stmt(s, ind)?;
            if self.hand.is_some() {
                return self
                    .cx
                    .err(s.span, "a hand-back site whose statement binds nothing");
            }
        }
        self.flush_check(ind)?;
        let span = body.blocks[b].term_span;
        if self.unwind.is_some() && !matches!(body.blocks[b].term, Term::Panic) {
            return self
                .cx
                .err(span, "an unwind edge that no statement of its block takes");
        }
        match &body.blocks[b].term {
            Term::Return => {
                let v = inr(self.ret_value(), ctx.len());
                self.line(ind, format!("pure {v}"));
            }
            // A body that hands back its state runs the cleanups of the panic, then returns
            // Panicked with the state.
            Term::Panic if self.plan.is_some() => {
                if let Some(cs) = self.unwind.take() {
                    self.line(ind, format!("M.unwindRun {cs}"));
                }
                let v = self.handler_value();
                self.line(ind, format!("pure {v}"));
            }
            Term::Panic => {
                let cs = self.unwind.take();
                self.line(ind, unwound(cs, "M.panic".to_string()));
            }
            Term::Unreachable => self.line(ind, "M.unreachable"),
            Term::Yield { .. } => return self.cx.err(span, "reachable Yield outside an await"),
            Term::Unsupported(what) => return self.cx.err(span, format!("reachable {what}")),
            Term::Goto(t) => self.jump(*t, ind, ctx)?,
            Term::Switch {
                discr,
                values,
                targets,
            } => {
                let ty = body.operand_ty(self.cx.tcx, discr);
                let d = self.operand(discr, ind, span)?;
                if ty.is_bool() && values[..] == [0] {
                    self.line(ind, format!("if {d} then"));
                    self.jump(targets[1], ind + 1, ctx)?;
                    self.line(ind, "else");
                    return self.jump(targets[0], ind + 1, ctx);
                }
                let Some(name) = crate::types::int_name(ty) else {
                    return self
                        .cx
                        .err(span, format!("switch on unsupported type {ty}"));
                };
                for (i, v) in values.iter().enumerate() {
                    let kw = if i == 0 { "if" } else { "else if" };
                    // Switch values are raw bits. Signed types are not matched by value yet.
                    if ty.is_signed() {
                        return self.cx.err(span, "switch on a signed integer");
                    }
                    self.line(ind, format!("{kw} {d} == ({v} : {name}) then"));
                    self.jump(targets[i], ind + 1, ctx)?;
                }
                self.line(ind, "else");
                self.jump(*targets.last().expect("otherwise"), ind + 1, ctx)?;
            }
            Term::Match {
                place,
                arms,
                otherwise,
            } => {
                let pty = body.place_ty(self.cx.tcx, *place).ty;
                let ty::Adt(adt, _) = pty.kind() else {
                    return self.cx.err(span, format!("match on non-enum type {pty}"));
                };
                let e = self.read_place(*place, ind, span)?;
                self.line(ind, format!("match {e} with"));
                for (v, t) in arms {
                    let (ctor, n) = self.ctor(*adt, rustc_abi::VariantIdx::from_u32(*v), span)?;
                    self.line(ind, format!("| {ctor}{} =>", " _".repeat(n)));
                    self.jump(*t, ind + 1, ctx)?;
                }
                if let Some(t) = otherwise {
                    self.line(ind, "| _ =>");
                    self.jump(*t, ind + 1, ctx)?;
                }
            }
        }
        Ok(())
    }
}

/// The functions of std that end a value they take without running its destructor.
const LEAKS: &[&str] = &[
    "core::mem::forget",
    "core::mem::manually_drop::ManuallyDrop::new",
    "core::mem::maybe_uninit::MaybeUninit::new",
    "core::mem::maybe_uninit::MaybeUninit::write",
    "core::ptr::write",
    "core::ptr::write_unaligned",
    "core::ptr::write_volatile",
    "alloc::boxed::Box::leak",
    "alloc::boxed::Box::into_raw_with_allocator",
    "alloc::boxed::Box::into_non_null_with_allocator",
    "alloc::boxed::Box_Global::into_raw",
    "alloc::boxed::Box_Global::into_non_null",
    "alloc::vec::Vec::leak",
];

/// Refuses a call that takes a value that keeps a mutable borrow (a handle: a vec::Drain, a map
/// entry, a callable with state) by value, used up or kept in its result, and ends it without
/// its destructor. Generated code gives the borrowed place back from the handle's final state by
/// Commonware.Std.Lends, which says what the place holds once the handle's destructor ran.
/// Where Rust skips that destructor, the place keeps what the handle left there before it: a
/// vector after a forgotten Drain is cut off at the start of the drained range, where Lends
/// gives the tail back. Lends does not say what a place holds without the destructor, so the
/// call is refused, whatever model or declaration exists.
///
/// ```text
///  let d = v.drain(1..2);
///  mem::forget(d);         Rust: v.len() == 1, the tail is leaked    refused here
///  drop(d);                Rust: v loses one item, keeps its tail    Lends of the final state
/// ```
fn leaks_handle(cx: &crate::cx::Cx<'_, '_>, def: rustc_hir::def_id::DefId, span: Span) -> Res<()> {
    let path = crate::names::rust_path(&crate::names::path(cx.tcx, def)?);
    if LEAKS.contains(&path.as_str()) {
        return cx.err(span, format!("{path} takes a value that keeps a mutable borrow and ends it without its destructor, which gives the borrowed place back: what the place holds then is not what Commonware.Std.Lends says (emit_body.rs leaks_handle)"));
    }
    Ok(())
}

/// e, which runs the cleanups cs of its unwind edge when it panics (Core/Unwind.lean), when a
/// marker gave them (ir.rs StmtKind::Unwind).
fn unwound(cs: Option<String>, e: String) -> String {
    match cs {
        Some(cs) => format!("M.unwinding {cs} ({e})"),
        None => e,
    }
}
