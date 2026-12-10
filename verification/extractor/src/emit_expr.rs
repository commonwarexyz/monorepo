//! Operands, constants and rvalues.

use crate::{
    cx::Class,
    emit::Emit,
    ir::*,
    names::ident,
    types::{int_name, mut_pointee},
};
use rustc_hir::def_id::DefId;
use rustc_middle::{
    mir::{self, BinOp, CastKind, ConstValue, Operand, Place, Rvalue, UnOp},
    ty::{self, GenericArgKind, GenericArgs, Ty},
};
use rustc_span::Span;

impl<'c, 'a, 'tcx> Emit<'c, 'a, 'tcx> {
    pub fn operand(&mut self, op: &Operand<'tcx>, ind: usize, span: Span) -> Res<String> {
        match op {
            Operand::Copy(p) | Operand::Move(p) => self.read_place(*p, ind, span),
            Operand::Constant(c) => self.constant(c.const_, ind, span),
            Operand::RuntimeChecks(_) => self
                .cx
                .err(span, "runtime check flag outside the standard library"),
        }
    }

    /// Explicit generic arguments of an item reference, as named Lean arguments.
    ///
    /// Lifetimes, impl-Trait parameters and closure types are left to inference.
    pub fn named_args(
        &mut self,
        def: DefId,
        args: GenericArgs<'tcx>,
        by_mut: bool,
        span: Span,
    ) -> Res<String> {
        // A type argument may carry a mutable reference (Take<&mut B>). As a type it is the
        // same with the referent in place. The borrows pass tracks the values.
        let was = self.cx.carrier.replace(true);
        let out = self.named_args_in(def, args, by_mut, span);
        self.cx.carrier.set(was);
        out
    }

    fn named_args_in(
        &mut self,
        def: DefId,
        args: GenericArgs<'tcx>,
        by_mut: bool,
        span: Span,
    ) -> Res<String> {
        let tcx = self.cx.tcx;
        let generics = tcx.generics_of(def);
        let shaped = self.cx.shaped_params(def);
        let mut out = String::new();
        for (i, arg) in args.iter().enumerate() {
            let param = generics.param_at(i, tcx);
            if shaped.iter().any(|(index, _)| *index == param.index) {
                continue;
            }
            let text = match (arg.kind(), &param.kind) {
                (GenericArgKind::Lifetime(_), _) => continue,
                // An impl-Trait parameter is found from the argument that has its type. A
                // closure of the same function has only its captures as arguments, so a
                // parameter that no capture mentions is named there.
                (
                    GenericArgKind::Type(t),
                    ty::GenericParamDefKind::Type {
                        synthetic: true, ..
                    },
                ) if !matches!((&self.name_synthetic, t.kind()), (Some(seen), ty::Param(p)) if !seen.contains(&p.index)) =>
                {
                    continue;
                }
                (GenericArgKind::Type(t), _)
                    if matches!(
                        t.kind(),
                        ty::Closure(..) | ty::FnDef(..) | ty::FnPtr(..) | ty::Coroutine(..)
                    ) =>
                {
                    continue;
                }
                (GenericArgKind::Type(t), _) => match mut_pointee(t) {
                    // A slice reference as a value is a window into its backing array.
                    Some(inner) if matches!(inner.kind(), ty::Slice(_)) && !by_mut => {
                        let ty::Slice(e) = inner.kind() else {
                            unreachable!()
                        };
                        format!("(core.slice.MutSlice {})", self.cx.ty_in(*e, span)?)
                    }
                    // A slice behind it would be Array T, the type of a Vec, whose instances Lean's
                    // search would take for the impls rustc chose at &mut [T] (stats::erased).
                    Some(inner) if by_mut && matches!(inner.kind(), ty::Slice(_)) => {
                        return self.cx.err(span, format!("a {t} passed through a type parameter of a variant 'mut: Lean would write it as the array, whose instances are those of a Vec"));
                    }
                    Some(inner) if by_mut => self.cx.ty_in(inner, span)?,
                    _ => self.cx.ty_in(t, span)?,
                },
                (GenericArgKind::Const(c), _) => self.cx.const_arg(c, span)?,
            };
            out.push_str(&format!(
                " ({} := {text})",
                crate::types::param_ident(param.name.as_str(), param.index)
            ));
        }
        Ok(out)
    }

    /// The model of the drop of a value, when its type has one of its own (drop_models in
    /// targets.toml): a lock guard that releases its lock, a handle that closes.
    fn drop_model(&mut self, v: &Operand<'tcx>) -> Res<Option<String>> {
        let tcx = self.cx.tcx;
        let ty::Adt(adt, _) = crate::types::peel(self.body.operand_ty(tcx, v)).kind() else {
            return Ok(None);
        };
        let path = crate::names::rust_path(&crate::names::path(tcx, adt.did())?);
        if !crate::config::any_glob(&self.cx.cfg.drop_models, &path) {
            return Ok(None);
        }
        let name = format!("{}.drop", self.cx.lean_name(adt.did())?);
        self.cx.external(
            &name,
            "helper: the drop of a value whose type has a drop model".into(),
        );
        self.cx.ext_drops.borrow_mut().insert(adt.did());
        Ok(Some(name))
    }

    /// An integer or bool literal of type ty.
    fn scalar(&self, ty: Ty<'tcx>, s: ty::ScalarInt, span: Span) -> Res<String> {
        if ty.is_bool() {
            return Ok(if s.try_to_bool().unwrap_or(false) {
                "true".into()
            } else {
                "false".into()
            });
        }
        let Some(name) = int_name(ty) else {
            return self
                .cx
                .err(span, format!("unsupported constant of type {ty}"));
        };
        let n = if ty.is_signed() {
            s.to_int(s.size()).to_string()
        } else {
            s.to_uint(s.size()).to_string()
        };
        Ok(format!("({n} : {name})"))
    }

    pub fn constant(&mut self, c: mir::Const<'tcx>, ind: usize, span: Span) -> Res<String> {
        let tcx = self.cx.tcx;
        let ty = c.ty();
        if ty.is_unit() {
            return Ok("()".into());
        }
        if let ty::FnDef(def, gargs) = ty.kind() {
            return self.fn_item_value(*def, gargs.skip_binder(), span);
        }
        // A const generic parameter used as a value is the Lean parameter of that name.
        if let mir::Const::Ty(_, ct) = c {
            if let ty::ConstKind::Param(p) = ct.kind() {
                return Ok(ident(p.name.as_str()));
            }
        }
        // Evaluating a local constant steals its MIR. One that depends on type parameters is
        // extracted from that MIR instead, so it must not be evaluated first.
        if let mir::Const::Unevaluated(uv, _) = c {
            use rustc_middle::ty::TypeVisitableExt;
            if uv.def.is_local() && uv.args.has_param() {
                return self.generic_const(c, ind, span);
            }
        }
        // A named constant of a data type is used as the item it is: extracted from its own
        // body when it is local, declared when it is not.
        let literal = ty.is_bool() || int_name(ty).is_some() || matches!(ty.kind(), ty::Ref(..));
        if let (false, mir::Const::Unevaluated(uv, _)) = (literal, c) {
            if uv.promoted.is_none() {
                return self.generic_const(c, ind, span);
            }
        }
        match c.eval(tcx, self.tenv, span) {
            Ok(ConstValue::Scalar(mir::interpret::Scalar::Int(s))) => self.scalar(ty, s, span),
            Ok(v) if matches!(ty.kind(), ty::Ref(_, t, _) if t.is_str()) => {
                match v
                    .try_get_slice_bytes_for_diagnostics(tcx)
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                {
                    Some(s) => Ok(format!("{s:?}")),
                    None => self.cx.err(span, "string constant without bytes"),
                }
            }
            Ok(ConstValue::Scalar(mir::interpret::Scalar::Ptr(ptr, _)))
                if byte_array_len(tcx, ty).is_some() =>
            {
                // A reference to a byte array: read the bytes from the constant's allocation.
                let len = byte_array_len(tcx, ty).expect("checked");
                let (alloc_id, offset) = ptr.into_raw_parts();
                let rustc_middle::mir::interpret::GlobalAlloc::Memory(alloc) =
                    tcx.global_alloc(alloc_id.alloc_id())
                else {
                    return self.cx.err(span, "byte array constant is not plain memory");
                };
                let start = offset.bytes_usize();
                let bytes = alloc
                    .inner()
                    .inspect_with_uninit_and_ptr_outside_interpreter(start..start + len);
                let items: Vec<String> = bytes.iter().map(|b| b.to_string()).collect();
                Ok(format!("(#[{}] : Array U8)", items.join(", ")))
            }
            Ok(_) => self
                .cx
                .err(span, format!("unsupported constant of type {ty}")),
            Err(_) => self.generic_const(c, ind, span),
        }
    }
}

impl<'c, 'a, 'tcx> Emit<'c, 'a, 'tcx> {
    /// A function item as a value: the Lean function itself. It takes its arguments one by one,
    /// like the closures that models such as Option.map expect.
    pub fn fn_item_value(
        &mut self,
        def: DefId,
        gargs: GenericArgs<'tcx>,
        span: Span,
    ) -> Res<String> {
        let sig = self.cx.tcx.fn_sig(def).skip_binder().skip_binder();
        crate::exact::item_value(self.cx, self.body.def_id, def, gargs, span)?;
        let head = self.callee_head(def, gargs, false, false, span)?;
        if sig.inputs().is_empty() {
            return Ok(format!("(fun (_ : Unit) => {head})"));
        }
        self.item_callables(def, gargs, &head, span)
    }

    /// A closure that captures nothing as a value: its body at the generic arguments of the
    /// function around it, as the closure value of an aggregate without captures.
    pub fn closure_value(
        &mut self,
        def: DefId,
        parent: GenericArgs<'tcx>,
        span: Span,
    ) -> Res<String> {
        let root = self.cx.tcx.typeck_root_def_id(def);
        let name = self.item_ref(def, parent, span)?;
        self.name_synthetic = Some(Vec::new());
        let targs = self.named_args(root, parent, false, span);
        self.name_synthetic = None;
        Ok(format!("{name}{}", targs?))
    }

    /// The value of the function item def at gargs, whose Lean head is head: each argument that
    /// is a callable type parameter of def in the form def takes it. A generated function takes
    /// a callable without state there unless the parameter is plain (discards.rs
    /// plain_callables), a hand model where its header says so (stubs.rs def_callables). A
    /// plain value given where the item takes a callable without state is Callable.plain v.
    ///
    /// ```text
    ///  apply(Option::unwrap_or_else, o, || 0)    the model takes a Callable, the closure is plain
    ///  (fun a0 a1 => Option.unwrap_or_else a0 (Callable.plain a1))
    /// ```
    fn item_callables(
        &self,
        def: rustc_hir::def_id::DefId,
        gargs: ty::GenericArgs<'tcx>,
        head: &str,
        span: Span,
    ) -> Res<String> {
        let cx = self.cx;
        let tcx = cx.tcx;
        let declared = tcx.fn_sig(def).skip_binder().skip_binder().inputs();
        let shaped = cx.shaped_params(def);
        let generated = cx.is_generated(def)?;
        let plain = if generated {
            crate::discards::plain_callables(cx, def)
        } else {
            Default::default()
        };
        let taken = cx
            .lean_name(def)
            .ok()
            .and_then(|n| cx.def_callables.get(&n).cloned())
            .unwrap_or_default();
        let mut params = Vec::new();
        let mut args = Vec::new();
        let mut changed = false;
        for (i, d) in declared.iter().enumerate() {
            let a = format!("a{i}_");
            params.push(a.clone());
            let mut slot = *d;
            while let ty::Ref(_, inner, m) = slot.kind() {
                if m.is_mut() {
                    break;
                }
                slot = *inner;
            }
            let ty::Param(p) = slot.kind() else {
                args.push(a);
                continue;
            };
            if !shaped.contains(&(p.index, false)) {
                args.push(a);
                continue;
            }
            let takes = if generated {
                !plain.contains(&p.index)
            } else {
                taken.contains(&i)
            };
            let given = match gargs.get(p.index as usize).and_then(|g| g.as_type()) {
                Some(t) => crate::fnstate::is_carrier(cx, t)?,
                None => takes,
            };
            match (takes, given) {
                (true, false) => {
                    changed = true;
                    args.push(format!("({}.plain {a})", crate::fnstate::CALLABLE));
                }
                (false, true) => {
                    return cx.err(span, format!("the function item {} takes its callable type parameter {slot} as a plain function, and this value gives there a callable that carries a destructor", tcx.def_path_str(def)));
                }
                _ => args.push(a),
            }
        }
        if !changed {
            return Ok(format!("({head})"));
        }
        Ok(format!(
            "(fun {} => {head} {})",
            params.join(" "),
            args.join(" ")
        ))
    }

    /// A constant that depends on generic parameters. A trait constant is a class field.
    /// Any other constant is extracted from its own body and bound here.
    fn generic_const(&mut self, c: mir::Const<'tcx>, ind: usize, span: Span) -> Res<String> {
        let tcx = self.cx.tcx;
        let mir::Const::Unevaluated(uv, _) = c else {
            return self.cx.err(span, "constant cannot be evaluated");
        };
        if uv.promoted.is_some() {
            return self.cx.err(span, "promoted constant in pre-promotion MIR");
        }
        // An inline const block is extracted from its own body (names.rs: const_N) over the
        // generics of the item around it. Its own last argument is the type of the block, which
        // its Lean definition does not take. Rust evaluates the block once per instance at
        // compile time and rejects a program for which it panics, so a panic of the Lean
        // constant is a behaviour of no compiled program.
        if crate::names::is_inline_const(tcx, uv.def) {
            let parent = tcx.generics_of(uv.def).parent_count;
            let outer = tcx.mk_args_from_iter(uv.args.iter().take(parent));
            let name = self.item_ref(uv.def, uv.args, span)?;
            let args = self.named_args(uv.def, outer, false, span)?;
            let v = self.tmp("c");
            self.line(ind, format!("let {v} \u{2190} {name}{args}"));
            return Ok(v);
        }
        let Some(item) = tcx.opt_item_name(uv.def) else {
            return self
                .cx
                .err(span, "a constant without a name is not supported");
        };
        let item = ident(item.as_str());
        if let Some(trait_id) = tcx.trait_of_assoc(uv.def) {
            let trait_name = self.cx.trait_name(trait_id)?;
            let top = self.trait_use(trait_id, uv.args, true, span)?;
            let args = self.named_args(uv.def, uv.args, false, span)?;
            let inst = match top {
                Some((imp, goal)) => {
                    let (mark, n) = crate::overlap::call(self.cx, span, imp, goal, true);
                    self.binds.push(crate::overlap::Bind {
                        goal,
                        text: None,
                        inst: crate::overlap::Bound::Call(n),
                        depth: 0,
                        span,
                    });
                    mark
                }
                None => String::new(),
            };
            let head = self.bound_head(format!("{trait_name}.{item}{args}{inst}"));
            return Ok(format!("({head})"));
        }
        let name = self.item_ref(uv.def, uv.args, span)?;
        let args = self.named_args(uv.def, uv.args, false, span)?;
        let v = self.tmp("c");
        self.line(ind, format!("let {v} \u{2190} {name}{args}"));
        Ok(v)
    }

    /// The Lean name of a referenced function or constant. Queues or records the item.
    pub fn item_ref(&mut self, def: DefId, args: GenericArgs<'tcx>, span: Span) -> Res<String> {
        let tcx = self.cx.tcx;
        let name = self.cx.lean_name(def)?;
        match self.cx.class(def)? {
            Class::Extract => {
                self.cx.want_fn(def);
                self.deps.push((def, args));
                self.callee_reqs(def, args, span)?;
            }
            Class::External => {
                crate::fnptr::foreign_use(self.cx, def, span)?;
                let sig = if tcx.def_kind(def).is_fn_like() {
                    format!(
                        "fn {}: {}",
                        tcx.def_path_str(def),
                        tcx.fn_sig(def).skip_binder()
                    )
                } else {
                    if !self.cx.ext_consts.borrow().contains(&def) {
                        self.cx.ext_consts.borrow_mut().push(def);
                    }
                    self.cx
                        .ext_use_spans
                        .borrow_mut()
                        .entry(name.clone())
                        .or_insert(span);
                    format!("const {}", tcx.def_path_str(def))
                };
                self.cx.external(&name, sig);
                self.external_reqs(def, args, span)?;
                crate::cells::check_call(self.cx, def, args, span)?;
                crate::discards::check_closures(
                    self.cx,
                    self.tenv,
                    self.body.def_id,
                    def,
                    args,
                    span,
                )?;
                self.model_drops(def, args, span)?;
            }
            Class::Erased => {
                return self
                    .cx
                    .err(span, format!("erased item {name} is still used"));
            }
        }
        Ok(name)
    }

    /// What an extracted callee asks of its caller, in terms of our own parameters.
    pub fn callee_reqs(&mut self, def: DefId, args: GenericArgs<'tcx>, span: Span) -> Res<()> {
        let tcx = self.cx.tcx;
        let reqs = crate::extract::reqs_of(self.cx, def)?;
        let pins = self
            .cx
            .fn_pins
            .borrow()
            .get(&def)
            .cloned()
            .unwrap_or_default();
        for own in reqs {
            let pin = std::mem::replace(&mut self.pin_bound, Some(pins.contains(&own)));
            let tr = ty::EarlyBinder::bind(tcx, own)
                .instantiate(tcx, args)
                .skip_normalization();
            let done = self.obligation(tr, span);
            self.pin_bound = pin;
            done?;
            if pins.contains(&own) {
                self.pinned_bound(def, own, tr, self.depth_base + 1, span)?;
            }
        }
        crate::cells::callee(self.cx, def, args, span)?;
        self.callee_sizes(def, args, span)
    }

    /// The sizes that a generated callee takes as binders, at this call (exact.rs size_need):
    /// rustc's size, which the head of the call binds (callee_head), or a binder of this
    /// definition. Only the head of a call can bind a size.
    fn callee_sizes(&mut self, def: DefId, args: GenericArgs<'tcx>, span: Span) -> Res<()> {
        let tcx = self.cx.tcx;
        for own in crate::extract::sizes_of(self.cx, def, span)? {
            let t = ty::EarlyBinder::bind(tcx, own)
                .instantiate(tcx, args)
                .skip_normalization();
            let t = crate::exact::revealed(self.cx, self.tenv, t);
            match crate::exact::size_need(self.cx, self.tenv, self.body.def_id, t) {
                Ok(crate::exact::Size::Bytes(n)) if self.in_head => {
                    if !self.size_lets.contains(&(t, n)) {
                        self.size_lets.push((t, n));
                    }
                }
                Ok(crate::exact::Size::Bytes(_)) => {
                    return self.cx.err(span, format!("{} takes the size of {t} as a binder, which only the head of a call binds, and it is used here other than by a call", tcx.def_path_str(def)));
                }
                Ok(crate::exact::Size::Binder) => {}
                Err(why) => {
                    return self.cx.err(
                        span,
                        format!(
                            "{} takes the size of {t} as a binder: {why}",
                            tcx.def_path_str(def)
                        ),
                    );
                }
            }
        }
        Ok(())
    }

    /// Binds the binder that the generated callee def, or the instance of the impl whose
    /// method def is, takes for its bound own, which the call asks at tr, when that binder is
    /// the class of the bound (emit_fn::pin_class): the instance of that class for the impl
    /// rustc chose, by name, at the given depth.
    ///
    /// ```text
    ///  binder                    rustc chose                 letI
    ///  [Read.Cfg_Unit Self]      impl Read for u16, N        Read.Cfg_Unit U16 := N.bound
    ///  [Shl.Output_Self U Usize] impl Shl<usize> for u32     a row of NAMED for the impl
    /// ```
    fn pinned_bound(
        &mut self,
        def: DefId,
        own: ty::TraitRef<'tcx>,
        tr: ty::TraitRef<'tcx>,
        depth: usize,
        span: Span,
    ) -> Res<()> {
        let Some(bound) = crate::emit_fn::pin_class(self.cx, def, own, span)? else {
            return Ok(());
        };
        let class = self.cx.trait_name(tr.def_id)?;
        let text = crate::assemble::instance_binder(self.cx, tr, span)?.replacen(&class, &bound, 1);
        // A bound of the caller gives the instance: the caller takes the same binder.
        let Some(imp) = self.cx.need_impl(tr, self.tenv, span)?.top else {
            return Ok(());
        };
        if let Some(found) = crate::overlap::named_model(self.cx, imp, || Ok(text.clone())) {
            let (name, why, key) = found.or_else(|e| self.cx.err(span, e))?;
            self.bind_text(tr, name, why, depth, span)?;
            if let Some(b) = self.binds.last_mut() {
                b.text = Some(text);
            }
            crate::stats::count(self.cx, key);
            crate::stats::inst(self.cx, "named", tr);
            return Ok(());
        }
        let n = crate::overlap::lean_use(self.cx, span, imp, tr);
        self.binds.push(crate::overlap::Bind {
            goal: tr,
            text: Some(text),
            inst: crate::overlap::Bound::Bound(n),
            depth,
            span,
        });
        Ok(())
    }

    /// What an item of another crate asks of its caller. A definition that an imported
    /// crate generated has the binders that crate wrote down, as a local callee has. Any
    /// other item asks for what its where clauses state.
    pub fn external_reqs(&mut self, def: DefId, args: GenericArgs<'tcx>, span: Span) -> Res<()> {
        let tcx = self.cx.tcx;
        crate::cells::callee(self.cx, def, args, span)?;
        let Some(reqs) = self.cx.imported_reqs(def, span)? else {
            return self.add_predicates(def, args, span);
        };
        for own in reqs {
            let tr = ty::EarlyBinder::bind(tcx, own)
                .instantiate(tcx, args)
                .skip_normalization();
            let pinned = crate::emit_fn::takes_pinned(self.cx, def, own);
            let pin = std::mem::replace(&mut self.pin_bound, pinned.then_some(true));
            let done = self.obligation(tr, span);
            self.pin_bound = pin;
            done?;
            self.pinned_bound(def, own, tr, self.depth_base + 1, span)?;
        }
        self.callee_sizes(def, args, span)
    }

    /// Obligations an external item states in its where clauses become ours when they
    /// mention a type parameter. Traits without items are markers and need no instance.
    pub fn add_predicates(&mut self, def: DefId, args: GenericArgs<'tcx>, span: Span) -> Res<()> {
        let tcx = self.cx.tcx;
        // The field of a generated class asks for the supertraits of the bounds of its
        // method, so a call through the class supplies them.
        // A method that a hand model defines as a function of its own is no field.
        let field = match tcx.trait_of_assoc(def) {
            Some(tr) => {
                self.cx.generated_class(tr)? && !self.cx.provided.contains(&self.cx.lean_name(def)?)
            }
            None => false,
        };
        let first = tcx.generics_of(def).parent_count;
        let own = |t: ty::TraitRef<'tcx>| {
            args.iter()
                .skip(first)
                .filter_map(|a| a.as_type())
                .any(|a| a == t.self_ty())
        };
        // The clause Self: Trait of a trait method is the call's own instance (trait_use). Its
        // supertraits are parameters of the class, fixed by the type of that instance: Lean
        // fails when it finds another, so their uses are not marked.
        let call = tcx
            .trait_of_assoc(def)
            .map(|t| ty::TraitRef::from_assoc(tcx, t, args));
        let supers = call.map(|c| self.cx.supertraits(c)).unwrap_or_default();
        // The type arguments that the hand model of the callee takes as IntoIterator.Pinned.
        let generics = tcx.generics_of(def);
        let hand_pins: Vec<ty::Ty<'tcx>> = self
            .cx
            .def_pins
            .get(&self.cx.lean_name(def)?)
            .into_iter()
            .flatten()
            .filter_map(|name| {
                (0..generics.count())
                    .map(|i| generics.param_at(i, tcx))
                    .find(|p| crate::types::param_ident(p.name.as_str(), p.index) == *name)
            })
            .filter_map(|p| args.get(p.index as usize).and_then(|a| a.as_type()))
            .collect();
        for clause in tcx.clauses_of(def).instantiate(tcx, args).clauses {
            let Some(tr) = clause
                .skip_normalization()
                .as_trait_clause()
                .and_then(|t| t.no_bound_vars())
            else {
                continue;
            };
            if Some(tr.trait_ref) == call {
                continue;
            }
            let pinned = std::mem::replace(&mut self.pinned, supers.contains(&tr.trait_ref));
            let pin = (hand_pins.contains(&tr.trait_ref.self_ty())
                && tcx.is_diagnostic_item(rustc_span::sym::IntoIterator, tr.trait_ref.def_id))
            .then_some(Some(true));
            let outer = pin.map(|p| std::mem::replace(&mut self.pin_bound, p));
            let bound = self.bound(tr.trait_ref, span);
            if let Some(o) = outer {
                self.pin_bound = o;
            }
            self.pinned = pinned;
            bound?;
            if field && own(tr.trait_ref) && !self.cx.no_items(tr.trait_ref.def_id) {
                for sup in self.cx.supertraits(tr.trait_ref) {
                    self.obligation(sup, span)?;
                }
            }
        }
        Ok(())
    }

    /// A declared bound. A trait without items of its own only bundles its supertraits
    /// (storage's Context is Storage + Clock + Metrics), so it stands for them. A trait with
    /// items is one obligation, and its supertraits are the business of its class.
    fn bound(&mut self, tr: ty::TraitRef<'tcx>, span: Span) -> Res<()> {
        let tcx = self.cx.tcx;
        if tcx.trait_is_auto(tr.def_id) || tcx.is_fn_trait(tr.def_id) {
            return Ok(());
        }
        if !self.cx.no_items(tr.def_id) {
            return self.obligation(tr, span);
        }
        for item in tcx
            .explicit_super_clauses_of(tr.def_id)
            .iter_instantiated_copied(tcx, tr.args)
        {
            let (clause, _) = item.skip_normalization();
            if let Some(sup) = clause.as_trait_clause().and_then(|t| t.no_bound_vars()) {
                self.bound(sup.trait_ref, span)?;
            }
        }
        Ok(())
    }
}

/// The length when ty is a reference to an array of u8.
fn byte_array_len<'tcx>(tcx: ty::TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<usize> {
    let ty::Ref(_, inner, _) = ty.kind() else {
        return None;
    };
    let ty::Array(elem, len) = inner.kind() else {
        return None;
    };
    if *elem != tcx.types.u8 {
        return None;
    }
    len.try_to_target_usize(tcx).map(|n| n as usize)
}

/// Core comparison and bit operations by MIR operator.
pub fn pure_binop(op: BinOp) -> Option<&'static str> {
    Some(match op {
        BinOp::Lt => "lt",
        BinOp::Le => "le",
        BinOp::Gt => "gt",
        BinOp::Ge => "ge",
        BinOp::BitAnd => "and",
        BinOp::BitOr => "or",
        BinOp::BitXor => "xor",
        BinOp::Cmp => "cmp",
        _ => return None,
    })
}

/// Core operations that return in M because they can panic.
pub fn checked_binop(op: BinOp) -> Option<&'static str> {
    Some(match op {
        BinOp::Add => "add",
        BinOp::Sub => "sub",
        BinOp::Mul => "mul",
        BinOp::Div => "div",
        BinOp::Rem => "rem",
        BinOp::Shl => "shl",
        BinOp::Shr => "shr",
        _ => return None,
    })
}

impl<'c, 'a, 'tcx> Emit<'c, 'a, 'tcx> {
    /// The await of the tuple of branch futures of a select! (select.rs, Body::selects): the
    /// biased select over its fields, whose output is the variant of the output enum adt of the
    /// branch that won.
    pub fn select_term(
        &mut self,
        futs: Place<'tcx>,
        adt: DefId,
        ind: usize,
        span: Span,
    ) -> Res<String> {
        let tcx = self.cx.tcx;
        // Each branch as its state, its poll and its drop (Core Future.selectAll): a
        // computation polls once per poll and drops where it stands, a data type polls
        // with its poll (poll.rs) and drops with its destructor.
        let ty::Tuple(fields) = self.body.place_ty(tcx, futs).ty.kind() else {
            return self.cx.err(
                span,
                "the future of a select is not a tuple of branch futures",
            );
        };
        let mut branches = Vec::new();
        for (i, fty) in fields.iter().enumerate() {
            let f =
                Operand::Move(tcx.mk_place_field(futs, rustc_abi::FieldIdx::from_usize(i), fty));
            let fty = self.cx.future_peel(fty, span)?;
            let text = self.operand(&f, ind, span)?;
            branches.push(if self.cx.future_output(fty).is_some() {
                (
                    "Future.branchPoll".to_string(),
                    "M.cancel".to_string(),
                    text,
                )
            } else if matches!(fty.kind(), ty::Adt(..)) {
                crate::exact::data_future_poll(self.cx, self.tenv, fty, span)?;
                let poll = self.poll_term(fty, span)?;
                self.cx.external(
                    "core.mem.drop_glue",
                    "helper: the destructor of a value whose drop is not modelled".into(),
                );
                let drop = self.drop_head("core.mem.drop_glue", fty, span)?;
                (poll, drop, text)
            } else {
                return self
                    .cx
                    .err(span, format!("select over a value of type {fty}"));
            });
        }
        // The poll nests Future.selectPollWith in the second field, so the branches are
        // polled in order and the first ready one wins. tokio's select! keeps the branch
        // futures in one flat tuple, so its drop is one stack entry per branch in field
        // order (Future.selectAll, M.dropParts): while a panic unwinds, a panic in the
        // drop of one branch aborts before the later branches drop.
        //
        //  branches a, b, c      poll   selectPollWith pa (selectPollWith pb pc)
        //                        state  (sa, (sb, sc))
        //                        drop   fun s => [da (Prod.fst s), db (Prod.fst (Prod.snd s)),
        //                                         dc (Prod.snd (Prod.snd s))]
        //
        // The fields are read with Prod.fst and Prod.snd: the type of s is not known
        // where Lean elaborates the function, so field notation would not resolve.
        let n = branches.len();
        if n < 2 {
            return self.cx.err(span, "a select with one branch");
        }
        let wrap = |t: &str| {
            if t.contains(' ') {
                format!("({t})")
            } else {
                t.to_string()
            }
        };
        let (mut poll, mut state) = (branches[n - 1].0.clone(), branches[n - 1].2.clone());
        for (p, _, s) in branches[..n - 1].iter().rev() {
            poll = format!("Future.selectPollWith {} {}", wrap(p), wrap(&poll));
            state = format!("({s}, {state})");
        }
        let drops: Vec<String> = branches
            .iter()
            .enumerate()
            .map(|(i, (_, d, _))| {
                let mut field = "s".to_string();
                for _ in 0..i {
                    field = format!("(Prod.snd {field})");
                }
                if i + 1 < n {
                    field = format!("(Prod.fst {field})");
                }
                format!("{} {field}", wrap(d))
            })
            .collect();
        let select = format!(
            "(Future.selectAll ({poll}) (fun s => [{}]) {state})",
            drops.join(", ")
        );
        let def = tcx.adt_def(adt);
        let mut arms = String::new();
        for i in 0..n {
            let (ctor, _) = self.ctor(def, rustc_abi::VariantIdx::from_usize(i), span)?;
            let mut pat = if i + 1 < n {
                ".inl v".to_string()
            } else {
                "v".to_string()
            };
            for _ in 0..i.min(n - 1) {
                pat = format!(".inr ({pat})");
            }
            let pat = pat.replace("(v)", "v");
            arms.push_str(&format!(" | {pat} => pure ({ctor} v)"));
        }
        Ok(format!("(do match \u{2190} {select} with{arms})"))
    }

    /// The place that handle h gives back, in M. The Lends instance of the handle type gives
    /// it, at a type the handle type fixes, so Lean checks that it is the type of the place. A
    /// handle type that does not fix it (std's hash map entries do not name the map's hasher)
    /// has a model function H.lends instead, generic in the rest, which gives it at the type of
    /// dest, the place the read-back writes (Std/Lends.lean).
    pub fn finish(
        &mut self,
        h: &Operand<'tcx>,
        dest: Option<Place<'tcx>>,
        ind: usize,
        span: Span,
    ) -> Res<(String, bool)> {
        let tcx = self.cx.tcx;
        let what = "helper: what a handle leaves in the place it borrows (DESIGN.md 4.4)";
        let hty = crate::types::peel(self.body.operand_ty(tcx, h));
        if matches!(hty.kind(), ty::Closure(..)) {
            // A closure that keeps a mutable borrow is a Commonware.Std.FnSt, whose state is the
            // borrowed place (fnstate.rs).
            let lends = "Commonware.Std.Lends.lends";
            self.cx.external(lends, what.into());
            return Ok((format!("{lends} {}", self.operand(h, ind, span)?), true));
        }
        let ty::Adt(adt, _) = hty.kind() else {
            return self.cx.err(
                span,
                format!("a value of type {hty} keeps a mutable borrow"),
            );
        };
        let name = self.cx.lean_name(adt.did())?;
        if self.cx.has_lends(&name) {
            let lends = "Commonware.Std.Lends.lends";
            self.cx.external(lends, what.into());
            return Ok((format!("{lends} {}", self.operand(h, ind, span)?), true));
        }
        let lends = format!("{name}.lends");
        if self.cx.written.contains_key(&lends) {
            let Some(dest) = dest else {
                return self.cx.err(span, format!("a value of type {hty} gives back the place it borrows where the type of that place is not known"));
            };
            let pty = if dest.projection.is_empty() {
                self.local_ty(dest.local, span)?
            } else {
                self.cx.ty(self.body.place_ty(tcx, dest).ty, span)?
            };
            self.cx.external(&lends, what.into());
            let h = self.operand(h, ind, span)?;
            return Ok((format!("({lends} {h} : M ({pty}))"), true));
        }
        self.cx.err(span, format!("a value of type {hty} keeps a mutable borrow, and no hand model says what it leaves in the borrowed place (an instance of Commonware.Std.Lends for {name})"))
    }

    /// The Lean expression of an rvalue. The flag is true when the expression is in M.
    pub fn rvalue(&mut self, rv: &Rv<'tcx>, ind: usize, span: Span) -> Res<(String, bool)> {
        let tcx = self.cx.tcx;
        let int = |ty: Ty<'tcx>| {
            int_name(ty).ok_or_else(|| {
                self.cx
                    .err::<()>(span, format!("arithmetic on {ty}"))
                    .unwrap_err()
            })
        };
        Ok(match rv {
            Rv::Use(op) | Rv::Mir(Rvalue::Use(op, _)) => (self.operand(op, ind, span)?, false),
            Rv::Model(name, ops) => {
                if name.starts_with("core.") {
                    self.cx.external(
                        name,
                        "helper the extractor emits for slice references".into(),
                    );
                }
                let mut text = name.to_string();
                for op in ops {
                    text.push_str(&format!(" {}", self.operand(op, ind, span)?));
                }
                (
                    if ops.is_empty() {
                        text
                    } else {
                        format!("({text})")
                    },
                    false,
                )
            }
            Rv::Finish(h) => self.finish(h, None, ind, span)?,
            Rv::DropGlueIf(flag, v) => {
                let v_op = v;
                let model = self.drop_model(v)?;
                let dropped = self.body.operand_ty(tcx, v);
                crate::stats::drop(
                    self.cx,
                    if model.is_some() { "model" } else { "glue" },
                    dropped,
                );
                let (flag, v) = (self.operand(flag, ind, span)?, self.operand(v, ind, span)?);
                match model {
                    Some(name) => (format!("(if {flag} then {name} {v} else pure ())"), true),
                    None => {
                        self.cx.external(
                            "core.mem.drop_glue_if",
                            "helper: a destructor that runs when its flag is set".into(),
                        );
                        let head = match self.lend_drop_head("core.mem.drop_glue_if", v_op) {
                            Some(head) => head,
                            None => self.drop_head("core.mem.drop_glue_if", dropped, span)?,
                        };
                        (format!("{head} {flag} {v}"), true)
                    }
                }
            }
            Rv::DropGlue(v) => {
                let model = self.drop_model(v)?;
                crate::stats::drop(
                    self.cx,
                    if model.is_some() { "model" } else { "glue" },
                    self.body.operand_ty(tcx, v),
                );
                let name = match model {
                    Some(name) => name,
                    None => {
                        self.cx.external(
                            "core.mem.drop_glue",
                            "helper: the destructor of a value whose drop is not modelled".into(),
                        );
                        match self.lend_drop_head("core.mem.drop_glue", v) {
                            Some(head) => head,
                            None => self.drop_head(
                                "core.mem.drop_glue",
                                self.body.operand_ty(tcx, v),
                                span,
                            )?,
                        }
                    }
                };
                (format!("{name} {}", self.operand(v, ind, span)?), true)
            }
            Rv::Row(text, ops) => (self.raw_row(text, ops, ind, span)?, true),
            Rv::RefProj(p, k) => (self.raw_ref_proj(*p, *k, ind, span)?, false),
            Rv::Apply(f, v) => {
                let (f, v) = (self.operand(f, ind, span)?, self.operand(v, ind, span)?);
                (format!("{f} {v}"), true)
            }
            Rv::RetWb(..) => {
                return self
                    .cx
                    .err(span, "the write-back of a result is used as a value");
            }
            Rv::WbPart(..) => {
                return self.cx.err(
                    span,
                    "the write-back of a part of a referent is used as a value",
                );
            }
            Rv::Checked(op, a, b) => {
                let t = int(self.body.operand_ty(tcx, a))?;
                let (a, b) = (self.operand(a, ind, span)?, self.operand(b, ind, span)?);
                (
                    format!("{t}.{} {a} {b}", checked_binop(*op).expect("checked op")),
                    true,
                )
            }
            Rv::Mir(Rvalue::Ref(_, _, p) | Rvalue::CopyForDeref(p) | Rvalue::Reborrow(_, _, p)) => {
                (self.read_place(*p, ind, span)?, false)
            }
            Rv::Mir(Rvalue::BinaryOp(op, ops)) => {
                let ty = self.body.operand_ty(tcx, &ops.0);
                let (a, b) = (
                    self.operand(&ops.0, ind, span)?,
                    self.operand(&ops.1, ind, span)?,
                );
                // Equality is by value, which is only right for bool and integers. Pointers
                // compare by address in Rust and are rejected here.
                let scalar = ty.is_bool() || int_name(ty).is_some();
                match (op, ty.is_bool()) {
                    (BinOp::Eq | BinOp::Ne, _) if !scalar => {
                        return self
                            .cx
                            .err(span, format!("comparison {op:?} on values of type {ty}"));
                    }
                    (BinOp::Eq, _) => (format!("({a} == {b})"), false),
                    (BinOp::Ne, _) | (BinOp::BitXor, true) => (format!("({a} != {b})"), false),
                    (BinOp::BitAnd, true) => (format!("({a} && {b})"), false),
                    (BinOp::BitOr, true) => (format!("({a} || {b})"), false),
                    (_, false) if pure_binop(*op).is_some() => (
                        format!("({}.{} {a} {b})", int(ty)?, pure_binop(*op).expect("op")),
                        false,
                    ),
                    (BinOp::Div | BinOp::Rem | BinOp::Shl | BinOp::Shr, false) => (
                        format!("{}.{} {a} {b}", int(ty)?, checked_binop(*op).expect("op")),
                        true,
                    ),
                    // Plain Add, Sub and Mul would wrap. Built MIR with overflow checks never has them.
                    _ => {
                        return self
                            .cx
                            .err(span, format!("unsupported binary operation {op:?} on {ty}"));
                    }
                }
            }
            Rv::Mir(Rvalue::UnaryOp(op, a)) => {
                let ty = self.body.operand_ty(tcx, a);
                let e = self.operand(a, ind, span)?;
                match op {
                    UnOp::Not if ty.is_bool() => (format!("(!{e})"), false),
                    UnOp::Not => (format!("({}.not {e})", int(ty)?), false),
                    UnOp::Neg => (format!("{}.neg {e}", int(ty)?), true),
                    UnOp::PtrMetadata => {
                        self.cx.external(
                            "core.slice.raw_len",
                            "helper: length read from slice metadata".into(),
                        );
                        (format!("(core.slice.raw_len {e})"), false)
                    }
                }
            }
            // A function item, or a closure that captures nothing, made into a fn pointer is the
            // code of that function (fnptr.rs): the function is no value here.
            Rv::Mir(Rvalue::Cast(
                CastKind::PointerCoercion(
                    rustc_middle::ty::adjustment::PointerCoercion::ReifyFnPointer(_)
                    | rustc_middle::ty::adjustment::PointerCoercion::ClosureFnPointer(_),
                    _,
                ),
                op,
                to,
            )) => {
                let from = self.body.operand_ty(tcx, op);
                (crate::fnptr::reify(self, from, *to, span)?, false)
            }
            Rv::Mir(Rvalue::Cast(kind, op, to)) => {
                let from = self.body.operand_ty(tcx, op);
                let e = self.operand(op, ind, span)?;
                let (pf, pt) = (crate::types::peel(from), crate::types::peel(*to));
                match kind {
                    CastKind::IntToInt if from.is_bool() => {
                        (format!("(Bool.to{} {e})", int(*to)?), false)
                    }
                    CastKind::IntToInt => (format!("({}.to{} {e})", int(from)?, int(*to)?), false),
                    // An array and a slice are the same Lean value.
                    CastKind::PointerCoercion(..) if pf.is_array() && pt.is_slice() => (e, false),
                    CastKind::PointerCoercion(
                        rustc_middle::ty::adjustment::PointerCoercion::Unsize,
                        _,
                    ) => match self.dyn_debug(from, *to, &e, span)? {
                        Some(d) => (d, false),
                        None => {
                            return self.cx.err(
                                span,
                                format!("unsupported cast {kind:?} from {from} to {to}"),
                            );
                        }
                    },
                    _ => {
                        return self.cx.err(
                            span,
                            format!("unsupported cast {kind:?} from {from} to {to}"),
                        );
                    }
                }
            }
            Rv::Mir(Rvalue::Repeat(op, count)) => {
                // The length is a number, or a const generic parameter of type usize.
                let n = match (count.try_to_target_usize(tcx), count.kind()) {
                    (Some(n), _) => n.to_string(),
                    (None, ty::ConstKind::Param(p)) => {
                        format!("{}.val.toNat", ident(p.name.as_str()))
                    }
                    _ => return self.cx.err(span, "array length is not evaluated"),
                };
                (
                    format!("(Array.replicate {n} {})", self.operand(op, ind, span)?),
                    false,
                )
            }
            Rv::Mir(Rvalue::Aggregate(kind, ops)) => {
                let mut args = Vec::new();
                for op in ops.iter() {
                    args.push(self.operand(op, ind, span)?);
                }
                (self.aggregate(kind, args, span)?, false)
            }
            Rv::Mir(Rvalue::Discriminant(p)) => {
                // A discriminant read as a number (one that feeds a switch is a match on the
                // variants, peephole.rs enum_switches): the value rustc gives each variant.
                let pty = self.body.place_ty(tcx, *p).ty;
                let ty::Adt(adt, _) = pty.kind() else {
                    return self
                        .cx
                        .err(span, format!("discriminant of non-enum type {pty}"));
                };
                if adt.variants().is_empty() {
                    return self.cx.err(
                        span,
                        format!("discriminant of the enum {pty}, which has no variant"),
                    );
                }
                let value = self.operand(&rustc_middle::mir::Operand::Copy(*p), ind, span)?;
                let mut arms = String::new();
                for (v, discr) in adt.discriminants(tcx) {
                    let (ctor, n) = self.ctor(*adt, v, span)?;
                    let Some(bits) =
                        ty::ScalarInt::try_from_uint(discr.val, discr.ty.primitive_size(tcx))
                    else {
                        return self.cx.err(
                            span,
                            format!("discriminant {} of {pty} does not fit its type", discr.val),
                        );
                    };
                    let lit = self.scalar(discr.ty, bits, span)?;
                    arms.push_str(&format!(" | {ctor}{} => {lit}", " _".repeat(n)));
                }
                (format!("(match {value} with{arms})"), false)
            }
            Rv::Mir(other) => return self.cx.err(span, format!("unsupported rvalue {other:?}")),
        })
    }
}

impl<'c, 'a, 'tcx> Emit<'c, 'a, 'tcx> {
    /// A constructor applied to already translated field values.
    fn aggregate(
        &mut self,
        kind: &mir::AggregateKind<'tcx>,
        args: Vec<String>,
        span: Span,
    ) -> Res<String> {
        let tcx = self.cx.tcx;
        let app = |head: String, args: &[String]| {
            if args.is_empty() {
                head
            } else {
                format!("({head} {})", args.join(" "))
            }
        };
        match kind {
            mir::AggregateKind::Tuple if args.is_empty() => Ok("()".into()),
            mir::AggregateKind::Tuple if args.len() == 1 => Ok(args[0].clone()),
            mir::AggregateKind::Tuple => Ok(format!("({})", args.join(", "))),
            mir::AggregateKind::Array(_) => Ok(format!("#[{}]", args.join(", "))),
            mir::AggregateKind::Adt(def, variant, _, _, None) => {
                let adt = tcx.adt_def(*def);
                if adt.is_enum() {
                    let (ctor, _) = self.ctor(adt, *variant, span)?;
                    return Ok(app(ctor, &args));
                }
                // Naming the type queues or records it.
                self.cx.ty_in(
                    tcx.type_of(*def)
                        .instantiate_identity()
                        .skip_normalization(),
                    span,
                )?;
                self.cx.open_adts.borrow_mut().insert(*def);
                // MIR lists the fields in the Rust order, the constructor takes them in the order
                // of the Lean structure (verification/fields.toml).
                let args = crate::fields::in_lean_order(tcx, *def, &args)?;
                Ok(app(format!("{}.mk", self.cx.lean_name(*def)?), &args))
            }
            mir::AggregateKind::Closure(def, cargs) | mir::AggregateKind::Coroutine(def, cargs) => {
                // A closure value is its body applied to the captured values. A coroutine
                // value is the same: with all captures applied it is a computation in M.
                let root = tcx.typeck_root_def_id(*def);
                let parent = match kind {
                    mir::AggregateKind::Closure(..) => {
                        tcx.mk_args(cargs.as_closure().parent_args())
                    }
                    _ => tcx.mk_args(cargs.as_coroutine().parent_args()),
                };
                let name = self.item_ref(*def, parent, span)?;
                let upvars = match kind {
                    mir::AggregateKind::Closure(..) => cargs.as_closure().upvar_tys(),
                    _ => cargs.as_coroutine().upvar_tys(),
                };
                let mentioned = upvars.iter().flat_map(|t| t.walk()).filter_map(|a| {
                    match a.as_type().map(|t| t.kind()) {
                        Some(ty::Param(p)) => Some(p.index),
                        _ => None,
                    }
                });
                self.name_synthetic = Some(mentioned.collect());
                let targs = self.named_args(root, parent, false, span);
                self.name_synthetic = None;
                let targs = targs?;
                // A closure that captures a mutable reference is a Commonware.Std.FnSt: its
                // body takes the state in place of that capture, which starts as the referent
                // (fnstate.rs). A capture of the callable of this variant 'lend makes the closure
                // keep that callable as its state, so its body is the closure's own variant
                // 'lend.
                if let mir::AggregateKind::Closure(..) = kind {
                    let lend_ty = self
                        .body
                        .lend_param
                        .filter(|p| !self.body.caps.contains(p))
                        .map(|p| self.body.locals[p.as_usize()].ty);
                    let keeps_callable = |p: ty::Ty<'tcx>| Some(p) == lend_ty;
                    let held: Vec<usize> = (0..upvars.len())
                        .filter(|i| {
                            crate::types::mut_pointee(upvars[*i])
                                .is_some_and(|p| self.cx.fn_param(p).is_none() || keeps_callable(p))
                        })
                        .collect();
                    if let [k] = held[..] {
                        let name =
                            if crate::types::mut_pointee(upvars[k]).is_some_and(keeps_callable) {
                                crate::extract::lend_variant(self.cx, *def, k, span)?
                            } else {
                                name
                            };
                        let mut call = args.clone();
                        call[k] = "s_".into();
                        // Its function takes the drops of its caller as lent: its body runs them
                        // at its own unwind edges when its maker hands it to a root by a lent
                        // site (fnstate.rs closure_takes_lent), or they run where it panics
                        // (Std/FnState.lean mkLent1, mkPlain1). A closure without arguments
                        // takes Unit. Lean fills an optional parameter that a term leaves out,
                        // so the closure gets its arguments and lent here.
                        let sig =
                            tcx.instantiate_bound_regions_with_erased(cargs.as_closure().sig());
                        let n = match sig.inputs()[0].kind() {
                            ty::Tuple(ts) => ts.len().max(1),
                            _ => 1,
                        };
                        if n > 2 {
                            return self
                                .cx
                                .err(span, "a callable with state takes more than two arguments");
                        }
                        if !crate::fnstate::closure_takes_lent(*def) {
                            return Ok(format!(
                                "(Commonware.Std.FnSt.mkPlain{n} (fun s_ => {}) {})",
                                app(format!("{name}{targs}"), &call),
                                args[k]
                            ));
                        }
                        let params: Vec<String> = ["a_", "b_"][..n]
                            .iter()
                            .map(|p| p.to_string())
                            .chain(["lent_".to_string()])
                            .collect();
                        call.extend(params.iter().cloned());
                        return Ok(format!(
                            "(Commonware.Std.FnSt.mkLent{n} (fun s_ {} => {}) {})",
                            params.join(" "),
                            app(format!("{name}{targs}"), &call),
                            args[k]
                        ));
                    }
                }
                // A closure that owns a value whose drop runs code is a callable without state
                // that carries the drops of its captures, in their order (fnstate.rs
                // closure_owns_drop).
                let carried = match kind {
                    mir::AggregateKind::Closure(..)
                        if crate::fnstate::closure_owns_drop(self.cx, *def)? =>
                    {
                        let mut steps = Vec::new();
                        for (u, a) in upvars.iter().zip(args.iter()) {
                            if crate::drops::runs_code(self.cx, self.tenv, u, 0)? {
                                let head = self.drop_head("core.mem.drop_glue", u, span)?;
                                steps.push(format!("{head} {a}"));
                            }
                        }
                        Some(crate::emit_types::drop_chain(&steps))
                    }
                    _ => None,
                };
                let carry = |value: String| match &carried {
                    Some(d) => format!("({}.mk {value} ({d}))", crate::fnstate::CALLABLE),
                    None => value,
                };
                // A closure handed to a callable that takes lent over its &mut arguments takes
                // its arguments, then that lent, which its body runs (fnstate.rs arg_lent).
                if matches!(kind, mir::AggregateKind::Closure(..))
                    && crate::fnstate::closure_takes_arg_lent(*def)
                {
                    let sig = tcx.instantiate_bound_regions_with_erased(cargs.as_closure().sig());
                    let n = match sig.inputs()[0].kind() {
                        ty::Tuple(ts) => ts.len(),
                        _ => 1,
                    };
                    let params: Vec<String> = (0..n).map(|k| format!("a{k}_")).collect();
                    let mut call = args.clone();
                    call.extend(params.iter().cloned());
                    call.push("(lent := lent_)".into());
                    return Ok(carry(format!(
                        "(fun {} lent_ => {})",
                        params.join(" "),
                        app(format!("{name}{targs}"), &call)
                    )));
                }
                // A coroutine that takes lent gets it here (emit_body.rs lent_arg_for).
                let mut args = args;
                let lent = self.lent_arg.take();
                // An async block that is a stored future is its code and captures (dynfut.rs).
                if let Some(made) = crate::dynfut::made(
                    self.cx,
                    *def,
                    &format!("{name}{targs}"),
                    &args,
                    lent.is_some(),
                    span,
                )? {
                    return Ok(made);
                }
                if let Some(lent) = lent {
                    args.push(format!("(lent := {lent})"));
                }
                Ok(carry(app(format!("{name}{targs}"), &args)))
            }
            other => self
                .cx
                .err(span, format!("unsupported aggregate {other:?}")),
        }
    }
}

impl<'c, 'a, 'tcx> Emit<'c, 'a, 'tcx> {
    /// Records the use of a trait through its class: the obligation becomes a binder when
    /// it mentions a type parameter, and otherwise its impl must exist as an instance.
    pub fn trait_use(
        &mut self,
        trait_id: DefId,
        args: GenericArgs<'tcx>,
        by_name: bool,
        span: Span,
    ) -> Res<Option<(DefId, ty::TraitRef<'tcx>)>> {
        self.obligation_at(
            ty::TraitRef::from_assoc(self.cx.tcx, trait_id, args),
            by_name,
            span,
        )
    }

    /// Asks for the destructor of a type: the class of core::marker::Destruct at that type.
    pub(crate) fn destructor(&mut self, ty: Ty<'tcx>, span: Span) -> Res<()> {
        let tcx = self.cx.tcx;
        let Some(destruct) = tcx.lang_items().destruct_trait() else {
            return self.cx.err(span, "the Destruct trait is missing");
        };
        if let Some(why) = crate::discards::skipped(self.cx, self.tenv, ty, 0)? {
            return self.cx.err(
                span,
                format!("a drop of a value of type {ty} is not modelled: {why}"),
            );
        }
        // The class is named in the output through its binders and its instances.
        self.cx.trait_name(destruct)?;
        self.obligation(ty::TraitRef::new(tcx, destruct, [ty]), span)
    }

    /// head with the destructor of the callable of a variant 'lend bound around it, when v is
    /// that parameter (fnstate.rs). Its Lean value is an FnSt, whose hand destructor runs no
    /// code (Std/FnState.lean). None for any other operand.
    fn lend_drop_head(&self, head: &str, v: &Operand<'tcx>) -> Option<String> {
        let q = v.place().filter(|q| q.projection.is_empty())?;
        // A callable that takes lent over its &mut arguments has a Lean type of its own
        // (fnstate.rs arg_lent). One that drops with code is a callable without state, which
        // carries its destructor. A plain one drops without code, and no drop of it is made.
        if self.body.arg_lent.contains(&q.local) {
            let ty = self.body.locals[q.local.as_usize()].lean_ty.as_ref()?;
            return crate::fnstate::is_callable_text(ty).then(|| {
                format!("(letI : core.marker.Destruct {ty} := instDestructCallable; {head})")
            });
        }
        let p = self.body.lend_param?;
        if q.local != p {
            return None;
        }
        let ty = self.body.locals[p.as_usize()].lean_ty.as_ref()?;
        Some(format!(
            "(letI : core.marker.Destruct ({ty}) := instDestructFnSt; {head})"
        ))
    }

    /// head, a function that runs the destructor of a value of type ty, with that destructor
    /// bound around it by name (destructs.rs).
    pub(crate) fn drop_head(&mut self, head: &str, ty: Ty<'tcx>, span: Span) -> Res<String> {
        if let Some(b) = self.binds.first() {
            return self.cx.err(b.span, format!("the goal {} needs an instance outside the head of a call, where no letI can bind it", b.goal));
        }
        self.binder_goals.clear();
        self.destructor(ty, span)?;
        Ok(self.bound_head(head.to_string()))
    }

    /// Asks for the destructors that the model of a callee of another crate runs (discards.rs),
    /// each at the type rustc normalizes it to.
    pub fn model_drops(&mut self, def: DefId, args: GenericArgs<'tcx>, span: Span) -> Res<()> {
        for t in crate::discards::dropped(self.cx, def, args)? {
            let t = self
                .cx
                .tcx
                .try_normalize_erasing_regions(self.tenv, ty::Unnormalized::new_wip(t))
                .unwrap_or(t);
            self.model_destructor(t, span)?;
        }
        Ok(())
    }

    /// Asks for the destructor that the model of a callee runs on values of type ty
    /// (discards.rs). A type parameter or an associated type is asked for even when a bound
    /// says that its drop runs no code: the model takes the class for it, and inside a
    /// generic definition only a binder can supply it.
    pub(crate) fn model_destructor(&mut self, ty: Ty<'tcx>, span: Span) -> Res<()> {
        let tcx = self.cx.tcx;
        let bare = matches!(
            ty.kind(),
            ty::Param(_)
                | ty::Alias(
                    _,
                    ty::AliasTy {
                        kind: ty::AliasTyKind::Projection { .. },
                        ..
                    }
                )
        );
        if bare && self.cx.future_output(ty).is_none() && self.cx.fn_param(ty).is_none() {
            let Some(destruct) = tcx.lang_items().destruct_trait() else {
                return self.cx.err(span, "the Destruct trait is missing");
            };
            self.cx.trait_name(destruct)?;
            self.reqs.push(ty::TraitRef::new(tcx, destruct, [ty]));
            return Ok(());
        }
        self.destructor(ty, span)
    }

    /// A shared reference unsized to &dyn Debug, which derive(Debug) hands to the formatter's
    /// builders: the record of the fmt of the impl rustc chose at the referent, bound by name
    /// (Std/Formatter.lean core.fmt.Debug.Dyn.ofRef). A &dyn Debug unsized again, to fewer auto
    /// traits, is the same record. None for any other unsizing, which stays refused.
    ///
    /// ```text
    ///  Rust   let d: &dyn Debug = &&self.0;            self.0 : usize
    ///  Lean   let d := ((letI : core.fmt.Debug Usize := core.fmt.instDebugUsize;
    ///                   core.fmt.Debug.Dyn.ofRef (T := Usize)) t)
    /// ```
    fn dyn_debug(
        &mut self,
        from: Ty<'tcx>,
        to: Ty<'tcx>,
        e: &str,
        span: Span,
    ) -> Res<Option<String>> {
        let tcx = self.cx.tcx;
        let Some(debug) = tcx.get_diagnostic_item(rustc_span::sym::Debug) else {
            return Ok(None);
        };
        let (ty::Ref(_, src, ty::Mutability::Not), ty::Ref(_, dst, _)) = (from.kind(), to.kind())
        else {
            return Ok(None);
        };
        let principal = |t: Ty<'tcx>| match t.kind() {
            ty::Dynamic(preds, ..) => preds.principal_def_id(),
            _ => None,
        };
        if principal(*dst) != Some(debug) {
            return Ok(None);
        }
        if principal(*src) == Some(debug) {
            return Ok(Some(e.to_string()));
        }
        if let Some(b) = self.binds.first() {
            return self.cx.err(b.span, format!("the goal {} needs an instance outside the head of a call, where no letI can bind it", b.goal));
        }
        self.binder_goals.clear();
        self.cx.trait_name(debug)?;
        self.obligation(ty::TraitRef::new(tcx, debug, [*src]), span)?;
        let t = self.cx.ty_in(*src, span)?;
        self.cx.external("core.fmt.Debug.Dyn.ofRef", "helper: a reference unsized to &dyn Debug, the record of the fmt of the impl at its referent (Std/Formatter.lean)".into());
        let head = self.bound_head(format!("core.fmt.Debug.Dyn.ofRef (T := {t})"));
        Ok(Some(format!("({head} {e})")))
    }

    pub fn obligation(&mut self, tr: ty::TraitRef<'tcx>, span: Span) -> Res<()> {
        self.obligation_at(tr, false, span).map(|_| ())
    }

    /// An obligation whose own instance the caller passes by name when by_name holds: the
    /// impl rustc chose for it is returned, with every impl rustc chose for the obligation.
    /// Every other instance the obligation needs is bound at the head of the next call
    /// (overlap.rs HeadGroup), deeper ones outside: the instance of an impl takes the
    /// instances of the impls below it as arguments.
    pub fn obligation_at(
        &mut self,
        tr: ty::TraitRef<'tcx>,
        by_name: bool,
        span: Span,
    ) -> Res<Option<(DefId, ty::TraitRef<'tcx>)>> {
        let found = self.cx.need_all(tr, self.tenv, span)?;
        // Depths start past the goals of a through_reference binding, which come first.
        let base = self.depth_base + 1;
        for (goal, depth) in &found.silent {
            crate::stats::inst(self.cx, "silent", *goal);
            self.bind_text(
                *goal,
                "core.marker.Destruct.none",
                "helper: the destructor of a type whose drop runs no code",
                depth + base,
                span,
            )?;
        }
        for (goal, depth) in &found.destructs {
            crate::destructs::bind(self, goal.self_ty(), depth + base, span)?;
        }
        // A builtin impl: the term of its row of BUILTIN, or the instance of a Lean future. The
        // supertraits of the call's own class are fixed by its instance (pinned).
        let pinned = self.pinned;
        for (goal, depth) in found.builtins.iter().filter(|_| !pinned) {
            if !crate::overlap::translates(self.cx, crate::overlap::revealed(self.cx, *goal), span)
            {
                continue;
            }
            if let Some(name) = crate::destructs::lean_future(self.cx, *goal) {
                self.bind_text(
                    *goal,
                    &name,
                    "helper: a Lean future is a future",
                    depth + base,
                    span,
                )?;
            } else if let Some((name, why)) = crate::builtin::term(self.cx, self.tenv, *goal, span)?
            {
                self.bind_text(*goal, &name, why, depth + base, span)?;
            } else {
                continue;
            }
            crate::stats::inst(self.cx, "builtin", *goal);
        }
        for b in &found.binders {
            crate::stats::inst(self.cx, "binder", *b);
        }
        self.binder_goals.extend(found.binders.iter().copied());
        self.reqs.extend(found.binders.iter().copied());
        self.impl_deps.extend(found.impls);
        let mut selected = found.selected;
        // A goal at the iterator or the item of the impl IntoIterator for &C: Lean does not
        // reduce such a projection through the instance that iterate_reference binds, so the
        // goal is bound to the instance of the impl rustc chose where it normalizes it.
        if let Some(normal) = crate::overlap::through_reference(self.cx, self.tenv, tr) {
            let text = crate::assemble::instance_binder(self.cx, tr, span)?;
            if let Some((imp, goal)) = self.obligation_at(normal, true, span)? {
                let inst = match crate::overlap::named_model(self.cx, imp, || {
                    crate::assemble::instance_binder(self.cx, goal, span)
                }) {
                    Some(found) => crate::overlap::Bound::Text(
                        found.or_else(|e| self.cx.err(span, e))?.0.to_string(),
                    ),
                    None => crate::overlap::Bound::Use(crate::overlap::lean_use(
                        self.cx, span, imp, goal,
                    )),
                };
                self.binds.push(crate::overlap::Bind {
                    goal: tr,
                    text: Some(text),
                    inst,
                    depth: self.depth_base,
                    span,
                });
            }
            return Ok(None);
        }
        let mut top = found
            .top
            .filter(|_| by_name)
            .and_then(|t| selected.iter().position(|s| s.0 == t))
            .map(|i| selected.remove(i))
            .map(|(imp, goal, _, _)| (imp, goal));
        // The clone of a reference, the iterator of a reference and a named hand model are bound
        // by the head of the call.
        if let Some((imp, goal)) = top {
            if crate::overlap::forwarding(self.cx, imp).is_some()
                && crate::destructs::lean_future(self.cx, goal).is_none()
            {
                // The call's own instance is the one of the clause below it, bound in its place.
                self.forwarded(
                    imp,
                    goal,
                    0,
                    &selected,
                    &found.binders,
                    &found.builtins,
                    span,
                )?;
                top = None;
            } else if self.bound_by_head(imp, goal, base, span)? {
                top = None;
            }
        }
        if !self.pinned {
            for k in 0..selected.len() {
                let (imp, goal, asked, raw) = selected[k];
                let depth = raw + base;
                if !asked {
                    // The Lean instance above it takes no instance for this clause.
                    crate::stats::inst(self.cx, "unasked", goal);
                    continue;
                }
                // A Lean future has the instance generated for it, whatever impl rustc chose.
                if let Some(name) = crate::destructs::lean_future(self.cx, goal) {
                    self.bind_text(
                        goal,
                        &name,
                        "helper: a Lean future is a future",
                        depth,
                        span,
                    )?;
                    crate::stats::inst(self.cx, "named", goal);
                    continue;
                }
                if crate::overlap::forwarding(self.cx, imp).is_some() {
                    self.forwarded(
                        imp,
                        goal,
                        raw,
                        &selected[k + 1..],
                        &found.binders,
                        &found.builtins,
                        span,
                    )?;
                    continue;
                }
                if self.bound_by_head(imp, goal, depth, span)? {
                    continue;
                }
                let n = crate::overlap::lean_use(self.cx, span, imp, goal);
                self.binds.push(crate::overlap::Bind {
                    goal,
                    text: None,
                    inst: crate::overlap::Bound::Use(n),
                    depth,
                    span,
                });
            }
            // The binders of the instances of extracted impls that are the class of a bound.
            for (m, own, at, depth) in &found.pins {
                self.pinned_bound(*m, *own, *at, depth + base, span)?;
            }
        }
        Ok(top)
    }

    /// Checks a use of imp, an impl of overlap::FORWARD that rustc chose for goal at the given
    /// depth: it calls the impl of the same trait at its content, the clause below it, whose
    /// Lean goal must be its own. That clause is bound in its place (or is a binder):
    ///
    /// ```text
    ///  rustc chose                   clause below            Lean goals
    ///  <&str as Display>             str: Display            Display String, Display String
    ///  <Pin<&mut F> as Future>       F: Future               Future F, Future F
    ///  <Pin<P> as Future>, P no      P::Target: Future       refused, whatever the goals:
    ///  reference and no Box                                  the impl runs P's DerefMut
    ///  <Box<dyn Error> as Debug>     dyn Error: Debug,       Debug Error.Dyn, Debug Error.Dyn
    ///                                a builtin impl
    /// ```
    fn forwarded(
        &mut self,
        imp: DefId,
        goal: ty::TraitRef<'tcx>,
        depth: usize,
        after: &[(DefId, ty::TraitRef<'tcx>, bool, usize)],
        binders: &[ty::TraitRef<'tcx>],
        builtins: &[(ty::TraitRef<'tcx>, usize)],
        span: Span,
    ) -> Res<()> {
        // An impl at Pin<P> reaches the pinned value through the Deref or DerefMut of P, which
        // only a reference or a Box gives without running code (types.rs unpinned).
        let at = goal.self_ty();
        if at.ty_adt_def().is_some_and(|a| a.is_pin()) && crate::types::unpinned(at).is_none() {
            return self.cx.err(span, format!("rustc chose {} for {goal}: it reaches the pinned value through the Deref or DerefMut of a pointer that is not a reference or a Box, code that the translation would skip", self.cx.tcx.def_path_str(imp)));
        }
        let text = crate::assemble::instance_binder(self.cx, goal, span)?;
        let below = after
            .iter()
            .take_while(|s| s.3 > depth)
            .filter(|s| s.3 == depth + 1)
            .map(|s| s.1);
        let built = builtins.iter().filter(|b| b.1 == depth + 1).map(|b| b.0);
        let clauses: Vec<ty::TraitRef<'tcx>> = below
            .chain(built)
            .chain(binders.iter().copied())
            .filter(|c| c.def_id == goal.def_id)
            .collect();
        for c in &clauses {
            if crate::assemble::instance_binder(self.cx, *c, span)? == text {
                crate::stats::inst(self.cx, "forward", goal);
                if let Some((t, at, _)) = crate::overlap::forwarding(self.cx, imp) {
                    crate::stats::count(self.cx, format!("forward {t} | {at}"));
                }
                return Ok(());
            }
        }
        let shown: Vec<String> = clauses.iter().map(|c| c.to_string()).collect();
        self.cx.err(span, format!("rustc chose {} for {goal}, which calls the impl of the same trait at its content ({}): Lean writes {goal} as {text}, which is not the goal of that clause, so no instance stands for the impl", self.cx.tcx.def_path_str(imp), if shown.is_empty() { "none found".to_string() } else { shown.join(", ") }))
    }

    /// Binds goal, for which rustc chose imp, at the head of the next call when a hand model
    /// stands for imp: the clone of a reference, the iterator of a reference and an impl with a
    /// row of NAMED (overlap::named_model). True when bound.
    fn bound_by_head(
        &mut self,
        imp: DefId,
        goal: ty::TraitRef<'tcx>,
        depth: usize,
        span: Span,
    ) -> Res<bool> {
        // A goal Lean has no text for (a mutable reference inside a value) is asked by no Lean
        // code: nothing binds it.
        if !crate::overlap::translates(self.cx, crate::overlap::revealed(self.cx, goal), span) {
            return Ok(false);
        }
        if let Some(name) = crate::stubgen::hidden_bound(self.cx, imp, goal, span)? {
            self.bind_text(
                goal,
                &name,
                "helper: the instance of a bound of the hidden result type of a declared function",
                depth,
                span,
            )?;
        } else if crate::overlap::copies_reference(self.cx, goal) {
            self.bind_text(
                goal,
                "core.clone.Clone.ofRef",
                "helper: impl Clone for &T copies the reference",
                depth,
                span,
            )?;
        } else if crate::overlap::iterates_reference(self.cx, imp, goal) {
            self.iterate_reference(imp, goal, depth, span)?;
        } else if self.iterate_pinned(imp, goal, depth, span)? {
            // Bound at the class of the bound the callee takes.
        } else if let Some(found) = crate::overlap::named_model(self.cx, imp, || {
            crate::assemble::instance_binder(self.cx, crate::overlap::revealed(self.cx, goal), span)
        }) {
            let (name, why, key) = found.or_else(|e| self.cx.err(span, e))?;
            self.bind_text(goal, name, why, depth, span)?;
            crate::destructs::hand_binders(self, name, goal, depth, span)?;
            crate::stats::count(self.cx, key);
        } else if let Some(name) = crate::destructs::lean_future(self.cx, goal) {
            self.bind_text(
                goal,
                &name,
                "helper: a Lean future is a future",
                depth,
                span,
            )?;
        } else {
            return Ok(false);
        }
        crate::stats::inst(self.cx, "named", goal);
        Ok(true)
    }

    /// Binds goal, rustc's impl imp of IntoIterator for a type C held by value, where the callee
    /// takes the bound as its class (pin_bound): the instance of that class that the row of
    /// NAMED of imp lists, and the destructors of C and of an item by their Rust types, which
    /// that instance and the drop of an item ask for. False when the callee takes the plain
    /// class, or the row lists no instance of the class of the bound.
    ///
    /// ```text
    ///  callee binder              rustc chose                          letI
    ///  [IntoIterator.Pinned I T]  impl<I: Iterator> IntoIterator for I  instIntoIteratorPinnedIter
    ///                             impl IntoIterator for Vec<T, A>       instIntoIteratorPinnedArray
    /// ```
    fn iterate_pinned(
        &mut self,
        imp: DefId,
        goal: ty::TraitRef<'tcx>,
        depth: usize,
        span: Span,
    ) -> Res<bool> {
        const CLASS: &str = "core.iter.traits.collect.IntoIterator";
        let tcx = self.cx.tcx;
        if self.pin_bound != Some(true)
            || !tcx.is_diagnostic_item(rustc_span::sym::IntoIterator, goal.def_id)
            || goal.self_ty().is_ref()
        {
            return Ok(false);
        }
        let plain = crate::assemble::instance_binder(self.cx, goal, span)?;
        let Some(c) = plain.strip_prefix(CLASS).map(str::trim) else {
            return Ok(false);
        };
        let Some(item) = crate::overlap::assoc_of(tcx, goal.def_id, "Item") else {
            return self
                .cx
                .err(span, format!("{CLASS} has no associated type Item"));
        };
        let item = ty::Ty::new_projection(tcx, ty::IsRigid::No, item, [goal.self_ty()]);
        let Ok(item) =
            tcx.try_normalize_erasing_regions(self.tenv, ty::Unnormalized::new_wip(item))
        else {
            return self
                .cx
                .err(span, format!("the item type of {goal} does not normalize"));
        };
        let t = self.cx.ty_in(item, span)?;
        let t = if t.contains(' ') && !t.starts_with('(') {
            format!("({t})")
        } else {
            t
        };
        let text = format!("{CLASS}.Pinned {c} {t}");
        let Some(found) = crate::overlap::named_at_class(self.cx, imp, &format!("{CLASS}.Pinned"))
        else {
            return Ok(false);
        };
        let (name, why, key) = found.or_else(|e| self.cx.err(span, e))?;
        self.bind_text(goal, name, why, depth, span)?;
        if let Some(b) = self.binds.last_mut() {
            b.text = Some(text);
        }
        crate::destructs::bind(self, goal.self_ty(), depth + 1, span)?;
        crate::destructs::bind(self, item, depth + 1, span)?;
        crate::stats::count(self.cx, key);
        Ok(true)
    }

    /// Asks the head of the next call to bind goal, rustc's impl imp of IntoIterator for &C
    /// (overlap::iterates_reference), to its model at the Lean type C:
    ///
    /// ```text
    ///  callee binder                    letI
    ///  [IntoIterator I]                 IntoIterator C := IntoIterator.ofRef
    ///  [IntoIterator.Pinned I T]        IntoIterator.Pinned C T := IntoIterator.Pinned.ofRef
    /// ```
    ///
    /// Both take the hand model of the impl, an instance of IntoIterator.Ref C, whose iterator
    /// borrows, and the instances of that iterator: its Iterator, and its destructor under the
    /// bound. Each is the instance of the impl rustc chose at the iterator type, bound outside.
    /// No other goal of the call may meet IntoIterator C (overlap.rs resolve).
    fn iterate_reference(
        &mut self,
        imp: DefId,
        goal: ty::TraitRef<'tcx>,
        depth: usize,
        span: Span,
    ) -> Res<()> {
        const CLASS: &str = "core.iter.traits.collect.IntoIterator";
        let tcx = self.cx.tcx;
        let ty::Ref(_, _, mutbl) = goal.self_ty().kind() else {
            return self.cx.err(span, format!("{goal} is not at a reference"));
        };
        let what = tcx.def_path_str(imp);
        if mutbl.is_mut() {
            return self.cx.err(span, format!("rustc chose {what}, whose iterator lends mutable references into {}, a type Lean writes as its referent: no model stands for that impl", goal.self_ty()));
        }
        let plain = crate::assemble::instance_binder(self.cx, goal, span)?;
        let Some(c) = plain.strip_prefix(CLASS).map(str::trim) else {
            return self.cx.err(
                span,
                format!("the goal {plain} is not of the class {CLASS}"),
            );
        };
        // The hand model of the impl for &C: the instance of IntoIterator.Ref C, by name.
        let model = format!("{CLASS}.Ref {c} _");
        let prefix = format!("{CLASS}.Ref ");
        let Some(ref_inst) = crate::destructs::hand_instance(self.cx, &model, &prefix) else {
            return self.cx.err(span, format!("rustc chose {what}, whose iterator borrows from a {c}: no hand model declares a named instance of {CLASS}.Ref {c}"));
        };
        let (text, inst) = match self.pin_bound {
            None => return self.cx.err(span, format!("rustc chose {what} for a bound of a definition of another crate, whose binders do not say whether it takes the bound as {CLASS}.Pinned: the impl for a reference cannot be bound there")),
            Some(false) => (plain.clone(), "core.iter.traits.collect.IntoIterator.ofRef"),
            Some(true) => {
                // The class of the bound with its item type, as the callee's binder has it.
                let Some(item) = crate::overlap::assoc_of(tcx, goal.def_id, "Item") else {
                    return self.cx.err(span, format!("{CLASS} has no associated type Item"));
                };
                let item = ty::Ty::new_projection(tcx, ty::IsRigid::No, item, [goal.self_ty()]);
                let Ok(item) = tcx.try_normalize_erasing_regions(self.tenv, ty::Unnormalized::new_wip(item)) else {
                    return self.cx.err(span, format!("the item type of {goal} does not normalize"));
                };
                let t = self.cx.ty_in(item, span)?;
                let wrap = t.contains(' ') && !t.starts_with('(');
                let t = if wrap { format!("({t})") } else { t };
                (format!("{CLASS}.Pinned {c} {t}"), "core.iter.traits.collect.IntoIterator.Pinned.ofRef")
            }
        };
        self.cx.external(
            inst,
            "helper: an impl of IntoIterator for a shared reference, whose iterator borrows".into(),
        );
        let (ref_name, ref_head) = ref_inst;
        self.binds.push(crate::overlap::Bind {
            goal,
            text: Some(ref_head),
            inst: crate::overlap::Bound::Text(ref_name),
            depth: depth + 1,
            span,
        });
        self.binds.push(crate::overlap::Bind {
            goal,
            text: Some(text),
            inst: crate::overlap::Bound::Text(inst.to_string()),
            depth,
            span,
        });
        // The iterator of the impl for &C, as rustc normalizes it: its Iterator, and its
        // destructor where the bound takes it (IntoIterator.Pinned.ofRef).
        let Some(into_iter) = crate::overlap::assoc_of(tcx, goal.def_id, "IntoIter") else {
            return self
                .cx
                .err(span, format!("{CLASS} has no associated type IntoIter"));
        };
        let iter = ty::Ty::new_projection(tcx, ty::IsRigid::No, into_iter, [goal.self_ty()]);
        let Ok(iter) =
            tcx.try_normalize_erasing_regions(self.tenv, ty::Unnormalized::new_wip(iter))
        else {
            return self.cx.err(
                span,
                format!("the iterator type of {goal} does not normalize"),
            );
        };
        let Some(iterator) = tcx.lang_items().iterator_trait() else {
            return self.cx.err(span, "the Iterator trait is missing");
        };
        let base = std::mem::replace(&mut self.depth_base, depth);
        let done = self.obligation(ty::TraitRef::new(tcx, iterator, [iter]), span);
        self.depth_base = base;
        done?;
        if self.pin_bound == Some(true) {
            crate::destructs::bind(self, iter, depth + 1, span)?;
        }
        Ok(())
    }

    /// Asks the head of the next call to bind goal to inst, at the given depth.
    pub fn bind_text(
        &mut self,
        goal: ty::TraitRef<'tcx>,
        inst: &str,
        what: &str,
        depth: usize,
        span: Span,
    ) -> Res<()> {
        let text = crate::assemble::instance_binder(
            self.cx,
            crate::overlap::revealed(self.cx, goal),
            span,
        )?;
        if inst.starts_with("core.") || inst.starts_with("Commonware.") {
            self.cx.external(inst, what.into());
        }
        self.binds.push(crate::overlap::Bind {
            goal,
            text: Some(text),
            inst: crate::overlap::Bound::Text(inst.to_string()),
            depth,
            span,
        });
        Ok(())
    }
}
