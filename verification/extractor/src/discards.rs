//! Values that a Std model drops (DESIGN.md section 5).
//!
//! A hand model of a function that drops a value it does not keep runs the destructor of
//! that value where Rust runs it, through the Lean class core.marker.Destruct. The model says
//! which destructors it runs, in its own binders, and nothing else does:
//!
//! ```text
//!  model binder                         asks for                 example
//!  [core.marker.Destruct T]             the destructor of T      Vec::clear, Option::unwrap_or
//!  [C .. I ..], C no Rust trait, whose  the destructor of I, or  Extend::extend [IntoItems I T]
//!  instances take [Destruct I] or       of I::A                  Iterator::filter [ItemDrop Self]
//!  [Destruct (Tr.A I)]
//! ```
//!
//! Lean's search picks the instance of such a class C at the call, and stubs.rs open_destructs
//! reads the destructors its instances take. A call asks its caller for each of these
//! destructors, as a drop of a value of that type does, so the call binds each by name and a
//! generic caller takes them as binders.
//!
//! The gate: a Lean function value has no destructor, so a model cannot run the destructor
//! of a closure it drops. A call that gives a hand model, by value, a closure whose captured
//! values have a destructor that can run code is a hard error. The model of a lock is a
//! handle to a cell and drops nothing (Std/Sync.lean). A drop that reaches a lock it owns,
//! whose value has a destructor that can run code, is a hard error. A lock behind an Arc that
//! is its content is not checked here: no drop of such an Arc is known to be the last,
//! whatever it holds (DESIGN.md section 5). An Arc that counts its references (arcs.rs) drops
//! its content at the last drop, so the walk goes on into the content.

use crate::{cx::Cx, ir::Res};
use rustc_hir::def_id::DefId;
use rustc_middle::ty::{self, GenericArgs, Ty};
use rustc_span::Span;

/// The Lean name that Std/Sync.lean declares when the drop of a lock drops its value.
const LOCK_DROPS: &str = "Commonware.Std.lockDropsValue";

/// The type arguments of a call whose destructors the model of the callee runs, read from the
/// model (the table above). A call may use the variant 'lend or 'mut of the model (emit_body.rs
/// plain_head), so the destructors of every variant that the models define are bound.
pub fn dropped<'tcx>(cx: &Cx<'_, 'tcx>, def: DefId, args: GenericArgs<'tcx>) -> Res<Vec<Ty<'tcx>>> {
    let tcx = cx.tcx;
    let path = crate::names::rust_path(&crate::names::path(tcx, def)?);
    if std::env::var_os("COMMONWARE_EXTRACT_DEBUG_DISCARDS").is_some() {
        eprintln!("discards: call {path}");
    }
    let name = cx.lean_name(def)?;
    if let Some(t) = cx.def_other_destructs.get(&name).and_then(|ts| ts.first()) {
        return Err(format!(
            "{path}: its hand model takes the destructor of {t} as a binder, which is no type parameter of the function, so no call can bind it by name"
        ));
    }
    let generics = tcx.generics_of(def);
    // The type argument of the call for a type parameter that a model binder names, as
    // param_ident writes it.
    let arg = |lean: &str| -> Res<Option<Ty<'tcx>>> {
        let found = (0..generics.count())
            .map(|i| generics.param_at(i, tcx))
            .find(|p| crate::types::param_ident(p.name.as_str(), p.index) == lean);
        let Some(param) = found else {
            return Err(format!(
                "{path}: its hand model runs the destructor of {lean}, which is no type parameter of the function"
            ));
        };
        Ok(args.get(param.index as usize).and_then(|a| a.as_type()))
    };
    let mut out = Vec::new();
    let models = variants(cx, &name);
    for p in models
        .iter()
        .flat_map(|m| cx.def_destructs.get(m))
        .flatten()
    {
        if let Some(t) = arg(p)? {
            if !out.contains(&t) {
                out.push(t);
            }
        }
    }
    for d in models
        .iter()
        .flat_map(|m| cx.def_open_destructs.get(m))
        .flatten()
    {
        let Some(t) = arg(&d.param)? else { continue };
        let t = match &d.assoc {
            None => t,
            Some((class, assoc)) => {
                // An associated type of the trait of the method, at the type it is called on.
                let tr = tcx.trait_of_assoc(def).filter(|tr| {
                    cx.lean_name(*tr).is_ok_and(|n| n == *class)
                        && tcx.generics_of(*tr).count() == 1
                });
                let Some(item) = tr.and_then(|tr| crate::overlap::assoc_of(tcx, tr, assoc)) else {
                    return Err(format!(
                        "{path}: its hand model runs the destructor of {class}.{assoc} {}, and {class} is not the trait of the method with Self its only parameter",
                        d.param
                    ));
                };
                Ty::new_projection(tcx, ty::IsRigid::No, item, [t])
            }
        };
        if !out.contains(&t) {
            out.push(t);
        }
    }
    Ok(out)
}

/// The hand models that a call of the function with Lean name name may use: the function and its
/// variants 'lend and 'mut, each where the models define it.
fn variants(cx: &Cx<'_, '_>, name: &str) -> Vec<String> {
    ["", "'lend", "'mut"]
        .iter()
        .map(|s| crate::names::suffixed(name, s))
        .filter(|m| cx.provided.contains(m))
        .collect()
}

/// True when the hand model takes the destructor of the type parameter lean: a binder
/// [core.marker.Destruct lean], a class of no Rust trait whose instances take it, or the class of
/// an IntoIterator bound, which takes the value into its into_iter and carries the destructor of
/// the iterator it makes (def_pins).
fn takes_destructor(cx: &Cx<'_, '_>, model: &str, lean: &str) -> bool {
    cx.def_destructs
        .get(model)
        .is_some_and(|ps| ps.iter().any(|p| p == lean))
        || cx
            .def_open_destructs
            .get(model)
            .is_some_and(|ds| ds.iter().any(|d| d.param == lean && d.assoc.is_none()))
        || cx
            .def_pins
            .get(model)
            .is_some_and(|ps| ps.iter().any(|p| p == lean))
}

/// The hand models of functions that own a value of a type parameter and take no destructor of
/// it today, which by_value_drops accepts: the Lean name of the function, the parameter as
/// param_ident writes it, and why. A provided method that a hand model defines as a function of
/// its own has its rows here too. The list shrinks: the change that gives a model the binder
/// deletes its row. A row is added only where a wider rule first reaches a call that an
/// extracted crate makes, of production or of the tests of this extractor. TRUSTED-RULES.md
/// prints it.
pub const OWNED_UNDROPPED: &[(&str, &str, &str)] = &[
    (
        "alloc.boxed.Box_Global.new",
        "T",
        "moves the value into the allocation, and a failed allocation aborts",
    ),
    (
        "alloc.collections.btree.map.BTreeMap.insert",
        "V",
        "a wrong model: Rust drops the key and the value when a comparison of keys (Ord of K) panics, and the model runs no drop there",
    ),
    (
        "alloc.collections.btree.map.entry.VacantEntry.insert",
        "V",
        "moves the value into the map at a place found before: it compares no key, and a failed allocation aborts",
    ),
    (
        "alloc.collections.vec_deque.VecDeque.push_back",
        "T",
        "a wrong model: Rust panics with a capacity overflow when the buffer would pass isize::MAX bytes and drops the value while it unwinds, and the model has neither the panic nor the drop",
    ),
    (
        "alloc.vec.Vec.push",
        "T",
        "a wrong model: Rust panics with a capacity overflow when the buffer would pass isize::MAX bytes and drops the value while it unwinds, and the model has neither the panic nor the drop",
    ),
    (
        "core.iter.traits.iterator.Iterator.chain",
        "Self",
        "a wrong model: other.into_iter() runs before Chain::new, and Rust drops the iterator when it panics, which the model cannot",
    ),
    (
        "core.iter.traits.iterator.Iterator.chain",
        "U",
        "moves the value into IntoIterator::into_iter, whose model owns it from there",
    ),
    (
        "core.iter.traits.iterator.Iterator.collect",
        "Self",
        "a wrong model: Rust's FromIterator pulls the items as it builds, so a panic while it builds drops the iterator with the items not yet pulled, and the model drains the iterator first and drops neither",
    ),
    (
        "core.iter.traits.iterator.Iterator.enumerate",
        "Self",
        "moves the iterator into the Enumerate it returns (Enumerate::new), and nothing between can panic",
    ),
    (
        "core.iter.traits.iterator.Iterator.filter",
        "Self",
        "moves the iterator into the Filter it returns (Filter::new), and nothing between can panic",
    ),
    (
        "core.iter.traits.iterator.Iterator.flat_map",
        "Self",
        "moves the iterator into the FlatMap it returns (FlatMap::new: Fuse::new of Map::new), and nothing between can panic",
    ),
    (
        "core.iter.traits.iterator.Iterator.map",
        "Self",
        "moves the iterator into the Map it returns (Map::new), and nothing between can panic",
    ),
    (
        "core.iter.traits.iterator.Iterator.rev",
        "Self",
        "moves the iterator into the Rev it returns (Rev::new), and nothing between can panic",
    ),
    (
        "core.iter.traits.iterator.Iterator.take",
        "Self",
        "moves the iterator into the Take it returns (Take::new), and nothing between can panic",
    ),
    (
        "core.mem.replace",
        "T",
        "moves the value into the place and returns the old one, and nothing between can panic",
    ),
    (
        "core.option.Option.expect",
        "T",
        "returns the value of Some, and None panics holding no value",
    ),
    (
        "core.option.Option.map",
        "T",
        "moves the value of Some into the closure",
    ),
    (
        "core.option.Option.map_or",
        "T",
        "moves the value of Some into the closure",
    ),
    (
        "core.option.Option.ok_or",
        "T",
        "moves the value of Some into Ok",
    ),
    (
        "core.option.Option.unwrap",
        "T",
        "returns the value of Some, and None panics holding no value",
    ),
    (
        "core.option.Option.unwrap_or_default",
        "T",
        "returns the value of Some, and None holds no value",
    ),
    (
        "core.option.Option.unwrap_or_else",
        "T",
        "returns the value of Some, and None holds no value",
    ),
    (
        "core.result.Result.map",
        "E",
        "moves the value of Err into the result",
    ),
    (
        "core.result.Result.map",
        "T",
        "moves the value of Ok into the closure",
    ),
    (
        "core.result.Result.map_err",
        "T",
        "moves the value of Ok into the result",
    ),
    (
        "core.result.Result.ok",
        "T",
        "moves the value of Ok into Some",
    ),
    (
        "core.result.Result.unwrap",
        "T",
        "returns the value of Ok, and Err panics holding no value of T",
    ),
    (
        "core.result.Result.unwrap_or_else",
        "E",
        "moves the value of Err into the closure",
    ),
    (
        "core.result.Result.unwrap_or_else",
        "T",
        "returns the value of Ok, and Err holds no value of T",
    ),
    (
        "core.task.poll.Poll.map",
        "T",
        "moves the value of Ready into the closure",
    ),
    (
        "lock_api.rwlock.RwLock.new",
        "T",
        "moves the value into the lock",
    ),
];

/// Hand models that call their callable exactly once on every path that returns or unwinds
/// out of them, so they never drop it uncalled: the callable's own body drops what it captured
/// where rustc elaborates. check_closures accepts any callable at them. TRUSTED-RULES.md prints
/// the list.
pub const CALLS_ONCE: &[(&str, &str)] = &[(
    "std.thread.\u{ab}local\u{bb}.LocalKey.\u{ab}with\u{bb}",
    "calls f once, on the value of the key (Std/ThreadLocal.lean): the initializer of a key of thread_local!'s const form is a constant, which cannot panic at run time, the extractor refuses every other key (tls.rs), and the AccessError panic needs a thread that exits (T2)",
)];

/// Refuses a call that gives a hand model of a function, by value, a value of one of the
/// function's type parameters whose drop runs code, when the model takes no destructor of that
/// parameter (the table at the top of this file). Rust drops a value the function owns on every
/// path that does not move it on, the unwind of a panic inside the function among them, so the
/// model needs that destructor even where it only moves the value. Lean cannot tell it from
/// the model: &T and T are one Lean type, and only the Rust signature says what the function
/// owns. A parameter that the function bounds by Fn, FnMut, FnOnce or Future is left to the
/// rules of callables (check_closures) and of futures (poll.rs): a Lean function or computation
/// has no destructor of its own. A provided method of a hand class that a hand model defines as
/// a function of its own (Iterator::fold) is such a model: no instance stands between.
///
/// ```text
///  Rust signature                    owns T       model binder          call at T = Loud
///  fn push(&mut self, value: T)      yes          [Destruct T]          accepted
///  fn len(&self) -> usize            no (&self)   none                  accepted
///  fn unwrap(self) -> T              yes (Self)   none                  refused
///  fn insert(&mut self, k: K, v: V)  K and V      [Destruct V] only     refused at K
///  fn fold(self, init: B, f: F)      Self and B   [Destruct Self] only  refused at B
///  fn keep<H: Has>(x: H::Inner)      H::Inner     none (no binder form) refused
/// ```
pub fn by_value_drops<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    def: DefId,
    args: GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    let tcx = cx.tcx;
    // A generated function, of this crate or of an imported extracted one, runs the drops
    // rustc elaborates.
    if !tcx.def_kind(def).is_fn_like() || !matches!(cx.class(def), Ok(crate::cx::Class::External)) {
        return Ok(());
    }
    // A method that is a field of its class runs the instance of the class at the type, whose
    // binders say what it drops. A provided method that a hand model defines as a function of its
    // own has no instance between: the binders of that function say it. Any other method is
    // uninterpreted: a defaulted field of a generated class, or an opaque declaration.
    if let Some(tr) = tcx.trait_of_assoc(def) {
        let field = crate::names::ident(tcx.item_name(def).as_str());
        let is_field = cx
            .hand_classes
            .get(&cx.lean_name(tr)?)
            .is_some_and(|fs| fs.iter().any(|(f, _)| *f == field));
        let written = variants(cx, &cx.lean_name(def)?)
            .iter()
            .any(|m| cx.written.contains_key(m));
        if is_field || !written {
            return Ok(());
        }
    }
    let name = cx.lean_name(def)?;
    let models = variants(cx, &name);
    if models.is_empty() || cx.imported_funs.contains(&name) {
        return Ok(());
    }
    let sig = tcx.fn_sig(def).skip_binder().skip_binder();
    let mut owned = std::collections::BTreeSet::new();
    let mut assoc = Vec::new();
    for input in sig.inputs() {
        owned_params(*input, &mut owned, &mut assoc, 0);
    }
    let lang = tcx.lang_items();
    let others = [
        lang.fn_once_trait(),
        lang.fn_mut_trait(),
        lang.fn_trait(),
        lang.future_trait(),
    ];
    let identity = ty::GenericArgs::identity_for_item(tcx, def);
    let callables: Vec<u32> = tcx
        .clauses_of(def)
        .instantiate(tcx, identity)
        .clauses
        .into_iter()
        .filter_map(|c| {
            let pred = c.skip_normalization().as_trait_clause()?;
            let ty::Param(p) = pred.skip_binder().self_ty().kind() else {
                return None;
            };
            others.contains(&Some(pred.def_id())).then_some(p.index)
        })
        .collect();
    let generics = tcx.generics_of(def);
    for &index in &owned {
        if callables.contains(&index) {
            continue;
        }
        let param = generics.param_at(index as usize, tcx);
        let lean = crate::types::param_ident(param.name.as_str(), param.index);
        let takes = models.iter().all(|m| takes_destructor(cx, m, &lean));
        let listed = OWNED_UNDROPPED
            .iter()
            .any(|(m, p, _)| *m == name && *p == lean);
        if takes || listed {
            continue;
        }
        let Some(t) = args.get(index as usize).and_then(|a| a.as_type()) else {
            continue;
        };
        if !crate::drops::runs_code(cx, tenv, t, 0)? {
            continue;
        }
        let path = tcx.def_path_str(def);
        return cx.err(span, format!("{path} owns a value of {}, here {t}, whose drop runs code, and its hand model {} takes no destructor of {lean}: where Rust drops that value (a path that does not move it on, or the unwind of a panic) the model cannot run it. The model needs [core.marker.Destruct {lean}]", param.name, models.join(" and ")));
    }
    // A value of an associated type of a type parameter: a model has no binder that names its
    // destructor, so the value must have a drop that runs no code at this call.
    for &a in &assoc {
        let t = ty::EarlyBinder::bind(tcx, a)
            .instantiate(tcx, args)
            .skip_normalization();
        let t = tcx
            .try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(t))
            .unwrap_or(t);
        if !crate::drops::runs_code(cx, tenv, t, 0)? {
            continue;
        }
        let path = tcx.def_path_str(def);
        return cx.err(span, format!("{path} owns a value of the associated type {a}, here {t}, whose drop runs code, and its hand model {name} cannot take the destructor of an associated type: where Rust drops that value (a path that does not move it on, or the unwind of a panic) the model cannot run it"));
    }
    built_drops(cx, tenv, def, args, span, &models, &owned, &callables)
}

/// The hand models of functions whose result holds values of a type parameter that they make by
/// code of their caller, and that take no destructor of it, which built_drops accepts: the Lean
/// name of the function, the parameter as param_ident writes it (P::A for an associated type A
/// of P), and why no value it made is left to drop when that code panics, or why the model is
/// wrong there and the trust page counts it. TRUSTED-RULES.md prints it.
pub const BUILT_UNDROPPED: &[(&str, &str, &str)] = &[
    (
        "core.bool.Bool.\u{ab}then\u{bb}",
        "T",
        "calls f once, when self is true, and returns its value at once",
    ),
    (
        "core.iter.traits.iterator.Iterator.chain",
        "U::IntoIter",
        "calls other.into_iter() once, then Chain::new, which runs no code",
    ),
    (
        "core.iter.traits.iterator.Iterator.collect",
        "B",
        "a wrong model: Rust's FromIterator pulls the items as it builds, so when next panics it drops the collection made so far and the iterator, and the model drains the iterator first and drops neither (the trust page, Iterator::collect into a Vec)",
    ),
    (
        "core.mem.take",
        "T",
        "calls T::default once, then moves the old value out, which runs no code",
    ),
    (
        "core.option.Option.map",
        "U",
        "calls f once, on the value of Some, and returns its value at once",
    ),
    (
        "core.option.Option.unwrap_or_default",
        "T",
        "returns the value of Some, or calls T::default once at None and returns its value at once",
    ),
    (
        "core.option.Option.unwrap_or_else",
        "T",
        "returns the value of Some, or calls f once at None and returns its value at once",
    ),
    (
        "core.result.Result.map",
        "U",
        "calls op once, on the value of Ok, and returns its value at once",
    ),
    (
        "core.result.Result.map_err",
        "F",
        "calls op once, on the value of Err, and returns its value at once",
    ),
    (
        "core.result.Result.unwrap_or_else",
        "T",
        "returns the value of Ok, or calls op once at Err and returns its value at once",
    ),
    (
        "core.task.poll.Poll.map",
        "U",
        "calls f once, on the value of Ready, and returns its value at once",
    ),
    (
        "futures_util.stream.stream.StreamExt.poll_next_unpin",
        "Self::Item",
        "polls the stream once and returns its item at once",
    ),
    (
        "std.thread.\u{ab}local\u{bb}.LocalKey.\u{ab}with\u{bb}",
        "R",
        "calls f once and returns its value at once (try_with, then expect of an Ok)",
    ),
];

/// Refuses a call of a hand model of a function whose result holds values of a type parameter
/// that the function makes by code of its caller, which can panic while the function holds
/// values it made and has not returned yet, where the drop of the type runs code and the model
/// takes no destructor of it. Rust drops those values while the panic unwinds:
///
/// ```text
///  Rust signature                              result holds   code of the caller   binder
///  fn to_vec(&self) -> Vec<T> where T: Clone   T              T::clone             [Destruct T]
///  fn from_fn<T, F>(f: F) -> [T; N]            T              F: FnMut             [Destruct T]
///    where F: FnMut(usize) -> T
///  fn unwrap(self) -> T                        T, an input    none                 by_value_drops
///  fn len(&self) -> usize                      nothing        none                 none
/// ```
///
/// Only the signature is read. A bound of a type parameter whose trait or a supertrait has a
/// method, on the function, its impl or its trait (Fn, FnMut, FnOnce, Clone, Iterator,
/// Default, Ord, ..), says that the function can run code of its caller. An allocator is none:
/// the extractor refuses every allocator but the global one, whose models run no code
/// (Cx::custom_allocator). A type parameter that an input owns, where the model takes its
/// destructor, is left to the rule of inputs above, and a callable to the rules of callables. A
/// model that holds no value it made where that code can panic, such as one that makes one
/// value by the last code of its caller that it runs, is listed in BUILT_UNDROPPED with why.
#[allow(clippy::too_many_arguments)]
fn built_drops<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    def: DefId,
    args: GenericArgs<'tcx>,
    span: Span,
    models: &[String],
    inputs: &std::collections::BTreeSet<u32>,
    callables: &[u32],
) -> Res<()> {
    let tcx = cx.tcx;
    let name = cx.lean_name(def)?;
    let sig = tcx.fn_sig(def).skip_binder().skip_binder();
    let mut built = std::collections::BTreeSet::new();
    let mut assoc = Vec::new();
    owned_params(sig.output(), &mut built, &mut assoc, 0);
    // A type parameter that an input owns and whose destructor the model takes is the rule of
    // inputs above. One that OWNED_UNDROPPED excuses there is checked here too: its row says
    // why the input needs no drop, not why a value the function makes needs none.
    let generics = tcx.generics_of(def);
    let lean_of = |index: u32| {
        let param = generics.param_at(index as usize, tcx);
        crate::types::param_ident(param.name.as_str(), param.index)
    };
    let excused = |index: u32| {
        callables.contains(&index)
            || (inputs.contains(&index)
                && models
                    .iter()
                    .all(|m| takes_destructor(cx, m, &lean_of(index))))
    };
    if built.iter().all(|&i| excused(i)) && assoc.is_empty() {
        return Ok(());
    }
    let (made, made_assoc) = made_by_caller(cx, def);
    let path = tcx.def_path_str(def);
    for index in built {
        if excused(index) {
            continue;
        }
        let Some(code) = made.get(&index) else {
            continue;
        };
        let param = generics.param_at(index as usize, tcx);
        let lean = lean_of(index);
        let takes = models.iter().all(|m| takes_destructor(cx, m, &lean));
        let listed = BUILT_UNDROPPED
            .iter()
            .any(|(m, p, _)| *m == name && *p == lean);
        if takes || listed {
            continue;
        }
        let Some(t) = args.get(index as usize).and_then(|a| a.as_type()) else {
            continue;
        };
        if !crate::drops::runs_code(cx, tenv, t, 0)? {
            continue;
        }
        return cx.err(span, format!("{path} returns values of {}, here {t}, whose drop runs code, and makes them by code of its caller ({code}), which can panic while it holds some of them: Rust drops those while the panic unwinds, and its hand model {} takes no destructor of {lean}. The model needs [core.marker.Destruct {lean}]", param.name, models.join(" and ")));
    }
    // A value of an associated type of a type parameter: the model takes its destructor through
    // a class of no Rust trait whose instances take it (open_destructs), or the value must have a
    // drop that runs no code at this call.
    for a in assoc {
        let ty::Alias(_, alias) = a.kind() else {
            continue;
        };
        let ty::AliasTyKind::Projection { def_id } = alias.kind else {
            continue;
        };
        let Some(code) = alias
            .args
            .types()
            .next()
            .and_then(|s| made_assoc.iter().find(|(d, t, _)| *d == def_id && *t == s))
            .map(|(_, _, c)| c.clone())
        else {
            continue;
        };
        let item = tcx.item_name(def_id);
        let owner = alias.args.types().next().and_then(|s| match s.kind() {
            ty::Param(p) => Some(crate::types::param_ident(p.name.as_str(), p.index)),
            _ => None,
        });
        let takes = owner.as_ref().is_some_and(|o| {
            models.iter().all(|m| {
                cx.def_open_destructs.get(m).is_some_and(|ds| {
                    ds.iter().any(|d| {
                        d.param == *o && d.assoc.as_ref().is_some_and(|(_, n)| n == item.as_str())
                    })
                })
            })
        });
        let key = owner.as_ref().map(|o| format!("{o}::{item}"));
        let listed = BUILT_UNDROPPED
            .iter()
            .any(|(m, p, _)| *m == name && key.as_deref() == Some(*p));
        if takes || listed {
            continue;
        }
        let t = ty::EarlyBinder::bind(tcx, a)
            .instantiate(tcx, args)
            .skip_normalization();
        let t = tcx
            .try_normalize_erasing_regions(tenv, ty::Unnormalized::new_wip(t))
            .unwrap_or(t);
        if !crate::drops::runs_code(cx, tenv, t, 0)? {
            continue;
        }
        return cx.err(span, format!("{path} returns values of the associated type {a}, here {t}, whose drop runs code, and makes them by code of its caller ({code}), which can panic while it holds some of them: Rust drops those while the panic unwinds, and its hand model {} takes no destructor of {a}", models.join(" and ")));
    }
    Ok(())
}

/// The values that code of the caller makes for the function def, read from its bounds and those
/// of its impl or trait: a type that a method of a bound returns as Self, as a parameter of its
/// trait or as one of its associated types, at the top or inside an Option, a Result, a Poll or
/// a tuple, and the type that an equality bound gives such an associated type.
///
/// ```text
///  bound                      method                      makes
///  T: Clone                   clone(&self) -> Self        T
///  B: FromIterator<A>         from_iter(..) -> Self       B
///  I: Iterator<Item = T>      next(&mut self) -> Option<Self::Item>   I::Item, so T
///  F: FnMut(usize) -> T       call_mut(..) -> Self::Output            F::Output, so T
///  K: Ord                     max(self, other) -> Self    nothing: it passes self or other on
///  I: Iterator                fuse(self) -> Fuse<Self>    nothing: an adapter of std
/// ```
///
/// The type parameters made, each with the bound that makes it, and the associated types made, as
/// their item and self type. An allocator makes nothing: every allocator but the global one is
/// refused (Cx::custom_allocator).
#[allow(clippy::type_complexity)]
fn made_by_caller<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
) -> (
    std::collections::BTreeMap<u32, String>,
    Vec<(DefId, Ty<'tcx>, String)>,
) {
    use rustc_middle::ty::{CallerBoundsIterator as _, TypeVisitableExt as _};
    let tcx = cx.tcx;
    let mut made = std::collections::BTreeMap::new();
    let mut assoc: Vec<(DefId, Ty<'tcx>, String)> = Vec::new();
    let env = tcx.param_env(def);
    let mut add = |ty: Ty<'tcx>, code: &str, assoc: &mut Vec<(DefId, Ty<'tcx>, String)>| {
        let mut ps = std::collections::BTreeSet::new();
        let mut xs = Vec::new();
        owned_params(ty, &mut ps, &mut xs, 0);
        for p in ps {
            made.entry(p).or_insert_with(|| code.to_string());
        }
        for x in xs {
            if let ty::Alias(_, a) = x.kind() {
                if let (ty::AliasTyKind::Projection { def_id }, Some(s)) =
                    (a.kind, a.args.types().next())
                {
                    assoc.push((def_id, s, code.to_string()));
                }
            }
        }
    };
    for c in env.caller_bounds().trait_clauses(tcx).iter() {
        let c = c.skip_binder();
        if !c.self_ty().has_param() || tcx.item_name(c.def_id()).as_str() == "Allocator" {
            continue;
        }
        let code = format!("{}: {}", c.self_ty(), tcx.def_path_str(c.def_id()));
        for t in std::iter::once(c.trait_ref).chain(cx.supertraits(c.trait_ref)) {
            let count = tcx.generics_of(t.def_id).count() as u32;
            for m in tcx.associated_items(t.def_id).in_definition_order() {
                if !matches!(m.kind, ty::AssocKind::Fn { .. }) {
                    continue;
                }
                let sig = tcx.fn_sig(m.def_id).skip_binder().skip_binder();
                // A method that takes Self by value and returns Self passes a value on
                // (Ord::max, Ord::clamp): it makes none.
                let passes = sig
                    .inputs()
                    .iter()
                    .any(|i| matches!(i.kind(), ty::Param(p) if p.index == 0));
                let mut leaves = Vec::new();
                made_leaves(tcx, sig.output(), &mut leaves, 0);
                for leaf in leaves {
                    match leaf.kind() {
                        ty::Param(p) if p.index == 0 && passes => {}
                        ty::Param(p) if p.index < count => {
                            if let Some(x) = t.args.get(p.index as usize).and_then(|a| a.as_type())
                            {
                                add(x, &code, &mut assoc);
                            }
                        }
                        ty::Alias(_, a) => {
                            let self_is_param0 =
                                a.args.types().next().is_some_and(
                                    |s| matches!(s.kind(), ty::Param(p) if p.index == 0),
                                );
                            if let (ty::AliasTyKind::Projection { def_id }, true) =
                                (a.kind, self_is_param0)
                            {
                                assoc.push((def_id, t.self_ty(), code.clone()));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    // An equality bound gives a made associated type its type: <F as FnOnce<A>>::Output == T.
    for c in env.caller_bounds().non_trait_clauses().iter() {
        let Some(p) = c.as_projection_clause() else {
            continue;
        };
        let p = p.skip_binder();
        let ty::AliasTermKind::ProjectionTy { def_id: item } = p.projection_term.kind else {
            continue;
        };
        let Some(s) = p.projection_term.args.types().next() else {
            continue;
        };
        let Some(code) = assoc
            .iter()
            .find(|(d, t, _)| *d == item && *t == s)
            .map(|x| x.2.clone())
        else {
            continue;
        };
        if let Some(x) = p.term.as_type() {
            add(x, &code, &mut assoc);
        }
    }
    (made, assoc)
}

/// The types that a value of type ty is, at the top or inside an Option, a Result, a Poll or a
/// tuple: a type parameter or an associated type each. Any other type is no value a method of a
/// bound makes for its caller (an adapter such as Fuse<Self> is code of std).
fn made_leaves<'tcx>(tcx: ty::TyCtxt<'tcx>, ty: Ty<'tcx>, out: &mut Vec<Ty<'tcx>>, depth: usize) {
    if depth > 8 {
        return;
    }
    match ty.kind() {
        ty::Param(_)
        | ty::Alias(
            _,
            ty::AliasTy {
                kind: ty::AliasTyKind::Projection { .. },
                ..
            },
        ) => out.push(ty),
        ty::Tuple(parts) => parts
            .iter()
            .for_each(|t| made_leaves(tcx, t, out, depth + 1)),
        ty::Adt(adt, args)
            if tcx.is_diagnostic_item(rustc_span::sym::Option, adt.did())
                || tcx.is_diagnostic_item(rustc_span::sym::Result, adt.did())
                || tcx.lang_items().poll() == Some(adt.did()) =>
        {
            args.types()
                .for_each(|t| made_leaves(tcx, t, out, depth + 1))
        }
        _ => {}
    }
}

/// The type parameters that a value of type ty owns, and the associated types of them it owns
/// (assoc): the type itself, or held inside a tuple, an array or the type arguments of a data
/// type. A reference, a raw or function pointer, a trait object, a closure and PhantomData own
/// none.
fn owned_params<'tcx>(
    ty: Ty<'tcx>,
    out: &mut std::collections::BTreeSet<u32>,
    assoc: &mut Vec<Ty<'tcx>>,
    depth: usize,
) {
    if depth > 16 {
        return;
    }
    match ty.kind() {
        ty::Param(p) => {
            out.insert(p.index);
        }
        ty::Alias(
            _,
            ty::AliasTy {
                kind: ty::AliasTyKind::Projection { .. },
                ..
            },
        ) => {
            if !assoc.contains(&ty) {
                assoc.push(ty);
            }
        }
        ty::Tuple(parts) => parts
            .iter()
            .for_each(|t| owned_params(t, out, assoc, depth + 1)),
        ty::Array(t, _) | ty::Slice(t) => owned_params(*t, out, assoc, depth + 1),
        ty::Adt(adt, args) if !adt.is_phantom_data() => args
            .types()
            .for_each(|t| owned_params(t, out, assoc, depth + 1)),
        _ => {}
    }
}

/// Rejects a call that gives a hand model, by value, a callable whose drop can run code. The
/// model is a Lean function of a Lean function, which has no destructor to run, so it skips
/// the drop of a callable it does not call (Option::map at None, Iterator::map of an empty
/// iterator).
///
/// ```text
///  callable given                          its drop runs code when       here
///  a closure, an impl Trait type hiding    a captured value's drop does  refused then
///  one, a Box of one
///  a closure inside a value given          the same                      refused then
///  a type parameter of a free function or  always, unless a Copy bound   moves to every caller
///  an inherent method, the body's own      says it has no destructor     of the function
///  a closure whose only captures with a    a captured parameter's drop   moves to every caller
///  drop are such type parameters           does                          of the function
///  another type parameter, an associated   always, unless a Copy bound   refused unless Copy
///  type, a trait object                    says it has no destructor
///  a function item or pointer, a           never                         accepted
///  reference to a callable
/// ```
///
/// A callable that the caller chooses is checked where it is chosen: a generic definition is
/// translated once, and a caller could give it a closure that owns a value whose drop runs code.
/// The rule runs at every call and at every function item used as a value (exact.rs call_rules),
/// so a helper, a trait method that forwards or a function item cannot hide one. A call of a
/// generated body runs the drops that rustc elaborates there, and the needs of the body
/// (callable_needs): each type parameter it hands to such a model must be a callable whose drop
/// runs no code, at every call. body is the definition whose body makes the call.
///
/// ```text
///  fn insert<F: FnOnce() -> V>(.., make: F) { value.unwrap_or_else(make) }   F is a need
///  cache.insert(.., || IoBufMut::zeroed(n))       accepted: the closure owns nothing to drop
///  cache.insert(.., move || { let _b = &bomb; v }) refused: it owns a Bomb
/// ```
pub fn check_closures<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    body: DefId,
    def: DefId,
    args: GenericArgs<'tcx>,
    span: Span,
) -> Res<()> {
    let tcx = cx.tcx;
    if !tcx.def_kind(def).is_fn_like() {
        return Ok(());
    }
    // The body that runs: a trait method resolves to the impl rustc chose where it can.
    let (item, iargs) = match ty::Instance::try_resolve(tcx, tenv, def, args) {
        Ok(Some(found)) if matches!(found.def, ty::InstanceKind::Item(_)) => {
            (found.def_id(), found.args)
        }
        _ => (def, args),
    };
    if item.is_local() && matches!(cx.class(item), Ok(crate::cx::Class::Extract)) {
        for p in callable_needs(cx, item) {
            let callable = crate::exact::revealed(cx, tenv, iargs.type_at(p as usize));
            if !crate::drops::runs_code(cx, tenv, callable, 0)?
                || passed_to_callers(cx, body, callable)
            {
                continue;
            }
            // A parameter the signature holds (held_callables) is a plain function there.
            if held_callables(cx, item).contains(&p) {
                return cx.err(span, format!("{callable}, a callable that may own a value whose drop runs code, is given to {}, which takes it as a plain function without its destructor (inside another value, behind a mutable reference, in its result or in the bound of another parameter)", tcx.def_path_str(def)));
            }
            return cx.err(span, format!("{callable}, a callable that may own a value whose drop runs code, is given to {}, which hands it to a model that cannot run its destructor when it drops it, or where a generic function takes it as a plain function", tcx.def_path_str(def)));
        }
        return Ok(());
    }
    // A call of a callable runs it: Lean applies the function, and the body drops what it
    // captured as rustc elaborates there.
    if is_fn_call(cx, def) {
        return Ok(());
    }
    // A model that calls its callable once on every path never drops it uncalled.
    if cx
        .lean_name(def)
        .is_ok_and(|n| CALLS_ONCE.iter().any(|(m, _)| *m == n))
    {
        return Ok(());
    }
    let fn_traits = [
        tcx.lang_items().fn_once_trait(),
        tcx.lang_items().fn_mut_trait(),
        tcx.lang_items().fn_trait(),
    ];
    let refuse = |what: String| {
        cx.err(
            span,
            format!(
                "{what} is given to {}, whose model cannot run its destructor when it drops it",
                tcx.def_path_str(def)
            ),
        )
    };
    let sig = tcx
        .fn_sig(def)
        .instantiate(tcx, args)
        .skip_normalization()
        .skip_binder();
    for input in sig.inputs() {
        if input.is_ref() {
            continue;
        }
        for part in input.walk().filter_map(|a| a.as_type()) {
            if matches!(part.kind(), ty::Closure(..) | ty::CoroutineClosure(..))
                && crate::drops::runs_code(cx, tenv, part, 0)?
            {
                if captures_passed(cx, tenv, body, part)? {
                    continue;
                }
                return refuse(
                    "a closure that captures a value whose destructor can run code".to_string(),
                );
            }
        }
    }
    // The callables the callee's Fn bounds take, at the types this call gives them.
    for clause in tcx.clauses_of(def).instantiate(tcx, args).clauses {
        let Some(pred) = clause.skip_normalization().as_trait_clause() else {
            continue;
        };
        if !fn_traits.contains(&Some(pred.def_id())) {
            continue;
        }
        let callable = pred.skip_binder().self_ty();
        if !crate::drops::runs_code(cx, tenv, crate::exact::revealed(cx, tenv, callable), 0)? {
            continue;
        }
        let shown = crate::exact::revealed(cx, tenv, callable);
        if passed_to_callers(cx, body, shown) || captures_passed(cx, tenv, body, shown)? {
            continue;
        }
        if crate::exact::open_type(cx, tenv, callable) {
            return refuse(format!(
                "{callable}, a callable that the caller of this body chooses and that no Copy bound keeps from owning a value whose drop runs code,"
            ));
        }
        return refuse(format!(
            "{callable}, a callable that owns a value whose drop runs code,"
        ));
    }
    Ok(())
}

/// True for a call of a method of FnOnce, FnMut or Fn: it runs the callable.
fn is_fn_call(cx: &Cx<'_, '_>, def: DefId) -> bool {
    let tcx = cx.tcx;
    let fn_traits = [
        tcx.lang_items().fn_once_trait(),
        tcx.lang_items().fn_mut_trait(),
        tcx.lang_items().fn_trait(),
    ];
    tcx.trait_of_assoc(def)
        .is_some_and(|tr| fn_traits.contains(&Some(tr)))
}

/// True when callable is a type parameter of the generated free function or inherent method
/// whose body (or a closure or async block in it) makes the call. Every call of such a
/// function names it, so the rule is checked at each call instead (callable_needs). A trait
/// method can be called through a bound that rustc does not resolve, so its parameters stay
/// refused.
fn passed_to_callers<'tcx>(cx: &Cx<'_, 'tcx>, body: DefId, callable: Ty<'tcx>) -> bool {
    let tcx = cx.tcx;
    if !matches!(callable.kind(), ty::Param(_)) {
        return false;
    }
    let root = tcx.typeck_root_def_id(body);
    let in_trait = tcx.trait_of_assoc(root).is_some()
        || tcx
            .impl_of_assoc(root)
            .is_some_and(|i| tcx.impl_opt_trait_ref(i).is_some());
    root.is_local() && !in_trait && matches!(cx.class(root), Ok(crate::cx::Class::Extract))
}

/// True when ty is a closure whose captures with a drop that runs code are all callable type
/// parameters that passed_to_callers moves to the callers of body. Its drop runs code only
/// through them, needs_of_body makes each a need of the function, so every caller is checked,
/// and the closure is then a plain function (fnstate.rs closure_owns_drop).
///
/// ```text
///  fn insert_as<E: FnOnce(&K) -> R>(.., evicted: E) { victim.map(|_| evicted(&key)) }
///  the closure owns evicted: E is a need     cache.insert_as(.., |_| ())   accepted
/// ```
fn captures_passed<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    body: DefId,
    ty: Ty<'tcx>,
) -> Res<bool> {
    let ty::Closure(_, args) = ty.kind() else {
        return Ok(false);
    };
    for up in args.as_closure().upvar_tys() {
        let shown = crate::exact::revealed(cx, tenv, up);
        let callable = matches!(shown.kind(), ty::Param(p) if callable_param(cx, cx.tcx.typeck_root_def_id(body), p.index));
        if crate::drops::runs_code(cx, tenv, up, 0)?
            && !(callable && passed_to_callers(cx, body, shown))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// True when the type parameter of index p of the function def has an FnOnce, FnMut or Fn
/// bound there.
pub fn callable_param(cx: &Cx<'_, '_>, def: DefId, p: u32) -> bool {
    let tcx = cx.tcx;
    let fn_traits = [
        tcx.lang_items().fn_once_trait(),
        tcx.lang_items().fn_mut_trait(),
        tcx.lang_items().fn_trait(),
    ];
    tcx.clauses_of(def).instantiate_identity(tcx).clauses.iter().any(|clause| {
        clause.skip_normalization().as_trait_clause().is_some_and(|pred| {
            fn_traits.contains(&Some(pred.def_id())) && matches!(pred.skip_binder().self_ty().kind(), ty::Param(q) if q.index == p)
        })
    })
}

thread_local! {
    static NEEDS: std::cell::RefCell<std::collections::HashMap<DefId, std::collections::BTreeSet<u32>>> = Default::default();
}

/// The type parameters of the generated function def that its body hands, by an Fn bound, to a
/// callee that is not a generated body of this crate (a hand model, or a function of another
/// crate, whose call there checks them), directly, through a generated function of this crate
/// it calls, or in a closure or async block of its body. A caller of def must give each a
/// callable whose drop runs no code (check_closures). Without built MIR to read, every type
/// parameter with an Fn bound is one.
fn callable_needs(cx: &Cx<'_, '_>, def: DefId) -> std::collections::BTreeSet<u32> {
    let tcx = cx.tcx;
    // The places of its signature where no callable without state can be handed are needs of
    // every function (held_callables).
    let held = held_callables(cx, def);
    // A trait method refuses its own callable parameters where it hands them to a model
    // (passed_to_callers), so it has no other to pass on.
    if tcx.trait_of_assoc(def).is_some()
        || tcx
            .impl_of_assoc(def)
            .is_some_and(|i| tcx.impl_opt_trait_ref(i).is_some())
    {
        return held;
    }
    if let Some(found) = NEEDS.with(|m| m.borrow().get(&def).cloned()) {
        return found;
    }
    // A recursive call meets the entry in progress: it adds nothing the walk does not find.
    NEEDS.with(|m| m.borrow_mut().insert(def, held.clone()));
    let mut out = held;
    let mut bodies = vec![def];
    let mut seen = Vec::new();
    while let Some(b) = bodies.pop() {
        if seen.contains(&b) {
            continue;
        }
        seen.push(b);
        if !needs_of_body(cx, def, b, &mut out, &mut bodies) {
            // Every type parameter with an Fn bound.
            let fn_traits = [
                tcx.lang_items().fn_once_trait(),
                tcx.lang_items().fn_mut_trait(),
                tcx.lang_items().fn_trait(),
            ];
            for clause in tcx.clauses_of(def).instantiate_identity(tcx).clauses {
                let Some(pred) = clause.skip_normalization().as_trait_clause() else {
                    continue;
                };
                if let ty::Param(p) = pred.skip_binder().self_ty().kind() {
                    if fn_traits.contains(&Some(pred.def_id())) {
                        out.insert(p.index);
                    }
                }
            }
        }
    }
    NEEDS.with(|m| m.borrow_mut().insert(def, out.clone()));
    out
}

/// The needs that the body b (def's own, or a closure or async block in it) adds to out, and the
/// closures and async blocks it builds, pushed to bodies. False without built MIR to read.
///
/// Every function item of the body counts, wherever it stands: the callee of a call, or a value
/// in an argument, an assignment or an aggregate, which some later call runs. A type parameter
/// that reaches a callable bound of such an item is a need.
///
/// ```text
///  fn outer<F: FnOnce(u32) -> bool>(o: Option<u32>, f: F) -> bool {
///      apply(Option::is_some_and, o, f)    is_some_and::<u32, F> is a value: F is a need of outer
///  }
/// ```
fn needs_of_body<'tcx>(
    cx: &Cx<'_, 'tcx>,
    def: DefId,
    b: DefId,
    out: &mut std::collections::BTreeSet<u32>,
    bodies: &mut Vec<DefId>,
) -> bool {
    use rustc_middle::mir::{
        AggregateKind, ConstOperand, Location, Rvalue, StatementKind, visit::Visitor,
    };
    /// The function items of a body, each at its arguments.
    struct Items<'tcx>(Vec<(DefId, GenericArgs<'tcx>)>);
    impl<'tcx> Visitor<'tcx> for Items<'tcx> {
        fn visit_const_operand(&mut self, c: &ConstOperand<'tcx>, _: Location) {
            if let ty::FnDef(callee, args) = *c.ty().kind() {
                self.0.push((callee, args.skip_binder()));
            }
        }
    }
    let tcx = cx.tcx;
    let Some(local) = b.as_local() else {
        return false;
    };
    if tcx.hir_maybe_body_owned_by(local).is_none() {
        return false;
    }
    let steal = tcx.mir_built(local);
    if steal.is_stolen() {
        return false;
    }
    let mir = steal.borrow().clone();
    let tenv = ty::TypingEnv::non_body_analysis(tcx, tcx.typeck_root_def_id(def));
    let param = |t: Ty<'tcx>| match t.kind() {
        ty::Param(p) => Some(p.index),
        _ => None,
    };
    for bb in mir.basic_blocks.iter() {
        for s in &bb.statements {
            if let StatementKind::Assign(assign) = &s.kind {
                if let Rvalue::Aggregate(kind, _) = &assign.1 {
                    if let AggregateKind::Closure(c, _)
                    | AggregateKind::Coroutine(c, _)
                    | AggregateKind::CoroutineClosure(c, _) = **kind
                    {
                        bodies.push(c);
                    }
                }
            }
        }
    }
    let mut items = Items(Vec::new());
    items.visit_body(&mir);
    for (callee, args) in items.0 {
        if is_fn_call(cx, callee) {
            continue;
        }
        let (item, iargs) = match ty::Instance::try_resolve(tcx, tenv, callee, args) {
            Ok(Some(found)) if matches!(found.def, ty::InstanceKind::Item(_)) => {
                (found.def_id(), found.args)
            }
            _ => (callee, args),
        };
        if item.is_local() && matches!(cx.class(item), Ok(crate::cx::Class::Extract)) {
            out.extend(
                callable_needs(cx, item)
                    .into_iter()
                    .filter_map(|p| param(iargs.type_at(p as usize))),
            );
            continue;
        }
        let fn_traits = [
            tcx.lang_items().fn_once_trait(),
            tcx.lang_items().fn_mut_trait(),
            tcx.lang_items().fn_trait(),
        ];
        // A model that takes a callable without state runs its drop (stubs.rs def_callables):
        // the callable it takes there is no need.
        let taken = taken_callables(cx, callee);
        for clause in tcx.clauses_of(callee).instantiate_identity(tcx).clauses {
            let Some(pred) = clause.skip_normalization().as_trait_clause() else {
                continue;
            };
            if !fn_traits.contains(&Some(pred.def_id())) {
                continue;
            }
            let own = pred.skip_binder().self_ty();
            if matches!(own.kind(), ty::Param(q) if taken.contains(&q.index)) {
                continue;
            }
            let given = ty::EarlyBinder::bind(tcx, own)
                .instantiate(tcx, args)
                .skip_normalization();
            out.extend(param(given));
            // A closure given there carries the callable parameters it captures (captures_passed).
            if let ty::Closure(_, cargs) = given.kind() {
                out.extend(
                    cargs
                        .as_closure()
                        .upvar_tys()
                        .iter()
                        .filter_map(param)
                        .filter(|p| callable_param(cx, def, *p)),
                );
            }
        }
    }
    true
}

/// The type parameters of the hand model def whose callables it takes as callables without
/// state (stubs.rs def_callables), by the parameters of the Rust function they stand at.
fn taken_callables(cx: &Cx<'_, '_>, def: DefId) -> Vec<u32> {
    let Ok(name) = cx.lean_name(def) else {
        return Vec::new();
    };
    let Some(at) = cx.def_callables.get(&name) else {
        return Vec::new();
    };
    let inputs = cx.tcx.fn_sig(def).skip_binder().skip_binder().inputs();
    at.iter()
        .filter_map(|i| inputs.get(*i))
        .filter_map(|t| match t.kind() {
            ty::Param(q) => Some(q.index),
            _ => None,
        })
        .collect()
}

thread_local! {
    static HELD: std::cell::RefCell<std::collections::HashMap<DefId, std::collections::BTreeSet<u32>>> = Default::default();
}

/// The callable type parameters of def (a function, or the impl of a method) that its
/// signature holds where a caller cannot hand a callable without state (fnstate.rs handed):
/// anywhere but a whole argument taken by value or behind shared references.
///
/// ```text
///  where the parameter G stands              what crosses the call        its Lean type
///  g: G, g: &G                               the value, handed there      Callable F or F
///  h: Hold<G>, o: Option<G>, g: &mut G,      the value as it is, both     F, and a caller gives
///  -> G, -> impl Fn(G), H: Fn(G) -> R,       ways, inside another value   a callable whose drop
///  impl Tr for Hold<G>                                                    runs no code
/// ```
///
/// One Lean value cannot be both a function and a callable without state, and a value inside
/// another one cannot be changed at the call. Each such parameter is a need (callable_needs):
/// every caller gives a callable whose drop runs no code, so the plain function is exact.
fn held_callables(cx: &Cx<'_, '_>, def: DefId) -> std::collections::BTreeSet<u32> {
    use rustc_hir::def::DefKind;
    if let Some(found) = HELD.with(|m| m.borrow().get(&def).cloned()) {
        return found;
    }
    let tcx = cx.tcx;
    let mut out = std::collections::BTreeSet::new();
    // A closure or an async block has the generics of its function, whose signature decides.
    let fn_like = matches!(tcx.def_kind(def), DefKind::Fn | DefKind::AssocFn);
    if fn_like || matches!(tcx.def_kind(def), DefKind::Impl { .. }) {
        let callables: Vec<u32> = cx
            .shaped_params(def)
            .into_iter()
            .filter(|(_, future)| !future)
            .map(|(i, _)| i)
            .collect();
        if !callables.is_empty() {
            let imp = if fn_like {
                tcx.impl_of_assoc(def)
            } else {
                Some(def)
            };
            if fn_like {
                let sig = tcx
                    .fn_sig(def)
                    .instantiate_identity()
                    .skip_normalization()
                    .skip_binder();
                for input in sig.inputs() {
                    let mut t = *input;
                    while let ty::Ref(_, inner, m) = t.kind() {
                        if m.is_mut() {
                            break;
                        }
                        t = *inner;
                    }
                    if matches!(t.kind(), ty::Param(p) if callables.contains(&p.index)) {
                        continue;
                    }
                    held_in(cx, t, &callables, &mut out, 0);
                }
                held_in(cx, sig.output(), &callables, &mut out, 0);
                use ty::CallerBoundsIterator as _;
                let env = tcx.param_env(def);
                for t in env.caller_bounds().trait_clauses(tcx).iter() {
                    for a in t.skip_binder().trait_ref.args.types().skip(1) {
                        held_in(cx, a, &callables, &mut out, 0);
                    }
                }
                for clause in env.caller_bounds().non_trait_clauses().iter() {
                    bound_holds(cx, clause, &callables, &mut out, 0);
                }
            }
            // The instance of an impl stands for every value of its self type, so a method
            // and its impl give the parameter one Lean type.
            if let Some(imp) = imp {
                held_in(
                    cx,
                    tcx.type_of(imp).instantiate_identity().skip_normalization(),
                    &callables,
                    &mut out,
                    0,
                );
                if let Some(tr) = tcx.impl_opt_trait_ref(imp) {
                    for a in tr
                        .instantiate_identity()
                        .skip_normalization()
                        .args
                        .types()
                        .skip(1)
                    {
                        held_in(cx, a, &callables, &mut out, 0);
                    }
                }
            }
        }
    }
    HELD.with(|m| m.borrow_mut().insert(def, out.clone()));
    out
}

/// The callables of callables that the bound clause holds: in its trait's arguments after
/// the self type, and in the type a projection equals.
fn bound_holds<'tcx>(
    cx: &Cx<'_, 'tcx>,
    clause: ty::Clause<'tcx>,
    callables: &[u32],
    out: &mut std::collections::BTreeSet<u32>,
    depth: usize,
) {
    if let Some(tr) = clause.as_trait_clause() {
        for a in tr.skip_binder().trait_ref.args.types().skip(1) {
            held_in(cx, a, callables, out, depth + 1);
        }
    } else if let Some(pr) = clause.as_projection_clause() {
        let pr = pr.skip_binder();
        for a in pr.projection_term.args.types().skip(1) {
            held_in(cx, a, callables, out, depth + 1);
        }
        if let Some(t) = pr.term.as_type() {
            held_in(cx, t, callables, out, depth + 1);
        }
    }
}

/// The callables of callables that ty mentions. An impl Trait type captures every parameter in
/// scope, so it holds what its bounds name.
fn held_in<'tcx>(
    cx: &Cx<'_, 'tcx>,
    ty: Ty<'tcx>,
    callables: &[u32],
    out: &mut std::collections::BTreeSet<u32>,
    depth: usize,
) {
    let tcx = cx.tcx;
    if depth > 8 {
        return;
    }
    let mut walk = ty.walk();
    while let Some(arg) = walk.next() {
        let Some(t) = arg.as_type() else { continue };
        match t.kind() {
            ty::Param(p) if callables.contains(&p.index) => {
                out.insert(p.index);
            }
            ty::Alias(
                _,
                ty::AliasTy {
                    kind: ty::AliasTyKind::Opaque { def_id },
                    args,
                    ..
                },
            ) => {
                walk.skip_current_subtree();
                for item in tcx
                    .explicit_item_bounds(*def_id)
                    .iter_instantiated_copied(tcx, *args)
                {
                    let (clause, _) = item.skip_normalization();
                    bound_holds(cx, clause, callables, out, depth + 1);
                }
            }
            _ => {}
        }
    }
}

/// The callable type parameters of the function or impl def whose Lean type is the plain
/// function: those its callers must give as a callable whose drop runs no code (callable_needs).
/// The others are callables without state, which carry their drop (fnstate.rs callable_ty). An
/// imported extracted crate lists its own in reqs.txt ("plain" lines).
pub fn plain_callables(cx: &Cx<'_, '_>, def: DefId) -> std::collections::BTreeSet<u32> {
    let def = cx.tcx.typeck_root_def_id(def);
    if !def.is_local() {
        return cx
            .lean_name(def)
            .ok()
            .and_then(|n| cx.imported_plain.get(&n).cloned())
            .unwrap_or_default()
            .into_iter()
            .collect();
    }
    if cx.tcx.def_kind(def).is_fn_like() {
        return callable_needs(cx, def);
    }
    held_callables(cx, def)
}

/// True when the callable type parameter of index p of the item being translated (Cx::enter) is
/// a plain function (plain_callables).
pub fn plain_callable(cx: &Cx<'_, '_>, p: u32) -> bool {
    let Some(root) = cx.env.borrow().root else {
        return false;
    };
    plain_callables(cx, root).contains(&p)
}

/// Why a drop of a value of ty would skip a destructor that can run code, or None. A lock
/// or another holder of a cell drops nothing in the model (Std/Sync.lean), so its value must
/// have a destructor that runs no code.
pub fn skipped<'tcx>(
    cx: &Cx<'_, 'tcx>,
    tenv: ty::TypingEnv<'tcx>,
    ty: Ty<'tcx>,
    depth: usize,
) -> Res<Option<String>> {
    let tcx = cx.tcx;
    if depth > 16 || !ty.needs_drop(tcx, tenv) || cx.is_erased_ty(ty)? {
        return Ok(None);
    }
    let first = |tys: Vec<Ty<'tcx>>| -> Res<Option<String>> {
        for t in tys {
            if let Some(why) = skipped(cx, tenv, t, depth + 1)? {
                return Ok(Some(why));
            }
        }
        Ok(None)
    };
    match ty.kind() {
        ty::Tuple(parts) => first(parts.iter().collect()),
        ty::Array(elem, _) | ty::Slice(elem) => first(vec![*elem]),
        ty::Closure(_, args) => first(args.as_closure().upvar_tys().to_vec()),
        ty::Coroutine(_, args) => first(args.as_coroutine().upvar_tys().to_vec()),
        ty::Adt(adt, args) => {
            if let Some(value) = crate::cells::content(cx, ty) {
                // A lock of lock_api whose model drops its value (Std/Sync.lean declares
                // LOCK_DROPS) runs that destructor where Rust does, since with counted Arcs
                // such a lock is owned once: by a value or by an Arc that counts.
                let path = crate::names::rust_path(&crate::names::path(tcx, adt.did())?);
                let lock = path == "lock_api::mutex::Mutex" || path == "lock_api::rwlock::RwLock";
                if lock && cx.cfg.arc_count() && cx.provided.contains(LOCK_DROPS) {
                    return Ok(None);
                }
                if crate::drops::runs_code(cx, tenv, value, 0)? {
                    return Ok(Some(format!(
                        "the model of {ty} runs no destructor of its value {value}, which can run code"
                    )));
                }
                return Ok(None);
            }
            let path = crate::names::rust_path(&crate::names::path(tcx, adt.did())?);
            let pointer = [rustc_span::sym::Arc, rustc_span::sym::Rc]
                .iter()
                .any(|s| tcx.is_diagnostic_item(*s, adt.did()));
            let shared = pointer && crate::arcs::counted(cx, ty)?.is_none();
            if shared
                || crate::config::any_glob(&cx.cfg.no_drop, &path)
                || crate::drops::is_weak(tcx, adt.did())
            {
                return Ok(None);
            }
            let std = crate::drops::is_std_item(tcx, adt.did());
            if std || !adt.did().is_local() || crate::config::any_glob(&cx.cfg.quiet_drop, &path) {
                return first(args.types().collect());
            }
            first(
                adt.all_fields()
                    .map(|f| {
                        tcx.type_of(f.did)
                            .instantiate(tcx, *args)
                            .skip_normalization()
                    })
                    .collect(),
            )
        }
        _ => Ok(None),
    }
}
